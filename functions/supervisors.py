# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import secrets
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from threading import Lock
from typing import Any, Dict, List, NamedTuple, Optional

from sqlalchemy import (
    Column, ForeignKey, Integer, LargeBinary, MetaData, Select, String, Table,
    and_, cast, delete, func, insert, or_, select, tuple_, union, update,
)
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection, Result, Row
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql import ColumnElement

from functions import hashing
from functions.database import (
    admin_company_link_proposals_table,
    companies_table,
    company_users_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
    get_engine,
)
from functions.hashing import (
    _hash_personnummer,
    _is_valid_hash,
    email_lookup_values,
    hash_password,
    normalize_email,
    normalize_email_reference,
    validate_orgnr,
    verify_password,
)
from functions.logging import configure_module_logger, mask_email_reference, mask_hash
from functions.private_account_lock import lock_private_account_writes


logger = configure_module_logger(__name__)


def _new_activation_token() -> str:
    return secrets.token_urlsafe(32)


def _email_reference_values(value: str) -> tuple[str, ...]:
    reference = normalize_email_reference(value)
    if _is_valid_hash(reference):
        return (reference,)
    return email_lookup_values(reference)


CompanyEmailSpellingLookup = Callable[[ColumnElement[str]], Mapping[str, Sequence[str]]]


def _company_email_sql_scope(
    conn: Connection, field: ColumnElement[str]
) -> tuple[ColumnElement[str], ColumnElement[bool]]:
    # SQL hanterar vanliga blanksteg och ASCII. Övriga stavningar
    # bedöms av samma Python-normalisering som skapar referenserna.
    if conn.dialect.name == "sqlite":
        byte_length = func.length(cast(field, LargeBinary))
    else:
        byte_length = func.octet_length(func.convert_to(field, "UTF8"))
        field = field.collate("C")
    exceptional = or_(
        byte_length != func.length(field),
        func.trim(field, " \t\n\v\f\r\x1c\x1d\x1e\x1f") != func.trim(field),
    )
    return field, exceptional


def company_email_legacy_spellings(
    conn: Connection, field: ColumnElement[str], references: set[str] | None = None
) -> dict[str, tuple[str, ...]]:
    field, exceptional = _company_email_sql_scope(conn, field)
    candidates = select(field).where(exceptional).distinct().execution_options(yield_per=100)
    if references is not None:
        candidates = candidates.where(~field.in_(references))
    spellings: dict[str, list[str]] = {}
    with conn.execute(candidates) as rows:
        for value in rows.scalars():
            try:
                canonical = normalize_email_reference(value)
            except ValueError:
                continue
            if value != canonical and (references is None or canonical in references):
                spellings.setdefault(canonical, []).append(value)
    return {canonical: tuple(values) for canonical, values in spellings.items()}


def company_email_reference_matches(
    conn: Connection,
    field: ColumnElement[str],
    references: Sequence[str],
    *,
    include_legacy_spellings: bool = False,
    legacy_lookup: CompanyEmailSpellingLookup | None = None,
) -> ColumnElement[bool]:
    normalized = {reference.strip().lower() for reference in references}
    if not include_legacy_spellings or not normalized:
        return func.lower(func.trim(field)).in_(normalized)

    spellings = (
        legacy_lookup(field)
        if legacy_lookup is not None
        else company_email_legacy_spellings(conn, field, normalized)
    )
    matches = {value for reference in normalized for value in spellings.get(reference, ())}
    field, exceptional = _company_email_sql_scope(conn, field)
    ordinary_match = func.lower(func.trim(field)).in_(normalized)
    return or_(and_(~exceptional, ordinary_match), field.in_(normalized | matches))


def company_credential_rows(
    conn: Connection,
    references: Sequence[str],
    *,
    lock: bool = False,
    nowait: bool = False,
    include_legacy_spellings: bool = False,
    legacy_lookup: CompanyEmailSpellingLookup | None = None,
) -> dict[str, Sequence[Row[Any]]]:
    matches = {}
    # Ta eventuella lås på aktiva konton före väntande konton.
    for status, table in (("active", supervisors_table), ("pending", pending_supervisors_table)):
        fields = table.c
        query = select(fields.id, fields.name, fields.email, fields.created_at).where(
            company_email_reference_matches(
                conn, fields.email, references,
                include_legacy_spellings=include_legacy_spellings, legacy_lookup=legacy_lookup,
            ),
        )
        if lock:
            query = query.order_by(fields.id).with_for_update(nowait=nowait)
        matches[status] = conn.execute(query).all()
    return matches


class CompanyLoginDependencies(NamedTuple):
    connection_count: int
    request_count: int
    reset_count: int
    active_reset_count: int

    @property
    def blocks_attachment(self) -> bool:
        return bool(self.connection_count or self.request_count or self.active_reset_count)


def company_login_dependencies(
    conn: Connection,
    references: Sequence[str],
    *,
    active_account: Row[Any] | None = None,
    include_legacy_spellings: bool = False,
    legacy_lookup: CompanyEmailSpellingLookup | None = None,
) -> CompanyLoginDependencies:
    resets = supervisor_password_resets_table.c
    connection_count, request_count, reset_count = (
        conn.scalar(
            select(func.count()).where(
                company_email_reference_matches(
                    conn, field, references,
                    include_legacy_spellings=include_legacy_spellings,
                    legacy_lookup=legacy_lookup,
                )
            )
        ) or 0
        for field in (
            supervisor_connections_table.c.supervisor_email,
            supervisor_link_requests_table.c.supervisor_email,
            resets.email,
        )
    )
    active_reset_count = 0
    if active_account is not None:
        from functions.password_resets import supervisor_reset_is_current

        issued = conn.scalars(
            select(resets.created_at).where(
                resets.email == active_account.email, resets.used_at.is_(None),
            )
        )
        now = datetime.now(timezone.utc)
        active_reset_count = sum(
            supervisor_reset_is_current(date, active_account.created_at, now=now) for date in issued
        )
    return CompanyLoginDependencies(connection_count, request_count, reset_count, active_reset_count)


company_email_lookups_table = Table(
    "company_email_lookups",
    MetaData(),
    Column(
        "membership_id", Integer, ForeignKey(company_users_table.c.id, ondelete="CASCADE"),
        primary_key=True, autoincrement=False,
    ),
    Column("lookup_key", String(64), nullable=False),
    Column("email_hash", String(64), nullable=False),
)
_email_hashes: OrderedDict[str, str] = OrderedDict()
_email_hash_lock = Lock()


def migrate_company_email_lookups(conn: Connection) -> None:
    company_email_lookups_table.create(conn, checkfirst=True)
    if conn.dialect.name == "sqlite":
        # SQLite-anslutningar kan ha foreign_keys avstängt.
        conn.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS trg_company_email_lookups_delete "
            "AFTER DELETE ON company_users BEGIN "
            "DELETE FROM company_email_lookups WHERE membership_id = OLD.id; END"
        )


def _email_lookup_key(address: str) -> str:
    values = (hashing.SALT, hashing._pbkdf2_iterations(), address)
    return sha256(repr(values).encode()).hexdigest()


def _company_email_hash(address: str, key: str) -> str:
    # Nya och ändrade adresser kan användas direkt, även före nästa förberäkning.
    with _email_hash_lock:
        if key in _email_hashes:
            _email_hashes.move_to_end(key)
            return _email_hashes[key]
    digest = hashing.hash_value(address)
    with _email_hash_lock:
        _email_hashes[key] = digest
        if len(_email_hashes) > 32_768:
            _email_hashes.popitem(last=False)
    return digest


def _with_email_lookups(query: Select) -> Select:
    cache = company_email_lookups_table
    return query.add_columns(cache.c.lookup_key, cache.c.email_hash).outerjoin(
        cache, cache.c.membership_id == company_users_table.c.id,
    )


def company_email_hash_pairs(conn: Connection, query: Select) -> Iterator[tuple[str, str]]:
    with conn.execute(_with_email_lookups(query).execution_options(yield_per=100)) as rows:
        for value, stored_key, stored_hash in rows:
            try:
                address = normalize_email((value or "").strip())
            except ValueError:
                continue
            key = _email_lookup_key(address)
            digest = stored_hash if stored_key == key else _company_email_hash(address, key)
            yield address, digest


def prepare_company_email_lookups() -> int:
    members = company_users_table.c
    cache = company_email_lookups_table
    query = _with_email_lookups(
        select(members.id, members.email)
        .where(members.role == "foretagskonto", members.email.contains("@"))
        .order_by(members.id)
    )
    engine = get_engine()
    dialect_insert = postgresql_insert if engine.dialect.name == "postgresql" else sqlite_insert
    statement = dialect_insert(cache)
    upsert = statement.on_conflict_do_update(
        index_elements=[cache.c.membership_id],
        set_={"lookup_key": statement.excluded.lookup_key, "email_hash": statement.excluded.email_hash},
    )
    total = 0
    after = None
    while True:
        batch = query if after is None else query.where(members.id > after)
        with engine.connect() as conn:
            rows = conn.execute(batch.limit(100)).all()
        if not rows:
            return total
        after = rows[-1].id
        values = []
        for row in rows:
            try:
                address = normalize_email((row.email or "").strip())
            except ValueError:
                continue
            key = _email_lookup_key(address)
            if row.lookup_key != key:
                values.append({
                    "membership_id": row.id, "lookup_key": key,
                    "email_hash": _company_email_hash(address, key),
                })
        if values:
            with engine.begin() as conn:
                conn.execute(upsert, values)
            total += len(values)


def find_company_login_addresses(
    conn: Connection, unresolved: set[str]
) -> dict[str, str]:
    """Hitta verifierade klartextadresser till hashade företagsreferenser."""
    if not unresolved:
        return {}

    account = company_users_table.c
    candidates = (
        select(account.email)
        .select_from(
            company_users_table.join(companies_table, companies_table.c.id == account.company_id)
        )
        .where(account.role == "foretagskonto", account.email.contains("@"))
    )
    addresses = {}
    for address, hashed in company_email_hash_pairs(conn, candidates):
        if hashed in unresolved:
            addresses[hashed] = address
            if len(addresses) == len(unresolved):
                break
    return addresses


def admin_create_supervisor(email: str, name: str) -> bool:
    # Create a pending supervisor that needs to activate the account.
    normalized_email = normalize_email(email)
    email_values = email_lookup_values(normalized_email)
    try:
        with get_engine().begin() as conn:
            existing_supervisor = conn.execute(
                select(supervisors_table.c.id).where(supervisors_table.c.email.in_(email_values))
            ).first()
            if existing_supervisor:
                logger.warning(
                    "Supervisor %s already exists",
                    mask_email_reference(normalized_email),
                )
                return False

            existing_pending = conn.execute(
                select(pending_supervisors_table.c.id).where(
                    pending_supervisors_table.c.email.in_(email_values)
                )
            ).first()
            if existing_pending:
                logger.warning(
                    "Pending supervisor already exists for %s",
                    mask_email_reference(normalized_email),
                )
                return False

            conn.execute(
                insert(pending_supervisors_table).values(
                    email=normalized_email,
                    name=name,
                    activation_token=_new_activation_token(),
                    created_at=func.now(),
                )
            )
    except IntegrityError:
        logger.warning(
            "Pending supervisor already exists or was created concurrently for %s",
            mask_email_reference(normalized_email),
        )
        return False

    logger.info("Pending supervisor created for %s", mask_email_reference(normalized_email))
    return True


def ensure_pending_supervisor_activation_token(email: str) -> str:
    normalized_email = normalize_email(email)
    with get_engine().begin() as conn:
        return pending_supervisor_activation_token(conn, normalized_email)


def pending_supervisor_activation_token(
    conn: Connection, email: str, *, account_id: int | None = None
) -> str:
    accounts = pending_supervisors_table.c
    query = select(accounts.id, accounts.activation_token).where(
        accounts.email.in_(email_lookup_values(email))
    )
    if account_id is not None:
        query = query.where(accounts.id == account_id)
    row = conn.execute(query.with_for_update()).first()
    if not row:
        raise ValueError("Företagskontot väntar inte på aktivering.")
    if row.activation_token:
        return row.activation_token

    activation_token = _new_activation_token()
    conn.execute(
        update(pending_supervisors_table)
        .where(accounts.id == row.id)
        .values(activation_token=activation_token)
    )
    return activation_token


def get_pending_supervisor_by_activation_token(activation_token: str) -> tuple[int, str] | None:
    token = (activation_token or "").strip()
    if not token:
        return None

    pending = pending_supervisors_table.c
    with get_engine().connect() as conn:
        matches = conn.execute(
            select(pending.id, pending.email).where(pending.activation_token == token).limit(2)
        ).all()
    return (matches[0].id, matches[0].email) if len(matches) == 1 else None


def get_pending_supervisor_email_by_token(activation_token: str) -> Optional[str]:
    account = get_pending_supervisor_by_activation_token(activation_token)
    return account[1] if account is not None else None


def check_pending_supervisor_hash(email_hash: str) -> bool:
    # Return ``True`` if a pending supervisor with ``email_hash`` exists.
    try:
        email_values = _email_reference_values(email_hash)
    except ValueError:
        logger.warning("Avvisade ogiltig e-postreferens")
        return False
    with get_engine().connect() as conn:
        row = conn.execute(
            select(pending_supervisors_table.c.id).where(
                pending_supervisors_table.c.email.in_(email_values)
            )
        ).first()
    return row is not None


def supervisor_activate_account(
    email_hash: str,
    password: str,
    *,
    account_id: int | None = None,
    activation_token: str | None = None,
) -> bool:
    # Flytta den väntande inloggningen efter att länken har kontrollerats under skrivlåset.
    from functions.outbound_mail import sqlite_company_application_mail_running
    from services.account_email_changes import cancel_pending_supervisor

    if not password or len(password) < 8:
        raise ValueError("Lösenordet måste vara minst 8 tecken.")

    email_values = _email_reference_values(email_hash)
    pending = pending_supervisors_table.c
    scope = [pending.email.in_(email_values)]
    if activation_token is not None:
        token = activation_token.strip()
        if account_id is None or not token:
            return False
        scope.extend((pending.id == account_id, pending.activation_token == token))
    elif account_id is not None:
        return False

    try:
        with get_engine().begin() as conn:
            if conn.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
                if sqlite_company_application_mail_running(conn, email_values):
                    return False
            existing = conn.execute(
                select(supervisors_table.c.id).where(supervisors_table.c.email.in_(email_values))
            ).first()
            if existing:
                logger.warning(
                    "Supervisor %s already activated",
                    mask_email_reference(email_hash),
                )
                return False

            row = conn.execute(
                select(pending.id, pending.email, pending.name).where(*scope).with_for_update()
            ).first()
            if not row:
                logger.warning(
                    "Pending supervisor %s not found during activation",
                    mask_email_reference(email_hash),
                )
                return False

            consumed = conn.execute(
                delete(pending_supervisors_table).where(*scope, pending.id == row.id)
            )
            if consumed.rowcount != 1:
                return False
            cancel_pending_supervisor(conn, row.id)
            conn.execute(
                insert(supervisors_table).values(
                    email=row.email,
                    name=row.name,
                    password=hash_password(password),
                    created_at=func.now(),
                )
            )
    except IntegrityError:
        logger.warning(
            "Supervisor activation for %s skipped because record already exists",
            mask_email_reference(email_hash),
        )
        return False

    logger.info("Supervisor %s activated", mask_email_reference(row.email))
    return True


def supervisor_exists(email: str) -> bool:
    # Return ``True`` if a supervisor with ``email`` exists.
    email_values = email_lookup_values(email)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(supervisors_table.c.id).where(supervisors_table.c.email.in_(email_values))
        ).first()
    return row is not None


def verify_supervisor_credentials(email: str, password: str) -> bool:
    # Return ``True`` if ``email`` and ``password`` match a supervisor.
    try:
        email_values = _email_reference_values(email)
    except ValueError:
        return False
    with get_engine().connect() as conn:
        row = conn.execute(
            select(supervisors_table.c.password).where(supervisors_table.c.email.in_(email_values))
        ).first()
    if not row:
        return False
    return verify_password(row.password, password)


class SupervisorCredential(NamedTuple):
    id: int
    name: str
    password_hash: str
    session_version: int = 0


def get_supervisor_credential(reference: str) -> SupervisorCredential | None:
    """Läs den aktiva inloggningen som hör till en exakt, sparad referens."""
    accounts = supervisors_table.c
    with get_engine().connect() as conn:
        row = conn.execute(
            select(accounts.id, accounts.name, accounts.password, accounts.session_version)
            .where(accounts.email == reference)
        ).one_or_none()
    return SupervisorCredential(*row) if row is not None else None


class SupervisorPortalLogin(NamedTuple):
    login_id: int
    email: str
    email_reference: str
    name: str

    @property
    def access_references(self) -> tuple[str, ...]:
        return _email_reference_values(self.email_reference)


def company_portal_memberships(
    conn: Connection, company_ids: Sequence[int]
) -> Result[Any]:
    table = company_users_table.c
    return conn.execute(
        select(table.company_id, table.id, table.email, table.name)
        .where(table.company_id.in_(company_ids), table.role == "foretagskonto")
        .order_by(table.company_id, table.updated_at.desc(), table.id.desc())
    )


def company_portal_membership_references(value: str | None) -> tuple[str, ...]:
    """Returnera de kontoreferenser medlemsraden kan välja i portalen."""
    stored_email = (value or "").strip()
    if _is_valid_hash(stored_email):
        return (stored_email,)
    try:
        return email_lookup_values(stored_email)
    except ValueError:
        return ()


def get_company_portal_logins(
    conn: Connection, company_ids: Sequence[int]
) -> dict[int, SupervisorPortalLogin]:
    """Match the portal's active credential for each company."""
    if not company_ids:
        return {}

    rows = company_portal_memberships(conn, company_ids)
    candidates: list[tuple[int, int, str, tuple[str, ...], str]] = []
    references: set[str] = set()
    for row in rows:
        lookup_values = company_portal_membership_references(row.email)
        if not lookup_values:
            continue
        candidates.append((row.company_id, row.id, lookup_values[0], lookup_values, row.name))
        references.update(lookup_values)

    if not references:
        return {}

    names_by_reference = {
        row.email: row.name
        for row in conn.execute(
            select(supervisors_table.c.email, supervisors_table.c.name).where(
                supervisors_table.c.email.in_(references)
            )
        )
    }
    selected: dict[int, SupervisorPortalLogin] = {}
    for company_id, login_id, email, lookup_values, fallback_name in candidates:
        if company_id in selected:
            continue
        for reference in lookup_values:
            name = names_by_reference.get(reference)
            if name is not None:
                selected[company_id] = SupervisorPortalLogin(
                    login_id, email, reference, name or fallback_name
                )
                break
    return selected


@dataclass(frozen=True)
class CompanyLinkApprovalIdentity:
    # Underlag för serverns signering, separat från datan som lämnas till kundvyn.
    company_id: int
    login_id: int
    orgnr: str
    password_version: str = field(repr=False)


@dataclass(frozen=True)
class _PortalAccessScope:
    references: tuple[str, ...]
    owner: tuple[int, int] | None = None
    password_version: str | None = field(default=None, repr=False)


def portal_access_references(
    conn: Connection,
    reference: str,
    *,
    company_id: int | None = None,
    related_aliases: tuple[str, ...] = (),
    lock: bool = False,
) -> tuple[str, ...]:
    """Avgränsa åtkomst och verifierade äldre alias till portalens inloggning."""
    return _portal_access_scope(
        conn, reference, company_id=company_id, related_aliases=related_aliases, lock=lock
    ).references


def company_portal_owner(conn: Connection, reference: str) -> tuple[int, int] | None:
    """Returnera företag och portalinloggning endast för en entydig koppling."""
    return _portal_access_scope(conn, reference).owner


def _portal_access_scope(
    conn: Connection,
    reference: str,
    *,
    company_id: int | None = None,
    related_aliases: tuple[str, ...] = (),
    lock: bool = False,
    legacy_addresses: dict[str, str] | None = None,
    include_password_version: bool = False,
) -> _PortalAccessScope:
    readable = _email_reference_values(reference)
    family = set(readable)
    if company_id is not None:
        portal = get_company_portal_logins(conn, (company_id,)).get(company_id)
        if portal is None or portal.email_reference != reference:
            return _PortalAccessScope(())
        family.update(_email_reference_values(portal.email))

    verified_aliases = []
    for candidate in related_aliases:
        try:
            aliases = _email_reference_values(candidate)
        except ValueError:
            continue
        if not family.isdisjoint(aliases):
            verified_aliases.append(candidate)
            family.update(aliases)
            family.add(candidate)
    normalized_family = {value.strip().lower() for value in family}
    if normalized_family == {reference} and _is_valid_hash(reference):
        addresses = (
            find_company_login_addresses(conn, {reference})
            if legacy_addresses is None
            else legacy_addresses
        )
        address = addresses.get(reference)
        if address:
            family.add(address)
            normalized_family.add(address)

    credentials = []
    password_version = None
    for table in (supervisors_table, pending_supervisors_table):
        query = select(table.c.email).where(table.c.email.in_(family))
        versioned = include_password_version and table is supervisors_table
        if versioned:
            query = query.add_columns(table.c.password)
        if lock:
            query = query.order_by(table.c.id).with_for_update()
        rows = conn.execute(query).all()
        credentials.append({row.email for row in rows})
        if versioned:
            password_version = next((row.password for row in rows if row.email == reference), None)
    active, pending = credentials

    member = company_users_table.c
    # Äldre stavningar ska avslöja motstridiga ägare men får inte ge ny åtkomst.
    # Använd samma krav på medlemsraden som vid komplettering av äldre konton.
    _, exceptional = _company_email_sql_scope(conn, member.email)
    readable_member = company_email_reference_matches(conn, member.email, tuple(normalized_family))
    candidates = select(member.company_id, member.id, member.email, readable_member).where(
        member.role == "foretagskonto",
        or_(exceptional, readable_member),
    )
    company_ids = []
    readable_ids = set()
    for key, member_id, email, matches in conn.execute(candidates):
        if email and email.strip().lower() in normalized_family:
            company_ids.append(key)
            if matches:
                readable_ids.add(member_id)
    portals = get_company_portal_logins(conn, tuple({key for key in company_ids if key is not None}))
    owners = {
        key: portal.login_id
        for key, portal in portals.items()
        if portal.email_reference == reference
    }
    if len(owners) > 1 or (company_id is not None and company_id not in owners):
        return _PortalAccessScope(())
    owner = next(iter(owners.items()), None)
    if owner is not None and owner[1] not in readable_ids:
        return _PortalAccessScope(())
    if not owners or len(company_ids) != 1 or active != {reference} or pending:
        return _PortalAccessScope((reference,), owner, password_version)
    return _PortalAccessScope(
        tuple(dict.fromkeys((*readable, *verified_aliases))), owner, password_version,
    )


def _company_link_approval_identity(
    scope: _PortalAccessScope, orgnr: str,
) -> CompanyLinkApprovalIdentity | None:
    if scope.owner is None or not scope.password_version:
        return None
    try:
        normalized_orgnr = validate_orgnr(orgnr)
    except ValueError:
        return None
    return CompanyLinkApprovalIdentity(*scope.owner, normalized_orgnr, scope.password_version)


def _portal_company_id(conn: Connection, orgnr: str | None, *, lock: bool = False) -> int | None:
    if not orgnr:
        return None
    company = select(companies_table.c.id).where(companies_table.c.orgnr == validate_orgnr(orgnr))
    return conn.scalar(company.with_for_update() if lock else company)


def get_supervisor_login_details_for_orgnr(
    orgnr: str,
) -> Optional[Dict[str, str]]:
    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().connect() as conn:
        company_id = conn.execute(
            select(companies_table.c.id).where(companies_table.c.orgnr == normalized_orgnr)
        ).scalar_one_or_none()
        if company_id is None:
            return None
        selected = get_company_portal_logins(conn, (company_id,)).get(company_id)
        if selected is None or not portal_access_references(
            conn, selected.email_reference, company_id=company_id,
        ):
            return None

    return {
        "email": selected.email,
        "email_hash": selected.email_reference,
        "name": selected.name,
        "orgnr": normalized_orgnr,
    }


def get_supervisor_name_by_hash(email_hash: str) -> Optional[str]:
    # Return the name of the supervisor identified by ``email_hash``.
    try:
        email_values = _email_reference_values(email_hash)
    except ValueError:
        return None
    with get_engine().connect() as conn:
        row = conn.execute(
            select(supervisors_table.c.name).where(supervisors_table.c.email.in_(email_values))
        ).first()
    if not row:
        return None
    return row.name


def _get_company_names_by_supervisor_hashes(
    conn: Connection,
    supervisor_email_hashes: List[str],
) -> Dict[str, str]:
    # Match supervisor e-mail hashes to company names when available.
    unique_references: set[str] = set()
    for email_reference in supervisor_email_hashes:
        try:
            unique_references.update(_email_reference_values(email_reference))
        except ValueError:
            continue
    if not unique_references:
        return {}

    reference_list = list(unique_references)
    chunk_size = 500
    email_filters = [
        company_users_table.c.email.in_(reference_list[index : index + chunk_size])
        for index in range(0, len(reference_list), chunk_size)
    ]

    rows = conn.execute(
        select(companies_table.c.id, companies_table.c.name)
        .join(company_users_table, company_users_table.c.company_id == companies_table.c.id)
        .where(
            company_users_table.c.role == "foretagskonto",
            or_(*email_filters),
        )
        .distinct()
    ).all()
    portals = get_company_portal_logins(conn, [row.id for row in rows])
    names_by_reference: dict[str, list[str]] = {}
    for row in rows:
        portal = portals.get(row.id)
        if portal is not None:
            names_by_reference.setdefault(portal.email_reference, []).append(row.name)
    return {
        reference: names[0] for reference, names in names_by_reference.items() if len(names) == 1
    }


def get_supervisor_email_hash(email: str) -> str:
    # Return the e-mail reference used for supervisor tables.
    email_values = email_lookup_values(email)
    normalized = email_values[0]
    with get_engine().connect() as conn:
        row = conn.execute(
            select(supervisors_table.c.email).where(supervisors_table.c.email.in_(email_values))
        ).first()
        if row:
            return row.email
        pending = conn.execute(
            select(pending_supervisors_table.c.email).where(
                pending_supervisors_table.c.email.in_(email_values)
            )
        ).first()
    return pending.email if pending else normalized


def list_supervisor_connections(
    email_hash: str, orgnr: str | None = None
) -> List[Dict[str, Any]]:
    # Return connected users for the given supervisor hash.
    with get_engine().connect() as conn:
        try:
            company_id = _portal_company_id(conn, orgnr)
            if orgnr and company_id is None:
                return []
            email_values = portal_access_references(conn, email_hash, company_id=company_id)
        except ValueError:
            logger.warning("Avvisade ogiltig företagsreferens")
            return []
        query = (
            select(
                supervisor_connections_table.c.user_personnummer,
                users_table.c.username,
            )
            .select_from(
                supervisor_connections_table.join(
                    users_table,
                    supervisor_connections_table.c.user_personnummer == users_table.c.personnummer,
                )
            )
            .where(supervisor_connections_table.c.supervisor_email.in_(email_values))
            .distinct()
            .order_by(users_table.c.username.asc())
        )
        if orgnr is not None:
            query = query.where(
                ~select(pending_users_table.c.id).where(
                    pending_users_table.c.personnummer == users_table.c.personnummer,
                ).exists()
            )
        rows = conn.execute(query)

        return [
            {
                "personnummer_hash": row.user_personnummer,
                "username": row.username,
            }
            for row in rows
            if orgnr is None or _is_valid_hash(row.user_personnummer)
        ]


def supervisor_link_has_active_person() -> ColumnElement[bool]:
    person = supervisor_connections_table.c.user_personnummer
    active = select(users_table.c.id).where(users_table.c.personnummer == person)
    pending = select(pending_users_table.c.id).where(pending_users_table.c.personnummer == person)
    return and_(active.exists(), ~pending.exists())


def supervisor_people_with_access(
    supervisor_email_hash: str, identities: Sequence[str], orgnr: str | None = None,
) -> set[str]:
    personnummer_hashes = {identity for identity in identities if _is_valid_hash(identity)}
    if not personnummer_hashes:
        return set()
    with get_engine().connect() as conn:
        try:
            company_id = _portal_company_id(conn, orgnr)
            if orgnr and company_id is None:
                return set()
            email_values = portal_access_references(
                conn, supervisor_email_hash, company_id=company_id,
            )
        except ValueError:
            logger.warning("Avvisade ogiltig företagsreferens")
            return set()
        links = supervisor_connections_table.c
        query = select(links.user_personnummer).where(
            links.supervisor_email.in_(email_values),
            links.user_personnummer.in_(personnummer_hashes),
        )
        # None används av äldre interna anrop. Portalen skickar även en tom sessionsbindning.
        if orgnr is not None:
            query = query.where(supervisor_link_has_active_person())
        return set(conn.scalars(query))


def supervisor_has_access(
    supervisor_email_hash: str, personnummer_hash: str, orgnr: str | None = None,
) -> bool:
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return False
    return personnummer_hash in supervisor_people_with_access(
        supervisor_email_hash, (personnummer_hash,), orgnr,
    )


class SupervisorShareDenied(RuntimeError):
    """Delningen kan inte längre godkännas för hela urvalet."""


@contextmanager
def supervisor_share_guard(
    reference: str,
    orgnr: str,
    credential: SupervisorCredential,
    owners: Mapping[str, str],
    attachments: Mapping[tuple[str, int], tuple[str, bytes]],
) -> Iterator[None]:
    """Kontrollera hela urvalet och håll behörigheten stabil under överlämningen."""
    people = {person for person, _ in attachments}
    if not people or people != set(owners) or not all(map(_is_valid_hash, people)):
        raise SupervisorShareDenied
    with get_engine().connect() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")

        # Samma låsordning som för ändringar av kopplingar i admin och portalen.
        try:
            company_id = _portal_company_id(conn, orgnr, lock=True)
        except ValueError as exc:
            raise SupervisorShareDenied from exc
        if orgnr and company_id is None:
            raise SupervisorShareDenied
        lock_private_account_writes(conn, *people)
        user = users_table.c
        pending = pending_users_table.c
        active = conn.execute(
            select(user.personnummer, user.username)
            .where(
                user.personnummer.in_(people),
                ~select(pending.id).where(pending.personnummer == user.personnummer).exists(),
            )
            .order_by(user.id).with_for_update(read=True)
        )
        if {row.personnummer: row.username or "Standardkontot" for row in active} != owners:
            raise SupervisorShareDenied

        if company_id is not None:
            member = company_users_table.c
            conn.execute(
                select(member.id)
                .where(member.company_id == company_id, member.role == "foretagskonto")
                .order_by(member.id).with_for_update(read=True)
            ).all()
        try:
            aliases = portal_access_references(conn, reference, company_id=company_id, lock=True)
        except ValueError as exc:
            raise SupervisorShareDenied from exc
        account = supervisors_table.c
        current = conn.execute(
            select(account.id, account.name, account.password, account.session_version)
            .where(account.email == reference).with_for_update(read=True)
        ).one_or_none()
        if not aliases or current is None or SupervisorCredential(*current) != credential:
            raise SupervisorShareDenied

        link = supervisor_connections_table.c
        connected = conn.scalars(
            select(link.user_personnummer)
            .where(link.supervisor_email.in_(aliases), link.user_personnummer.in_(people))
            .order_by(link.id).with_for_update(read=True)
        )
        if set(connected) != people:
            raise SupervisorShareDenied

        # Även en raderad eller ersatt fil ska stoppa hela utskicket. Läs bara
        # innehåll som fortfarande hör till rätt ägare och ryms i urvalets storlek.
        pdf = user_pdfs_table.c
        expected = [
            (person, pdf_id, len(content))
            for (person, pdf_id), (_, content) in attachments.items()
        ]
        files = conn.execute(
            select(pdf.personnummer, pdf.id, pdf.filename, pdf.content)
            .where(tuple_(pdf.personnummer, pdf.id, func.length(pdf.content)).in_(expected))
            .order_by(pdf.id).with_for_update(read=True)
        )
        if {(row.personnummer, row.id): (row.filename, row.content) for row in files} != attachments:
            raise SupervisorShareDenied
        yield


def remove_connection_rows(conn: Connection, *conditions: ColumnElement[bool]) -> bool:
    links = supervisor_connections_table
    removed = conn.scalars(delete(links).where(*conditions).returning(links.c.id)).all()
    if not removed:
        return False
    proposals = admin_company_link_proposals_table
    conn.execute(delete(proposals).where(proposals.c.source_connection_id.in_(removed)))
    return True


def supervisor_remove_connection(
    supervisor_email_hash: str,
    personnummer_hash: str,
    *,
    supervisor_id: int | None = None,
    supervisor_password_hash: str | None = None,
    supervisor_orgnr: str | None = None,
) -> bool:
    # Remove a connection between supervisor and user.
    try:
        email_values = _email_reference_values(supervisor_email_hash)
    except ValueError:
        logger.warning("Avvisade ogiltig e-postreferens")
        return False
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return False
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            company_id = _portal_company_id(conn, supervisor_orgnr, lock=True)
        except ValueError:
            return False
        if supervisor_orgnr and company_id is None:
            return False
        lock_private_account_writes(conn, personnummer_hash)
        aliases = portal_access_references(
            conn, supervisor_email_hash, company_id=company_id, lock=True,
            related_aliases=connection_aliases_for_person(
                conn, personnummer_hash, supervisor_email_hash,
            ),
        )
        readable = set(email_values).intersection(aliases)
        if not readable:
            return False
        if supervisor_id is not None or supervisor_password_hash is not None:
            account = supervisors_table.c
            credential_id = conn.scalar(
                select(account.id)
                .where(
                    account.id == supervisor_id,
                    account.email == supervisor_email_hash,
                    account.password == supervisor_password_hash,
                )
                .with_for_update()
            )
            if credential_id is None:
                return False
        links = supervisor_connections_table.c
        linked_person = links.user_personnummer == personnummer_hash
        authorized_link = conn.scalar(
            select(links.id)
            .where(linked_person, links.supervisor_email.in_(readable))
            .limit(1)
        )
        if authorized_link is None:
            return False
        return remove_connection_rows(conn, linked_person, links.supervisor_email.in_(aliases))


def list_user_supervisor_connections(personnummer_hash: str) -> List[Dict[str, Any]]:
    return _list_person_company_links(
        supervisor_connections_table, personnummer_hash, "connection_id"
    )


def connection_aliases_for_person(
    conn: Connection, personnummer_hash: str, supervisor_reference: str
) -> tuple[str, ...]:
    # En hash kan kopplas till en adress endast om personens egen koppling bekräftar den.
    aliases = _email_reference_values(supervisor_reference)
    references = dict.fromkeys((*aliases, supervisor_reference))
    links = supervisor_connections_table.c
    stored_references = conn.scalars(
        select(links.supervisor_email).where(links.user_personnummer == personnummer_hash)
    )
    for stored in stored_references:
        if stored in references:
            continue
        try:
            aliases = _email_reference_values(stored)
        except ValueError:
            continue
        if not references.keys().isdisjoint(aliases):
            references.update(dict.fromkeys((*aliases, stored)))
    return tuple(references)


def _person_link_references(conn: Connection, personnummer_hash: str) -> tuple[str, ...]:
    connections = supervisor_connections_table.c
    requests = supervisor_link_requests_table.c
    return tuple(
        conn.scalars(
            union(
                select(connections.supervisor_email).where(
                    connections.user_personnummer == personnummer_hash
                ),
                select(requests.supervisor_email).where(
                    requests.user_personnummer == personnummer_hash
                ),
            )
        )
    )


def _portal_owner_for_link_reference(
    conn: Connection,
    reference: str,
    related_aliases: tuple[str, ...],
    *,
    company_id: int | None = None,
    lock: bool = False,
    legacy_addresses: dict[str, str] | None = None,
    include_password_version: bool = False,
) -> tuple[str, _PortalAccessScope] | None:
    # A stored reference can represent a legacy alias only if the active portal owns it.
    try:
        candidates = set(_email_reference_values(reference))
    except ValueError:
        return None

    account = supervisors_table.c
    owner = conn.scalar(select(account.email).where(account.email == reference))
    if owner is None:
        if _is_valid_hash(reference):
            for alias in related_aliases:
                try:
                    aliases = _email_reference_values(alias)
                except ValueError:
                    continue
                if reference in aliases:
                    candidates.update(aliases)
            if candidates == {reference}:
                addresses = (
                    find_company_login_addresses(conn, {reference})
                    if legacy_addresses is None
                    else legacy_addresses
                )
                address = addresses.get(reference)
                if address:
                    candidates.add(address)
        active = conn.scalars(select(account.email).where(account.email.in_(candidates))).all()
        if len(active) != 1:
            return None
        owner = active[0]

    scope = _portal_access_scope(
        conn,
        owner,
        company_id=company_id,
        related_aliases=tuple(dict.fromkeys((*related_aliases, reference))),
        lock=lock,
        legacy_addresses=legacy_addresses,
        include_password_version=include_password_version,
    )
    if reference not in scope.references:
        return None
    if lock and conn.scalar(select(account.id).where(account.email == owner)) is None:
        return None
    return owner, scope


def _list_person_company_links(
    table: Table, personnummer_hash: str, id_key: str,
    *,
    sign_approval: Callable[[int, str, datetime, CompanyLinkApprovalIdentity], str] | None = None,
) -> List[Dict[str, Any]]:
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return []
    with get_engine().connect() as conn:
        links = table.c
        account = supervisors_table.c
        is_request = table is supervisor_link_requests_table
        rows = conn.execute(
            select(links.id, links.supervisor_email, links.created_at, account.name)
            .select_from(
                table.outerjoin(supervisors_table, links.supervisor_email == account.email)
            )
            .where(links.user_personnummer == personnummer_hash)
        ).all()
        if not rows:
            return []
        references = tuple(row.supervisor_email for row in rows)
        legacy_addresses = find_company_login_addresses(
            conn,
            {
                row.supervisor_email for row in rows
                if (is_request or row.name is None) and _is_valid_hash(row.supervisor_email)
            },
        )
        items = []
        for row in rows:
            owner, name = row.supervisor_email, row.name
            approval_scope = None
            scope = None
            if is_request or name is None:
                scope = _portal_owner_for_link_reference(
                    conn, owner, references, legacy_addresses=legacy_addresses,
                    include_password_version=is_request and sign_approval is not None,
                )
                if scope is not None:
                    owner, approval_scope = scope
            if name is None and scope is not None:
                name = conn.scalar(select(account.name).where(account.email == owner))
            if name is None:
                if not is_request:
                    continue
                name = "Äldre företagsförfrågan"
            items.append((row, owner, name, approval_scope))
        if is_request:
            company_ids = {
                scope.owner[0] for _, _, _, scope in items
                if scope is not None and scope.owner is not None
            }
            companies = companies_table.c
            companies_by_id = {
                row.id: row
                for row in conn.execute(
                    select(companies.id, companies.name, companies.orgnr)
                    .where(companies.id.in_(company_ids))
                )
            }
        else:
            company_names_by_hash = _get_company_names_by_supervisor_hashes(
                conn, [owner for _, owner, _, _ in items]
            )
    result = []
    for row, owner, name, approval_scope in items:
        item: dict[str, Any] = {
            id_key: int(row.id),
            "supervisor_email": row.supervisor_email,
            "created_at": row.created_at,
        }
        if is_request:
            target = approval_scope.owner if approval_scope is not None else None
            company = companies_by_id.get(target[0]) if target is not None else None
            if target is not None and company is not None and approval_scope is not None:
                item["approval_company_id"], item["approval_login_id"] = target
                item["supervisor_name"] = company.name
                item["orgnr"] = company.orgnr
                if sign_approval is not None:
                    identity = _company_link_approval_identity(approval_scope, company.orgnr)
                    if identity is not None:
                        item["approval_proof"] = sign_approval(
                            row.id, row.supervisor_email, row.created_at, identity,
                        )
            else:
                item.update(approval_company_id=None, approval_login_id=None, supervisor_name=name)
        else:
            item["supervisor_name"] = company_names_by_hash.get(owner) or name
        result.append(item)
    result.sort(key=lambda link: link["supervisor_name"].casefold())
    return result


def _person_link_selection(
    conn: Connection,
    table: Table,
    personnummer_hash: str,
    identifier: int | str,
    verify_selection: Callable[[str, datetime], bool] | None = None,
    *,
    lock_portal: bool = True,
) -> Row[tuple[int, str, datetime]] | None:
    links = table.c
    query = select(links.id, links.supervisor_email, links.created_at).where(
        links.user_personnummer == personnummer_hash
    )
    if isinstance(identifier, int):
        if not 0 < identifier <= 2_147_483_647:
            return None
        row = conn.execute(query.where(links.id == identifier)).one_or_none()
        if row is not None and verify_selection is not None:
            if not verify_selection(row.supervisor_email, row.created_at):
                return None
        return row

    try:
        reference = normalize_email_reference(identifier)
    except ValueError:
        return None
    row = conn.execute(query.where(links.supervisor_email == reference)).one_or_none()
    if row is not None:
        return row
    scope = _portal_owner_for_link_reference(
        conn, reference, _person_link_references(conn, personnummer_hash), lock=lock_portal
    )
    if scope is None:
        return None
    _, access = scope
    rows = conn.execute(query.where(links.supervisor_email.in_(access.references)).limit(2)).all()
    return rows[0] if len(rows) == 1 else None


def user_remove_supervisor_connection_by_id(
    personnummer_hash: str,
    connection_id: int,
    *,
    verify_selection: Callable[[str, datetime], bool] | None = None,
) -> bool:
    return _remove_person_connection(personnummer_hash, connection_id, verify_selection)


def _remove_person_connection(
    personnummer_hash: str,
    identifier: int | str,
    verify_selection: Callable[[str, datetime], bool] | None = None,
) -> bool:
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return False
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        lock_private_account_writes(conn, personnummer_hash)
        row = _person_link_selection(
            conn, supervisor_connections_table, personnummer_hash, identifier, verify_selection
        )
        if row is None:
            return False
        reference = row.supervisor_email
        scope = _portal_owner_for_link_reference(
            conn, reference, _person_link_references(conn, personnummer_hash), lock=True
        )
        aliases = scope[1].references if scope is not None else (reference,)
        links = supervisor_connections_table.c
        return remove_connection_rows(
            conn, links.supervisor_email.in_(aliases), links.user_personnummer == personnummer_hash,
        )


def list_user_link_requests(
    personnummer_hash: str,
    *,
    sign_approval: Callable[[int, str, datetime, CompanyLinkApprovalIdentity], str] | None = None,
) -> List[Dict[str, Any]]:
    return _list_person_company_links(
        supervisor_link_requests_table, personnummer_hash, "request_id", sign_approval=sign_approval,
    )


def create_supervisor_link_request(
    supervisor_email_hash: str,
    personnummer: str,
    *,
    supervisor_id: int | None = None,
    supervisor_password_hash: str | None = None,
    supervisor_orgnr: str | None = None,
) -> tuple[bool, str]:
    # Create a link request from a supervisor to a user.
    try:
        reference = normalize_email_reference(supervisor_email_hash)
    except ValueError:
        logger.warning("Avvisade ogiltig e-postreferens")
        return False, "invalid_supervisor"
    pnr_hash = _hash_personnummer(personnummer)

    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        try:
            company_id = _portal_company_id(conn, supervisor_orgnr, lock=True)
        except ValueError:
            return False, "invalid_supervisor"
        if supervisor_orgnr and company_id is None:
            return False, "missing_supervisor"
        # Matcha godkännandets och raderingens lås innan kontona kontrolleras.
        lock_private_account_writes(conn, pnr_hash)
        scope = _portal_owner_for_link_reference(
            conn,
            reference,
            _person_link_references(conn, pnr_hash),
            company_id=company_id,
            lock=True,
        )
        if scope is None:
            logger.warning(
                "Supervisor %s not found for link request",
                mask_email_reference(supervisor_email_hash),
            )
            return False, "missing_supervisor"
        supervisor_email_reference, access = scope
        request_references = access.references
        account = supervisors_table.c
        supervisor = select(account.id).where(account.email == supervisor_email_reference)
        if supervisor_id is not None:
            supervisor = supervisor.where(account.id == supervisor_id)
        if supervisor_password_hash is not None:
            supervisor = supervisor.where(account.password == supervisor_password_hash)
        if conn.scalar(supervisor) is None:
            logger.warning(
                "Supervisor %s not found for link request",
                mask_email_reference(supervisor_email_hash),
            )
            return False, "missing_supervisor"
        user_row = conn.execute(
            select(users_table.c.id).where(users_table.c.personnummer == pnr_hash)
        ).first()
        if not user_row:
            logger.warning(
                "User %s not found for link request from %s",
                mask_hash(pnr_hash),
                mask_email_reference(supervisor_email_reference),
            )
            return False, "missing_user"
        if conn.scalar(
            select(pending_users_table.c.id).where(
                pending_users_table.c.personnummer == pnr_hash
            )
        ) is not None:
            return False, "identity_conflict"

        # Ett verifierat äldre alias kan avse en väntande förfrågan utan att ge läsåtkomst.
        readable_references = portal_access_references(
            conn, supervisor_email_reference, company_id=company_id,
        )
        if not readable_references:
            return False, "missing_supervisor"
        existing_connection = conn.execute(
            select(supervisor_connections_table.c.id).where(
                supervisor_connections_table.c.supervisor_email.in_(readable_references),
                supervisor_connections_table.c.user_personnummer == pnr_hash,
            )
        ).first()
        if existing_connection:
            return False, "already_connected"

        existing_request = conn.execute(
            select(supervisor_link_requests_table.c.id).where(
                supervisor_link_requests_table.c.supervisor_email.in_(request_references),
                supervisor_link_requests_table.c.user_personnummer == pnr_hash,
            )
        ).first()
        if existing_request:
            return False, "already_requested"
        proposals = admin_company_link_proposals_table.c
        if access.owner and conn.scalar(select(proposals.id).where(
            proposals.company_id == access.owner[0], proposals.person_id == user_row.id,
        )) is not None:
            return False, "already_requested"

        conn.execute(
            insert(supervisor_link_requests_table).values(
                supervisor_email=supervisor_email_reference,
                user_personnummer=pnr_hash,
                created_at=datetime.now(timezone.utc),
            )
        )

    logger.info(
        "Supervisor %s requested link with %s",
        mask_email_reference(supervisor_email_reference),
        mask_hash(pnr_hash),
    )
    return True, "created"


def user_accept_link_request(
    personnummer_hash: str,
    supervisor_email_hash: int | str,
    *,
    verify_approval: Callable[[str, datetime, CompanyLinkApprovalIdentity], bool] | None = None,
) -> bool:
    # Accept a supervisor link request and create the connection.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return False
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")

        # Läs målet först för att följa låsordningen företag, privatkonto, inloggning.
        selected = _person_link_selection(
            conn,
            supervisor_link_requests_table,
            personnummer_hash,
            supervisor_email_hash,
            lock_portal=False,
        )
        if selected is None:
            return False
        initial = _portal_owner_for_link_reference(
            conn, selected.supervisor_email, _person_link_references(conn, personnummer_hash)
        )
        if initial is None or initial[1].owner is None:
            return False
        approval_target = initial[1].owner
        company_id, _ = approval_target
        company = companies_table.c
        orgnr = conn.scalar(select(company.orgnr).where(company.id == company_id).with_for_update())
        if orgnr is None:
            return False
        lock_private_account_writes(conn, personnummer_hash)
        account = select(users_table.c.id).where(users_table.c.personnummer == personnummer_hash)
        pending_account = select(pending_users_table.c.id).where(
            pending_users_table.c.personnummer == personnummer_hash
        )
        if conn.scalar(account) is None or conn.scalar(pending_account) is not None:
            return False
        request_row = _person_link_selection(
            conn,
            supervisor_link_requests_table,
            personnummer_hash,
            selected.id,
        )
        if request_row is None or request_row != selected:
            return False
        scope = _portal_owner_for_link_reference(
            conn,
            request_row.supervisor_email,
            _person_link_references(conn, personnummer_hash),
            company_id=company_id,
            lock=True,
            include_password_version=verify_approval is not None,
        )
        if scope is None or scope[1].owner != approval_target:
            return False
        owner, access = scope
        if verify_approval is not None:
            identity = _company_link_approval_identity(access, orgnr)
            if identity is None or not verify_approval(
                request_row.supervisor_email, request_row.created_at, identity,
            ):
                return False
        readable_references = portal_access_references(conn, owner, company_id=company_id)
        if not readable_references:
            return False

        requests = supervisor_link_requests_table.c
        consumed = conn.execute(
            delete(supervisor_link_requests_table).where(
                requests.id == request_row.id,
                requests.supervisor_email == request_row.supervisor_email,
                requests.user_personnummer == personnummer_hash,
            )
        )
        if consumed.rowcount != 1:
            return False

        existing_connection = conn.execute(
            select(supervisor_connections_table.c.id).where(
                supervisor_connections_table.c.supervisor_email.in_(readable_references),
                supervisor_connections_table.c.user_personnummer == personnummer_hash,
            )
        ).first()
        if not existing_connection:
            conn.execute(
                insert(supervisor_connections_table).values(
                    supervisor_email=owner,
                    user_personnummer=personnummer_hash,
                    created_at=datetime.now(timezone.utc),
                )
            )

    return True


def user_reject_link_request(
    personnummer_hash: str,
    supervisor_email_hash: int | str,
    *,
    verify_selection: Callable[[str, datetime], bool] | None = None,
) -> bool:
    # Reject a supervisor link request.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return False
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        lock_private_account_writes(conn, personnummer_hash)
        row = _person_link_selection(
            conn,
            supervisor_link_requests_table,
            personnummer_hash,
            supervisor_email_hash,
            verify_selection,
        )
        if row is None:
            return False
        requests = supervisor_link_requests_table.c
        result = conn.execute(
            delete(supervisor_link_requests_table).where(
                requests.id == row.id,
                requests.supervisor_email == row.supervisor_email,
                requests.user_personnummer == personnummer_hash,
            )
        )
    return result.rowcount > 0


def user_remove_supervisor_connection(personnummer_hash: str, supervisor_email_hash: str) -> bool:
    # Remove a supervisor connection from the user side.
    return _remove_person_connection(personnummer_hash, supervisor_email_hash)


def admin_link_supervisor_to_user(
    orgnr: str, personnummer: str
) -> tuple[bool, str, Optional[str]]:
    # Create a connection between a supervisor and a user.
    details = get_supervisor_login_details_for_orgnr(orgnr)
    if not details:
        logger.warning("Supervisor not found for orgnr %s", orgnr)
        return False, "missing_supervisor", None
    email_hash = details["email_hash"]
    email_values = _email_reference_values(email_hash)
    pnr_hash = _hash_personnummer(personnummer)

    with get_engine().begin() as conn:
        user_row = conn.execute(
            select(users_table.c.id).where(users_table.c.personnummer == pnr_hash)
        ).first()
        if not user_row:
            logger.warning(
                "User %s not found when linking supervisor %s",
                mask_hash(pnr_hash),
                mask_email_reference(email_hash),
            )
            return False, "missing_user", email_hash

        existing = conn.execute(
            select(supervisor_connections_table.c.id).where(
                supervisor_connections_table.c.supervisor_email.in_(email_values),
                supervisor_connections_table.c.user_personnummer == pnr_hash,
            )
        ).first()
        if existing:
            logger.info(
                "Supervisor %s already connected to %s",
                mask_email_reference(email_hash),
                mask_hash(pnr_hash),
            )
            return False, "exists", email_hash

        conn.execute(
            insert(supervisor_connections_table).values(
                supervisor_email=email_hash,
                user_personnummer=pnr_hash,
                created_at=func.now(),
            )
        )
        conn.execute(
            delete(supervisor_link_requests_table).where(
                supervisor_link_requests_table.c.supervisor_email.in_(email_values),
                supervisor_link_requests_table.c.user_personnummer == pnr_hash,
            )
        )

    logger.info(
        "Supervisor %s connected to user %s",
        mask_email_reference(email_hash),
        mask_hash(pnr_hash),
    )
    return True, "created", email_hash


def get_supervisor_overview(email_hash: str) -> Optional[Dict[str, Any]]:
    # Return supervisor info together with connected users.
    try:
        email_values = _email_reference_values(email_hash)
    except ValueError:
        return None
    with get_engine().connect() as conn:
        supervisor_row = conn.execute(
            select(supervisors_table.c.email, supervisors_table.c.name).where(
                supervisors_table.c.email.in_(email_values)
            )
        ).first()
        if not supervisor_row:
            return None

        connections = conn.execute(
            select(
                supervisor_connections_table.c.user_personnummer,
                users_table.c.username,
            )
            .select_from(
                supervisor_connections_table.join(
                    users_table,
                    supervisor_connections_table.c.user_personnummer == users_table.c.personnummer,
                )
            )
            .where(supervisor_connections_table.c.supervisor_email.in_(email_values))
            .order_by(users_table.c.username.asc())
        )

        return {
            "name": supervisor_row.name,
            "email_hash": supervisor_row.email,
            "connections": [
                {
                    "personnummer_hash": row.user_personnummer,
                    "username": row.username,
                }
                for row in connections
            ],
        }


def admin_delete_supervisor_account(
    orgnr: str,
) -> tuple[bool, dict[str, int], str]:
    # Remove a supervisor account and related records based on orgnr.
    from functions.outbound_mail import sqlite_company_application_mail_running

    normalized_orgnr = validate_orgnr(orgnr)
    summary: dict[str, int] = {
        "company_users": 0,
        "supervisors": 0,
        "pending_supervisors": 0,
        "supervisor_connections": 0,
        "supervisor_link_requests": 0,
        "supervisor_password_resets": 0,
        "companies": 0,
    }
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        rows = conn.execute(
            select(
                company_users_table.c.email,
                company_users_table.c.company_id,
                company_users_table.c.created_via_application_id,
            )
            .select_from(
                company_users_table.join(
                    companies_table,
                    company_users_table.c.company_id == companies_table.c.id,
                )
            )
            .where(
                companies_table.c.orgnr == normalized_orgnr,
                company_users_table.c.role == "foretagskonto",
            )
        ).fetchall()

        if not rows:
            return False, summary, normalized_orgnr

        email_references: list[str] = []
        company_ids = {row.company_id for row in rows if row.company_id is not None}
        for row in rows:
            try:
                email_references.extend(_email_reference_values(row.email))
            except ValueError:
                continue

        application_ids = tuple(
            row.created_via_application_id for row in rows if row.created_via_application_id
        )
        if sqlite_company_application_mail_running(
            conn, email_references, application_ids=application_ids,
        ):
            return False, summary, normalized_orgnr

        if company_ids:
            summary["company_users"] = (
                conn.execute(
                    delete(company_users_table).where(
                        company_users_table.c.company_id.in_(company_ids),
                        company_users_table.c.role == "foretagskonto",
                    )
                ).rowcount
                or 0
            )

        if email_references:
            summary["supervisors"] = (
                conn.execute(
                    delete(supervisors_table).where(
                        supervisors_table.c.email.in_(email_references)
                    )
                ).rowcount
                or 0
            )
            summary["pending_supervisors"] = (
                conn.execute(
                    delete(pending_supervisors_table).where(
                        pending_supervisors_table.c.email.in_(email_references)
                    )
                ).rowcount
                or 0
            )
            summary["supervisor_connections"] = (
                conn.execute(
                    delete(supervisor_connections_table).where(
                        supervisor_connections_table.c.supervisor_email.in_(email_references)
                    )
                ).rowcount
                or 0
            )
            summary["supervisor_link_requests"] = (
                conn.execute(
                    delete(supervisor_link_requests_table).where(
                        supervisor_link_requests_table.c.supervisor_email.in_(email_references)
                    )
                ).rowcount
                or 0
            )
            summary["supervisor_password_resets"] = (
                conn.execute(
                    delete(supervisor_password_resets_table).where(
                        supervisor_password_resets_table.c.email.in_(email_references)
                    )
                ).rowcount
                or 0
            )

        if company_ids:
            remaining = conn.execute(
                select(company_users_table.c.id).where(
                    company_users_table.c.company_id.in_(company_ids)
                )
            ).first()
            if not remaining:
                summary["companies"] = (
                    conn.execute(
                        delete(companies_table).where(companies_table.c.id.in_(company_ids))
                    ).rowcount
                    or 0
                )

    logger.info("Admin raderade företagskonto för %s", normalized_orgnr)
    return True, summary, normalized_orgnr
