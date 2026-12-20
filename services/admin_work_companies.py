from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from hmac import compare_digest
from itertools import groupby, takewhile
from typing import Any

from functions.admin_csv import csv_line

from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    MetaData,
    Select,
    String,
    Table,
    and_,
    delete,
    false,
    func,
    insert,
    literal,
    or_,
    select,
    union_all,
    update,
)
from sqlalchemy.engine import Connection, Row
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql import ColumnElement

from functions.admin import log_admin_action
from functions.outbound_mail import sqlite_company_application_mail_running
from functions.database import (
    admin_company_link_proposals_table,
    companies_table,
    company_users_table,
    get_engine,
    organization_link_requests_table,
    pending_supervisors_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    users_table,
)
from functions.emails.service import normalize_valid_email
from functions.hashing import _is_valid_hash, normalize_email_reference, validate_orgnr
from functions.private_account_lock import lock_private_account_writes
from functions.security import admin_record_version
from functions.supervisors import (
    SupervisorPortalLogin,
    _email_reference_values,
    _new_activation_token,
    _person_link_references,
    _portal_owner_for_link_reference,
    company_credential_rows,
    company_email_hash_pairs,
    company_email_reference_matches,
    company_login_dependencies,
    company_portal_membership_references,
    company_portal_memberships,
    find_company_login_addresses,
    get_company_portal_logins,
    portal_access_references,
    remove_connection_rows,
)
from services.admin_search import contains_text


link_history = Table(
    "admin_company_link_history",
    MetaData(),
    Column("id", Integer, primary_key=True),
    Column("company_id", Integer, nullable=False, index=True),
    Column("other_company_id", Integer, index=True),
    Column("actor_id", Integer, nullable=False),
    Column("action", String, nullable=False),
    Column("reason", String, nullable=False),
    Column("source", String),
    Column("request_id", Integer),
    Column("login_id", Integer),
    Column("target_login_id", Integer),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    sqlite_autoincrement=True,
)

_INVOICE_FIELDS = {
    "invoice_address": "Fakturaadress",
    "invoice_contact": "Fakturakontakt",
    "invoice_reference": "Fakturareferens",
}
LINK_REASON_MAX_LENGTH = 500
_WHITESPACE = " \t\n\v\f\r\x1c\x1d\x1e\x1f\x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000" + "".join(
    chr(code) for code in range(0x2000, 0x200B)
)
_BATCH = 50
_LINK_APPROVED = "Godkände kopplingsförfrågan"
_LINK_REJECTED = "Avslog kopplingsförfrågan"
_PROPOSAL_PENDING = "Begärde privatkontots godkännande"
_STALE_PROPOSAL = "Förslaget är inaktuellt. Be om ett nytt kopplingsförslag."


class CompanyError(ValueError):
    def __init__(self, message: str, status: int = 400, field: str | None = None):
        super().__init__(message)
        self.status = status
        self.field = field


def migrate(conn: Connection) -> None:
    link_history.create(conn, checkfirst=True)


@contextmanager
def _write() -> Iterator[Connection]:
    try:
        with get_engine().begin() as conn:
            if conn.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            yield conn
    except IntegrityError:
        raise CompanyError(
            "Uppgiften finns redan eller har ändrats. Ladda om sidan.", 409
        ) from None


def _available_references(value: str) -> tuple[str, ...]:
    try:
        return _email_reference_values(value)
    except ValueError:
        return ()


def _stored_address(value: str) -> str | None:
    try:
        address = normalize_valid_email(value)
    except ValueError:
        return None
    if len(address) > 254 or address.count("@") != 1:
        return None
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in address):
        return None
    return address


def _email(value: str) -> str:
    address = _stored_address(value)
    if address is None:
        raise CompanyError("Ange en giltig e-postadress.", field="email")
    return address


def _field(
    data: Mapping[str, str], key: str, label: str, *, length: int, required: bool = True
) -> str:
    value = data.get(key, "").strip()
    if required and not value:
        raise CompanyError(f"Ange {label.lower()}.", field=key)
    if len(value) > length or "\0" in value:
        raise CompanyError(f"{label} får innehålla högst {length} tecken.", field=key)
    return value


def _company_values(data: Mapping[str, str]) -> dict[str, str]:
    return {
        "name": _field(data, "name", "Företagsnamn", length=200),
        **{
            key: _field(
                data, key, label, length=1000 if key == "invoice_address" else 500, required=False
            )
            for key, label in _INVOICE_FIELDS.items()
        },
    }


def _version(row: Row[Any], *columns: str) -> str:
    values = (row.id, *(row._mapping[column] for column in columns))
    return admin_record_version("foretag", values)


def _check_version(row: Row[Any], version: str, *columns: str) -> None:
    if version != _version(row, *columns):
        raise CompanyError(
            "Uppgiften har ändrats. Ladda om sidan och kontrollera uppgifterna.", 409
        )


_LOGIN_VERSION_FIELDS = ("updated_at", "name", "email")


def _window(page: int, per_page: int) -> tuple[int, int]:
    limit = min(_BATCH, max(1, per_page))
    return (max(1, page) - 1) * limit, limit


def _find_company_rows(
    conn: Connection, company_ids: tuple[int, ...], *, lock: bool = False
) -> dict[int, Row[Any]]:
    query = select(companies_table).where(companies_table.c.id.in_(company_ids))
    if lock:
        query = query.order_by(companies_table.c.id).with_for_update()
    return {row.id: row for row in conn.execute(query)}


def _lock_companies(conn: Connection, *company_ids: int) -> dict[int, Row[Any]]:
    rows = _find_company_rows(conn, company_ids, lock=True)
    if len(rows) != len(set(company_ids)):
        raise CompanyError("Företaget finns inte längre.", 404)
    return rows


def _login_query(company_ids: tuple[int, ...]):
    return (
        select(company_users_table)
        .where(
            company_users_table.c.company_id.in_(company_ids),
            company_users_table.c.role == "foretagskonto",
        )
        .order_by(company_users_table.c.id)
    )


def _logins(conn: Connection, company_ids: tuple[int, ...]) -> dict[int, list[Row[Any]]]:
    result: dict[int, list[Row[Any]]] = {company_id: [] for company_id in company_ids}
    for row in conn.execute(_login_query(company_ids)):
        result[row.company_id].append(row)
    return result


def _accounts(
    conn: Connection, references: tuple[str, ...], *, lock: bool = False
) -> tuple[dict[str, Row[Any]], dict[str, Row[Any]]]:
    groups: list[dict[str, Row[Any]]] = []
    for account in (supervisors_table, pending_supervisors_table):
        query = select(account.c.id, account.c.email, account.c.created_at).where(
            account.c.email.in_(references)
        )
        if lock:
            query = query.order_by(account.c.id).with_for_update()
        groups.append({row.email: row for row in conn.execute(query)})
    return groups[0], groups[1]


def _status_aliases(conn: Connection, query: Select) -> dict[str, str]:
    # Endast en lagrad hash i någon av kontotabellerna kan ge en extra träff.
    active = supervisors_table.c.email
    pending = pending_supervisors_table.c.email
    credentials = union_all(
        select(active).where(func.length(active) == 64),
        select(pending).where(func.length(pending) == 64),
    )
    unresolved = {value for value in conn.scalars(credentials) if _is_valid_hash(value)}
    if not unresolved:
        return {}

    # Börja med medlemskap utan direktträff. Om en hash återstår måste
    # även direktträffar prövas, eftersom dubbla konton kräver granskning.
    members = company_users_table.c
    direct = or_(members.email.in_(select(active)), members.email.in_(select(pending)))
    candidates = (
        select(members.email)
        .where(
            members.role == "foretagskonto",
            members.company_id.in_(query.with_only_columns(companies_table.c.id).order_by(None)),
            members.email.contains("@"),
        )
        .order_by(direct, members.id)
    )
    aliases = {}
    for address, digest in company_email_hash_pairs(conn, candidates):
        if digest in unresolved:
            aliases[address] = digest
            unresolved.remove(digest)
            if not unresolved:
                break
    return aliases


def _status_references(value: str, aliases: Mapping[str, str] | None) -> tuple[str, ...]:
    if aliases is None:
        return _available_references(value)
    try:
        address = normalize_email_reference(value)
    except ValueError:
        return ()
    return (address, aliases[address]) if address in aliases else (address,)


def _login_details(
    conn: Connection, all_logins: list[Row[Any]], aliases: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    references = {row.id: _status_references(row.email, aliases) for row in all_logins}
    active, pending = _accounts(
        conn, tuple({ref for values in references.values() for ref in values})
    )
    result = []
    for row in all_logins:
        accounts = [active[ref] for ref in references[row.id] if ref in active]
        waiting = [pending[ref] for ref in references[row.id] if ref in pending]
        if len(accounts) + len(waiting) > 1:
            state = "review"
        else:
            state = "active" if accounts else "pending" if waiting else "missing"
        address = _stored_address(row.email)
        result.append(
            {
                "id": row.id,
                "name": row.name,
                "email": address,
                "legacy_email": address is None,
                "created_at": row.created_at,
                "activated_at": accounts[0].created_at if state == "active" else None,
                "updated_at": row.updated_at,
                "version": _version(row, *_LOGIN_VERSION_FIELDS),
                "status": state,
                "application_id": row.created_via_application_id,
                "supervisor_id": accounts[0].id if state == "active" else None,
                "pending_supervisor_id": waiting[0].id if state == "pending" else None,
            }
        )
    return result


def _company_details(row: Row[Any], logins: list[dict[str, Any]]) -> dict[str, Any]:
    states = {login["status"] for login in logins}
    status = next(
        (state for state in ("review", "active", "pending") if state in states), "missing"
    )
    return {
        **{column.name: row._mapping[column.name] for column in companies_table.c},
        "version": _version(row, "updated_at"),
        "status": status,
        "login_count": len(logins),
        "billing_missing": [
            label for key, label in _INVOICE_FIELDS.items() if not (row._mapping[key] or "").strip()
        ],
    }


def _company_sort(sort: str):
    field, descending = {
        "orgnr": (companies_table.c.orgnr, False),
        "newest": (companies_table.c.created_at, True),
        "oldest": (companies_table.c.created_at, False),
        "name_desc": (func.lower(companies_table.c.name), True),
    }.get(sort, (func.lower(companies_table.c.name), False))
    return field, descending


def _company_query(q: str, sort: str):
    query = select(companies_table)
    if term := q.strip().lower()[:200]:
        normalized_orgnr = term.replace("-", "").replace(" ", "")
        login_match = _login_query_for_company().where(
            or_(
                contains_text(company_users_table.c.name, term),
                contains_text(company_users_table.c.email, term),
            )
        )
        query = query.where(
            or_(
                contains_text(companies_table.c.name, term),
                contains_text(companies_table.c.orgnr, normalized_orgnr or term),
                login_match.exists(),
            )
        )
    field, descending = _company_sort(sort)
    sort_column = field.desc() if descending else field.asc()
    return query.order_by(sort_column, companies_table.c.id)


def _after_position(query, sort: str, boundary):
    if boundary is None:
        return query
    field, descending = _company_sort(sort)
    position, row_id = boundary
    after = field < position if descending else field > position
    return query.where(or_(after, (field == position) & (companies_table.c.id > row_id)))


def _login_query_for_company():
    return select(company_users_table.c.id).where(
        company_users_table.c.company_id == companies_table.c.id,
        company_users_table.c.role == "foretagskonto",
    )


def _filtered_company_rows(
    conn: Connection, rows, aliases: Mapping[str, str] | None = None,
) -> Iterator[dict[str, Any]]:
    logins = _logins(conn, tuple(row.id for row in rows))
    details = _login_details(conn, [login for group in logins.values() for login in group], aliases)
    by_id = {login["id"]: login for login in details}
    for row in rows:
        yield _company_details(row, [by_id[login.id] for login in logins[row.id]])


def _count(conn: Connection, query) -> int:
    return int(
        conn.execute(select(func.count()).select_from(query.order_by(None).subquery())).scalar_one()
    )


def list_companies(
    *, q: str = "", status: str = "", sort: str = "name", page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    offset, limit = _window(page, per_page)
    query = _company_query(q, sort)
    with get_engine().connect() as conn:
        if status not in {"active", "pending", "missing", "review"}:
            rows = conn.execute(query.offset(offset).limit(limit)).all()
            return list(_filtered_company_rows(conn, rows)), _count(conn, query)
        aliases = _status_aliases(conn, query)
        matches = []
        total = 0
        sort_field, _ = _company_sort(sort)
        query = query.add_columns(sort_field.label("page_position"))
        boundary = None
        while True:
            batch = conn.execute(_after_position(query, sort, boundary).limit(_BATCH)).all()
            for company in _filtered_company_rows(conn, batch, aliases):
                if company["status"] == status:
                    if offset <= total < offset + limit:
                        matches.append(company)
                    total += 1
            if len(batch) < _BATCH:
                break
            boundary = batch[-1].page_position, batch[-1].id
        return matches, total


def _audit(conn: Connection, actor: int | None, company_id: int, action: str, detail: str) -> None:
    log_admin_action(
        str(actor),
        action,
        detail,
        conn=conn,
        object_type="company",
        object_id=company_id,
        actor_account_id=actor,
        by_owner=actor is None,
    )


def _assert_unassigned(
    conn: Connection,
    references: tuple[str, ...],
    *,
    excluding: int = 0,
    include_legacy_spellings: bool = False,
    include_portal_member_spellings: bool = False,
) -> None:
    normalized = {reference.strip().lower() for reference in references}
    known_hashes = {
        aliases[1]
        for reference in normalized
        if not _is_valid_hash(reference)
        and len(aliases := _available_references(reference)) == 2
    }
    unresolved = {reference for reference in normalized if _is_valid_hash(reference)} - known_hashes
    normalized.update(find_company_login_addresses(conn, unresolved).values())
    memberships = company_users_table.c
    duplicate = conn.execute(
        select(memberships.id)
        .where(
            memberships.role == "foretagskonto",
            company_email_reference_matches(
                conn, memberships.email, tuple(normalized),
                include_legacy_spellings=include_legacy_spellings,
            ),
            memberships.id != excluding,
        )
        .limit(1)
    ).first() is not None
    if not duplicate and include_portal_member_spellings:
        # Portalens medlemsurval strippar kanterna före valideringen, även CR och LF.
        query = select(memberships.email).where(
            memberships.role == "foretagskonto",
            memberships.id != excluding,
            or_(memberships.email.contains("\r"), memberships.email.contains("\n")),
        )
        with conn.execute(query.execution_options(yield_per=100)) as candidates:
            duplicate = any(
                not normalized.isdisjoint(_available_references(email.strip()))
                for email in candidates.scalars()
            )
    if duplicate:
        raise CompanyError(
            "E-postadressen hör redan till en annan företagsinloggning.", 409, "email"
        )


def _lock_company_credentials(
    conn: Connection, references: tuple[str, ...]
) -> dict[str, Sequence[Row[Any]]]:
    accounts = company_credential_rows(conn, references, lock=True, include_legacy_spellings=True)
    if conn.dialect.name == "postgresql":
        # En aktivering kan ha flyttat en väntande rad till aktiva konton
        # mellan läsningarna, även om en annan inloggning redan hittades.
        return company_credential_rows(conn, references, lock=True, include_legacy_spellings=True)
    return accounts


def _check_unused_identity(conn: Connection, references: tuple[str, ...]) -> None:
    _assert_unassigned(conn, references, include_legacy_spellings=True)
    if any(_lock_company_credentials(conn, references).values()):
        raise CompanyError("Det finns redan ett företagskonto för e-postadressen.", 409, "email")
    dependencies = company_login_dependencies(conn, references, include_legacy_spellings=True)
    if dependencies.blocks_attachment or dependencies.reset_count:
        raise CompanyError(
            "E-postadressen har kvarvarande företagsreferenser som behöver utredas.",
            409,
            "email",
        )


def _create_login(conn: Connection, company_id: int, name: str, address: str) -> int:
    existing_login = (
        _login_query((company_id,)).with_only_columns(company_users_table.c.id).limit(1)
    )
    if conn.scalar(existing_login) is not None:
        raise CompanyError(
            "Företaget har redan en inloggning. Ändra den befintliga inloggningen.", 409
        )
    _check_unused_identity(conn, _email_reference_values(address))
    login_id = conn.execute(
        insert(company_users_table).values(
            company_id=company_id, role="foretagskonto", name=name, email=address
        )
    ).inserted_primary_key[0]
    conn.execute(
        insert(pending_supervisors_table).values(
            name=name, email=address, activation_token=_new_activation_token()
        )
    )
    return int(login_id)


def _touch(conn: Connection, *company_ids: int) -> None:
    conn.execute(
        update(companies_table)
        .where(companies_table.c.id.in_(company_ids))
        .values(updated_at=datetime.now(timezone.utc))
    )


def create_company(data: Mapping[str, str], *, actor: int) -> int:
    values = _company_values(data)
    address = _email(data.get("email", ""))
    login_name = _field(data, "login_name", "Kontaktperson", length=200)
    try:
        orgnr = validate_orgnr(data.get("orgnr", ""))
    except ValueError as exc:
        raise CompanyError(str(exc), field="orgnr") from None
    with _write() as conn:
        if conn.execute(
            select(companies_table.c.id).where(companies_table.c.orgnr == orgnr)
        ).first():
            raise CompanyError(
                "Organisationen finns redan. Öppna företaget för att hantera inloggningen.",
                409,
                "orgnr",
            )
        company_id = int(
            conn.execute(
                insert(companies_table).values(**values, orgnr=orgnr)
            ).inserted_primary_key[0]
        )
        login_id = _create_login(conn, company_id, login_name, address)
        _audit(
            conn,
            actor,
            company_id,
            "Skapade företag",
            f"Skapade även företagsinloggning {login_id}.",
        )
    return company_id


def add_login(company_id: int, data: Mapping[str, str], *, actor: int) -> int:
    name = _field(data, "name", "Kontaktperson", length=200)
    address = _email(data.get("email", ""))
    with _write() as conn:
        _lock_companies(conn, company_id)
        login_id = _create_login(conn, company_id, name, address)
        _touch(conn, company_id)
        _audit(
            conn,
            actor,
            company_id,
            "Skapade företagsinloggning",
            f"Företagsinloggning {login_id} väntar på aktivering.",
        )
    return login_id


def update_company(company_id: int, data: Mapping[str, str], *, actor: int, version: str) -> None:
    values = _company_values(data)
    with _write() as conn:
        row = _lock_companies(conn, company_id)[company_id]
        _check_version(row, version, "updated_at")
        changes = {
            key: value for key, value in values.items() if value != (row._mapping[key] or "")
        }
        if changes:
            conn.execute(
                update(companies_table)
                .where(companies_table.c.id == company_id)
                .values(**changes, updated_at=datetime.now(timezone.utc))
            )
            labels = {"name": "Företagsnamn", **_INVOICE_FIELDS}
            _audit(
                conn,
                actor,
                company_id,
                "Ändrade företagsuppgifter",
                ", ".join(labels[key] for key in changes),
            )


def _login_row(conn: Connection, company_id: int, login_id: int) -> Row[Any]:
    row = conn.execute(
        _login_query((company_id,)).where(company_users_table.c.id == login_id)
    ).first()
    if row is None:
        raise CompanyError("Företagsinloggningen finns inte.", 404)
    return row


def _login_connection_references(conn: Connection, login: Row[Any]) -> tuple[str, ...]:
    refs = _available_references(login.email)
    if len(refs) != 1:
        return refs

    # Start with the people already linked by hash. Older rows may instead have
    # only a plaintext alias, which we can verify against the saved hash.
    links = supervisor_connections_table.c
    requests = supervisor_link_requests_table.c
    related_people = select(links.user_personnummer).where(links.supervisor_email.in_(refs)).union(
        select(requests.user_personnummer).where(requests.supervisor_email.in_(refs))
    )
    link_addresses = select(links.supervisor_email).where(links.supervisor_email.contains("@"))
    request_addresses = select(requests.supervisor_email).where(
        requests.supervisor_email.contains("@")
    )
    for candidates in (
        link_addresses.where(links.user_personnummer.in_(related_people)).union(
            request_addresses.where(requests.user_personnummer.in_(related_people))
        ),
        link_addresses.union(request_addresses),
    ):
        with conn.execute(candidates.execution_options(yield_per=100)) as rows:
            match = next(
                (
                    aliases
                    for address in rows.scalars()
                    if refs[0] in (aliases := _available_references(address))
                ),
                None,
            )
        if match is not None:
            normalized_address = match[0]
            variants = link_addresses.where(
                func.lower(func.trim(links.supervisor_email)) == normalized_address
            ).union(
                request_addresses.where(
                    func.lower(func.trim(requests.supervisor_email)) == normalized_address
                )
            )
            return tuple(dict.fromkeys((*match, *conn.scalars(variants))))
    return refs


def _administrative_login_reference_sets(
    conn: Connection, emails: Iterable[str]
) -> dict[str, tuple[str, ...]]:
    """Verifiera äldre hashreferenser för flera inloggningar i ett uppslag."""
    by_email = {email: _available_references(email) for email in dict.fromkeys(emails)}
    resolved = {refs[1]: refs for refs in by_email.values() if len(refs) == 2}
    unresolved = {refs[0] for refs in by_email.values() if len(refs) == 1} - resolved.keys()
    if unresolved:
        # Bekräfta klartexten mot den sparade hashen. Äldre data kan
        # ha kvar klartexten i en relation även när kontot saknar den.
        fields = (
            supervisor_connections_table.c.supervisor_email,
            supervisor_link_requests_table.c.supervisor_email,
            supervisors_table.c.email,
            pending_supervisors_table.c.email,
            supervisor_password_resets_table.c.email,
        )
        candidates = [select(field).where(field.contains("@")) for field in fields]
        memberships = company_users_table.c
        candidates.append(
            select(memberships.email).where(
                memberships.role == "foretagskonto", memberships.email.contains("@")
            )
        )
        with conn.execute(
            candidates[0].union(*candidates[1:]).execution_options(yield_per=100)
        ) as rows:
            for address in rows.scalars():
                aliases = _available_references(address)
                if len(aliases) == 2 and aliases[1] in unresolved:
                    resolved[aliases[1]] = aliases
                    unresolved.remove(aliases[1])
                    if not unresolved:
                        break
    return {
        email: resolved.get(refs[0], refs) if len(refs) == 1 else refs
        for email, refs in by_email.items()
    }


def _administrative_login_references(conn: Connection, login: Row[Any]) -> tuple[str, ...]:
    return _administrative_login_reference_sets(conn, (login.email,))[login.email]


def _administrative_membership_references(
    conn: Connection, logins: list[Row[Any]]
) -> dict[int, tuple[str, ...]]:
    by_email = _administrative_login_reference_sets(conn, (login.email for login in logins))
    return {
        login.id: by_email[login.email] or (login.email.strip().lower(),)
        for login in logins
    }


def _confirmed_login_email(conn: Connection, row: Row[Any], *, lock: bool = False):
    refs = _login_connection_references(conn, row)
    if not refs:
        raise CompanyError("Företagsinloggningens e-postreferens behöver utredas.", 409, "email")
    active, pending = _one_account(conn, row.id, refs, lock=lock)
    return refs, active, pending


def _one_account(conn: Connection, login_id: int, refs: tuple[str, ...], *, lock: bool):
    _assert_unassigned(conn, refs, excluding=login_id)
    active, pending = _accounts(conn, refs, lock=lock)
    if len(active) + len(pending) != 1:
        raise CompanyError("Företagsinloggningens identitet behöver utredas.", 409, "email")
    return active, pending


def company_mail_target(
    company_id: int,
    login_id: int,
    kind: str,
    *,
    conn: Connection | None = None,
    version: str | None = None,
) -> int:
    with nullcontext(conn) if conn is not None else get_engine().connect() as connection:
        if conn is not None:
            _lock_companies(connection, company_id)
        row = _login_row(connection, company_id, login_id)
        if version is not None:
            _check_version(row, version, *_LOGIN_VERSION_FIELDS)
        _, active, pending = _confirmed_login_email(connection, row, lock=conn is not None)
        if kind in {"activation", "company_activation"}:
            accounts = pending
        elif kind in {"reset", "company_reset"}:
            accounts = active
        else:
            raise CompanyError("Välj ett giltigt utskick.")
        if not accounts:
            raise CompanyError("Utskicket passar inte inloggningens aktuella status.", 409)
        if _stored_address(next(iter(accounts))) is None:
            raise CompanyError(
                "Komplettera den äldre e-postreferensen innan ett utskick görs.", 409, "email"
            )
        return int(next(iter(accounts.values())).id)


_DORMANT_CONNECTION_ERROR = (
    "Adressändringen skulle återaktivera en äldre koppling som saknar åtkomst. "
    "Granska kopplingen före ändringen."
)


def _portal_linked_people(
    conn: Connection, company_id: int, selected: SupervisorPortalLogin | None,
) -> set[str]:
    if selected is None:
        return set()
    references = portal_access_references(conn, selected.email_reference, company_id=company_id)
    if not references:
        return set()
    links = supervisor_connections_table.c
    identities = conn.scalars(
        select(links.user_personnummer)
        .where(links.supervisor_email.in_(references))
        .order_by(links.id)
        .with_for_update()
    )
    return {identity for identity in identities if _is_valid_hash(identity)}


def _preserve_contact_access(
    conn: Connection,
    refs: tuple[str, ...],
    request_refs: tuple[str, ...],
    current_reference: str,
    *,
    owner: tuple[int, int],
    active: bool,
) -> None:
    # Utgå från det medlemskap som portalens befintliga ägaruppslag kan använda.
    # Äldre stavningar kan vara entydiga administrativt men sakna portalåtkomst.
    membership = company_users_table.c
    member_email = conn.scalar(
        select(membership.email).where(
            membership.id == owner[1],
            membership.company_id == owner[0],
            membership.role == "foretagskonto",
            company_email_reference_matches(conn, membership.email, refs),
        )
    )
    # Även en aktiv inloggning måste kunna väljas ur den sparade medlemsreferensen.
    portal_member = current_reference in company_portal_membership_references(member_email)
    effective_refs = _email_reference_values(current_reference) if portal_member else ()
    if all(ref in effective_refs for ref in (*refs, *request_refs)):
        return

    # En historisk inloggning kan bli portalens val när en annan tas bort.
    links = supervisor_connections_table.c
    connections = conn.execute(
        select(links.supervisor_email, links.user_personnummer)
        .where(links.supervisor_email.in_(refs))
        .order_by(links.id)
        .with_for_update()
    ).all()
    effective_people = {
        row.user_personnummer for row in connections if row.supervisor_email in effective_refs
    }
    if any(row.user_personnummer not in effective_people for row in connections):
        raise CompanyError(_DORMANT_CONNECTION_ERROR, 409, "email")

    requests = supervisor_link_requests_table.c
    aliases = conn.execute(
        select(requests.supervisor_email, requests.user_personnummer)
        .where(
            requests.supervisor_email.in_(request_refs),
            requests.supervisor_email.not_in(effective_refs),
        )
        .order_by(requests.id)
        .with_for_update()
    ).all()
    if aliases and not active and portal_member:
        # Kundens ägaruppslag väljer en exakt aktiv referens före ett verifierat alias.
        active_email = supervisors_table.c.email
        exact_active_refs = set(conn.scalars(
            select(active_email).where(
                active_email.in_({request.supervisor_email for request in aliases})
            )
        ))
        aliases = [
            request for request in aliases
            if not _is_valid_hash(request.user_personnummer)
            or request.supervisor_email in exact_active_refs
            or current_reference not in _available_references(request.supervisor_email)
        ]
    for request in aliases:
        # Godkännandeflödet kan redan ha knutit aliaset till samma aktiva inloggning.
        if active and _is_valid_hash(request.user_personnummer):
            selected = _portal_owner_for_link_reference(
                conn,
                request.supervisor_email,
                _person_link_references(conn, request.user_personnummer),
                company_id=owner[0],
            )
            if selected is not None and selected[0] == current_reference and selected[1].owner == owner:
                continue
        raise CompanyError(
            "Adressändringen skulle återaktivera en äldre förfrågan som saknar åtkomst. "
            "Granska förfrågan före ändringen.",
            409,
            "email",
        )


def _move_contact_references(conn: Connection, table, refs: tuple[str, ...], address: str) -> None:
    matching = table.c.supervisor_email.in_(refs)
    if len(refs) > 1:
        retained = select(func.min(table.c.id)).where(matching).group_by(table.c.user_personnummer)
        conn.execute(delete(table).where(matching, table.c.id.not_in(retained)))
    conn.execute(update(table).where(matching).values(supervisor_email=address))


def update_login(
    company_id: int, login_id: int, data: Mapping[str, str], *, actor: int | None,
    version: str, conn: Connection | None = None,
) -> None:
    name = _field(data, "name", "Kontaktperson", length=200)
    address = _email(data.get("email", ""))
    with nullcontext(conn) if conn is not None else _write() as conn:
        _lock_companies(conn, company_id)
        login = _login_row(conn, company_id, login_id)
        _check_version(login, version, *_LOGIN_VERSION_FIELDS)
        if name == login.name and address == login.email:
            return
        selected = get_company_portal_logins(conn, (company_id,)).get(company_id)
        new_refs = _email_reference_values(address)
        if _stored_address(login.email) is None:
            if login.email not in new_refs:
                raise CompanyError(
                    "E-postadressen måste motsvara den äldre referensen.", 409, "email"
                )
            # The supplied address establishes both representations of the same identity.
            refs = new_refs
            active, pending = _one_account(conn, login.id, refs, lock=True)
        else:
            refs, active, pending = _confirmed_login_email(conn, login, lock=True)
        linked_people_before = None
        if address != login.email:
            _assert_unassigned(
                conn, tuple(dict.fromkeys((*refs, *new_refs))), excluding=login.id,
                include_legacy_spellings=True, include_portal_member_spellings=True,
            )
            application_id = login.created_via_application_id
            application_ids = (application_id,) if application_id else ()
            if sqlite_company_application_mail_running(conn, refs, application_ids=application_ids):
                raise CompanyError("Ett utskick pågår. Försök igen när det är klart.", 409)
            extra_refs = tuple(ref for ref in new_refs if ref not in refs)
            if extra_refs:
                _check_unused_identity(conn, extra_refs)
            request_reference = supervisor_link_requests_table.c.supervisor_email
            request_aliases = conn.scalars(
                select(request_reference).distinct().where(
                    company_email_reference_matches(
                        conn, request_reference, refs, include_legacy_spellings=True,
                    )
                )
            )
            request_refs = tuple(dict.fromkeys((*refs, *request_aliases)))
            if active:
                linked_people_before = _portal_linked_people(conn, company_id, selected)
            _preserve_contact_access(
                conn, refs, request_refs, next(iter(active or pending)),
                owner=(company_id, login.id), active=bool(active),
            )
            _move_contact_references(conn, supervisor_connections_table, refs, address)
            _move_contact_references(conn, supervisor_link_requests_table, request_refs, address)
            requests = organization_link_requests_table
            conn.execute(
                update(requests)
                .where(requests.c.handled_by_supervisor_email.in_(refs))
                .values(handled_by_supervisor_email=address)
            )
            conn.execute(
                delete(supervisor_password_resets_table).where(
                    supervisor_password_resets_table.c.email.in_(refs)
                )
            )

        if active:
            values = {"name": name}
            if address != login.email:
                values["email"] = address
            conn.execute(
                update(supervisors_table)
                .where(supervisors_table.c.email.in_(refs))
                .values(**values)
            )
        if pending:
            values = {"name": name}
            if address != login.email:
                values.update(email=address, activation_token=_new_activation_token())
            conn.execute(
                update(pending_supervisors_table)
                .where(pending_supervisors_table.c.email.in_(refs))
                .values(**values)
            )
        conn.execute(
            update(company_users_table)
            .where(company_users_table.c.id == login_id)
            # Portal selection for older duplicate logins uses this timestamp.
            .values(name=name, email=address, updated_at=login.updated_at)
        )
        current = get_company_portal_logins(conn, (company_id,)).get(company_id)
        if selected is not None and (current is None or current.login_id != selected.login_id):
            raise CompanyError(
                "Ändringen skulle byta företagets inloggning i portalen.", 409, "email"
            )
        if address != login.email and current and current.login_id == login_id:
            from services.account_reminders import merge_primary_address

            merge_primary_address(conn, company_id, login_id, login.email, address)
        if linked_people_before is not None:
            linked_people_after = _portal_linked_people(conn, company_id, current)
            if linked_people_after - linked_people_before:
                raise CompanyError(_DORMANT_CONNECTION_ERROR, 409, "email")
            if linked_people_before - linked_people_after:
                raise CompanyError(
                    "Adressändringen skulle ta bort befintlig intygsåtkomst. "
                    "Granska kopplingarna före ändringen.",
                    409,
                    "email",
                )
        _touch(conn, company_id)
        changed = "Kontaktperson och e-postadress" if address != login.email else "Kontaktperson"
        _audit(
            conn,
            actor,
            company_id,
            "Ändrade företagsinloggning",
            f"{changed} för inloggning {login_id}.",
        )


def update_login_name(company_id: int, login_id: int, name: str, *, actor: int, version: str) -> None:
    name = _field({"name": name}, "name", "Kontaktperson", length=200)
    with _write() as conn:
        _lock_companies(conn, company_id)
        login = _login_row(conn, company_id, login_id)
        _check_version(login, version, *_LOGIN_VERSION_FIELDS)
        if name == login.name:
            return
        _, active, pending = _confirmed_login_email(conn, login, lock=True)
        for table, rows in ((supervisors_table, active), (pending_supervisors_table, pending)):
            if rows:
                conn.execute(update(table).where(table.c.email.in_(rows)).values(name=name))
        conn.execute(update(company_users_table).where(company_users_table.c.id == login_id)
                     .values(name=name, updated_at=login.updated_at))
        _touch(conn, company_id)
        _audit(conn, actor, company_id, "Ändrade företagsinloggning",
               f"Ändrade kontaktperson för inloggning {login_id}.")


def _exact_reference(conn: Connection, field: ColumnElement[str]) -> ColumnElement[str]:
    return field.collate("BINARY" if conn.dialect.name == "sqlite" else "C")


@dataclass(frozen=True)
class _CompanyRelationLogins:
    by_id: dict[int, Row[Any]]
    references: dict[int, tuple[str, ...]]
    by_reference: dict[str, Row[Any]]
    by_stored_reference: dict[str, Row[Any]]

    def matches(self, conn: Connection, field: ColumnElement[str]) -> ColumnElement[bool]:
        return or_(
            company_email_reference_matches(
                conn, field, tuple(self.by_reference), include_legacy_spellings=True
            ),
            _exact_reference(conn, field).in_(tuple(self.by_stored_reference)),
        )

    def login_for(self, reference: str | None) -> Row[Any] | None:
        if reference is None:
            return None
        return self.by_stored_reference.get(reference) or self.by_reference.get(
            reference.strip().lower()
        )


def _company_relation_logins(
    conn: Connection, logins: list[Row[Any]],
    *, billing_aliases: Mapping[str, tuple[str, ...]] | None = None,
) -> _CompanyRelationLogins:
    by_id = {login.id: login for login in logins}
    if billing_aliases is None:
        by_email = _administrative_login_reference_sets(conn, (login.email for login in logins))
        references = {login.id: by_email[login.email] for login in logins}
    else:
        references = {}
        for login in logins:
            try:
                address = normalize_email_reference(login.email)
            except ValueError:
                references[login.id] = ()
            else:
                references[login.id] = billing_aliases.get(address, ())
    # Ogiltiga referenser får bara matcha sin exakta lagrade stavning.
    exact = {login.email for login in logins if not references[login.id]}
    candidates = {ref for refs in references.values() for ref in refs}
    if not logins:
        return _CompanyRelationLogins(by_id, references, {}, {})

    members = company_users_table.c
    claims = conn.execute(
        select(members.id, members.email).where(
            members.role == "foretagskonto",
            or_(
                company_email_reference_matches(
                    conn, members.email, tuple(candidates), include_legacy_spellings=True
                ),
                _exact_reference(conn, members.email).in_(tuple(exact)),
            ),
        )
    ).all()
    counts = Counter(claim.email for claim in claims)
    # Pröva varje inloggning mot samtliga medlemskap, även utanför den
    # aktuella fakturasidan. Ingen adress får skriva över en annan ägare.
    claimed_by: dict[str, set[int]] = defaultdict(set)
    for claim in claims:
        if claim.email not in exact:
            claimed_by[claim.email.strip().lower()].add(claim.id)
    conflicts = {
        login_id for login_id, refs in references.items()
        if not refs or any(claimed_by[ref] - {login_id} for ref in refs)
    }
    # Vid konkurrerande medlemskap syns endast den egna, entydiga
    # skrivningen. Alla ändringar av en omtvistad referens stoppas.
    return _CompanyRelationLogins(
        by_id,
        references,
        {
            ref: login for login in logins if login.id not in conflicts
            for ref in references[login.id]
        },
        {login.email: login for login in logins if login.id in conflicts and counts[login.email] == 1},
    )


def _verify_relation_login(
    conn: Connection,
    login: Row[Any],
    references: tuple[str, ...],
    accounts: Mapping[str, Sequence[Row[Any]]],
) -> list[Row[Any]]:
    if not _available_references(login.email):
        raise CompanyError("Företagsinloggningens e-postreferens behöver utredas.", 409)
    _assert_unassigned(conn, references, excluding=login.id, include_legacy_spellings=True)
    active = [row for row in accounts["active"] if row.email.strip().lower() in references]
    pending_count = sum(row.email.strip().lower() in references for row in accounts["pending"])
    if len(active) + pending_count > 1:
        raise CompanyError("Företagsinloggningens identitet behöver utredas.", 409)
    return active


def _related_people(query, subject, name=None):
    fallback = name if name is not None else literal(None)
    return (
        query.add_columns(
            users_table.c.id.label("user_id"),
            pending_users_table.c.id.label("pending_id"),
            func.coalesce(users_table.c.username, pending_users_table.c.username, fallback).label(
                "user_name"
            ),
        )
        .outerjoin(users_table, users_table.c.personnummer == subject)
        .outerjoin(pending_users_table, pending_users_table.c.personnummer == subject)
    )


def _profile_connection(
    row: Row[Any], logins: _CompanyRelationLogins, access_references: tuple[str, ...]
) -> dict[str, Any]:
    login = logins.login_for(row.supervisor_email)
    if login is None:
        raise CompanyError("Kopplingen kan inte knytas till företagets inloggning.", 409)
    return {
        "id": row.id,
        "version": _version(row, "created_at", "user_personnummer", "supervisor_email"),
        "user_id": row.user_id,
        "pending_id": row.pending_id,
        "user_name": row.user_name,
        "login_id": login.id,
        "login_name": login.name,
        "access_confirmed": (
            row.user_id is not None
            and row.pending_id is None
            and _is_valid_hash(row.user_personnummer)
            and row.supervisor_email in access_references
        ),
        "created_at": row.created_at,
    }


def _connection_details(
    conn: Connection,
    logins: _CompanyRelationLogins,
    access_references: tuple[str, ...],
    page: int,
    per_page: int,
    person_filter: ColumnElement[bool] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    offset, limit = _window(page, per_page)
    table = supervisor_connections_table
    conditions = logins.matches(conn, table.c.supervisor_email)
    query = (
        _related_people(
            select(
                table.c.id, table.c.supervisor_email, table.c.user_personnummer, table.c.created_at
            ).select_from(table),
            table.c.user_personnummer,
        )
        .where(conditions)
        .order_by(table.c.created_at.desc(), table.c.id.desc())
    )
    if person_filter is not None:
        query = query.where(person_filter)
    rows = conn.execute(query.offset(offset).limit(limit))
    return [_profile_connection(row, logins, access_references) for row in rows], _count(conn, query)


def _request_selection(source: str):
    person = organization_link_requests_table.c
    company = supervisor_link_requests_table.c
    if source == "person":
        return select(
            literal(source).label("source"),
            person.id,
            person.status,
            person.created_at,
            person.handled_at,
            person.handled_by_supervisor_email.label("supervisor_email"),
            person.user_personnummer,
            person.updated_at.label("request_updated_at"),
            person.orgnr_normalized.label("request_orgnr"),
            person.user_name.label("request_name"),
            person.user_email.label("request_email"),
            person.request_generation,
        )
    return select(
        literal(source).label("source"),
        company.id,
        literal("pending").label("status"),
        company.created_at,
        literal(None).label("handled_at"),
        company.supervisor_email,
        company.user_personnummer,
        literal(None).label("request_updated_at"),
        literal(None).label("request_orgnr"),
        literal(None).label("request_name"),
        literal(None).label("request_email"),
        literal(None).label("request_generation"),
    )


def _request_version(company_id: int, row: Row[Any], people: Sequence[Row[Any]]) -> str:
    fields = (
        "source", "status", "created_at", "handled_at", "supervisor_email",
        "request_updated_at", "request_orgnr", "request_name", "request_email",
        "request_generation",
    )
    values = (
        "request",
        company_id,
        row.id,
        *(row._mapping[field] for field in fields),
        *(_link_person_version(person) for person in people),
    )
    return _identity_version(row.user_personnummer, values)


def _request_details(
    conn: Connection,
    company_id: int,
    orgnr: str,
    logins: _CompanyRelationLogins,
    page: int,
    per_page: int,
    person_filter: ColumnElement[bool] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    offset, limit = _window(page, per_page)
    person = organization_link_requests_table
    company = supervisor_link_requests_table
    requested_by_person = _related_people(
        _request_selection("person"), person.c.user_personnummer, person.c.user_name
    ).where(person.c.orgnr_normalized == orgnr)
    requested_by_company = _related_people(
        _request_selection("company"), company.c.user_personnummer
    ).where(logins.matches(conn, company.c.supervisor_email))
    if person_filter is not None:
        requested_by_person = requested_by_person.where(person_filter)
        requested_by_company = requested_by_company.where(person_filter)
    combined = union_all(requested_by_person, requested_by_company).subquery()
    query = select(combined).order_by(
        (combined.c.status == "pending").desc(),
        combined.c.created_at.desc(),
        combined.c.source,
        combined.c.id.desc(),
    )
    rows = conn.execute(query.offset(offset).limit(limit)).all()
    people = _link_people(conn, {row.user_personnummer for row in rows})
    decided_ids = {
        row.id
        for row in rows
        if row.source == "person" and row.handled_at and not row.supervisor_email
    }
    admin_events = {}
    if decided_ids:
        events = conn.execute(
            select(
                link_history.c.request_id,
                link_history.c.created_at,
                link_history.c.login_id,
                link_history.c.actor_id,
            ).where(
                link_history.c.company_id == company_id,
                link_history.c.source == "person",
                link_history.c.request_id.in_(decided_ids),
            )
        )
        admin_events = {(event.request_id, event.created_at): event for event in events}
    result = []
    for row in rows:
        login = logins.login_for(row.supervisor_email)
        handled_by = login.name if login and row.handled_at else None
        admin_event = admin_events.get((row.id, row.handled_at)) if row.source == "person" else None
        if admin_event is not None:
            login = logins.by_id.get(admin_event.login_id)
            handled_by = f"Administratör {admin_event.actor_id}"
        result.append(
            {
                "source": row.source,
                "id": row.id,
                "status": row.status,
                "created_at": row.created_at,
                "handled_at": row.handled_at,
                "user_id": row.user_id,
                "pending_id": row.pending_id,
                "user_name": row.user_name,
                "login_id": login.id if login else None,
                "login_name": login.name if login else None,
                "handled_by": handled_by,
                "request_version": _request_version(
                    company_id, row, people.get(row.user_personnummer, ())
                ),
            }
        )
    return result, _count(conn, query)


def verified_company_portal_access_references(
    conn: Connection, company_id: int, selected: SupervisorPortalLogin | None
) -> tuple[str, ...]:
    if selected is None:
        return ()
    try:
        login = _login_row(conn, company_id, selected.login_id)
        _, active, _ = _confirmed_login_email(conn, login)
    except CompanyError:
        return ()
    if selected.email_reference not in active:
        return ()
    return portal_access_references(conn, selected.email_reference, company_id=company_id)


def _connection_target_access_references(
    conn: Connection, company_id: int, selected: SupervisorPortalLogin | None
) -> tuple[str, ...]:
    if selected is None:
        return ()
    try:
        _, current, portal_refs, _ = _connection_target(
            conn, company_id, selected.login_id, lock=False
        )
    except CompanyError:
        return ()
    return portal_refs if current.email_reference == selected.email_reference else ()


def get_company(
    company_id: int, *, people_page: int = 1, requests_page: int = 1, per_page: int = 25,
    person_id: int | None = None, pending_person: bool = False, proposals_page: int = 1,
) -> dict[str, Any] | None:
    with get_engine().connect() as conn:
        row = _find_company_rows(conn, (company_id,)).get(company_id)
        if row is None:
            return None
        login_rows = _logins(conn, (company_id,))[company_id]
        logins = _login_details(conn, login_rows)
        selected = get_company_portal_logins(conn, (company_id,)).get(company_id)
        relation_logins = _company_relation_logins(conn, login_rows)
        target_refs = _connection_target_access_references(conn, company_id, selected)
        access_references = target_refs or verified_company_portal_access_references(
            conn, company_id, selected
        )
        for login in logins:
            login["portal_selected"] = selected is not None and login["id"] == selected.login_id
            login["portal_verified"] = login["portal_selected"] and bool(target_refs)
        person_account = pending_users_table if pending_person else users_table
        person_filter = person_account.c.id == person_id if person_id is not None else None
        connections, connection_total = _connection_details(
            conn, relation_logins, access_references, people_page, per_page, person_filter,
        )
        requests, request_total = _request_details(
            conn, company_id, row.orgnr, relation_logins, requests_page, per_page, person_filter,
        )
        proposals = admin_company_link_proposals_table.c
        pending_filter = or_(
            proposals.company_id == company_id, proposals.source_company_id == company_id,
        )
        if person_filter is not None:
            pending_filter = and_(pending_filter, false() if pending_person else person_filter)
        link_proposals, more_proposals = _link_proposal_list(conn, pending_filter, proposals_page)
        history = (
            conn.execute(
                select(
                    link_history.c.company_id, link_history.c.other_company_id,
                    link_history.c.actor_id, link_history.c.action, link_history.c.source,
                    link_history.c.request_id, link_history.c.login_id,
                    link_history.c.target_login_id, link_history.c.created_at,
                )
                .where(
                    or_(
                        link_history.c.company_id == company_id,
                        link_history.c.other_company_id == company_id,
                    )
                )
                .order_by(link_history.c.created_at.desc(), link_history.c.id.desc())
                .limit(_BATCH)
            )
            .mappings()
            .all()
        )
        return {
            **_company_details(row, logins),
            "logins": logins,
            "portal_verified": bool(target_refs),
            "connections": connections,
            "connection_total": connection_total,
            "requests": requests,
            "request_total": request_total,
            "link_proposals": link_proposals,
            "more_proposals": more_proposals,
            "link_history": history,
        }


def _event(
    conn: Connection,
    actor: int,
    company_id: int,
    action: str,
    reason: str,
    *,
    other_company_id: int | None = None,
    login_id: int | None = None,
    target_login_id: int | None = None,
    source: str | None = None,
    request_id: int | None = None,
    created_at: datetime | None = None,
) -> None:
    event_id = conn.execute(
        insert(link_history).values(
            company_id=company_id,
            other_company_id=other_company_id,
            login_id=login_id,
            target_login_id=target_login_id,
            actor_id=actor,
            action=action,
            reason=reason,
            source=source,
            request_id=request_id,
            created_at=created_at or datetime.now(timezone.utc),
        )
    ).inserted_primary_key[0]
    _audit(conn, actor, company_id, action, f"Kopplingshändelse {event_id}.")
    if other_company_id is not None and other_company_id != company_id:
        _audit(conn, actor, other_company_id, action, f"Kopplingshändelse {event_id}.")


def _reason(text: str) -> str:
    return _field({"reason": text}, "reason", "Motivering", length=LINK_REASON_MAX_LENGTH)


def _connection_target(
    conn: Connection,
    company_id: int,
    login_id: int | None,
    *,
    lock: bool,
    source: tuple[Row[Any], tuple[str, ...]] | None = None,
) -> tuple[Row[Any], SupervisorPortalLogin, tuple[str, ...], tuple[str, ...]]:
    selected = get_company_portal_logins(conn, (company_id,)).get(company_id)
    if selected is None:
        raise CompanyError("Företaget saknar en aktiv inloggning i portalen.", 409)
    if login_id is not None and login_id != selected.login_id:
        raise CompanyError("Välj den inloggning som företaget använder i portalen.", 409)
    login = _login_row(conn, company_id, selected.login_id)
    relation_refs = _administrative_login_references(conn, login)
    source_refs = source[1] if source is not None else ()
    higher_priority_refs: tuple[str, ...] = ()
    if lock:
        # En väntande inloggning före den valda kan bli portalens första aktiva.
        with company_portal_memberships(conn, (company_id,)) as members:
            higher_priority_refs = tuple(
                reference
                for member in takewhile(lambda member: member.id != login.id, members)
                for reference in _available_references((member.email or "").strip())
            )
    references = tuple(dict.fromkeys((*relation_refs, *source_refs, *higher_priority_refs)))

    # Lås hela uppsättningen i samma konto- och radordning som radering.
    # Kontrollera sedan att portalvalet fortfarande gäller.
    accounts = (
        _lock_company_credentials(conn, references)
        if lock
        else company_credential_rows(conn, references, include_legacy_spellings=True)
    )
    if source is not None:
        source_login, source_refs = source
        if source_login.id != login.id or source_refs != relation_refs:
            _verify_relation_login(conn, source_login, source_refs, accounts)
    current = get_company_portal_logins(conn, (company_id,)).get(company_id)
    if (
        current is None
        or current.login_id != selected.login_id
        or current.email_reference != selected.email_reference
    ):
        raise CompanyError("Företagets inloggning har ändrats. Ladda om sidan.", 409)
    portal_refs = portal_access_references(conn, current.email_reference, company_id=company_id)
    if not portal_refs:
        raise CompanyError(
            "Företagets portalinloggning behöver utredas. "
            "Kontrollera om adressen används av en annan företagsinloggning.",
            409,
        )

    active = _verify_relation_login(conn, login, relation_refs, accounts)
    if not any(row.email == current.email_reference for row in active):
        raise CompanyError("Företagets inloggning har ändrats. Ladda om sidan.", 409)
    return login, current, portal_refs, relation_refs


def get_connection_destination(company_id: int, login_id: int | None = None) -> dict[str, Any]:
    with get_engine().connect() as conn:
        company = _find_company_rows(conn, (company_id,)).get(company_id)
        if company is None:
            raise CompanyError("Företaget finns inte längre.", 404)
        login, selected, _, _ = _connection_target(conn, company_id, login_id, lock=False)
        return {
            "company_id": company.id,
            "company_name": company.name,
            "orgnr": company.orgnr,
            "login_id": login.id,
            "login_name": selected.name,
            "login_version": _version(login, *_LOGIN_VERSION_FIELDS),
        }


def _identity_version(personnummer: str, values: tuple[Any, ...]) -> str:
    return admin_record_version("foretagskoppling", personnummer, values)


def _link_person_version(person: Row[Any]) -> str:
    values = (
        "person",
        person.status,
        person.id,
        person.username,
        person.email,
        person.orgnr_normalized,
        person.generation,
    )
    return _identity_version(person.personnummer, values)


def _link_people(
    conn: Connection, identities: Iterable[str], *, lock: bool = False
) -> dict[str, list[Row[Any]]]:
    references = tuple(identities)
    if not references:
        return {}
    result: dict[str, list[Row[Any]]] = {}
    accounts = (
        ("active", users_table.c, users_table.c.password),
        ("pending", pending_users_table.c, pending_users_table.c.activation_generation),
    )
    for status, fields, generation in accounts:
        query = select(
            literal(status).label("status"), fields.id, fields.personnummer, fields.username,
            fields.email, fields.orgnr_normalized, generation.label("generation")
        ).where(fields.personnummer.in_(references))
        if lock:
            query = query.with_for_update()
        for row in conn.execute(query):
            result.setdefault(row.personnummer, []).append(row)
    return result


def get_link_person(person_id: int) -> dict[str, Any] | None:
    with get_engine().connect() as conn:
        identity = conn.scalar(
            select(users_table.c.personnummer).where(users_table.c.id == person_id)
        )
        if identity is None or not _is_valid_hash(identity):
            return None
        matches = _link_people(conn, (identity,)).get(identity, [])
        if len(matches) != 1 or matches[0].status != "active" or matches[0].id != person_id:
            return None
        person = matches[0]
        return {"id": person.id, "name": person.username, "version": _link_person_version(person)}


def _person_by_hash(conn: Connection, personnummer: str) -> Row[Any] | None:
    lock_private_account_writes(conn, personnummer)
    matches = _link_people(conn, (personnummer,), lock=True).get(personnummer, [])
    if len(matches) > 1:
        raise CompanyError("Privatkontots identitet behöver utredas.", 409)
    return matches[0] if matches else None


def _create_connection(
    conn: Connection,
    reference: str,
    references: tuple[str, ...],
    personnummer: str,
    *,
    allow_existing: bool = False,
) -> None:
    if _connection_exists(conn, references, personnummer):
        if not allow_existing:
            raise CompanyError(
                "Det finns redan en koppling till den valda företagsinloggningen.", 409
            )
        return
    conn.execute(
        insert(supervisor_connections_table).values(
            supervisor_email=reference,
            user_personnummer=personnummer,
            created_at=datetime.now(timezone.utc),
        )
    )


def _connection_exists(
    conn: Connection, references: tuple[str, ...], personnummer: str,
) -> bool:
    link = supervisor_connections_table.c
    matches = select(link.id).where(
        link.supervisor_email.in_(references), link.user_personnummer == personnummer,
    )
    return bool(conn.scalar(select(matches.exists())))


def _remove_connection(
    conn: Connection, personnummer: str, references: tuple[str, ...],
) -> None:
    links = supervisor_connections_table.c
    if not remove_connection_rows(
        conn, links.user_personnummer == personnummer,
        company_email_reference_matches(
            conn, links.supervisor_email, references, include_legacy_spellings=True,
        ),
    ):
        raise CompanyError("Kopplingen har redan ändrats. Ladda om sidan.", 409)


def _remove_matching_requests(
    conn: Connection, personnummer: str, references: tuple[str, ...],
) -> None:
    requests = supervisor_link_requests_table
    conn.execute(delete(requests).where(
        requests.c.user_personnummer == personnummer,
        company_email_reference_matches(
            conn, requests.c.supervisor_email, references, include_legacy_spellings=True,
        ),
    ))


def _proposal_target_version(
    conn: Connection, company: Row[Any], login: Row[Any],
    selected: SupervisorPortalLogin, personnummer: str,
) -> str:
    credential = conn.execute(select(
        supervisors_table.c.id, supervisors_table.c.password,
    ).where(supervisors_table.c.email == selected.email_reference)).one()
    return _identity_version(personnummer, (
        "proposal", company.id, company.orgnr, company.name,
        _version(login, *_LOGIN_VERSION_FIELDS), selected.name,
        selected.email_reference, credential.id, credential.password,
    ))


def _store_link_proposal(
    conn: Connection, person: Row[Any], company: Row[Any], login: Row[Any],
    selected: SupervisorPortalLogin, portal_refs: tuple[str, ...], *,
    actor: int, reason: str, origin: Row[Any] | None = None,
    connection: Row[Any] | None = None, company_request_id: int | None = None,
) -> None:
    if person.status != "active" or not _is_valid_hash(person.personnummer):
        raise CompanyError("Välj ett entydigt aktivt privatkonto.", 409)
    if _connection_exists(conn, portal_refs, person.personnummer):
        raise CompanyError("Det finns redan en koppling till den valda portalinloggningen.", 409)
    proposals = admin_company_link_proposals_table
    pending = conn.scalar(select(proposals.c.id).where(
        proposals.c.person_id == person.id, proposals.c.company_id == company.id,
    ))
    if pending is not None:
        raise CompanyError("Kontot har redan ett väntande förslag för företaget.", 409)
    proposal_id = conn.execute(insert(proposals).values(
        person_id=person.id,
        person_version=_link_person_version(person),
        company_id=company.id,
        login_id=login.id,
        target_version=_proposal_target_version(conn, company, login, selected, person.personnummer),
        source_company_id=origin.company_id if origin is not None else None,
        source_login_id=origin.id if origin is not None else None,
        source_connection_id=connection.id if connection is not None else None,
        source_version=(
            _version(connection, "created_at", "user_personnummer", "supervisor_email")
            if connection is not None else None
        ),
        actor_id=actor,
    ).returning(proposals.c.id)).scalar_one()
    _event(
        conn, actor, company.id, _PROPOSAL_PENDING, reason,
        other_company_id=origin.company_id if origin is not None else None,
        login_id=login.id, source="company" if company_request_id is not None else "proposal",
        request_id=company_request_id if company_request_id is not None else proposal_id,
    )


def _link_proposal_list(
    conn: Connection, condition: ColumnElement[bool], page: int,
) -> tuple[list[dict[str, Any]], bool]:
    proposals = admin_company_link_proposals_table
    target = companies_table.alias("proposal_target")
    origin = companies_table.alias("proposal_origin")
    login = company_users_table.c
    person = users_table.c
    query = select(
        proposals.c.id, proposals.c.person_id.label("user_id"),
        person.username.label("user_name"), proposals.c.created_at,
        target.c.id.label("company_id"), target.c.name.label("company_name"), target.c.orgnr,
        login.name.label("login_name"), origin.c.name.label("source_company_name"),
    ).select_from(
        proposals.join(target, target.c.id == proposals.c.company_id)
        .join(company_users_table, login.id == proposals.c.login_id)
        .join(users_table, person.id == proposals.c.person_id)
        .outerjoin(origin, origin.c.id == proposals.c.source_company_id)
    ).where(condition).order_by(proposals.c.id.desc())
    # Ett extra förslag visar om nästa sida finns utan att räkna alla förslag.
    offset, limit = _window(page, _BATCH)
    page_query = query.offset(offset).limit(limit + 1)
    rows = conn.execute(page_query).mappings().all()
    return [dict(row) for row in rows[:limit]], len(rows) > limit


def person_link_proposals(
    conn: Connection, person_id: int, page: int,
) -> tuple[list[dict[str, Any]], bool]:
    matches = admin_company_link_proposals_table.c.person_id == person_id
    return _link_proposal_list(conn, matches, page)


def link_proposal_page(personnummer_hash: str, page: int) -> tuple[list[dict[str, Any]], bool]:
    if not _is_valid_hash(personnummer_hash):
        return [], False
    with get_engine().connect() as conn:
        return _link_proposal_list(conn, users_table.c.personnummer == personnummer_hash, page)


def list_link_proposals(personnummer_hash: str) -> list[dict[str, Any]]:
    return link_proposal_page(personnummer_hash, 1)[0]


def decide_link_proposal(
    personnummer_hash: str, proposal_id: int, *, approve: bool,
    expected_account_id: int, expected_password_hash: str,
) -> None:
    proposals = admin_company_link_proposals_table
    selection = select(proposals).where(
        proposals.c.id == proposal_id, proposals.c.person_id == expected_account_id,
    )
    with _write() as conn:
        preview = conn.execute(selection).first()
        if preview is None:
            raise CompanyError(_STALE_PROPOSAL, 404)
        sources = (preview.source_company_id,) if preview.source_company_id is not None else ()
        companies = _lock_companies(conn, preview.company_id, *sources)
        person = _person_by_hash(conn, personnummer_hash)
        if (
            person is None or person.status != "active" or person.id != expected_account_id
            or not compare_digest(person.generation, expected_password_hash)
        ):
            raise CompanyError(_STALE_PROPOSAL, 404)
        current = conn.execute(selection.with_for_update()).first()
        if current is None or current != preview:
            raise CompanyError(_STALE_PROPOSAL, 409)

        conn.execute(delete(proposals).where(proposals.c.id == current.id))
        if approve:
            _activate_link_proposal(conn, current, companies[current.company_id], person)
        if not approve:
            action = "Privatkontot avböjde kopplingsförslaget"
        elif sources:
            action = "Privatkontot flyttade företagsåtkomsten"
        else:
            action = "Privatkontot godkände företagskopplingen"
        _event(
            conn, current.actor_id, current.company_id, action, "",
            other_company_id=current.source_company_id, login_id=current.login_id,
            source="proposal", request_id=current.id,
        )
        _touch(conn, current.company_id, *sources)


def _activate_link_proposal(
    conn: Connection, proposal: Row[Any], company: Row[Any], person: Row[Any],
) -> None:
    if not compare_digest(proposal.person_version, _link_person_version(person)):
        raise CompanyError(_STALE_PROPOSAL, 409)
    source_login = None
    source_refs: tuple[str, ...] = ()
    source_logins = None
    if proposal.source_company_id is not None:
        source_id = proposal.source_company_id
        source_logins = _company_relation_logins(conn, _logins(conn, (source_id,))[source_id])
        source_login = source_logins.by_id.get(proposal.source_login_id)
        if source_login is None:
            raise CompanyError(_STALE_PROPOSAL, 409)
        source_refs = source_logins.references[source_login.id]
    login, selected, refs, relation_refs = _connection_target(
        conn, company.id, proposal.login_id, lock=True,
        source=(source_login, source_refs) if source_login is not None else None,
    )
    if not compare_digest(
        proposal.target_version,
        _proposal_target_version(conn, company, login, selected, person.personnummer),
    ):
        raise CompanyError(_STALE_PROPOSAL, 409)
    if source_logins is not None:
        links = supervisor_connections_table
        previous = conn.execute(select(links).where(
            links.c.id == proposal.source_connection_id,
            links.c.user_personnummer == person.personnummer,
            source_logins.matches(conn, links.c.supervisor_email),
        ).with_for_update()).first()
        if (
            previous is None or source_logins.login_for(previous.supervisor_email) != source_login
            or not compare_digest(
                proposal.source_version,
                _version(previous, "created_at", "user_personnummer", "supervisor_email"),
            )
        ):
            raise CompanyError(_STALE_PROPOSAL, 409)
    _create_connection(conn, selected.email_reference, refs, person.personnummer)
    if source_login is not None:
        _remove_connection(conn, person.personnummer, source_refs)
    _remove_matching_requests(conn, person.personnummer, relation_refs)


def withdraw_link_proposal(company_id: int, proposal_id: int, *, actor: int) -> None:
    proposals = admin_company_link_proposals_table
    query = select(proposals).where(
        proposals.c.id == proposal_id,
        or_(proposals.c.company_id == company_id, proposals.c.source_company_id == company_id),
    )
    with _write() as conn:
        preview = conn.execute(query).first()
        if preview is None:
            raise CompanyError("Kopplingsförslaget finns inte längre.", 404)
        sources = (preview.source_company_id,) if preview.source_company_id is not None else ()
        _lock_companies(conn, preview.company_id, *sources)
        current = conn.execute(query.with_for_update()).first()
        if current is None:
            raise CompanyError("Kopplingsförslaget finns inte längre.", 404)
        conn.execute(delete(proposals).where(proposals.c.id == current.id))
        _event(
            conn, actor, current.company_id, "Återkallade kopplingsförslaget", "",
            other_company_id=current.source_company_id, login_id=current.login_id,
            source="proposal", request_id=current.id,
        )


def change_connection(
    company_id: int,
    *,
    actor: int,
    reason: str,
    operation: str,
    person_id: int | None = None,
    person_version: str | None = None,
    connection_id: int | None = None,
    target_company_id: int | None = None,
    target_login_id: int | None = None,
    target_login_version: str | None = None,
    connection_version: str | None = None,
) -> None:
    reason = _reason(reason)
    if operation not in {"add", "move", "remove"}:
        raise CompanyError("Välj en giltig kopplingsåtgärd.")
    if operation == "move" and target_company_id is None:
        raise CompanyError("Välj ett mottagande företag.")
    target = (
        target_company_id if operation == "move" and target_company_id is not None else company_id
    )
    with _write() as conn:
        companies = _lock_companies(conn, company_id, target)
        stored_connection = None
        origin_login = None
        source_refs: tuple[str, ...] = ()
        table = supervisor_connections_table
        if operation == "add":
            person_query = select(users_table.c.personnummer).where(users_table.c.id == person_id)
            person = conn.execute(person_query).first()
            if person is None:
                if person_version is not None:
                    raise CompanyError("Privatkontot har ändrats. Välj personen på nytt.", 409)
                raise CompanyError("Välj ett aktivt privatkonto.", 404, "person_id")
            personnummer = person.personnummer
            lock_private_account_writes(conn, personnummer)
            if conn.execute(person_query.with_for_update()).scalar() != personnummer:
                raise CompanyError("Privatkontot har ändrats. Ladda om sidan.", 409)
        else:
            logins = _company_relation_logins(conn, _logins(conn, (company_id,))[company_id])
            stored_connection = conn.execute(
                select(table).where(
                    table.c.id == connection_id, logins.matches(conn, table.c.supervisor_email)
                )
            ).first()
            if stored_connection is None:
                raise CompanyError("Kopplingen har ändrats eller tagits bort. Ladda om sidan.", 409)
            personnummer = stored_connection.user_personnummer
            lock_private_account_writes(conn, personnummer)
            origin_login = logins.login_for(stored_connection.supervisor_email)
            if origin_login is None:
                raise CompanyError("Kopplingen har ändrats. Ladda om sidan.", 409)
            source_refs = logins.references[origin_login.id]

        person = _person_by_hash(conn, personnummer)
        if operation == "add" and person_version is not None:
            if (
                person is None
                or person.status != "active"
                or person.id != person_id
                or not _is_valid_hash(person.personnummer)
                or not compare_digest(
                    person_version.encode(), _link_person_version(person).encode()
                )
            ):
                raise CompanyError("Privatkontot har ändrats. Välj personen på nytt.", 409)
        if operation != "remove":
            if person is None:
                raise CompanyError("Privatkontot finns inte längre.", 409)
            login, selected, portal_refs, relation_refs = _connection_target(
                conn, target, target_login_id, lock=True,
                source=(origin_login, source_refs) if origin_login is not None else None,
            )
            if target_login_version is not None:
                _check_version(login, target_login_version, *_LOGIN_VERSION_FIELDS)
            if origin_login is not None and login.id == origin_login.id:
                raise CompanyError("Välj en annan företagsinloggning.")
        elif origin_login is not None:
            accounts = _lock_company_credentials(conn, source_refs)
            _verify_relation_login(conn, origin_login, source_refs, accounts)

        if stored_connection is not None:
            # E-postkomplettering låser kontot före kopplingarna.
            connection = conn.execute(
                select(table).where(table.c.id == stored_connection.id).with_for_update()
            ).first()
            if connection is None:
                raise CompanyError("Kopplingen har ändrats eller tagits bort. Ladda om sidan.", 409)
            if connection != stored_connection:
                raise CompanyError("Kopplingen har ändrats. Ladda om sidan.", 409)
            if connection_version is not None:
                _check_version(
                    connection,
                    connection_version,
                    "created_at",
                    "user_personnummer",
                    "supervisor_email",
                )

        if operation == "remove":
            _remove_connection(conn, personnummer, source_refs)
            _event(
                conn, actor, company_id, "Tog bort företagsåtkomst", reason,
                login_id=origin_login.id if origin_login is not None else None,
            )
        else:
            _store_link_proposal(
                conn, person, companies[target], login, selected, portal_refs,
                actor=actor, reason=reason, origin=origin_login, connection=stored_connection,
            )
            _remove_matching_requests(conn, personnummer, relation_refs)
        _touch(conn, company_id, target)


def resolve_request(
    company_id: int,
    source: str,
    request_id: int,
    *,
    actor: int,
    decision: str,
    reason: str,
    login_id: int | None = None,
    target_login_version: str | None = None,
    request_version: str | None = None,
    queue_mail: Callable[..., int | None] | None = None,
) -> int | None:
    reason = _reason(reason)
    if source not in {"company", "person"} or decision not in {"approve", "reject"}:
        raise CompanyError("Välj ett giltigt beslut för kopplingsförfrågan.")
    with _write() as conn:
        company = _lock_companies(conn, company_id)[company_id]
        outdated = "Förfrågan har ändrats. Öppna den igen och kontrollera privatkontot."
        if request_version == "":
            raise CompanyError(outdated, 409)
        logins = None
        if source == "company":
            table = supervisor_link_requests_table
            logins = _company_relation_logins(conn, _logins(conn, (company_id,))[company_id])
            request_conditions = logins.matches(conn, table.c.supervisor_email)
        else:
            table = organization_link_requests_table
            request_conditions = table.c.orgnr_normalized == company.orgnr
        query = _request_selection(source).where(table.c.id == request_id, request_conditions)
        row = conn.execute(query).first()
        if row is None:
            if request_version is not None:
                raise CompanyError(outdated, 409)
            handled = conn.execute(
                select(link_history.c.id)
                .where(
                    link_history.c.company_id == company_id,
                    link_history.c.source == source,
                    link_history.c.request_id == request_id,
                )
                .limit(1)
            ).first()
            if handled:
                raise CompanyError("Förfrågan har redan handlagts. Ladda om sidan.", 409)
            raise CompanyError("Förfrågan finns inte längre för företaget.", 404)
        if source == "person" and row.status != "pending":
            raise CompanyError("Förfrågan har redan handlagts. Ladda om sidan.", 409)
        person = _person_by_hash(conn, row.user_personnummer)
        request_origin = None
        if logins is not None:
            requester = logins.login_for(row.supervisor_email)
            if requester is None:
                raise CompanyError("Förfrågan finns inte längre för företaget.", 404)
            login_id = requester.id
            request_origin = (requester, logins.references[login_id])
        if decision == "approve":
            if person is None:
                raise CompanyError("Privatkontot finns inte längre.", 409)
            login, selected, refs, _ = _connection_target(
                conn, company_id, login_id, lock=True, source=request_origin
            )
            if target_login_version is not None:
                _check_version(login, target_login_version, *_LOGIN_VERSION_FIELDS)
            login_reference = selected.email_reference
            login_id = login.id
        elif request_origin is not None:
            requester, references = request_origin
            accounts = _lock_company_credentials(conn, references)
            _verify_relation_login(conn, requester, references, accounts)
        if request_version is not None:
            current = conn.execute(query.with_for_update()).first()
            people = (person,) if person is not None else ()
            if current is None or current != row or not compare_digest(
                request_version.encode(), _request_version(company_id, current, people).encode()
            ):
                raise CompanyError(outdated, 409)
        handled_at = datetime.now(timezone.utc)
        if source == "person":
            result = conn.execute(
                update(table)
                .where(table.c.id == request_id, request_conditions, table.c.status == "pending")
                .values(
                    status="approved" if decision == "approve" else "rejected",
                    handled_at=handled_at,
                    handled_by_supervisor_email=None,
                )
            )
        else:
            result = conn.execute(delete(table).where(table.c.id == request_id, request_conditions))
        if result.rowcount != 1:
            raise CompanyError("Förfrågan har redan handlagts. Ladda om sidan.", 409)
        if decision == "approve" and source == "company":
            _store_link_proposal(
                conn, person, company, login, selected, refs,
                actor=actor, reason=reason, company_request_id=request_id,
            )
        else:
            if decision == "approve":
                _create_connection(
                    conn, login_reference, refs, row.user_personnummer, allow_existing=True,
                )
            _event(
                conn, actor, company_id,
                _LINK_APPROVED if decision == "approve" else _LINK_REJECTED,
                reason, login_id=login_id, source=source, request_id=request_id,
                created_at=handled_at,
            )
        _touch(conn, company_id)
        if source == "person" and queue_mail is not None:
            return queue_mail(conn, request_id, approved=decision == "approve")
    return None


def _delete_login_data(conn: Connection, logins: list[Row[Any]]) -> tuple[str, ...]:
    from services.account_email_changes import cancel

    if not logins:
        return ()
    by_login = _administrative_membership_references(conn, logins)
    references = tuple(sorted({ref for refs in by_login.values() for ref in refs}))
    accounts = _lock_company_credentials(conn, references)
    stored_emails = tuple(row.email for matches in accounts.values() for row in matches)
    for login_id, refs in by_login.items():
        _assert_unassigned(
            conn, refs, excluding=login_id, include_legacy_spellings=True,
            include_portal_member_spellings=True,
        )
        if sum(email.strip().lower() in refs for email in stored_emails) > 1:
            raise CompanyError("Företagsinloggningens identitet behöver utredas.", 409)

    application_ids = tuple(
        login.created_via_application_id for login in logins if login.created_via_application_id
    )
    if sqlite_company_application_mail_running(
        conn, references + stored_emails, application_ids=application_ids
    ):
        raise CompanyError("Ett utskick pågår. Försök igen när det är klart.", 409)
    for table, field in (
        (supervisor_connections_table, "supervisor_email"),
        (supervisor_link_requests_table, "supervisor_email"),
        (supervisor_password_resets_table, "email"),
    ):
        conn.execute(
            delete(table).where(
                company_email_reference_matches(
                    conn, table.c[field], references, include_legacy_spellings=True
                )
            )
        )
    for status, table in (("pending", pending_supervisors_table), ("active", supervisors_table)):
        account_ids = [row.id for row in accounts[status]]
        if account_ids:
            conn.execute(delete(table).where(table.c.id.in_(account_ids)))
    login_ids = [login.id for login in logins]
    for login in logins:
        cancel(conn, kind="company", account_id=login.id, company_id=login.company_id)
    proposals = admin_company_link_proposals_table
    conn.execute(delete(proposals).where(or_(
        proposals.c.login_id.in_(login_ids), proposals.c.source_login_id.in_(login_ids),
    )))
    conn.execute(delete(company_users_table).where(company_users_table.c.id.in_(login_ids)))
    return references


def delete_login(company_id: int, login_id: int, *, actor: int, version: str) -> None:
    with _write() as conn:
        company = _lock_companies(conn, company_id)[company_id]
        login = _login_row(conn, company_id, login_id)
        _check_version(login, version, *_LOGIN_VERSION_FIELDS)
        portal = get_company_portal_logins(conn, (company_id,)).get(company_id)
        retires_portal = (
            portal.login_id == login_id if portal is not None
            else len(_logins(conn, (company_id,))[company_id]) == 1
        )
        references = _delete_login_data(conn, [login])
        requests = organization_link_requests_table
        if retires_portal:
            # Ett tidigare önskemål får inte bli ett godkännande för ersättarens inloggning.
            conn.execute(delete(requests).where(
                requests.c.orgnr_normalized == company.orgnr,
                requests.c.status == "pending",
            ))
        conn.execute(
            update(requests)
            .where(
                requests.c.orgnr_normalized == company.orgnr,
                company_email_reference_matches(
                    conn, requests.c.handled_by_supervisor_email, references,
                    include_legacy_spellings=True,
                ),
            )
            .values(handled_by_supervisor_email=None)
        )
        _touch(conn, company_id)
        _audit(
            conn,
            actor,
            company_id,
            "Raderade företagsinloggning",
            f"Tog bort inloggning {login_id} och dess åtkomst.",
        )


def delete_company(company_id: int, *, actor: int, version: str) -> None:
    from services.admin_work_people import delete_company_notes

    with _write() as conn:
        row = _lock_companies(conn, company_id)[company_id]
        _check_version(row, version, "updated_at")
        _delete_login_data(conn, _logins(conn, (company_id,))[company_id])
        requests = organization_link_requests_table
        conn.execute(delete(requests).where(requests.c.orgnr_normalized == row.orgnr))
        # Äldre medlemsrader ska behållas, men får inte peka på ett återanvänt företags-ID.
        conn.execute(
            update(company_users_table)
            .where(company_users_table.c.company_id == company_id)
            .values(company_id=None)
        )
        delete_company_notes(conn, company_id)
        proposals = admin_company_link_proposals_table
        conn.execute(delete(proposals).where(or_(
            proposals.c.company_id == company_id, proposals.c.source_company_id == company_id,
        )))
        conn.execute(
            delete(link_history).where(
                or_(
                    link_history.c.company_id == company_id,
                    link_history.c.other_company_id == company_id,
                )
            )
        )
        conn.execute(delete(companies_table).where(companies_table.c.id == company_id))
        _audit(
            conn,
            actor,
            company_id,
            "Raderade företag",
            "Tog bort företagsinloggningar, kopplingar och kopplingsförfrågningar.",
        )


def _billing_query(q: str, missing_only: bool, sort: str):
    query = _company_query(q, sort).where(_login_query_for_company().exists())
    if missing_only:
        query = query.where(
            or_(
                *(
                    func.trim(func.coalesce(companies_table.c[field], ""), _WHITESPACE) == ""
                    for field in _INVOICE_FIELDS
                )
            )
        )
    return query


def missing_billing_count_query() -> Select:
    missing = _billing_query("", True, "name").order_by(None)
    return select(func.count()).select_from(missing.subquery())


def _billing_aliases(conn: Connection) -> dict[str, tuple[str, ...]]:
    # En exakt ägare har alltid företräde. Bara kopplingar utan en sådan
    # träff behöver jämföras med äldre stavningar och PBKDF2-referenser.
    links = supervisor_connections_table.c
    members = company_users_table.c
    exact_owner = select(members.id).where(
        members.role == "foretagskonto",
        _exact_reference(conn, members.email) == links.supervisor_email,
    ).exists()
    unmatched = select(links.supervisor_email).distinct().where(~exact_owner)
    aliases: dict[str, tuple[str, ...]] = {}
    hashes = set()
    for address in conn.scalars(unmatched):
        refs = _available_references(address)
        if len(refs) == 1:
            hashes.add(refs[0])
        elif refs:
            aliases[refs[0]] = aliases[refs[1]] = refs

    # Endast en faktisk koppling med olöst hash kräver omvänd kontroll
    # av medlemsadresser. Ett hashat medlemskap i sig räcker inte.
    unresolved = hashes - aliases.keys()
    if unresolved:
        candidates = select(members.email).where(
            members.role == "foretagskonto", members.email.contains("@")
        )
        for address, digest in company_email_hash_pairs(conn, candidates):
            if digest in unresolved:
                aliases[address] = aliases[digest] = (address, digest)
                unresolved.remove(digest)
                if not unresolved:
                    break
        for reference in unresolved:
            aliases[reference] = (reference,)
    return aliases


def billing_counts(
    conn: Connection, company_ids: tuple[int, ...],
    *, aliases: Mapping[str, tuple[str, ...]] | None = None,
) -> dict[int, dict[str, int]]:
    if not company_ids:
        return {}
    logins = _logins(conn, company_ids)
    owners = _company_relation_logins(
        conn, [login for group in logins.values() for login in group],
        billing_aliases=_billing_aliases(conn) if aliases is None else aliases,
    )
    links = supervisor_connections_table.c
    query = (
        select(links.user_personnummer, links.supervisor_email)
        .where(owners.matches(conn, links.supervisor_email))
        .order_by(links.user_personnummer)
        .execution_options(yield_per=500)
    )
    # Räkna varje person en gång per företag även vid flera inloggningar.
    # Endast en persons företag behöver hållas i minnet åt gången.
    people: Counter[int] = Counter()
    with conn.execute(query) as rows:
        for _, connections in groupby(rows, key=lambda row: row.user_personnummer):
            people.update({
                login.company_id
                for link in connections
                if (login := owners.login_for(link.supervisor_email)) is not None
            })
    return {
        company_id: {"foretagskonto_count": len(group), "user_count": people[company_id]}
        for company_id, group in logins.items()
    }


def _billing_rows(
    conn: Connection, rows, *, aliases: Mapping[str, tuple[str, ...]] | None = None,
) -> list[dict[str, Any]]:
    counts = billing_counts(conn, tuple(row.id for row in rows), aliases=aliases)
    return [{**_company_details(row, []), **counts[row.id]} for row in rows]


def list_billing(
    *,
    q: str = "",
    missing_only: bool = False,
    sort: str = "name",
    page: int = 1,
    per_page: int = 25,
) -> tuple[list[dict[str, Any]], int]:
    query = _billing_query(q, missing_only, sort)
    offset, limit = _window(page, per_page)
    with get_engine().connect() as conn:
        rows = conn.execute(query.offset(offset).limit(limit)).all()
        return _billing_rows(conn, rows), _count(conn, query)


def get_billing_people(
    company_id: int, *, page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    offset, limit = _window(page, per_page)
    relations = supervisor_connections_table
    with get_engine().connect() as conn:
        if not _find_company_rows(conn, (company_id,)):
            raise CompanyError("Företaget finns inte.", 404)
        logins = _company_relation_logins(
            conn, _logins(conn, (company_id,))[company_id], billing_aliases=_billing_aliases(conn)
        )
        participants = (
            select(
                relations.c.user_personnummer,
                func.count(relations.c.id).label("connection_count"),
                func.min(relations.c.created_at).label("created_at"),
                func.min(relations.c.id).label("order_id"),
            )
            .where(logins.matches(conn, relations.c.supervisor_email))
            .group_by(relations.c.user_personnummer)
            .subquery()
        )
        query = _related_people(
            select(participants.c.connection_count, participants.c.created_at).select_from(
                participants
            ),
            participants.c.user_personnummer,
        ).order_by(participants.c.order_id)
        rows = conn.execute(query.offset(offset).limit(limit)).mappings()
        return [dict(row) for row in rows], _count(conn, select(participants.c.order_id))


def _billing_snapshot(query: Select, sort: str) -> Iterator[dict[str, Any]]:
    with get_engine().connect() as conn:
        if conn.dialect.name == "postgresql":
            conn = conn.execution_options(isolation_level="REPEATABLE READ")
        else:
            # sqlite3 börjar annars inte en lästransaktion vid första SELECT.
            conn.exec_driver_sql("BEGIN")
        aliases = _billing_aliases(conn)
        boundary = None
        while True:
            batch = _after_position(query, sort, boundary)
            rows = conn.execute(batch.limit(_BATCH)).all()
            yield from _billing_rows(conn, rows, aliases=aliases)
            if len(rows) < _BATCH:
                break
            boundary = rows[-1].csv_position, rows[-1].id


def billing_csv(*, q: str = "", missing_only: bool = False, sort: str = "name") -> Iterator[str]:
    date = datetime.now(timezone.utc).isoformat(timespec="seconds")
    yield "\ufeff" + csv_line(
        (
            "Företagsnamn",
            "Organisationsnummer",
            "Fakturakontakt",
            "Fakturaadress",
            "Fakturareferens",
            "Anslutna personer",
            "Saknade uppgifter",
            "Export påbörjad (UTC)",
        )
    )
    sort_field, _ = _company_sort(sort)
    query = _billing_query(q, missing_only, sort).add_columns(sort_field.label("csv_position"))
    for company in _billing_snapshot(query, sort):
        yield csv_line(
            (
                company["name"],
                company["orgnr"],
                company["invoice_contact"],
                company["invoice_address"],
                company["invoice_reference"],
                company["user_count"],
                ", ".join(company["billing_missing"]),
                date,
            )
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
