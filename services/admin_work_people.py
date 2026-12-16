from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from hmac import compare_digest
from typing import Any, Literal, NamedTuple

from sqlalchemy import (
    Column,
    Integer,
    MetaData,
    String,
    Table,
    cast,
    delete,
    func,
    insert,
    literal,
    or_,
    select,
    union_all,
    update,
)
from sqlalchemy.engine import Connection, RowMapping
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.sql import ColumnElement

from functions.admin import log_admin_action
from functions.admin_certificate_writes import store_admin_blob
from functions.database import (
    admin_case_notes_table,
    admin_company_link_proposals_table,
    application_requests_table,
    companies_table,
    company_users_table,
    get_engine,
    organization_link_requests_table,
    password_resets_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.emails import service as email_service
from functions.emails.service import normalize_valid_email
from functions.hashing import _hash_personnummer, _is_valid_hash, email_lookup_values
from functions.internal_activation import (
    ActivationResendBlocked,
    has_internal_activation,
    pending_activation_item,
    queue_activation,
    request_pending_activation,
)
from functions.organization_links import StandardAccountConflict, insert_pending_standard_account
from functions.outbound_mail import person_mail_history
from functions.pdf_storage import PdfBlob, pdf_write_transaction
from functions.private_account_lock import lock_private_account_writes
from functions.security import admin_record_version
from functions.supervisors import (
    _email_reference_values,
    find_company_login_addresses,
    get_company_portal_logins,
)
from functions.users import (
    _complete_standard_legacy_email,
    _other_account_with_email,
    admin_delete_user_account_by_hash,
    admin_update_user_account_by_hash,
    verify_certificate,
)
from services.admin_work_companies import (
    person_link_proposals,
    verified_company_portal_access_references,
)

_ACCOUNTS = {"active": users_table, "pending": pending_users_table}
_DETAIL_LIMIT = 40
_meta = MetaData()
_notes = admin_case_notes_table
logger = logging.getLogger(__name__)

_people = Table(
    "admin_work_people",
    _meta,
    Column("id", Integer, primary_key=True),
    Column("identity", String(64), nullable=False, unique=True),
    sqlite_autoincrement=True,
)


class PeopleError(ValueError):
    def __init__(self, message: str, *, status: int = 400, field: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.field = field


def migrate(conn: Connection) -> None:
    _people.create(conn, checkfirst=True)


def query_is_personnummer(query: str) -> bool:
    cleaned = query.strip()
    return bool(
        re.fullmatch(r"[0-9+\-\s]+", cleaned) and len(re.sub(r"\D", "", cleaned)) in (10, 12)
    )


def _read_account(row: RowMapping) -> dict[str, Any]:
    return {
        "id": row["id"],
        "status": row["status"],
        "name": row["name"],
        "email": None if _is_valid_hash(row["email"]) else row["email"],
    }


def list_people(
    *,
    query: str = "",
    status: str = "",
    sort: str = "name",
    page: int = 1,
    per_page: int = 30,
) -> tuple[list[dict[str, Any]], int]:
    query = query.strip()[:200]
    if query_is_personnummer(query):
        raise PeopleError("Använd det separata uppslaget för personnummer.", field="query")
    email_values: tuple[str, ...] = ()
    if "@" in query:
        try:
            email_values = email_lookup_values(query)
        except ValueError:
            pass

    branches = []
    for kind, account in _ACCOUNTS.items():
        if status in _ACCOUNTS and status != kind:
            continue
        statement = select(
            account.c.id,
            account.c.username.label("name"),
            account.c.email,
            literal(kind).label("status"),
        )
        if status == "aldre-epost":
            statement = statement.where(
                func.length(account.c.email) == 64,
                ~account.c.email.contains("@"),
            )
        if query:
            filters = [account.c.username.icontains(query, autoescape=True)]
            if email_values:
                filters.append(account.c.email.in_(email_values))
            if query.isascii() and query.isdecimal() and len(query) <= 9:
                filters.append(account.c.id == int(query))
            statement = statement.where(or_(*filters))
        branches.append(statement)

    accounts = branches[0] if len(branches) == 1 else branches[0].union_all(branches[1])
    people = accounts.subquery()
    name = func.lower(people.c.name)
    order = people.c.id.desc() if sort == "newest" else name.asc()
    per_page = min(max(per_page, 1), 100)
    page = max(page, 1)
    with get_engine().connect() as conn:
        total = conn.scalar(select(func.count()).select_from(people)) or 0
        rows = conn.execute(
            select(people)
            .order_by(order, people.c.status, people.c.id)
            .limit(per_page)
            .offset(min((page - 1) * per_page, total))
        ).mappings()
        return [_read_account(row) for row in rows], total


def lookup_person(personnummer: str) -> dict[str, Any] | None:
    if not query_is_personnummer(personnummer):
        raise PeopleError("Ogiltigt personnummerformat.", field="personnummer")
    identity = _hash_personnummer(personnummer)
    with get_engine().connect() as conn:
        matches = [
            row
            for status, table in _ACCOUNTS.items()
            if (
                row := conn.execute(
                    select(
                        table.c.id,
                        literal(status).label("status"),
                        table.c.username.label("name"),
                        table.c.email,
                    ).where(table.c.personnummer == identity)
                )
                .mappings()
                .one_or_none()
            )
            is not None
        ]
    if len(matches) > 1:
        raise PeopleError(
            "Identiteten finns både som aktivt och väntande konto. Kontrollera uppgifterna.",
            status=409,
        )
    return _read_account(matches[0]) if matches else None


def _account(
    conn: Connection, status: str, person_id: int, *, for_deletion: bool = False,
) -> RowMapping | None:
    table = _ACCOUNTS.get(status)
    if table is None:
        return None
    query = select(
        table.c.id,
        literal(status).label("status"),
        table.c.username.label("name"),
        table.c.email,
        table.c.personnummer.label("identity"),
        table.c.orgnr_normalized,
    ).where(table.c.id == person_id)
    if for_deletion:
        # Läs generationen från samma kontorad som uppgifterna i bekräftelsen.
        generation = table.c.password if status == "active" else table.c.activation_generation
        query = query.add_columns(generation.label("deletion_generation"))
    return conn.execute(query).mappings().one_or_none()


def _account_conflict(conn: Connection, row: RowMapping) -> bool:
    other = pending_users_table if row["status"] == "active" else users_table
    return conn.scalar(select(other.c.id).where(other.c.personnummer == row["identity"])) is not None


def _version(row: RowMapping) -> str:
    values = (row["status"], str(row["id"]), row["name"], row["email"], row["orgnr_normalized"])
    return admin_record_version("privatkonto", row["identity"], values)


@contextmanager
def _write() -> Iterator[Connection]:
    with get_engine().begin() as conn:
        if conn.dialect.name == "sqlite":
            # Förhindra att två skrivtransaktioner läser samma utgångsläge.
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        yield conn


def _writable_account(
    conn: Connection,
    status: str,
    person_id: int,
    version: str | None,
    *,
    for_deletion: bool = False,
) -> RowMapping:
    initial = _account(conn, status, person_id)
    if initial is None:
        raise PeopleError("Kontot finns inte längre i det här läget.", status=404)
    if not _is_valid_hash(initial["identity"]):
        raise PeopleError("Kontots identitetsreferens behöver kontrolleras.", status=409)
    lock_private_account_writes(conn, initial["identity"])
    row = _account(conn, status, person_id, for_deletion=for_deletion)
    if row is None or row["identity"] != initial["identity"]:
        raise PeopleError("Kontot har ändrats. Öppna kontot på nytt.", status=409)
    if _account_conflict(conn, row):
        raise PeopleError(
            "Identiteten finns både som aktivt och väntande konto. Kontrollera uppgifterna.",
            status=409,
        )
    if version is not None and not compare_digest(version.encode(), _version(row).encode()):
        raise PeopleError("Kontot har ändrats. Läs in uppgifterna på nytt.", status=409)
    return row


def _audit_id(conn: Connection, identity: str, *, create: bool = False) -> int | None:
    person = conn.scalar(select(_people.c.id).where(_people.c.identity == identity))
    if person is None and create:
        person = conn.execute(insert(_people).values(identity=identity)).inserted_primary_key[0]
    return person


def _counts(conn: Connection, identity: str) -> dict[str, int]:
    applications = select(application_requests_table.c.id).where(
        application_requests_table.c.personnummer_hash == identity
    )
    subject = select(cast(_people.c.id, String(64))).where(_people.c.identity == identity)
    conditions = {
        "pdfs": user_pdfs_table.c.personnummer == identity,
        "company_link_proposals": admin_company_link_proposals_table.c.person_id.in_(
            select(users_table.c.id).where(users_table.c.personnummer == identity),
        ),
        "supervisor_connections": supervisor_connections_table.c.user_personnummer == identity,
        "supervisor_link_requests": supervisor_link_requests_table.c.user_personnummer == identity,
        "organization_link_requests": organization_link_requests_table.c.user_personnummer
        == identity,
        "password_resets": password_resets_table.c.personnummer == identity,
        "applications": application_requests_table.c.personnummer_hash == identity,
        "company_users": company_users_table.c.created_via_application_id.in_(applications),
        "notes": (_notes.c.subject_type == "person") & _notes.c.subject_key.in_(subject),
    }
    return dict(
        conn.execute(
            select(
                *(
                    select(func.count()).where(criterion).scalar_subquery().label(name)
                    for name, criterion in conditions.items()
                )
            )
        )
        .mappings()
        .one()
    )


def _deletion_version(row: RowMapping, counts: dict[str, int]) -> str:
    # En senare registrering kan återanvända samma SQLite-ID och kontaktuppgifter.
    return admin_record_version(
        "radera-privatkonto", _version(row), row["deletion_generation"], sorted(counts.items()),
    )


def _supervisor_rows(
    conn: Connection,
    table: Table,
    identity: str,
) -> list[RowMapping]:
    relation = table.c
    login = supervisors_table.c
    rows = conn.execute(
        select(
            relation.id,
            relation.created_at,
            relation.supervisor_email,
            login.name.label("login_name"),
        )
        .select_from(table.outerjoin(supervisors_table, login.email == relation.supervisor_email))
        .where(relation.user_personnummer == identity)
        .order_by(relation.created_at.desc(), relation.id.desc())
        .limit(_DETAIL_LIMIT)
    ).mappings()
    return list(rows)


def _companies_for_supervisor_references(
    conn: Connection, references: set[str]
) -> dict[str, tuple[int, str]]:
    aliases: dict[str, set[str]] = {}
    known_addresses: dict[str, str] = {}
    for reference in references:
        try:
            lookup_values = _email_reference_values(reference)
        except ValueError:
            continue
        if len(lookup_values) == 2:
            known_addresses[lookup_values[1]] = lookup_values[0]
        for alias in lookup_values:
            aliases.setdefault(alias, set()).add(reference)
    if not aliases:
        return {}
    unresolved = {
        alias for alias in aliases if _is_valid_hash(alias) and alias not in known_addresses
    }
    known_addresses.update(find_company_login_addresses(conn, unresolved))
    for hashed, address in known_addresses.items():
        aliases.setdefault(address, set()).update(aliases[hashed])

    account = company_users_table.c
    company = companies_table.c
    normalized_email = func.lower(func.trim(account.email)).label("email")
    query = (
        select(normalized_email, company.id, company.name)
        .select_from(company_users_table.join(companies_table, company.id == account.company_id))
        .where(account.role == "foretagskonto")
    )
    matches: dict[str, dict[int, str]] = {}
    for login in conn.execute(query.where(normalized_email.in_(tuple(aliases)))):
        for reference in aliases[login.email]:
            matches.setdefault(reference, {})[login.id] = login.name
    return {
        reference: next(iter(companies.items()))
        for reference, companies in matches.items()
        if len(companies) == 1
    }


def _person_supervisor_details(
    conn: Connection, identity: str, *, confirm_access: bool
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    connections = _supervisor_rows(conn, supervisor_connections_table, identity)
    requests = _supervisor_rows(conn, supervisor_link_requests_table, identity)
    companies = _companies_for_supervisor_references(
        conn, {row["supervisor_email"] for row in (*connections, *requests)}
    )
    connection_company_ids = sorted({
        companies[row["supervisor_email"]][0]
        for row in connections
        if row["supervisor_email"] in companies
    })
    portal_logins = get_company_portal_logins(conn, connection_company_ids) if confirm_access else {}
    access_references = {
        company_id: verified_company_portal_access_references(conn, company_id, portal)
        for company_id, portal in portal_logins.items()
    }

    def describe(row: RowMapping, *, connection: bool) -> dict[str, Any]:
        reference = row["supervisor_email"]
        company = companies.get(reference)
        portal = portal_logins.get(company[0]) if company else None
        access_confirmed = (
            connection
            and company is not None
            and reference in access_references.get(company[0], ())
        )
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "company_id": company[0] if company else None,
            "company_name": company[1] if company else None,
            "login_name": (
                portal.name if access_confirmed and portal is not None else row["login_name"]
            ),
            "access_confirmed": access_confirmed,
        }

    return (
        [describe(row, connection=True) for row in connections],
        [describe(row, connection=False) for row in requests],
    )


def _organization_rows(conn: Connection, identity: str) -> list[dict[str, Any]]:
    req = organization_link_requests_table.c
    login = supervisors_table.c
    company = companies_table.c
    rows = conn.execute(
        select(
            req.id,
            req.status,
            req.created_at,
            req.handled_at,
            login.name.label("handled_by"),
            company.id.label("company_id"),
            company.name.label("company_name"),
        )
        .select_from(
            organization_link_requests_table.outerjoin(
                companies_table, company.orgnr == req.orgnr_normalized
            ).outerjoin(supervisors_table, login.email == req.handled_by_supervisor_email)
        )
        .where(req.user_personnummer == identity)
        .order_by(req.created_at.desc(), req.id.desc())
        .limit(_DETAIL_LIMIT)
    ).mappings()
    return [dict(item) for item in rows]


def _message_rows(conn: Connection, row: RowMapping) -> list[dict[str, Any]]:
    reset = password_resets_table.c
    messages = [
        dict(item, label="Lösenordsåterställning", status="link_created")
        for item in conn.execute(
            select(reset.id, reset.created_at)
            .where(reset.personnummer == row["identity"])
            .order_by(reset.created_at.desc(), reset.id.desc())
            .limit(_DETAIL_LIMIT)
        ).mappings()
    ]
    if row["status"] == "pending":
        job = pending_activation_item(conn, row["id"])
        if job is not None:
            messages.insert(
                0,
                dict(
                    label="Intern kontoaktivering",
                    created_at=job.queued_at,
                    attempts=job.attempts,
                    status=job.status,
                ),
            )
    return messages


def person_detail(
    status: str, person_id: int, *, proposals_page: int = 1
) -> dict[str, Any] | None:
    with get_engine().connect() as conn:
        row = _account(conn, status, person_id, for_deletion=True)
        if row is None:
            return None
        identity = row["identity"]
        valid_identity = _is_valid_hash(identity)
        conflict = not valid_identity or _account_conflict(conn, row)
        counts = _counts(conn, identity)
        connections, supervisor_requests = _person_supervisor_details(
            conn, identity, confirm_access=status == "active" and not conflict
        )
        proposals, more_proposals = (
            person_link_proposals(conn, person_id, proposals_page)
            if status == "active" else ([], False)
        )
        return dict(
            _read_account(row),
            audit_id=_audit_id(conn, identity),
            orgnr=row["orgnr_normalized"],
            activated=status == "active",
            created_at=None,
            last_used_at=None,
            legacy_email=_is_valid_hash(row["email"]),
            conflict=conflict,
            version=_version(row) if valid_identity else None,
            deletion_version=_deletion_version(row, counts) if valid_identity else None,
            deletion_notice_email=None if conflict else _deletion_notice_email(conn, row),
            connections=connections,
            supervisor_requests=supervisor_requests,
            link_proposals=proposals,
            more_proposals=more_proposals,
            requests=_organization_rows(conn, identity),
            messages=_message_rows(conn, row),
            tracked_messages=person_mail_history(
                conn, person_id, identity, pending=status == "pending",
                generation=row["deletion_generation"] if status == "pending" else None,
            ) if valid_identity else [],
        )


def _normalized_contact_name(name: str) -> str:
    name = name.strip()
    if not name or len(name) > 200 or not name.isprintable():
        raise PeopleError("Ange ett giltigt namn på högst 200 tecken.", field="name")
    return name


def _contact_details(name: str, email: str) -> tuple[str, str]:
    name = _normalized_contact_name(name)
    try:
        return name, _normalized_contact_email(email)
    except ValueError as exc:
        raise PeopleError("Ange en giltig e-postadress.", field="email") from exc


@dataclass(frozen=True, repr=False)
class StandardAccount:
    name: str
    email: str
    identity: str


def validate_standard_account(name: str, email: str, personnummer: str) -> StandardAccount:
    name, email = _contact_details(name, email)
    if not query_is_personnummer(personnummer):
        raise PeopleError("Ogiltigt personnummerformat.", field="personnummer")
    return StandardAccount(name, email, _hash_personnummer(personnummer))


def create_standard_account(
    account: StandardAccount, *, blobs: list[PdfBlob], admin: int,
) -> tuple[int, int]:
    from functions.outbound_mail import queue_account_mail

    # Filerna är redan skannade. Håll kontolåset bara medan allt sparas.
    with pdf_write_transaction() as conn:
        try:
            pending = insert_pending_standard_account(
                conn, name=account.name, email=account.email, personnummer_hash=account.identity,
            )
        except StandardAccountConflict as exc:
            raise PeopleError(str(exc), field=exc.field, status=409) from exc
        for blob in blobs:
            store_admin_blob(conn, account.identity, blob)
        mail_id = queue_account_mail(
            conn, "private_activation", pending.id, request_key=pending.activation_generation,
        )
        log_admin_action(
            str(admin),
            "Skapade standardkonto",
            f"Sparade {len(blobs)} intyg och köade ett aktiveringsmejl.",
            conn=conn,
            object_type="person",
            object_id=_audit_id(conn, account.identity, create=True),
            actor_account_id=admin,
        )
    return pending.id, mail_id


def update_contact(
    status: str,
    person_id: int,
    *,
    name: str,
    email: str,
    version: str,
    admin: int,
    personnummer: str = "",
) -> bool:
    name, email = _contact_details(name, email)
    try:
        with _write() as conn:
            row = _writable_account(conn, status, person_id, version)
            legacy = _is_valid_hash(row["email"])
            if legacy:
                if not query_is_personnummer(personnummer):
                    raise PeopleError(
                        "Bekräfta vilket konto den äldre e-postreferensen hör till.",
                        field="personnummer",
                    )
                if _hash_personnummer(personnummer) != row["identity"]:
                    raise PeopleError("Personnumret matchar inte kontot.", field="personnummer")
                if email_lookup_values(email)[1] != row["email"]:
                    raise PeopleError(
                        "Adressen matchar inte den äldre e-postreferensen.", field="email"
                    )
            if (name, email) == (row["name"], row["email"]):
                return False
            if legacy:
                completed, _, reason = _complete_standard_legacy_email(
                    row["email"],
                    email,
                    row["identity"],
                    conn=conn,
                )
                if not completed:
                    _raise_contact_conflict(reason)
                if status == "pending" and has_internal_activation(conn, row["identity"]):
                    queue_activation(conn, person_id)
            changed, _, reason = admin_update_user_account_by_hash(
                row["identity"], email, name, conn=conn
            )
            if not changed:
                _raise_contact_conflict(reason)
            fields = [
                label
                for label, field, value in (("namn", "name", name), ("e-post", "email", email))
                if row[field] != value
            ]
            log_admin_action(
                str(admin),
                "Ändrade kontaktuppgifter",
                "Ändrade fält " + " och ".join(fields) + ".",
                conn=conn,
                object_type="person",
                object_id=_audit_id(conn, row["identity"], create=True),
                actor_account_id=admin,
            )
    except IntegrityError as exc:
        raise PeopleError(
            "Kontouppgifterna ändrades samtidigt. Läs in sidan igen.", status=409
        ) from exc
    return True


def _normalized_contact_email(email: str) -> str:
    email = normalize_valid_email(email)
    if (
        len(email) > 254
        or email.count("@") != 1
        or any(char.isspace() or not char.isprintable() for char in email)
    ):
        raise ValueError("Ogiltig e-postadress.")
    return email


def update_contact_name(
    status: str, person_id: int, *, name: str, version: str, admin: int,
) -> bool:
    name = _normalized_contact_name(name)
    with _write() as conn:
        row = _writable_account(conn, status, person_id, version)
        if row["name"] == name:
            return False
        table = _ACCOUNTS[status]
        conn.execute(update(table).where(table.c.id == person_id).values(username=name))
        request = organization_link_requests_table
        conn.execute(
            update(request)
            .where(request.c.user_personnummer == row["identity"], request.c.status == "pending")
            .values(user_name=name)
        )
        log_admin_action(
            str(admin), "Ändrade kontaktuppgifter", "Ändrade namn.", conn=conn,
            object_type="person", object_id=_audit_id(conn, row["identity"], create=True),
            actor_account_id=admin,
        )
    return True


def apply_verified_email_change(
    conn: Connection, row: RowMapping, address: str, *, admin: int,
) -> None:
    identity = row["identity"]
    old_address = row["email"]
    if old_address == email_lookup_values(address)[1]:
        completed, _, reason = _complete_standard_legacy_email(
            old_address, address, identity, conn=conn,
        )
        if not completed:
            _raise_contact_conflict(reason)
        conn.execute(
            update(password_resets_table)
            .where(password_resets_table.c.personnummer == identity,
                   password_resets_table.c.used_at.is_(None))
            .values(used_at=func.now())
        )
        if row["status"] == "pending" and has_internal_activation(conn, identity):
            queue_activation(conn, row["id"])
    changed, _, reason = admin_update_user_account_by_hash(
        identity, address, row["name"], conn=conn,
    )
    if not changed:
        _raise_contact_conflict(reason)
    log_admin_action(
        str(admin), "E-postbyte bekräftat", "Kontoinnehavaren bekräftade ändringen.", conn=conn,
        object_type="person", object_id=_audit_id(conn, identity, create=True),
        actor_account_id=admin,
    )


def _raise_contact_conflict(reason: str | None) -> None:
    if reason == "email_in_use":
        raise PeopleError(
            "E-postadressen används redan av ett annat privatkonto.",
            status=409,
            field="email",
        )
    raise PeopleError("Kontouppgifterna kunde inte sparas.", status=409)


def send_person_message(
    status: str,
    person_id: int,
    *,
    action: str,
    admin: int,
    request_key: str,
    version: str | None = None,
) -> dict[str, int | str | None]:
    kind = {
        ("pending", "activation"): "private_activation",
        ("active", "reset"): "private_reset",
    }.get((status, action))
    if kind is None:
        raise PeopleError("Utskicket stämmer inte med kontots status.", status=409)

    with _write() as conn:
        row = _writable_account(conn, status, person_id, version)
        if _is_valid_hash(row["email"]):
            raise PeopleError("Komplettera den verifierade e-postadressen först.", status=409)
        try:
            email = _normalized_contact_email(row["email"])
        except ValueError as exc:
            raise PeopleError("Kontot behöver en giltig e-postadress.", status=409) from exc
        lock_private_account_writes(conn, emails=(email,))
        if _other_account_with_email(conn, email_lookup_values(email), row["identity"]):
            raise PeopleError(
                "E-postadressen används även av ett annat privatkonto. Kontrollera uppgifterna.",
                status=409,
            )

        mail_id = None
        try:
            internal_state = request_pending_activation(conn, person_id) if status == "pending" else None
        except ActivationResendBlocked as exc:
            raise PeopleError(str(exc), status=409) from exc
        if internal_state in {"queued", "accepted"}:
            return {"mail_id": None, "status": internal_state}
        if internal_state is None:
            from functions.outbound_mail import queue_account_mail

            try:
                mail_id = queue_account_mail(conn, kind, person_id, request_key=request_key)
            except ValueError as exc:
                raise PeopleError("Utskicket kunde inte köläggas för kontot.", status=409) from exc

        log_admin_action(
            str(admin),
            "Begärde kontoaktivering"
            if action == "activation"
            else "Begärde lösenordsåterställning",
            "Administratören begärde utskicket för kontots registrerade adress.",
            conn=conn,
            object_type="person",
            object_id=_audit_id(conn, row["identity"], create=True),
            result="begärt",
            actor_account_id=admin,
        )
    return {"mail_id": mail_id, "status": "queued"}


DeletionNoticeStatus = Literal[
    "not_requested", "unavailable", "accepted", "disabled", "rejected", "failed", "uncertain"
]


class PersonDeletionResult(NamedTuple):
    summary: dict[str, int]
    notice_status: DeletionNoticeStatus


_DELETION_NOTICE_RESULTS = {
    "unavailable": (
        "adress saknas", "Privatkontot saknade en giltig och entydigt registrerad e-postadress.",
    ),
    "accepted": ("accepterat", "E-posttjänsten accepterade raderingsbeskedet."),
    "disabled": ("avstängt", "E-postutskick var avstängda vid försöket."),
    "rejected": ("avvisat", "E-posttjänsten avvisade raderingsbeskedet."),
    "failed": ("misslyckat", "Raderingsbeskedet kunde inte skickas."),
    "uncertain": ("okänt", "E-posttjänstens besked kunde inte bekräftas."),
}


def _deletion_notice_email(
    conn: Connection, row: RowMapping, *, lock: bool = False
) -> str | None:
    try:
        email = _normalized_contact_email(row["email"])
    except ValueError:
        return None
    references = email_lookup_values(email)
    if lock:
        lock_private_account_writes(conn, emails=(email,))
    conflicts = union_all(*(
        select(table.c.id).where(
            table.c.personnummer != row["identity"],
            func.lower(func.trim(table.c.email)).in_(references),
        )
        for table in _ACCOUNTS.values()
    ))
    return None if conn.scalar(select(conflicts.exists())) else email


def _delete_person(
    status: str,
    person_id: int,
    *,
    version: str,
    admin: int,
    notify: bool,
) -> tuple[dict[str, int], str | None, int]:
    with _write() as conn:
        row = _writable_account(conn, status, person_id, None, for_deletion=True)
        identity = row["identity"]
        counts = _counts(conn, identity)
        if not compare_digest(version.encode(), _deletion_version(row, counts).encode()):
            raise PeopleError(
                "Kontot eller dess kopplingar har ändrats. Granska aktuell information igen.",
                status=409,
            )
        recipient = _deletion_notice_email(conn, row, lock=True) if notify else None
        subject_id = _audit_id(conn, identity, create=True)
        deleted, summary, _ = admin_delete_user_account_by_hash(identity, conn=conn)
        if not deleted:
            raise PeopleError("Kontot har redan raderats.", status=409)
        summary["notes"] = _delete_notes(conn, "person", subject_id)
        conn.execute(delete(_people).where(_people.c.id == subject_id))
        notice_detail = (
            "Raderingsbesked begärdes. Om en resultatpost saknas är utfallet okänt eller "
            "försöket avbrutet."
            if notify else "Inget raderingsbesked begärdes."
        )
        deletion_entry_id = log_admin_action(
            str(admin),
            "Raderade privatkonto",
            f"Kontot och dess tillhörande uppgifter raderades. {notice_detail}",
            conn=conn,
            object_type="person",
            object_id=subject_id,
            result="besked begärt" if notify else "sparad",
            actor_account_id=admin,
        )
    verify_certificate.cache_clear()
    return summary, recipient, deletion_entry_id


def delete_person(
    status: str, person_id: int, *, version: str, admin: int
) -> dict[str, int]:
    summary, _, _ = _delete_person(status, person_id, version=version, admin=admin, notify=False)
    return summary


def _send_deletion_notice(recipient: str) -> DeletionNoticeStatus:
    try:
        accepted = email_service.send_account_deletion_email(recipient)
    except email_service.EmailDeliveryError as exc:
        if exc.code == "smtp_osakert":
            return "uncertain"
        if exc.code in {"smtp_mottagare_avvisad", "smtp_utskicksfel"}:
            return "rejected"
        return "failed"
    return "accepted" if accepted else "disabled"


def delete_person_with_notice(
    status: str, person_id: int, *, version: str, admin: int, notify: bool
) -> PersonDeletionResult:
    summary, recipient, deletion_entry_id = _delete_person(
        status, person_id, version=version, admin=admin, notify=notify,
    )
    if not notify:
        return PersonDeletionResult(summary, "not_requested")

    outcome: DeletionNoticeStatus = "unavailable"
    if recipient is not None:
        try:
            outcome = _send_deletion_notice(recipient)
        except Exception as error:
            # Raderingen är redan sparad. Rapportera felet utan känsligt SMTP-innehåll.
            logger.error(
                "Oväntat fel (%s) i raderingsbesked för raderingspost %s.",
                type(error).__name__, deletion_entry_id,
                extra={"skip_error_email": True},
            )
            outcome = "uncertain"
    result, details = _DELETION_NOTICE_RESULTS[outcome]
    try:
        log_admin_action(
            str(admin),
            "Utfall för raderingsbesked",
            details,
            object_type="raderingsbesked",
            object_id=deletion_entry_id,
            result=result,
            actor_account_id=admin,
        )
    except SQLAlchemyError:
        # Begäran är redan sparad med raderingen. Gör inget nytt sändningsförsök.
        logger.warning("Utfallet kunde inte sparas för raderingspost %s.", deletion_entry_id)
    return PersonDeletionResult(summary, outcome)


def _note_subject(
    conn: Connection,
    object_type: str,
    object_id: int,
    status: str | None,
    *,
    write: bool,
) -> int | None:
    if object_type == "company":
        company = select(companies_table.c.id).where(companies_table.c.id == object_id)
        found = conn.scalar(company.with_for_update() if write else company)
        if found is None:
            raise PeopleError("Företaget finns inte längre.", status=404)
        return found
    if object_type != "person" or status is None:
        raise PeopleError("Objektet finns inte.", status=404)
    row = (
        _writable_account(conn, status, object_id, None)
        if write
        else _account(conn, status, object_id)
    )
    if row is None:
        raise PeopleError("Kontot finns inte längre.", status=404)
    return _audit_id(conn, row["identity"], create=write)


def _note_scope(object_type: str, subject: int) -> ColumnElement[bool]:
    return (_notes.c.subject_type == object_type) & (_notes.c.subject_key == str(subject))


def list_notes(
    object_type: str,
    object_id: int,
    *,
    status: str | None = None,
) -> list[dict[str, Any]]:
    with get_engine().connect() as conn:
        subject = _note_subject(conn, object_type, object_id, status, write=False)
        if subject is None:
            return []
        rows = conn.execute(
            select(
                _notes.c.id,
                _notes.c.author_name,
                _notes.c.content.label("body"),
                _notes.c.follow_up,
                _notes.c.created_at,
            )
            .where(_note_scope(object_type, subject))
            .order_by(_notes.c.follow_up.desc(), _notes.c.created_at.desc(), _notes.c.id.desc())
            .limit(_DETAIL_LIMIT)
        ).mappings()
        return [dict(item) for item in rows]


def add_note(
    object_type: str,
    object_id: int,
    *,
    status: str | None = None,
    author_id: int,
    admin: str,
    body: str,
    follow_up: bool,
) -> None:
    body = body.strip()
    if not body or len(body) > 2000:
        raise PeopleError("Skriv en intern anteckning på högst 2 000 tecken.", field="body")
    with _write() as conn:
        subject = _note_subject(conn, object_type, object_id, status, write=True)
        conn.execute(
            insert(_notes).values(
                subject_type=object_type,
                subject_key=str(subject),
                author_id=author_id,
                author_name=admin[:160],
                content=body,
                follow_up=follow_up,
            )
        )
        log_admin_action(
            admin,
            "Lade till intern anteckning",
            "Anteckningen behöver följas upp." if follow_up else "Anteckningen sparades.",
            conn=conn,
            object_type=object_type,
            object_id=subject,
            actor_account_id=author_id,
        )


def close_note(
    object_type: str,
    object_id: int,
    note_id: int,
    *,
    status: str | None = None,
    admin: int,
) -> None:
    with _write() as conn:
        subject = _note_subject(conn, object_type, object_id, status, write=True)
        affected = conn.execute(
            update(_notes)
            .where(
                _note_scope(object_type, subject),
                _notes.c.id == note_id,
                _notes.c.follow_up.is_(True),
            )
            .values(follow_up=False)
        ).rowcount
        if affected != 1:
            raise PeopleError("Det finns ingen öppen uppföljning för den anteckningen.", status=409)
        log_admin_action(
            str(admin),
            "Avslutade uppföljning",
            "Uppföljningen markerades som klar.",
            conn=conn,
            object_type=object_type,
            object_id=subject,
            actor_account_id=admin,
        )


def delete_company_notes(conn: Connection, company_id: int) -> int:
    return _delete_notes(conn, "company", company_id)


def _delete_notes(conn: Connection, object_type: str, subject: int) -> int:
    return conn.execute(delete(_notes).where(_note_scope(object_type, subject))).rowcount or 0


# Copyright (c) Liam Suorsa and Mika Suorsa
