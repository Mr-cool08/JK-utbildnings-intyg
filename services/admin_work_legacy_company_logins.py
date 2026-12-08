from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, insert, literal, or_, select, update
from sqlalchemy.engine import Connection, Row

from functions.admin import log_admin_action
from functions.database import (
    companies_table,
    company_users_table,
    get_engine,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
)
from functions.hashing import validate_orgnr
from functions.password_resets import supervisor_reset_is_current
from functions.supervisors import (
    _email_reference_values,
    _new_activation_token,
    company_credential_rows,
    find_company_login_addresses,
    get_company_portal_logins,
)
from services.admin_work_companies import (
    CompanyError,
    _check_version,
    _email,
    _event,
    _field,
    _lock_companies,
    _login_connection_references,
    _login_query,
    _reason,
    _stored_address,
    _touch,
    _version,
    _window,
    _write,
)

_ACCOUNTS = {"active": supervisors_table, "pending": pending_supervisors_table}
_RELATED_FIELDS = {
    "connection_count": supervisor_connections_table.c.supervisor_email,
    "request_count": supervisor_link_requests_table.c.supervisor_email,
    "reset_count": supervisor_password_resets_table.c.email,
}
_COMPANY_VERSION_FIELDS = ("updated_at", "name", "orgnr")


def _normalized(field):
    return func.lower(func.trim(field))


def _sql_references(field, references: tuple[str, ...]):
    return _normalized(field).in_({reference.strip().lower() for reference in references})


def _identity_references(conn: Connection, row: Row[Any]) -> tuple[str, ...]:
    refs = _login_connection_references(conn, row)
    if len(refs) != 1:
        return refs
    reference = refs[0]
    known = find_company_login_addresses(conn, {reference}).get(reference)
    if known is not None:
        return (known, reference)

    # A detached hash may only have plaintext evidence on a credential,
    # an older reset or a company membership without an organization.
    fields = (*[table.c.email for table in _ACCOUNTS.values()], _RELATED_FIELDS["reset_count"])
    candidates = [select(_normalized(field)).where(field.contains("@")) for field in fields]
    memberships = company_users_table.c
    candidates.append(
        select(_normalized(memberships.email)).where(
            memberships.role == "foretagskonto", memberships.email.contains("@")
        )
    )
    with conn.execute(
        candidates[0].union(*candidates[1:]).execution_options(yield_per=100)
    ) as rows:
        for address in rows.scalars():
            try:
                aliases = _email_reference_values(address)
            except ValueError:
                continue
            if reference in aliases:
                return aliases
    return refs


def _memberships(
    conn: Connection, references: tuple[str, ...], *, lock: bool = False
) -> list[Row[Any]]:
    users = company_users_table.c
    query = (
        select(company_users_table, companies_table.c.id.label("owner_id"))
        .select_from(
            company_users_table.outerjoin(companies_table, companies_table.c.id == users.company_id)
        )
        .where(users.role == "foretagskonto", _sql_references(users.email, references))
    )
    if lock:
        query = query.order_by(users.id).with_for_update(of=company_users_table)
    return list(conn.execute(query))


def _legacy_membership(memberships: list[Row[Any]]) -> Row[Any] | None:
    if len(memberships) == 1 and memberships[0].company_id is None:
        return memberships[0]
    return None


def _account_rows(conn: Connection, references: tuple[str, ...], *, lock: bool = False):
    return company_credential_rows(conn, references, lock=lock)


def _related_counts(conn: Connection, references: tuple[str, ...]) -> dict[str, int]:
    return {
        label: conn.scalar(select(func.count()).where(_sql_references(field, references))) or 0
        for label, field in _RELATED_FIELDS.items()
    }


def _active_reset_count(conn: Connection, status: str, row: Row[Any]) -> int:
    if status != "active":
        return 0
    resets = supervisor_password_resets_table.c
    issued = conn.scalars(
        select(resets.created_at).where(resets.email == row.email, resets.used_at.is_(None))
    )
    now = datetime.now(timezone.utc)
    return sum(supervisor_reset_is_current(date, row.created_at, now=now) for date in issued)


def _detail(
    conn: Connection,
    status: str,
    row: Row[Any],
    references: tuple[str, ...],
    *,
    conflicting: bool,
    membership: Row[Any] | None,
) -> dict[str, Any]:
    counts = _related_counts(conn, references)
    active_reset_count = _active_reset_count(conn, status, row)
    membership_revision = None
    if membership is not None:
        membership_revision = _version(
            membership, "email", "name", "created_at", "updated_at", "created_via_application_id"
        )
    membership_id = membership.id if membership is not None and not conflicting else None
    revision = _version(row, "created_at", "name", "email")
    version = hashlib.sha256(
        repr((status, revision, membership_revision, counts, active_reset_count)).encode()
    ).hexdigest()
    address = _stored_address(row.email)
    return {
        "id": row.id,
        "status": status,
        "name": row.name,
        "email": address,
        "legacy_email": address is None or address != row.email,
        "created_at": row.created_at,
        "version": version,
        "needs_review": conflicting,
        "legacy_membership_id": membership_id,
        "active_reset_count": active_reset_count,
        "can_attach": (
            not conflicting
            and address == row.email
            and not (counts["connection_count"] or counts["request_count"] or active_reset_count)
        ),
        **counts,
    }


def _read_detail(
    conn: Connection, status: str, row: Row[Any], references: tuple[str, ...]
) -> dict[str, Any] | None:
    memberships = _memberships(conn, references)
    if any(member.owner_id is not None for member in memberships):
        return None
    membership = _legacy_membership(memberships)
    matches = _account_rows(conn, references)
    return _detail(
        conn,
        status,
        row,
        references,
        conflicting=(
            not references
            or (bool(memberships) and membership is None)
            or sum(map(len, matches.values())) != 1
        ),
        membership=membership,
    )


def list_logins(
    *, q: str = "", page: int = 1, per_page: int = 25
) -> tuple[list[dict[str, Any]], int]:
    offset, limit = _window(page, per_page)
    term = q.strip()[:200]
    try:
        search_refs = _email_reference_values(term) if "@" in term else ()
    except ValueError:
        search_refs = ()
    queries = []
    members = company_users_table.c
    for status, table in _ACCOUNTS.items():
        fields = table.c
        owned = (
            select(members.id)
            .select_from(
                company_users_table.join(
                    companies_table, companies_table.c.id == members.company_id
                )
            )
            .where(members.role == "foretagskonto", members.email == fields.email)
            .exists()
        )
        query = select(
            fields.id, fields.name, fields.email, fields.created_at, literal(status).label("status")
        ).where(~owned)
        if term:
            filters = [fields.name.icontains(term, autoescape=True)]
            if term.isascii() and term.isdecimal() and len(term) <= 9:
                filters.append(fields.id == int(term))
            if search_refs:
                filters.append(_sql_references(fields.email, search_refs))
            query = query.where(or_(*filters))
        queries.append(query)
    credentials = queries[0].union_all(queries[1]).subquery()
    statement = select(credentials).order_by(
        func.lower(credentials.c.name), credentials.c.status, credentials.c.id
    )
    items = []
    total = 0
    with get_engine().connect() as conn:
        with conn.execute(statement.execution_options(yield_per=100)) as rows:
            for row in rows:
                references = _identity_references(conn, row)
                if any(member.owner_id is not None for member in _memberships(conn, references)):
                    continue
                total += 1
                if offset < total <= offset + limit:
                    detail = _read_detail(conn, row.status, row, references)
                    if detail is not None:
                        items.append(detail)
    return items, total


def _read_account(conn: Connection, status: str, login_id: int) -> Row[Any] | None:
    table = _ACCOUNTS.get(status)
    if table is None:
        return None
    return conn.execute(
        select(table.c.id, table.c.name, table.c.email, table.c.created_at).where(
            table.c.id == login_id
        )
    ).one_or_none()


def get_login(status: str, login_id: int) -> dict[str, Any] | None:
    with get_engine().connect() as conn:
        row = _read_account(conn, status, login_id)
        if row is None:
            return None
        return _read_detail(conn, status, row, _identity_references(conn, row))


def _writable_login(
    conn: Connection,
    status: str,
    login_id: int,
    version: str,
    *,
    allow_legacy_membership: bool = False,
) -> tuple[Row[Any], tuple[str, ...], dict[str, Any]]:
    current = _read_account(conn, status, login_id)
    if current is None:
        raise CompanyError("Företagsinloggningen finns inte längre i den här statusen.", 404)
    references = _identity_references(conn, current)
    if not references:
        raise CompanyError("Den äldre e-postreferensen behöver utredas.", 409, "email")
    matches = _account_rows(conn, references, lock=True)
    row = next((candidate for candidate in matches[status] if candidate.id == login_id), None)
    if row is None:
        raise CompanyError("Inloggningen har ändrats. Ladda om sidan.", 409)
    memberships = _memberships(conn, references, lock=True)
    membership = _legacy_membership(memberships) if allow_legacy_membership else None
    if sum(map(len, matches.values())) != 1 or (memberships and membership is None):
        raise CompanyError("Inloggningens företagsidentitet behöver utredas.", 409, "email")
    detail = _detail(conn, status, row, references, conflicting=False, membership=membership)
    if version != detail["version"]:
        raise CompanyError("Inloggningen eller dess äldre referenser har ändrats.", 409)
    return row, references, detail


def _audit(conn: Connection, actor: int, action: str, status: str, login_id: int) -> None:
    log_admin_action(
        str(actor),
        action,
        "Fristående företagsinloggning.",
        conn=conn,
        object_type=f"company_login_{status}",
        object_id=login_id,
        actor_account_id=actor,
    )


def update_login(
    status: str,
    login_id: int,
    data: Mapping[str, str],
    *,
    actor: int,
    version: str,
) -> None:
    name = _field(data, "name", "Kontaktperson", length=200)
    supplied_email = data.get("email", "").strip()
    address = _email(supplied_email) if supplied_email else None
    with _write() as conn:
        row, references, detail = _writable_login(
            conn, status, login_id, version, allow_legacy_membership=True
        )
        values = {"name": name}
        if address is not None and address != row.email:
            revised_refs = _email_reference_values(address)
            verified_same_identity = not set(references).isdisjoint(revised_refs)
            if not verified_same_identity:
                raise CompanyError(
                    "E-postadressen måste motsvara den äldre referensen eller den sparade adressen.",
                    409,
                    "email",
                )
            if any(
                member.id != detail["legacy_membership_id"]
                for member in _memberships(conn, revised_refs)
            ):
                raise CompanyError("E-postadressen hör redan till ett företag.", 409, "email")
            revised_accounts = _account_rows(conn, revised_refs)
            if any(
                other.id != login_id or other_status != status
                for other_status, accounts in revised_accounts.items()
                for other in accounts
            ):
                raise CompanyError("E-postadressen används redan av ett annat konto.", 409, "email")
            previous = _related_counts(conn, tuple(dict.fromkeys((*references, *revised_refs))))
            if previous["connection_count"] or previous["request_count"]:
                raise CompanyError(
                    "Granska äldre personkopplingar och förfrågningar före adressändringen.",
                    409,
                    "email",
                )
            reset = supervisor_password_resets_table
            conn.execute(delete(reset).where(_sql_references(reset.c.email, references)))
            values["email"] = address
            if status == "pending":
                values["activation_token"] = _new_activation_token()
        if values == {"name": row.name}:
            return
        table = _ACCOUNTS[status]
        conn.execute(update(table).where(table.c.id == login_id).values(**values))
        _audit(conn, actor, "Rättade fristående företagsinloggning", status, login_id)


def _assert_target_free(conn: Connection, company_id: int) -> None:
    existing = _login_query((company_id,)).with_only_columns(company_users_table.c.id).limit(1)
    if conn.scalar(existing) is not None:
        raise CompanyError("Företaget har redan en inloggning.", 409)


def get_attach_target(orgnr: str) -> dict[str, Any]:
    try:
        normalized = validate_orgnr(orgnr)
    except ValueError as exc:
        raise CompanyError(str(exc), field="orgnr") from None
    with get_engine().connect() as conn:
        company = conn.execute(
            select(companies_table).where(companies_table.c.orgnr == normalized)
        ).one_or_none()
        if company is None:
            raise CompanyError("Företaget finns inte.", 404, "orgnr")
        _assert_target_free(conn, company.id)
        return {
            "id": company.id,
            "name": company.name,
            "orgnr": company.orgnr,
            "version": _version(company, *_COMPANY_VERSION_FIELDS),
        }


def attach_login(
    status: str,
    login_id: int,
    company_id: int,
    *,
    actor: int,
    version: str,
    company_version: str,
    reason: str,
) -> int:
    reason = _reason(reason)
    with _write() as conn:
        company = _lock_companies(conn, company_id)[company_id]
        _check_version(company, company_version, *_COMPANY_VERSION_FIELDS)
        _assert_target_free(conn, company_id)
        row, _, detail = _writable_login(
            conn, status, login_id, version, allow_legacy_membership=True
        )
        if not detail["can_attach"]:
            raise CompanyError(
                "Kontrollera e-postadressen och äldre kopplingar, förfrågningar eller "
                "återställningar före anknytning.",
                409,
            )
        membership_id = detail["legacy_membership_id"]
        if membership_id is None:
            membership_id = int(
                conn.execute(
                    insert(company_users_table).values(
                        company_id=company_id,
                        role="foretagskonto",
                        name=row.name,
                        email=detail["email"],
                    )
                ).inserted_primary_key[0]
            )
        else:
            updated = conn.execute(
                update(company_users_table)
                .where(
                    company_users_table.c.id == membership_id,
                    company_users_table.c.company_id.is_(None),
                )
                .values(company_id=company_id, email=row.email)
            )
            if updated.rowcount != 1:
                raise CompanyError("Den äldre medlemsraden har ändrats. Ladda om sidan.", 409)
        selected = get_company_portal_logins(conn, (company_id,)).get(company_id)
        if status == "active" and (
            selected is None
            or selected.login_id != membership_id
            or selected.email_reference != row.email
        ):
            raise CompanyError("Företagets portalinloggning kunde inte verifieras.", 409)
        _touch(conn, company_id)
        _event(
            conn,
            actor,
            company_id,
            "Anknöt fristående företagsinloggning",
            reason,
            login_id=row.id,
            source=f"standalone_{status}",
            target_login_id=membership_id,
        )
        _audit(conn, actor, "Anknöt fristående företagsinloggning", status, row.id)
        return membership_id


def delete_login(status: str, login_id: int, *, actor: int, version: str) -> None:
    with _write() as conn:
        _, references, _ = _writable_login(conn, status, login_id, version)
        # Utan företagsbindning bevaras organisationernas historiska handläggare.
        for field in _RELATED_FIELDS.values():
            conn.execute(delete(field.table).where(_sql_references(field, references)))
        table = _ACCOUNTS[status]
        conn.execute(delete(table).where(table.c.id == login_id))
        _audit(conn, actor, "Raderade fristående företagsinloggning", status, login_id)


# Copyright (c) Liam Suorsa and Mika Suorsa
