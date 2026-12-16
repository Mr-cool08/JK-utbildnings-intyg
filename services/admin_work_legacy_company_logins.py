from __future__ import annotations

import hashlib
from collections.abc import Mapping
from contextlib import nullcontext
from functools import cache
from typing import Any

from sqlalchemy import delete, func, insert, literal, or_, select, update
from sqlalchemy.engine import Connection, Row
from sqlalchemy.sql import ColumnElement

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
from functions.hashing import normalize_email_reference, validate_orgnr
from functions.supervisors import (
    CompanyEmailSpellingLookup,
    _email_reference_values,
    _new_activation_token,
    company_credential_rows,
    company_email_legacy_spellings,
    company_email_reference_matches,
    company_login_dependencies,
    get_company_portal_logins,
)
from services.admin_work_companies import (
    CompanyError,
    _administrative_login_reference_sets,
    _administrative_login_references,
    _check_version,
    _email,
    _event,
    _field,
    _lock_companies,
    _lock_company_credentials,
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


def _memberships(
    conn: Connection,
    references: tuple[str, ...],
    *,
    lock: bool = False,
    legacy_lookup: CompanyEmailSpellingLookup | None = None,
) -> list[Row[Any]]:
    users = company_users_table.c
    query = (
        select(company_users_table, companies_table.c.id.label("owner_id"))
        .select_from(
            company_users_table.outerjoin(companies_table, companies_table.c.id == users.company_id)
        )
        .where(
            users.role == "foretagskonto",
            company_email_reference_matches(
                conn, users.email, references,
                include_legacy_spellings=True, legacy_lookup=legacy_lookup,
            ),
        )
    )
    if lock:
        query = query.order_by(users.id).with_for_update(of=company_users_table)
    return list(conn.execute(query))


def _batch_memberships(
    conn: Connection,
    reference_sets: Mapping[str, tuple[str, ...]],
    legacy_lookup: CompanyEmailSpellingLookup,
) -> dict[str, list[Row[Any]]]:
    # Flera inloggningar kan dela referenser. Behåll alla medlemsrader för konfliktkontrollen.
    by_reference: dict[str, list[Row[Any]]] = {
        ref: [] for refs in reference_sets.values() for ref in refs
    }
    if by_reference:
        for member in _memberships(conn, tuple(by_reference), legacy_lookup=legacy_lookup):
            by_reference[normalize_email_reference(member.email)].append(member)
    return {
        email: [member for ref in refs for member in by_reference[ref]]
        for email, refs in reference_sets.items()
    }


def _legacy_membership(memberships: list[Row[Any]]) -> Row[Any] | None:
    if len(memberships) == 1 and memberships[0].company_id is None:
        return memberships[0]
    return None


def _account_rows(
    conn: Connection,
    references: tuple[str, ...],
    *,
    lock: bool = False,
    legacy_lookup: CompanyEmailSpellingLookup | None = None,
):
    if lock:
        return _lock_company_credentials(conn, references)
    return company_credential_rows(
        conn, references, include_legacy_spellings=True, legacy_lookup=legacy_lookup,
    )


def _detail(
    conn: Connection,
    status: str,
    row: Row[Any],
    references: tuple[str, ...],
    *,
    conflicting: bool,
    membership: Row[Any] | None,
    legacy_lookup: CompanyEmailSpellingLookup | None = None,
) -> dict[str, Any]:
    dependencies = company_login_dependencies(
        conn, references, active_account=row if status == "active" else None,
        include_legacy_spellings=True, legacy_lookup=legacy_lookup,
    )
    counts = {
        "connection_count": dependencies.connection_count,
        "request_count": dependencies.request_count,
        "reset_count": dependencies.reset_count,
    }
    active_reset_count = dependencies.active_reset_count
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
            and not dependencies.blocks_attachment
        ),
        **counts,
    }


def _read_detail(
    conn: Connection,
    status: str,
    row: Row[Any],
    references: tuple[str, ...],
    memberships: list[Row[Any]],
    *,
    legacy_lookup: CompanyEmailSpellingLookup | None = None,
) -> dict[str, Any] | None:
    if any(member.owner_id is not None for member in memberships):
        return None
    membership = _legacy_membership(memberships)
    matches = _account_rows(conn, references, legacy_lookup=legacy_lookup)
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
        legacy_lookup=legacy_lookup,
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
    items = []
    total = 0
    with get_engine().connect() as conn:
        @cache
        def legacy_lookup(field: ColumnElement[str]) -> dict[str, tuple[str, ...]]:
            return company_email_legacy_spellings(conn, field)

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
                fields.id, fields.name, fields.email, fields.created_at,
                literal(status).label("status"),
            ).where(~owned)
            if term:
                filters = [fields.name.icontains(term, autoescape=True)]
                if term.isascii() and term.isdecimal() and len(term) <= 9:
                    filters.append(fields.id == int(term))
                if search_refs:
                    filters.append(
                        company_email_reference_matches(
                            conn, fields.email, search_refs,
                            include_legacy_spellings=True, legacy_lookup=legacy_lookup,
                        )
                    )
                query = query.where(or_(*filters))
            queries.append(query)
        credentials = queries[0].union_all(queries[1]).subquery()
        statement = select(credentials).order_by(
            func.lower(credentials.c.name), credentials.c.status, credentials.c.id
        )
        with conn.execute(statement.execution_options(yield_per=100)) as rows:
            for batch in rows.partitions():
                reference_sets = _administrative_login_reference_sets(
                    conn, (row.email for row in batch),
                )
                memberships_by_email = _batch_memberships(conn, reference_sets, legacy_lookup)
                for row in batch:
                    references = reference_sets[row.email]
                    memberships = memberships_by_email[row.email]
                    if any(member.owner_id is not None for member in memberships):
                        continue
                    total += 1
                    if offset < total <= offset + limit:
                        detail = _read_detail(
                            conn, row.status, row, references, memberships,
                            legacy_lookup=legacy_lookup,
                        )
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
        references = _administrative_login_references(conn, row)
        return _read_detail(conn, status, row, references, _memberships(conn, references))


def _writable_login(
    conn: Connection,
    status: str,
    login_id: int,
    version: str | None,
    *,
    allow_legacy_membership: bool = False,
    lock: bool = True,
) -> tuple[Row[Any], tuple[str, ...], dict[str, Any]]:
    current = _read_account(conn, status, login_id)
    if current is None:
        raise CompanyError("Företagsinloggningen finns inte längre i den här statusen.", 404)
    references = _administrative_login_references(conn, current)
    if not references:
        raise CompanyError("Den äldre e-postreferensen behöver utredas.", 409, "email")
    matches = _account_rows(conn, references, lock=lock)
    row = next((candidate for candidate in matches[status] if candidate.id == login_id), None)
    if row is None:
        raise CompanyError("Inloggningen har ändrats. Ladda om sidan.", 409)
    memberships = _memberships(conn, references, lock=lock)
    membership = _legacy_membership(memberships) if allow_legacy_membership else None
    if sum(map(len, matches.values())) != 1 or (memberships and membership is None):
        raise CompanyError("Inloggningens företagsidentitet behöver utredas.", 409, "email")
    detail = _detail(conn, status, row, references, conflicting=False, membership=membership)
    if version is not None and version != detail["version"]:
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
    conn: Connection | None = None,
) -> None:
    name = _field(data, "name", "Kontaktperson", length=200)
    supplied_email = data.get("email", "").strip()
    address = _email(supplied_email) if supplied_email else None
    with nullcontext(conn) if conn is not None else _write() as conn:
        row, references, detail = _writable_login(
            conn, status, login_id, version, allow_legacy_membership=True
        )
        values = {"name": name}
        if address is not None and address != row.email:
            revised_refs = _email_reference_values(address)
            if normalize_email_reference(row.email) not in revised_refs:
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
            previous = company_login_dependencies(
                conn, (*references, *revised_refs), include_legacy_spellings=True
            )
            if previous.connection_count or previous.request_count:
                raise CompanyError(
                    "Granska äldre personkopplingar och förfrågningar före adressändringen.",
                    409,
                    "email",
                )
            reset = supervisor_password_resets_table
            conn.execute(
                delete(reset).where(
                    company_email_reference_matches(
                        conn, reset.c.email, references, include_legacy_spellings=True
                    )
                )
            )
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
    from services.account_email_changes import cancel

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
        cancel(conn, kind=f"legacy_{status}", account_id=login_id)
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
    from services.account_email_changes import cancel

    with _write() as conn:
        _, references, _ = _writable_login(conn, status, login_id, version)
        cancel(conn, kind=f"legacy_{status}", account_id=login_id)
        # Utan företagsbindning bevaras organisationernas historiska handläggare.
        for field in _RELATED_FIELDS.values():
            conn.execute(
                delete(field.table).where(
                    company_email_reference_matches(
                        conn, field, references, include_legacy_spellings=True
                    )
                )
            )
        table = _ACCOUNTS[status]
        conn.execute(delete(table).where(table.c.id == login_id))
        _audit(conn, actor, "Raderade fristående företagsinloggning", status, login_id)


# Copyright (c) Liam Suorsa and Mika Suorsa
