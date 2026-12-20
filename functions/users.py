# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from contextlib import nullcontext
from datetime import datetime, timezone
from functools import lru_cache
from typing import TYPE_CHECKING, Any, NamedTuple, Optional
from uuid import uuid4

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Connection, Row
from sqlalchemy.exc import IntegrityError

from functions.database import (
    admin_company_link_proposals_table,
    application_requests_table,
    companies_table,
    company_users_table,
    organization_link_requests_table,
    password_resets_table,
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
    verify_password,
)
from functions.logging import configure_module_logger, mask_hash
from functions.organization_links import update_organization_request_contact_details
from functions.private_account_lock import lock_private_account_writes, private_email_collision

if TYPE_CHECKING:
    from functions.supervisors import SupervisorPortalLogin


logger = configure_module_logger(__name__)


def _is_legacy_email_hash(value: str | None) -> bool:
    return bool(value and _is_valid_hash(value))


def check_password_user(email: str, password: str) -> bool:
    # Return True if ``email`` and ``password`` match a user.
    email_values = email_lookup_values(email)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(users_table.c.password).where(users_table.c.email.in_(email_values))
        ).first()
    return bool(row and verify_password(row.password, password))


class PrivateSessionCredential(NamedTuple):
    id: int
    name: str
    password_hash: str
    session_version: int = 0


def get_private_session_credential(
    personnummer_hash: str, *, conn: Connection | None = None,
) -> PrivateSessionCredential | None:
    if not _is_valid_hash(personnummer_hash):
        return None
    accounts = users_table.c
    query = select(
        accounts.id, accounts.username, accounts.password, accounts.session_version,
    ).where(accounts.personnummer == personnummer_hash)
    with (get_engine().connect() if conn is None else nullcontext(conn)) as connection:
        row = connection.execute(query).one_or_none()
    return PrivateSessionCredential(*row) if row else None


def check_personnummer_password(personnummer: str, password: str) -> bool:
    credential = get_private_session_credential(_hash_personnummer(personnummer))
    return bool(credential and verify_password(credential.password_hash, password))


def check_user_exists(email: str) -> bool:
    # Return True if a user with ``email`` exists.
    email_values = email_lookup_values(email)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(users_table.c.id).where(users_table.c.email.in_(email_values))
        ).first()
    return row is not None


def get_username(email: str) -> Optional[str]:
    # Return the username associated with ``email`` or ``None``.
    email_values = email_lookup_values(email)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(users_table.c.username).where(users_table.c.email.in_(email_values))
        ).first()
    return row.username if row else None


def check_pending_user(personnummer: str) -> bool:
    # Return True if a pending user with ``personnummer`` exists.
    pnr_hash = _hash_personnummer(personnummer)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(pending_users_table.c.id).where(pending_users_table.c.personnummer == pnr_hash)
        ).first()
    return row is not None


def check_pending_user_hash(
    personnummer_hash: str, *, activation_generation: str | None = None,
) -> bool:
    # Return True if a pending user with ``personnummer_hash`` exists.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return False
    with get_engine().connect() as conn:
        row = conn.execute(
            select(pending_users_table.c.id).where(
                pending_users_table.c.personnummer == personnummer_hash,
                pending_users_table.c.activation_generation == activation_generation,
            )
        ).first()
    return row is not None


@lru_cache(maxsize=256)
def verify_certificate(personnummer: str) -> bool:
    # Return True if a certificate for ``personnummer`` is verified.
    pnr_hash = _hash_personnummer(personnummer)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(users_table.c.id).where(users_table.c.personnummer == pnr_hash)
        ).first()
    return row is not None


def admin_create_user(email: str, username: str, personnummer: str) -> bool:
    # Insert a new pending user row.
    pnr_hash = _hash_personnummer(personnummer)
    normalized_email = normalize_email(email)
    email_values = email_lookup_values(normalized_email)
    try:
        with get_engine().begin() as conn:
            lock_private_account_writes(conn, pnr_hash, emails=(normalized_email,))
            existing_user = conn.execute(
                select(users_table.c.id).where(
                    private_email_collision(conn, users_table.c.email, email_values)
                )
            ).first()
            if existing_user:
                logger.warning("Attempt to recreate existing user for e-post")
                return False
            existing_user_personnummer = conn.execute(
                select(users_table.c.id).where(users_table.c.personnummer == pnr_hash)
            ).first()
            if existing_user_personnummer:
                logger.warning("Attempt to recreate existing user for hash %s", mask_hash(pnr_hash))
                return False
            existing_pending_email = conn.execute(
                select(pending_users_table.c.id).where(
                    private_email_collision(conn, pending_users_table.c.email, email_values)
                )
            ).first()
            if existing_pending_email:
                logger.warning("Pending user already exists for e-post")
                return False
            existing_pending = conn.execute(
                select(pending_users_table.c.id).where(
                    pending_users_table.c.personnummer == pnr_hash
                )
            ).first()
            if existing_pending:
                logger.warning("Pending user already exists for hash %s", mask_hash(pnr_hash))
                return False
            conn.execute(
                insert(pending_users_table).values(
                    email=normalized_email,
                    username=username,
                    personnummer=pnr_hash,
                    orgnr_normalized="",
                )
            )
    except IntegrityError:
        logger.warning(
            "Pending user already exists or was created concurrently for hash %s",
            mask_hash(pnr_hash),
        )
        return False
    logger.info("Pending user created for hash %s", mask_hash(pnr_hash))
    return True


def user_create_user(
    password: str, personnummer_hash: str, *, activation_generation: str | None = None,
) -> bool:
    # Move a pending user identified by ``personnummer_hash`` into users.
    from functions.internal_activation import has_internal_activation
    from services.account_email_changes import cancel

    try:
        with get_engine().begin() as conn:
            if conn.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
            lock_private_account_writes(conn, personnummer_hash)
            if has_internal_activation(conn, personnummer_hash):
                return False
            existing = conn.execute(
                select(users_table.c.id).where(users_table.c.personnummer == personnummer_hash)
            ).first()
            if existing:
                logger.warning("User %s already exists", mask_hash(personnummer_hash))
                return False
            row = conn.execute(
                select(
                    pending_users_table.c.id,
                    pending_users_table.c.email,
                    pending_users_table.c.orgnr_normalized,
                    pending_users_table.c.username,
                    pending_users_table.c.personnummer,
                ).where(
                    pending_users_table.c.personnummer == personnummer_hash,
                    pending_users_table.c.activation_generation == activation_generation,
                )
            ).first()
            if not row:
                logger.warning("Pending user %s not found", mask_hash(personnummer_hash))
                return False
            lock_private_account_writes(conn, emails=(row.email,))
            cancel(conn, kind="pending", account_id=row.id)
            conn.execute(
                delete(pending_users_table).where(
                    pending_users_table.c.personnummer == personnummer_hash
                )
            )
            conn.execute(
                insert(users_table).values(
                    email=row.email,
                    orgnr_normalized=row.orgnr_normalized or "",
                    password=hash_password(password),
                    username=row.username,
                    personnummer=row.personnummer,
                )
            )
    except IntegrityError:
        logger.warning(
            "User creation for %s skipped because record already exists",
            mask_hash(personnummer_hash),
        )
        return False
    verify_certificate.cache_clear()
    logger.info("User %s created", row.username)
    return True


def get_user_info(personnummer: str):
    # Return database row for user identified by ``personnummer``.
    pnr_hash = _hash_personnummer(personnummer)
    with get_engine().connect() as conn:
        row = conn.execute(
            select(
                users_table.c.id,
                users_table.c.username,
                users_table.c.email,
                users_table.c.password,
                users_table.c.personnummer,
            ).where(users_table.c.personnummer == pnr_hash)
        ).first()
    return row


def get_username_by_personnummer_hash(personnummer_hash: str) -> Optional[str]:
    # Return the username tied to ``personnummer_hash`` if it exists.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return None
    with get_engine().connect() as conn:
        row = conn.execute(
            select(users_table.c.username).where(users_table.c.personnummer == personnummer_hash)
        ).first()
    return row.username if row else None


def admin_delete_user_account(personnummer: str) -> tuple[bool, dict[str, int]]:
    # Remove a user and all related records based on personnummer.
    pnr_hash = _hash_personnummer(personnummer)
    return _admin_delete_user_account_by_hash(pnr_hash)[:2]


def admin_delete_user_account_by_hash(
    personnummer_hash: str,
    *,
    conn: Connection | None = None,
) -> tuple[bool, dict[str, int], Optional[str]]:
    # Remove a user and all related records based on hashed personnummer.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return False, {}, None
    return _admin_delete_user_account_by_hash(personnummer_hash, conn=conn)


def _admin_delete_user_account_by_hash(
    personnummer_hash: str,
    *,
    conn: Connection | None = None,
) -> tuple[bool, dict[str, int], Optional[str]]:
    from functions.internal_activation import discard_internal_activation
    from services import account_email_changes

    username = None
    own_transaction = conn is None
    with (nullcontext(conn) if conn is not None else get_engine().begin()) as conn:
        lock_private_account_writes(conn, personnummer_hash)
        user_row = conn.execute(
            select(users_table.c.id, users_table.c.username).where(
                users_table.c.personnummer == personnummer_hash
            )
        ).first()
        pending_row = conn.execute(
            select(pending_users_table.c.id, pending_users_table.c.username).where(
                pending_users_table.c.personnummer == personnummer_hash
            )
        ).first()
        if not user_row and not pending_row:
            return False, {}, None
        if user_row and user_row.username:
            username = user_row.username
        elif pending_row and pending_row.username:
            username = pending_row.username

        summary: dict[str, int] = {"company_link_proposals": 0}
        if user_row:
            account_email_changes.cancel(conn, kind="active", account_id=user_row.id)
            summary["company_link_proposals"] = (
                conn.execute(
                    delete(admin_company_link_proposals_table).where(
                        admin_company_link_proposals_table.c.person_id == user_row.id
                    )
                ).rowcount
                or 0
            )
        if pending_row:
            account_email_changes.cancel(conn, kind="pending", account_id=pending_row.id)
        summary["pdfs"] = (
            conn.execute(
                delete(user_pdfs_table).where(user_pdfs_table.c.personnummer == personnummer_hash)
            ).rowcount
            or 0
        )
        summary["password_resets"] = (
            conn.execute(
                delete(password_resets_table).where(
                    password_resets_table.c.personnummer == personnummer_hash
                )
            ).rowcount
            or 0
        )
        summary["supervisor_connections"] = (
            conn.execute(
                delete(supervisor_connections_table).where(
                    supervisor_connections_table.c.user_personnummer == personnummer_hash
                )
            ).rowcount
            or 0
        )
        summary["supervisor_link_requests"] = (
            conn.execute(
                delete(supervisor_link_requests_table).where(
                    supervisor_link_requests_table.c.user_personnummer == personnummer_hash
                )
            ).rowcount
            or 0
        )
        summary["organization_link_requests"] = (
            conn.execute(
                delete(organization_link_requests_table).where(
                    organization_link_requests_table.c.user_personnummer == personnummer_hash
                )
            ).rowcount
            or 0
        )
        application_ids = [
            row.id
            for row in conn.execute(
                select(application_requests_table.c.id).where(
                    application_requests_table.c.personnummer_hash == personnummer_hash
                )
            ).fetchall()
        ]
        if application_ids:
            summary["company_users"] = (
                conn.execute(
                    delete(company_users_table).where(
                        company_users_table.c.created_via_application_id.in_(application_ids)
                    )
                ).rowcount
                or 0
            )
        else:
            summary["company_users"] = 0
        summary["applications"] = (
            conn.execute(
                delete(application_requests_table).where(
                    application_requests_table.c.personnummer_hash == personnummer_hash
                )
            ).rowcount
            or 0
        )
        discard_internal_activation(conn, personnummer_hash)
        summary["pending_users"] = (
            conn.execute(
                delete(pending_users_table).where(
                    pending_users_table.c.personnummer == personnummer_hash
                )
            ).rowcount
            or 0
        )
        summary["users"] = (
            conn.execute(
                delete(users_table).where(users_table.c.personnummer == personnummer_hash)
            ).rowcount
            or 0
        )

    if own_transaction:
        verify_certificate.cache_clear()
        logger.info("Admin raderade konto för %s", mask_hash(personnummer_hash))
    return True, summary, username


def list_admin_accounts() -> list[dict[str, str]]:
    # Return a list of active and pending accounts for admin selection.
    results: list[dict[str, str]] = []
    with get_engine().connect() as conn:
        user_rows = conn.execute(
            select(users_table.c.username, users_table.c.personnummer).order_by(
                users_table.c.username.asc()
            )
        ).fetchall()
        pending_rows = conn.execute(
            select(pending_users_table.c.username, pending_users_table.c.personnummer).order_by(
                pending_users_table.c.username.asc()
            )
        ).fetchall()

    for row in user_rows:
        results.append(
            {
                "personnummer_hash": row.personnummer,
                "username": row.username,
                "status": "active",
            }
        )

    for row in pending_rows:
        results.append(
            {
                "personnummer_hash": row.personnummer,
                "username": row.username,
                "status": "pending",
            }
        )

    return results


def list_legacy_email_references() -> dict[str, list[dict[str, Any]]]:
    # Return stored e-mail references that still use the legacy hash format.
    standard_accounts: list[dict[str, Any]] = []
    supervisor_references: dict[str, dict[str, Any]] = {}

    def add_standard(
        table_name: str,
        status: str,
        row_id: int,
        username: str,
        personnummer_hash: str,
        email_hash: str,
    ) -> None:
        standard_accounts.append(
            {
                "table": table_name,
                "status": status,
                "id": row_id,
                "username": username,
                "personnummer_hash": personnummer_hash,
                "email_hash": email_hash,
            }
        )

    def add_supervisor(email_hash: str, source: str, name: str | None = None) -> None:
        entry = supervisor_references.setdefault(
            email_hash,
            {
                "email_hash": email_hash,
                "name": "",
                "sources": {},
            },
        )
        if name and not entry["name"]:
            entry["name"] = name
        sources = entry["sources"]
        sources[source] = sources.get(source, 0) + 1

    with get_engine().connect() as conn:
        for row in conn.execute(
            select(
                users_table.c.id,
                users_table.c.username,
                users_table.c.personnummer,
                users_table.c.email,
            )
        ):
            if _is_legacy_email_hash(row.email):
                add_standard(
                    users_table.name,
                    "active",
                    int(row.id),
                    row.username,
                    row.personnummer,
                    row.email,
                )
        for row in conn.execute(
            select(
                pending_users_table.c.id,
                pending_users_table.c.username,
                pending_users_table.c.personnummer,
                pending_users_table.c.email,
            )
        ):
            if _is_legacy_email_hash(row.email):
                add_standard(
                    pending_users_table.name,
                    "pending",
                    int(row.id),
                    row.username,
                    row.personnummer,
                    row.email,
                )
        for row in conn.execute(
            select(supervisors_table.c.name, supervisors_table.c.email)
        ):
            if _is_legacy_email_hash(row.email):
                add_supervisor(row.email, supervisors_table.name, row.name)
        for row in conn.execute(
            select(pending_supervisors_table.c.name, pending_supervisors_table.c.email)
        ):
            if _is_legacy_email_hash(row.email):
                add_supervisor(row.email, pending_supervisors_table.name, row.name)
        for row in conn.execute(
            select(supervisor_connections_table.c.supervisor_email)
        ):
            if _is_legacy_email_hash(row.supervisor_email):
                add_supervisor(row.supervisor_email, supervisor_connections_table.name)
        for row in conn.execute(
            select(supervisor_link_requests_table.c.supervisor_email)
        ):
            if _is_legacy_email_hash(row.supervisor_email):
                add_supervisor(row.supervisor_email, supervisor_link_requests_table.name)
        for row in conn.execute(
            select(supervisor_password_resets_table.c.email)
        ):
            if _is_legacy_email_hash(row.email):
                add_supervisor(row.email, supervisor_password_resets_table.name)
        for row in conn.execute(
            select(organization_link_requests_table.c.handled_by_supervisor_email)
        ):
            if _is_legacy_email_hash(row.handled_by_supervisor_email):
                add_supervisor(
                    row.handled_by_supervisor_email,
                    organization_link_requests_table.name,
                )
        for row in conn.execute(
            select(
                application_requests_table.c.account_type,
                application_requests_table.c.name,
                application_requests_table.c.email,
            )
        ):
            if row.account_type == "foretagskonto" and _is_legacy_email_hash(row.email):
                add_supervisor(row.email, application_requests_table.name, row.name)
        for row in conn.execute(
            select(
                company_users_table.c.role,
                company_users_table.c.name,
                company_users_table.c.email,
            )
        ):
            if row.role == "foretagskonto" and _is_legacy_email_hash(row.email):
                add_supervisor(row.email, company_users_table.name, row.name)

    return {
        "standard_accounts": standard_accounts,
        "supervisor_references": sorted(
            supervisor_references.values(),
            key=lambda item: (item.get("name") or "", item["email_hash"]),
        ),
    }


def _replace_supervisor_pair_reference(
    conn,
    table,
    legacy_hash: str,
    normalized_email: str,
) -> int:
    changed = 0
    rows = conn.execute(
        select(table.c.id, table.c.user_personnummer).where(
            table.c.supervisor_email == legacy_hash
        )
    ).fetchall()
    for row in rows:
        existing = conn.execute(
            select(table.c.id).where(
                table.c.supervisor_email == normalized_email,
                table.c.user_personnummer == row.user_personnummer,
            )
        ).first()
        if existing:
            changed += conn.execute(delete(table).where(table.c.id == row.id)).rowcount or 0
            continue
        changed += (
            conn.execute(
                update(table)
                .where(table.c.id == row.id)
                .values(supervisor_email=normalized_email)
            ).rowcount
            or 0
        )
    return changed


def complete_legacy_email_reference(
    reference_type: str,
    email_hash: str,
    email: str,
    personnummer_hash: str | None = None,
) -> tuple[bool, dict[str, int] | None, str | None]:
    # Replace a legacy e-mail hash with a verified normalized plaintext address.
    if not _is_valid_hash(email_hash):
        return False, None, "invalid_hash"
    normalized_email = normalize_email(email)
    _, expected_hash = email_lookup_values(normalized_email)
    if expected_hash != email_hash:
        return False, None, "hash_mismatch"

    if reference_type == "standardkonto":
        return _complete_standard_legacy_email(
            email_hash,
            normalized_email,
            personnummer_hash,
        )
    if reference_type == "foretagskonto":
        return _complete_supervisor_legacy_email(email_hash, normalized_email)
    return False, None, "invalid_type"


def _complete_standard_legacy_email(
    email_hash: str,
    normalized_email: str,
    personnummer_hash: str | None,
    *,
    conn: Connection | None = None,
) -> tuple[bool, dict[str, int] | None, str | None]:
    if personnummer_hash and not _is_valid_hash(personnummer_hash):
        return False, None, "invalid_personnummer"
    email_values = email_lookup_values(normalized_email)
    with (nullcontext(conn) if conn is not None else get_engine().begin()) as conn:
        user_conditions = [users_table.c.email == email_hash]
        pending_conditions = [pending_users_table.c.email == email_hash]
        if personnummer_hash:
            user_conditions.append(users_table.c.personnummer == personnummer_hash)
            pending_conditions.append(pending_users_table.c.personnummer == personnummer_hash)

        targets = select(users_table.c.personnummer).where(*user_conditions).union(
            select(pending_users_table.c.personnummer).where(*pending_conditions)
        )
        target_personnummer = set(conn.scalars(targets))
        if not target_personnummer:
            return False, None, "missing"

        lock_private_account_writes(
            conn, *target_personnummer, emails=(email_hash, normalized_email)
        )
        # Konton kan ha hunnit ändras medan vi väntade på låsen.
        target_personnummer.intersection_update(conn.scalars(targets))
        if not target_personnummer:
            return False, None, "missing"
        user_conditions.append(users_table.c.personnummer.in_(target_personnummer))
        pending_conditions.append(pending_users_table.c.personnummer.in_(target_personnummer))

        active_conflict = conn.execute(
            select(users_table.c.id).where(
                private_email_collision(conn, users_table.c.email, email_values),
                users_table.c.personnummer.not_in(target_personnummer),
            )
        ).first()
        pending_conflict = conn.execute(
            select(pending_users_table.c.id).where(
                private_email_collision(conn, pending_users_table.c.email, email_values),
                pending_users_table.c.personnummer.not_in(target_personnummer),
            )
        ).first()
        if active_conflict or pending_conflict:
            return False, None, "email_in_use"

        summary: dict[str, int] = {}
        summary["users"] = (
            conn.execute(
                update(users_table).where(*user_conditions).values(email=normalized_email)
            ).rowcount
            or 0
        )
        summary["pending_users"] = (
            conn.execute(
                update(pending_users_table)
                .where(*pending_conditions)
                .values(email=normalized_email)
            ).rowcount
            or 0
        )
        summary["password_resets"] = (
            conn.execute(
                update(password_resets_table)
                .where(
                    password_resets_table.c.email == email_hash,
                    password_resets_table.c.personnummer.in_(target_personnummer),
                )
                .values(email=normalized_email)
            ).rowcount
            or 0
        )
        summary["organization_link_requests"] = (
            conn.execute(
                update(organization_link_requests_table)
                .where(
                    organization_link_requests_table.c.user_email == email_hash,
                    organization_link_requests_table.c.user_personnummer.in_(
                        target_personnummer
                    ),
                )
                .values(user_email=normalized_email)
            ).rowcount
            or 0
        )
        summary["application_requests"] = (
            conn.execute(
                update(application_requests_table)
                .where(
                    application_requests_table.c.email == email_hash,
                    application_requests_table.c.personnummer_hash.in_(
                        target_personnummer
                    ),
                )
                .values(email=normalized_email)
            ).rowcount
            or 0
        )

    logger.info("Admin kompletterade e-posthash för standardkonto")
    return True, summary, None


def _legacy_supervisor_access_conflict(
    conn: Connection,
    email_hash: str,
    normalized_email: str,
    *,
    owner: tuple[int, int] | None,
    active_account: Row[Any] | None,
    pending_owner_verified: bool | None,
) -> bool:
    from functions.password_resets import supervisor_reset_is_current
    from functions.supervisors import (
        _person_link_references,
        _portal_owner_for_link_reference,
        portal_access_references,
    )

    for table in (supervisor_connections_table, supervisor_link_requests_table):
        refs = table.c
        rows = conn.execute(
            select(refs.supervisor_email, refs.user_personnummer)
            .where(refs.supervisor_email.in_((email_hash, normalized_email)))
            .order_by(refs.id)
            .with_for_update()
        ).all()
        # En väntande inloggning kan ge åtkomst först vid senare aktivering.
        if pending_owner_verified is False and any(
            row.supervisor_email == email_hash for row in rows
        ):
            return True

        cleartext_subjects = {
            row.user_personnummer for row in rows if row.supervisor_email == normalized_email
        }
        if not cleartext_subjects:
            continue
        if owner is None or not all(_is_valid_hash(subject) for subject in cleartext_subjects):
            return True

        if table is supervisor_link_requests_table:
            # Godkännandeflödet kan redan hitta ägaren till en klartextförfrågan.
            for subject in sorted(cleartext_subjects):
                selected = _portal_owner_for_link_reference(
                    conn,
                    normalized_email,
                    _person_link_references(conn, subject),
                    company_id=owner[0],
                )
                if selected is None or selected[0] != email_hash or selected[1].owner != owner:
                    return True
        else:
            hash_subjects = {
                row.user_personnummer for row in rows if row.supervisor_email == email_hash
            }
            if not cleartext_subjects.issubset(hash_subjects) or (
                email_hash not in portal_access_references(conn, email_hash, company_id=owner[0])
            ):
                return True

    resets = supervisor_password_resets_table.c
    dormant_resets = conn.scalars(
        select(resets.created_at)
        .where(resets.email == normalized_email, resets.used_at.is_(None))
        .order_by(resets.id)
        .with_for_update()
    )
    now = datetime.now(timezone.utc)
    for issued_at in dormant_resets:
        # Saknas aktivt konto bedöms en oanvänd rad försiktigt enbart på ålder.
        if issued_at is None:
            return True
        account_created_at = active_account.created_at if active_account is not None else issued_at
        if account_created_at is None or supervisor_reset_is_current(
            issued_at, account_created_at, now=now
        ):
            return True
    return False


class _LegacySupervisorAccessConflict(Exception):
    pass


def _legacy_supervisor_portal_selection(
    conn: Connection, owner: tuple[int, int] | None
) -> SupervisorPortalLogin | None:
    from functions.supervisors import get_company_portal_logins

    if owner is None:
        return None
    company_id, _ = owner
    try:
        return get_company_portal_logins(conn, (company_id,)).get(company_id)
    except ValueError as error:
        raise _LegacySupervisorAccessConflict from error


def _legacy_supervisor_portal_link_people(
    conn: Connection, owner: tuple[int, int] | None, selected: SupervisorPortalLogin | None
) -> set[str]:
    from functions.supervisors import portal_access_references

    if owner is None or selected is None or selected.login_id != owner[1]:
        return set()
    try:
        references = portal_access_references(conn, selected.email_reference, company_id=owner[0])
    except ValueError:
        return set()
    if not references:
        return set()
    links = supervisor_connections_table.c
    # Lägg inte till åtkomst för en koppling som blir läsbar när privatkontot aktiveras.
    people = conn.scalars(
        select(links.user_personnummer).distinct().where(links.supervisor_email.in_(references))
    )
    return {personnummer for personnummer in people if _is_valid_hash(personnummer)}


def _pending_supervisor_portal_owner_matches(
    conn: Connection, member: Row[Any] | None, email_values: tuple[str, str]
) -> bool:
    from functions.supervisors import company_email_reference_matches

    if member is None or member.company_id is None:
        return False

    # Portalen prövar lagrad hash före e-posttolkningen. SQL kan
    # matcha en versal hash som portalens validering avvisar.
    stored_email = (member.email or "").strip()
    try:
        stored_hash = (
            stored_email if _is_valid_hash(stored_email) else email_lookup_values(stored_email)[1]
        )
    except ValueError:
        return False
    if stored_hash != email_values[1]:
        return False

    memberships = company_users_table.c
    return conn.scalar(
        select(memberships.id).where(
            memberships.id == member.id,
            memberships.company_id == member.company_id,
            company_email_reference_matches(conn, memberships.email, email_values),
        )
    ) is not None


def _pending_supervisor_portal_owner_precedes(
    conn: Connection,
    owner: tuple[int, int],
    active_login_id: int,
    email_values: tuple[str, str],
) -> bool:
    from functions.supervisors import company_portal_memberships

    company_id, membership_id = owner
    with company_portal_memberships(conn, (company_id,)) as memberships:
        for member in memberships:
            if member.id == active_login_id:
                break
            if member.id == membership_id:
                return _pending_supervisor_portal_owner_matches(conn, member, email_values)
    return False


def _complete_supervisor_legacy_email(
    email_hash: str,
    normalized_email: str,
) -> tuple[bool, dict[str, int] | None, str | None]:
    from functions.outbound_mail import sqlite_company_application_mail_running
    from functions.supervisors import company_credential_rows, company_email_reference_matches

    email_values = email_lookup_values(normalized_email)
    memberships = company_users_table.c
    membership_query = (
        select(memberships.id, memberships.company_id, memberships.email)
        .where(memberships.role == "foretagskonto")
        .order_by(memberships.id)
    )
    applications = application_requests_table.c

    try:
        with get_engine().begin() as conn:
            if conn.dialect.name == "sqlite":
                conn.exec_driver_sql("BEGIN IMMEDIATE")
                if sqlite_company_application_mail_running(conn, email_values):
                    return False, None, "mail_running"

            # Följ godkännandets låsordning från ansökan till företag och konto.
            locked_applications = conn.execute(
                select(applications.id, applications.email)
                .where(
                    applications.account_type == "foretagskonto",
                    func.lower(func.trim(applications.email)).in_(email_values),
                )
                .order_by(applications.id)
                .with_for_update()
            ).all()
            application_ids = [row.id for row in locked_applications if row.email == email_hash]
            matched = conn.execute(membership_query.where(
                company_email_reference_matches(
                    conn, memberships.email, email_values, include_legacy_spellings=True
                ),
            )).all()
            legacy_fields = (
                supervisors_table.c.email,
                pending_supervisors_table.c.email,
                supervisor_connections_table.c.supervisor_email,
                supervisor_link_requests_table.c.supervisor_email,
                supervisor_password_resets_table.c.email,
                organization_link_requests_table.c.handled_by_supervisor_email,
            )
            has_legacy_reference = (
                bool(application_ids)
                or any(member.email.strip().lower() == email_hash for member in matched)
                or any(
                    conn.scalar(select(field).where(field == email_hash).limit(1)) is not None
                    for field in legacy_fields
                )
            )
            if not has_legacy_reference:
                return False, None, "missing"
            if len(matched) > 1:
                return False, None, "email_in_use"

            member = matched[0] if matched else None
            if member is not None and member.company_id is not None:
                company = conn.scalar(
                    select(companies_table.c.id)
                    .where(companies_table.c.id == member.company_id)
                    .with_for_update()
                )
                if company is None:
                    return False, None, "email_in_use"

            credentials = company_credential_rows(
                conn, email_values, lock=True, include_legacy_spellings=True
            )
            if conn.dialect.name == "postgresql":
                # Aktivering kan ha flyttat kontot mellan de två läsningarna.
                credentials = company_credential_rows(
                    conn, email_values, lock=True, include_legacy_spellings=True
                )
            accounts = [*credentials["active"], *credentials["pending"]]
            credential_conflict = len(accounts) > 1 or any(
                account.email != email_hash for account in accounts
            )
            if credential_conflict:
                # Behåll tidigare felprioritet för de ordinarie kontoreferenserna.
                ordinary = company_credential_rows(conn, email_values)
                ordinary_accounts = [*ordinary["active"], *ordinary["pending"]]
                if len(ordinary_accounts) > 1 or any(
                    account.email != email_hash for account in ordinary_accounts
                ):
                    return False, None, "email_in_use"
            locked_members = conn.execute(membership_query.where(
                company_email_reference_matches(
                    conn, memberships.email, email_values, include_legacy_spellings=True
                ),
            ).with_for_update()).all()
            if locked_members != matched:
                return False, None, "email_in_use"
            legacy_membership_email = (
                member.email
                if member is not None and member.email.strip().lower() == email_hash
                else None
            )
            membership_id = member.id if member is not None else None
            owner = (
                (member.company_id, member.id)
                if member is not None and member.company_id is not None
                else None
            )
            portal_before = _legacy_supervisor_portal_selection(conn, owner)
            pending_owner_verified = (
                _pending_supervisor_portal_owner_matches(conn, member, email_values)
                if credentials["pending"]
                else None
            )
            if _legacy_supervisor_access_conflict(
                conn,
                email_hash,
                normalized_email,
                owner=owner,
                pending_owner_verified=pending_owner_verified,
                active_account=next(
                    (account for account in credentials["active"] if account.email == email_hash),
                    None,
                ),
            ):
                return False, None, "legacy_access_conflict"
            if credential_conflict:
                return False, None, "email_in_use"

            portal_people_before = _legacy_supervisor_portal_link_people(conn, owner, portal_before)
            summary = {
                "supervisors": conn.execute(
                    update(supervisors_table)
                    .where(
                        supervisors_table.c.id.in_(
                            [account.id for account in credentials["active"]]
                        ),
                        supervisors_table.c.email == email_hash,
                    )
                    .values(email=normalized_email)
                ).rowcount
                or 0,
                "pending_supervisors": conn.execute(
                    update(pending_supervisors_table)
                    .where(
                        pending_supervisors_table.c.id.in_(
                            [account.id for account in credentials["pending"]]
                        ),
                        pending_supervisors_table.c.email == email_hash,
                    )
                    .values(email=normalized_email)
                ).rowcount
                or 0,
                "application_requests": conn.execute(
                    update(application_requests_table)
                    .where(
                        applications.id.in_(application_ids),
                        applications.account_type == "foretagskonto",
                        applications.email == email_hash,
                    )
                    .values(email=normalized_email)
                ).rowcount
                or 0,
                "company_users": conn.execute(
                    update(company_users_table)
                    .where(
                        memberships.id == membership_id,
                        memberships.role == "foretagskonto",
                        memberships.email == legacy_membership_email,
                    )
                    # En e-posträttning ska inte ändra portalens ordning bland äldre inloggningar.
                    .values(email=normalized_email, updated_at=memberships.updated_at)
                ).rowcount
                or 0,
                "supervisor_connections": _replace_supervisor_pair_reference(
                    conn,
                    supervisor_connections_table,
                    email_hash,
                    normalized_email,
                ),
                "supervisor_link_requests": _replace_supervisor_pair_reference(
                    conn,
                    supervisor_link_requests_table,
                    email_hash,
                    normalized_email,
                ),
                "supervisor_password_resets": conn.execute(
                    update(supervisor_password_resets_table)
                    .where(supervisor_password_resets_table.c.email == email_hash)
                    .values(email=normalized_email)
                ).rowcount
                or 0,
                "organization_link_requests": conn.execute(
                    update(organization_link_requests_table)
                    .where(
                        organization_link_requests_table.c.handled_by_supervisor_email
                        == email_hash
                    )
                    .values(handled_by_supervisor_email=normalized_email)
                ).rowcount
                or 0,
            }
            portal_after = _legacy_supervisor_portal_selection(conn, owner)
            if portal_before is not None and (
                portal_after is None or portal_after.login_id != portal_before.login_id
            ):
                raise _LegacySupervisorAccessConflict
            # Kompletteringen får inte göra en tidigare osynlig väntande
            # inloggning valbar framför den nuvarande efter aktivering.
            if (
                pending_owner_verified is False
                and owner is not None
                and portal_before is not None
                and _pending_supervisor_portal_owner_precedes(
                    conn, owner, portal_before.login_id, email_values
                )
            ):
                raise _LegacySupervisorAccessConflict
            if _legacy_supervisor_portal_link_people(conn, owner, portal_after) - portal_people_before:
                raise _LegacySupervisorAccessConflict
    except _LegacySupervisorAccessConflict:
        return False, None, "legacy_access_conflict"
    except IntegrityError:
        # Fånga utanför transaktionen så även tidigare omskrivningar i SQLite återställs.
        return False, None, "email_in_use"

    logger.info("Admin kompletterade e-posthash för företagskonto")
    return True, summary, None


def get_admin_password_status(
    personnummer: str,
    email: str | None = None,
) -> dict[str, str | bool] | None:
    # Return password and activation status for a standard account.
    pnr_hash = _hash_personnummer(personnummer)
    normalized_email = normalize_email(email) if email else None
    email_values = email_lookup_values(normalized_email) if normalized_email else None

    with get_engine().connect() as conn:
        active_conditions = [users_table.c.personnummer == pnr_hash]
        if email_values:
            active_conditions.append(users_table.c.email.in_(email_values))
        active_user = conn.execute(
            select(users_table.c.personnummer).where(*active_conditions)
        ).first()
        if active_user:
            return {
                "account_exists": True,
                "password_created": True,
                "status": "active",
            }

        pending_conditions = [
            pending_users_table.c.personnummer == pnr_hash,
        ]
        if email_values:
            pending_conditions.append(pending_users_table.c.email.in_(email_values))
        pending_user = conn.execute(
            select(pending_users_table.c.personnummer).where(*pending_conditions)
        ).first()
        if pending_user:
            return {
                "account_exists": True,
                "password_created": False,
                "status": "pending",
            }

    return None


def get_pending_user_personnummer_hash(
    personnummer: str,
    email: str | None = None,
) -> str | None:
    # Return pending account hash when personnummer exists, optionally constrained by email.
    pnr_hash = _hash_personnummer(personnummer)
    normalized_email = normalize_email(email) if email else None
    email_values = email_lookup_values(normalized_email) if normalized_email else None

    with get_engine().connect() as conn:
        conditions = [pending_users_table.c.personnummer == pnr_hash]
        if email_values:
            conditions.append(pending_users_table.c.email.in_(email_values))
        pending_row = conn.execute(
            select(pending_users_table.c.personnummer).where(*conditions)
        ).first()

    if not pending_row:
        return None

    return str(pending_row.personnummer)


def admin_update_user_account(
    personnummer: str, email: str, username: str
) -> tuple[bool, dict[str, int] | None, str | None]:
    # Update user or pending user record by personnummer.
    return admin_update_user_account_by_hash(_hash_personnummer(personnummer), email, username)


def _other_account_with_email(
    conn: Connection, email_values: tuple[str, str], pnr_hash: str
) -> bool:
    email_conflicts = select(users_table.c.id).where(
        private_email_collision(conn, users_table.c.email, email_values),
        users_table.c.personnummer != pnr_hash,
    ).union_all(
        select(pending_users_table.c.id).where(
            private_email_collision(conn, pending_users_table.c.email, email_values),
            pending_users_table.c.personnummer != pnr_hash,
        )
    )
    return bool(conn.scalar(select(email_conflicts.exists())))


def admin_update_user_account_by_hash(
    pnr_hash: str,
    email: str,
    username: str,
    *,
    conn: Connection | None = None,
) -> tuple[bool, dict[str, int] | None, str | None]:
    from functions.internal_activation import has_internal_activation, queue_activation

    if not _is_valid_hash(pnr_hash):
        return False, None, "invalid_personnummer"
    normalized_email = normalize_email(email)
    email_values = email_lookup_values(normalized_email)
    own_transaction = conn is None
    with (nullcontext(conn) if conn is not None else get_engine().begin()) as conn:
        if own_transaction and conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        lock_private_account_writes(conn, pnr_hash)
        user_row = conn.execute(
            select(users_table.c.email).where(users_table.c.personnummer == pnr_hash)
        ).first()
        pending_row = conn.execute(
            select(
                pending_users_table.c.id,
                pending_users_table.c.email,
                pending_users_table.c.activation_generation,
            ).where(
                pending_users_table.c.personnummer == pnr_hash
            )
        ).first()
        if not user_row and not pending_row:
            return False, None, "missing_account"

        previous_emails = tuple(row.email for row in (user_row, pending_row) if row is not None)
        lock_private_account_writes(conn, emails=(normalized_email, *previous_emails))
        if _other_account_with_email(conn, email_values, pnr_hash):
            return False, None, "email_in_use"

        summary: dict[str, int] = {}
        summary["users"] = (
            conn.execute(
                update(users_table)
                .where(users_table.c.personnummer == pnr_hash)
                .values(username=username, email=normalized_email)
            ).rowcount
            or 0
        )
        summary["pending_users"] = (
            conn.execute(
                update(pending_users_table)
                .where(pending_users_table.c.personnummer == pnr_hash)
                .values(username=username, email=normalized_email)
            ).rowcount
            or 0
        )
        if pending_row is not None and pending_row.email != normalized_email:
            # Adressbytet och spärren av tidigare länkar sparas under samma personlås.
            if has_internal_activation(conn, pnr_hash):
                queue_activation(conn, pending_row.id)
            elif pending_row.email.strip().lower() not in email_values:
                from functions.outbound_mail import retarget_failed_private_activation

                generation = uuid4().hex
                conn.execute(
                    update(pending_users_table)
                    .where(pending_users_table.c.id == pending_row.id)
                    .values(activation_generation=generation)
                )
                retarget_failed_private_activation(
                    conn, pending_row.id, pnr_hash, pending_row.activation_generation, generation,
                )
        if any(previous_email != normalized_email for previous_email in previous_emails):
            summary["password_resets"] = (
                conn.execute(
                    update(password_resets_table)
                    .where(
                        password_resets_table.c.personnummer == pnr_hash,
                        password_resets_table.c.used_at.is_(None),
                    )
                    .values(used_at=func.now())
                ).rowcount
                or 0
            )
        summary["organization_link_requests"] = update_organization_request_contact_details(
            pnr_hash,
            username,
            normalized_email,
            conn=conn,
        )

    if own_transaction:
        logger.info("Admin uppdaterade konto för %s", mask_hash(pnr_hash))
    return True, summary, None
