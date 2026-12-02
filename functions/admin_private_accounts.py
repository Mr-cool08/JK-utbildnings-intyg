from __future__ import annotations

from uuid import uuid4

from sqlalchemy import exists, func, literal, or_, select, union_all, update

from functions.admin import log_admin_action
from functions.database import (
    application_requests_table,
    certificate_imports_table,
    get_engine,
    organization_link_requests_table,
    password_resets_table,
    pending_users_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    user_pdfs_table,
    users_table,
)
from functions.hashing import _is_valid_hash, hash_value
from functions.pdf_storage import lock_pdf_writes, pdf_write_transaction
from functions.private_account_lock import lock_private_account_writes
from functions.private_accounts import (
    PrivateAccountConflict,
    find_or_register_private_account,
    normalize_private_email,
    normalize_private_personnummer,
)
from functions.supervisors import list_user_link_requests, list_user_supervisor_connections


ACCOUNT_TABLES = {"aktiv": users_table, "vantande": pending_users_table}
ACCOUNT_PAGE_SIZE = 30


def create_standard_account(personnummer: str, email: str, name: str, admin: str) -> int:
    identity = hash_value(normalize_private_personnummer(personnummer))
    validated_email = normalize_private_email(email)
    if not name or len(name) > 160:
        raise ValueError("Ange ett namn med högst 160 tecken.")
    with pdf_write_transaction() as conn:
        account = find_or_register_private_account(conn, identity, validated_email, name)
        if account.status != "created":
            raise PrivateAccountConflict("Uppgifterna tillhör redan ett standardkonto.")
        log_admin_action(admin, "skapade standardkonto", f"konto=vantande:{account.id}", conn=conn)
    return account.id


def list_standard_accounts(status: str, search: str, order: str, page: int):
    statements = [
        select(
            table.c.id,
            table.c.username,
            table.c.email,
            table.c.blocked,
            table.c.personnummer,
            literal(account_status).label("status"),
        )
        for account_status, table in ACCOUNT_TABLES.items()
    ]
    account = union_all(*statements).subquery().c
    query = select(account.id, account.username, account.email, account.blocked, account.status)
    if status == "sparrade":
        query = query.where(account.blocked.is_(True))
    elif status == "aldre-epost":
        query = query.where(func.length(account.email) == 64, ~account.email.contains("@"))
    elif status == "konflikter":
        query = query.where(
            account.status == "vantande",
            exists(
                select(users_table.c.id).where(
                    or_(
                        users_table.c.personnummer == account.personnummer,
                        func.lower(users_table.c.email) == func.lower(account.email),
                    )
                )
            ),
        )
    elif status in ACCOUNT_TABLES:
        query = query.where(account.status == status, account.blocked.is_(False))
    if search:
        query = query.where(
            or_(
                account.username.icontains(search, autoescape=True),
                account.email.icontains(search, autoescape=True),
            )
        )
    name_order = func.lower(account.username)
    ordering = name_order.desc() if order == "namn-fallande" else name_order.asc()
    with get_engine().connect() as conn:
        rows = conn.execute(
            query.order_by(ordering, account.status, account.id)
            .limit(ACCOUNT_PAGE_SIZE + 1)
            .offset((page - 1) * ACCOUNT_PAGE_SIZE)
        ).all()
    return [
        dict(row._mapping, email=None if _is_valid_hash(row.email) else row.email)
        for row in rows[:ACCOUNT_PAGE_SIZE]
    ], len(rows) > ACCOUNT_PAGE_SIZE


def read_standard_account(status: str, account_id: int):
    table = ACCOUNT_TABLES.get(status)
    if table is None:
        return None
    with get_engine().connect() as conn:
        account = (
            conn.execute(
                select(
                    table.c.id,
                    table.c.username,
                    table.c.email,
                    table.c.personnummer,
                    table.c.orgnr_normalized,
                    table.c.blocked,
                ).where(table.c.id == account_id)
            )
            .mappings()
            .one_or_none()
        )
        if account is None:
            return None
        identity = account["personnummer"]
        pdfs = (
            conn.execute(
                select(user_pdfs_table.c.id, user_pdfs_table.c.filename)
                .where(user_pdfs_table.c.personnummer == identity)
                .order_by(user_pdfs_table.c.uploaded_at.desc(), user_pdfs_table.c.id.desc())
                .limit(10)
            )
            .mappings()
            .all()
        )
        relationships = {}
        for label, relation in (
            ("Företagskopplingar", supervisor_connections_table),
            ("Förfrågningar från företagskonton", supervisor_link_requests_table),
            ("Organisationsförfrågningar", organization_link_requests_table),
        ):
            relationships[label] = conn.scalar(
                select(func.count())
                .select_from(relation)
                .where(relation.c.user_personnummer == identity)
            )
        org = organization_link_requests_table.c
        org_requests = (
            conn.execute(
                select(org.orgnr_normalized, org.status)
                .where(
                    org.user_personnummer == identity,
                )
                .order_by(org.created_at.desc(), org.id.desc())
                .limit(10)
            )
            .mappings()
            .all()
        )
    connected = [item["supervisor_name"] for item in list_user_supervisor_connections(identity)]
    requested = [item["supervisor_name"] for item in list_user_link_requests(identity)]
    return dict(
        account,
        pdfs=pdfs,
        relationships=relationships,
        connected=connected,
        requested=requested,
        org_requests=org_requests,
        legacy_email=_is_valid_hash(account["email"]),
    )


def set_private_account_blocked(
    status: str, account_id: int, identity: str, blocked: bool, admin: str
) -> bool:
    table = ACCOUNT_TABLES[status]
    with pdf_write_transaction() as conn:
        lock_private_account_writes(conn, identity)
        values = {"blocked": blocked}
        if table is users_table:
            values["session_version"] = uuid4().hex
        changed = conn.execute(
            update(table)
            .where(
                table.c.id == account_id,
                table.c.personnummer == identity,
                table.c.blocked != blocked,
            )
            .values(**values)
        )
        if changed.rowcount != 1:
            return False
        if blocked:
            conn.execute(
                update(password_resets_table)
                .where(
                    password_resets_table.c.personnummer == identity,
                    password_resets_table.c.used_at.is_(None),
                )
                .values(used_at=func.now())
            )
        log_admin_action(
            admin,
            "spärrade standardkonto" if blocked else "återaktiverade standardkonto",
            f"konto={status}:{account_id}",
            conn=conn,
        )
    return True


def correct_private_identity(
    account_id: int, identity: str, new_personnummer: str, reason: str, admin: str
) -> None:
    new_identity = hash_value(normalize_private_personnummer(new_personnummer))
    if reason not in {"felskrivning", "identitetsandring"}:
        raise ValueError("Ange varför identiteten behöver rättas.")
    if identity == new_identity:
        raise ValueError("Ange ett annat personnummer.")
    with pdf_write_transaction() as conn:
        lock_private_account_writes(conn, identity, new_identity)
        for table in (users_table, pending_users_table):
            if (
                conn.scalar(select(table.c.id).where(table.c.personnummer == new_identity))
                is not None
            ):
                raise PrivateAccountConflict("Personnumret används redan av ett annat konto.")
        for reference in sorted((identity, new_identity)):
            lock_pdf_writes(conn, reference)
        pdfs = user_pdfs_table.c
        imports = certificate_imports_table.c
        if (
            conn.scalar(
                select(imports.pdf_id)
                .join(user_pdfs_table, pdfs.id == imports.pdf_id)
                .where(pdfs.personnummer == identity)
                .limit(1)
            )
            is not None
        ):
            raise PrivateAccountConflict(
                "Kontot har importerade intyg. Rättelsen måste samordnas med den interna integrationen."
            )
        if (
            conn.scalar(select(pdfs.id).where(pdfs.personnummer == new_identity).limit(1))
            is not None
        ):
            raise PrivateAccountConflict(
                "Det nya personnumret har redan intyg som behöver kontrolleras."
            )
        for table in (
            supervisor_connections_table,
            supervisor_link_requests_table,
            organization_link_requests_table,
        ):
            if (
                conn.scalar(
                    select(table.c.id).where(table.c.user_personnummer == new_identity).limit(1)
                )
                is not None
            ):
                raise PrivateAccountConflict(
                    "Det nya personnumret har redan kopplingar som behöver kontrolleras."
                )
        changed = conn.execute(
            update(users_table)
            .where(
                users_table.c.id == account_id,
                users_table.c.personnummer == identity,
            )
            .values(personnummer=new_identity, session_version=uuid4().hex)
        )
        if changed.rowcount != 1:
            raise PrivateAccountConflict("Kontot ändrades under rättelsen. Läs in sidan igen.")
        for table, field in (
            (user_pdfs_table, "personnummer"),
            (supervisor_connections_table, "user_personnummer"),
            (supervisor_link_requests_table, "user_personnummer"),
            (organization_link_requests_table, "user_personnummer"),
            (application_requests_table, "personnummer_hash"),
        ):
            conn.execute(
                update(table).where(table.c[field] == identity).values({field: new_identity})
            )
        conn.execute(
            update(password_resets_table)
            .where(
                password_resets_table.c.personnummer == identity,
                password_resets_table.c.used_at.is_(None),
            )
            .values(used_at=func.now())
        )
        log_admin_action(
            admin,
            "rättade standardkontots identitet",
            f"konto=aktiv:{account_id}, orsak={reason}",
            conn=conn,
        )
    from functions.users import verify_certificate

    verify_certificate.cache_clear()


# Copyright (c) Liam Suorsa and Mika Suorsa
