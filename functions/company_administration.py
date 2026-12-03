from __future__ import annotations

import secrets
from typing import Any

from sqlalchemy import Connection, Delete, Update, func, literal, or_, select, union_all

from functions.admin import log_admin_action
from functions.companies import (
    CompanyAccountRegistration,
    ensure_company_account,
    lock_company_writes,
    lock_supervisor_account_writes,
)
from functions.database import (
    companies_table,
    company_users_table,
    get_engine,
    organization_link_requests_table,
    pending_supervisors_table,
    supervisor_connections_table,
    supervisor_link_requests_table,
    supervisor_password_resets_table,
    supervisors_table,
    users_table,
)
from functions.hashing import _is_valid_hash, email_lookup_values, normalize_email, validate_orgnr
from functions.link_request_history import close_supervisor_link_requests
from functions.private_account_lock import lock_private_account_writes
from functions.users import _replace_supervisor_pair_reference


COMPANY_ACCOUNT_STATUS = {
    "aktiv": "Aktivt",
    "vantande": "Väntar på aktivering",
    "saknas": "Status saknas",
    "sparrat": "Spärrat",
}
LINK_REASONS = {
    "rattelse": "Rättelse av registrerad koppling",
    "bekraftad": "Underlag om samtycke har kontrollerats",
    "inaktuell": "Inaktuell eller felaktig förfrågan",
}


def company_email_references(email: str) -> tuple[str, ...]:
    raw = email.strip().lower()
    if _is_valid_hash(raw):
        return (raw,)
    try:
        return email_lookup_values(raw)
    except ValueError:
        return (raw,)


def _account_report(conn: Connection, accounts: list[Any]) -> list[dict[str, Any]]:
    references = {row.id: company_email_references(row.email) for row in accounts}

    emails = sorted({email for candidates in references.values() for email in candidates})
    status_by_address: dict[str, dict[str, str]] = {"aktiv": {}, "vantande": {}}
    for start in range(0, len(emails), 400):
        addresses = emails[start : start + 400]
        for table, status in ((pending_supervisors_table, "vantande"), (supervisors_table, "aktiv")):
            rows = conn.execute(select(table.c.email, table.c.blocked).where(table.c.email.in_(addresses)))
            status_by_address[status].update({row.email: "sparrat" if row.blocked else status for row in rows})
    report = []
    for row in accounts:
        activation_status, access_status = next(
            ((status, status_by_address[status][email])
             for status in ("aktiv", "vantande")
             for email in references[row.id] if email in status_by_address[status]),
            ("saknas", "saknas"),
        )
        report.append({
            "id": row.id,
            "name": row.name,
            "company_id": row.company_id,
            "email": row.email if "@" in row.email else "",
            "requires_login_email": row.requires_login_email,
            "status": access_status,
            "activation_status": activation_status,
        })
    return report


def get_company_account_report(conn: Connection, company_ids: list[int]) -> list[dict[str, Any]]:
    accounts = conn.execute(
        select(company_users_table).where(
            company_users_table.c.role == "foretagskonto",
            company_users_table.c.company_id.in_(company_ids),
        ).order_by(company_users_table.c.name, company_users_table.c.id)
    ).all()
    return _account_report(conn, list(accounts))


def list_admin_companies(
    search: str, status: str, sort: str, page: int, *, page_size: int = 25
) -> tuple[list[dict[str, Any]], bool]:
    constraints = []
    if search:
        constraints.append(or_(
            func.lower(companies_table.c.name).contains(search.lower(), autoescape=True),
            companies_table.c.orgnr.contains(search.replace("-", ""), autoescape=True),
        ))
    order = companies_table.c.orgnr if sort == "orgnr" else func.lower(companies_table.c.name)
    statement = select(companies_table).where(*constraints).order_by(order, companies_table.c.id)
    offset = (page - 1) * page_size
    with get_engine().connect() as conn:
        if status in COMPANY_ACCOUNT_STATUS:
            # Äldre konton kan behöva matchas både via adress och historisk hash.
            rows = []
            skipped = 0
            with conn.execute(statement.execution_options(yield_per=100)) as candidates:
                for batch in candidates.mappings().partitions():
                    accounts = get_company_account_report(conn, [int(row["id"]) for row in batch])
                    matches = {account["company_id"] for account in accounts if account["status"] == status}
                    batch_matches = [row for row in batch if row["id"] in matches]
                    remaining = max(0, offset - skipped)
                    rows.extend(batch_matches[remaining:remaining + page_size + 1 - len(rows)])
                    if len(rows) > page_size:
                        break
                    skipped += len(batch_matches)
        else:
            rows = list(conn.execute(statement.limit(page_size + 1).offset(offset)).mappings())
        has_next = len(rows) > page_size
        rows = rows[:page_size]
        reports = get_company_account_report(conn, [int(row["id"]) for row in rows])
    counts = {row["id"]: 0 for row in rows}
    for account in reports:
        counts[account["company_id"]] += 1
    return [dict(row, account_count=counts[row["id"]]) for row in rows], has_next


def get_admin_company(company_id: int) -> dict[str, Any] | None:
    with get_engine().connect() as conn:
        company = conn.execute(
            select(companies_table).where(companies_table.c.id == company_id)
        ).mappings().first()
        if company is None:
            return None
        accounts = get_company_account_report(conn, [company_id])
        members = conn.execute(
            select(company_users_table.c.id, company_users_table.c.email).where(
                company_users_table.c.company_id == company_id, company_users_table.c.role == "foretagskonto"
            )
        )
        by_ref = {
            reference: row.id for row in members for reference in company_email_references(row.email)
        }
        users = conn.execute(
            select(
                supervisor_connections_table.c.id,
                supervisor_connections_table.c.supervisor_email,
                users_table.c.id.label("user_id"),
                users_table.c.username,
                supervisor_connections_table.c.created_at,
            ).outerjoin(
                users_table, users_table.c.personnummer == supervisor_connections_table.c.user_personnummer
            ).where(supervisor_connections_table.c.supervisor_email.in_(tuple(by_ref)))
            .order_by(users_table.c.username, supervisor_connections_table.c.id)
        )
        connections = [
            {
                "id": row.id, "user_id": row.user_id, "username": row.username,
                "created_at": row.created_at, "account_id": by_ref[row.supervisor_email],
            }
            for row in users
        ]
    return dict(company, accounts=accounts, connections=connections)


def save_admin_company(
    *, admin: str, company_id: int | None, orgnr: str | None, name: str,
    invoice_address: str, invoice_contact: str, invoice_reference: str,
) -> int:
    name = name.strip()
    if not name or len(name) > 200:
        raise ValueError("Ange ett företagsnamn på högst 200 tecken.")
    if any(len(part) > limit for part, limit in (
        (invoice_address, 1000), (invoice_contact, 250), (invoice_reference, 250),
    )):
        raise ValueError("Fakturauppgifterna är för långa.")
    fields = {
        "name": name,
        "invoice_address": invoice_address.strip() or None,
        "invoice_contact": invoice_contact.strip() or None,
        "invoice_reference": invoice_reference.strip() or None,
    }
    with get_engine().begin() as conn:
        if company_id is None:
            normalized = validate_orgnr(orgnr or "")
            lock_company_writes(conn, normalized)
            if conn.scalar(select(companies_table.c.id).where(companies_table.c.orgnr == normalized)):
                raise ValueError("Det finns redan ett företag med det organisationsnumret.")
            result = conn.execute(companies_table.insert().values(orgnr=normalized, **fields))
            company_id = int(result.inserted_primary_key[0])
            action = "skapade företag"
        else:
            result = conn.execute(
                companies_table.update().where(companies_table.c.id == company_id).values(**fields)
            )
            if not result.rowcount:
                raise ValueError("Företaget finns inte.")
            action = "redigerade företag"
        log_admin_action(admin, action, f"företag_id={company_id}", conn=conn)
    return company_id


def register_admin_company_account(
    *, admin: str, company_id: int | None = None, orgnr: str | None = None, name: str, email: str,
) -> CompanyAccountRegistration:
    if len(name.strip()) > 200:
        raise ValueError("Ange ett namn på högst 200 tecken.")
    with get_engine().begin() as conn:
        if company_id is None:
            normalized = validate_orgnr(orgnr or "")
            company_id = conn.scalar(select(companies_table.c.id).where(companies_table.c.orgnr == normalized))
            if company_id is None:
                raise ValueError("Organisationsnumret måste tillhöra ett registrerat företag.")
        result = ensure_company_account(conn, company_id=company_id, name=name, email=email)
        log_admin_action(
            admin, "skapade företagskonto", f"företagskonto_id={result.account_id}, företag_id={company_id}",
            conn=conn,
        )
    return result


def _get_company_account(conn: Connection, company_id: int, account_id: int) -> Any:
    row = conn.execute(select(company_users_table).where(
        company_users_table.c.id == account_id,
        company_users_table.c.company_id == company_id,
        company_users_table.c.role == "foretagskonto",
    ).with_for_update()).first()
    if row is None:
        raise ValueError("Företagskontot finns inte hos det här företaget.")
    return row


def get_company_account_email(company_id: int, account_id: int) -> str:
    with get_engine().begin() as conn:
        account = _get_company_account(conn, company_id, account_id)
        return normalize_email(account.email)


def edit_admin_company_account(
    company_id: int, account_id: int, name: str, email: str, *, admin: str
) -> None:
    name = name.strip()
    if not name or len(name) > 200:
        raise ValueError("Ange ett namn på högst 200 tecken.")
    new_email, new_hash = email_lookup_values(email)
    with get_engine().begin() as conn:
        account = _get_company_account(conn, company_id, account_id)
        old_refs = company_email_references(account.email)
        if _is_valid_hash(account.email) and account.email != new_hash:
            raise ValueError("E-postadressen måste först verifieras mot den äldre e-postreferensen.")
        lock_supervisor_account_writes(conn, account.email, new_email)
        if conn.scalar(select(company_users_table.c.id).where(
            company_users_table.c.id != account_id, company_users_table.c.role == "foretagskonto",
            company_users_table.c.email.in_((new_email, new_hash)),
        )):
            raise ValueError("E-postadressen används redan av ett annat företagskonto.")
        email_changed = new_email not in old_refs and new_hash not in old_refs
        for table in (supervisors_table, pending_supervisors_table):
            targets = conn.execute(select(table.c.email).where(table.c.email.in_(old_refs))).all()
            if len(targets) > 1:
                raise ValueError("Företagskontot har flera e-postreferenser som behöver utredas.")
            if email_changed and conn.scalar(select(table.c.id).where(table.c.email.in_((new_email, new_hash)))):
                raise ValueError("E-postadressen används redan.")
            updates = {"name": name, "email": new_email}
            if email_changed:
                if table is supervisors_table:
                    updates["session_version"] = secrets.token_urlsafe(24)
                else:
                    updates["activation_token"] = secrets.token_urlsafe(32)
            conn.execute(table.update().where(table.c.email.in_(old_refs)).values(**updates))
        for old_ref in old_refs:
            if old_ref != new_email:
                for table in (supervisor_connections_table, supervisor_link_requests_table):
                    _replace_supervisor_pair_reference(conn, table, old_ref, new_email)
        reset_filter = supervisor_password_resets_table.c.email.in_(old_refs)
        if email_changed:
            conn.execute(supervisor_password_resets_table.delete().where(reset_filter))
        else:
            conn.execute(supervisor_password_resets_table.update().where(reset_filter).values(email=new_email))
        conn.execute(company_users_table.update().where(company_users_table.c.id == account_id).values(
            name=name, email=new_email,
        ))
        log_admin_action(admin, "redigerade företagskonto", f"företagskonto_id={account_id}", conn=conn)


def set_company_account_blocked(company_id: int, account_id: int, blocked: bool, *, admin: str) -> None:
    with get_engine().begin() as conn:
        account = _get_company_account(conn, company_id, account_id)
        references = company_email_references(account.email)
        lock_supervisor_account_writes(conn, account.email)
        active = conn.execute(supervisors_table.update().where(
            supervisors_table.c.email.in_(references), supervisors_table.c.blocked.is_not(blocked),
        ).values(blocked=blocked, session_version=secrets.token_urlsafe(24)))
        pending = conn.execute(pending_supervisors_table.update().where(
            pending_supervisors_table.c.email.in_(references), pending_supervisors_table.c.blocked.is_not(blocked),
        ).values(blocked=blocked))
        if not active.rowcount and not pending.rowcount:
            return
        if blocked:
            conn.execute(supervisor_password_resets_table.delete().where(
                supervisor_password_resets_table.c.email.in_(references)
            ))
        action = "spärrade företagskonto" if blocked else "återaktiverade företagskonto"
        log_admin_action(admin, action, f"företagskonto_id={account_id}", conn=conn)


def delete_admin_company_account(company_id: int, account_id: int, *, admin: str) -> None:
    with get_engine().begin() as conn:
        account = _get_company_account(conn, company_id, account_id)
        references = company_email_references(account.email)
        lock_supervisor_account_writes(conn, account.email)
        others = conn.scalars(select(company_users_table.c.email).where(
            company_users_table.c.id != account_id, company_users_table.c.role == "foretagskonto",
        ))
        reference_set = set(references)
        shared = any(reference_set.intersection(company_email_references(email)) for email in others)
        if shared:
            raise ValueError("E-postreferensen tillhör flera företagskonton och måste utredas först.")
        for table in (supervisors_table, pending_supervisors_table, supervisor_password_resets_table):
            conn.execute(table.delete().where(table.c.email.in_(references)))
        for table in (supervisor_connections_table, supervisor_link_requests_table):
            conn.execute(table.delete().where(table.c.supervisor_email.in_(references)))
        conn.execute(company_users_table.delete().where(company_users_table.c.id == account_id))
        log_admin_action(admin, "raderade företagskonto", f"företagskonto_id={account_id}", conn=conn)


def delete_admin_company(company_id: int, *, admin: str) -> None:
    with get_engine().begin() as conn:
        company = conn.execute(select(companies_table.c.orgnr).where(
            companies_table.c.id == company_id
        ).with_for_update()).first()
        if company is None:
            raise ValueError("Företaget finns inte.")
        if conn.scalar(select(company_users_table.c.id).where(company_users_table.c.company_id == company_id)):
            raise ValueError("Ta först hand om företagets konton.")
        if conn.scalar(select(organization_link_requests_table.c.id).where(
            organization_link_requests_table.c.orgnr_normalized == company.orgnr,
            organization_link_requests_table.c.status == "pending",
        )):
            raise ValueError("Ta först hand om företagets väntande kopplingsförfrågningar.")
        conn.execute(companies_table.delete().where(companies_table.c.id == company_id))
        log_admin_action(admin, "raderade företag", f"företag_id={company_id}", conn=conn)


def move_company_membership(company_id: int, account_id: int, target_orgnr: str, *, admin: str) -> int:
    normalized_orgnr = validate_orgnr(target_orgnr)
    with get_engine().begin() as conn:
        organizations = {row.orgnr: row.id for row in conn.execute(select(
            companies_table.c.id, companies_table.c.orgnr,
        ).where(
            (companies_table.c.id == company_id) | (companies_table.c.orgnr == normalized_orgnr),
        ).order_by(companies_table.c.id).with_for_update())}
        target_id = organizations.get(normalized_orgnr)
        if target_id is None or target_id == company_id:
            raise ValueError("Ange organisationsnumret för ett annat registrerat företag.")
        account = _get_company_account(conn, company_id, account_id)
        lock_supervisor_account_writes(conn, account.email)
        references = company_email_references(account.email)
        for table in (supervisor_connections_table, supervisor_link_requests_table):
            if conn.scalar(select(table.c.id).where(table.c.supervisor_email.in_(references))):
                raise ValueError("Hantera kontots användarkopplingar och väntande förfrågningar före flytten.")
        primary = conn.scalar(select(company_users_table.c.id).where(
            company_users_table.c.company_id == target_id, company_users_table.c.role == "foretagskonto",
            company_users_table.c.requires_login_email.is_(False),
        ))
        conn.execute(company_users_table.update().where(company_users_table.c.id == account_id).values(
            company_id=target_id, requires_login_email=primary is not None,
        ))
        conn.execute(supervisors_table.update().where(supervisors_table.c.email.in_(references)).values(
            session_version=secrets.token_urlsafe(24),
        ))
        log_admin_action(
            admin, "rättade företagskontots organisationskoppling",
            f"företagskonto_id={account_id}, tidigare_företag_id={company_id}, nytt_företag_id={target_id}",
            conn=conn,
        )
    return int(target_id)


def remove_company_account_connection(
    company_id: int, account_id: int, connection_id: int, *, admin: str, reason: str,
    target_account_id: int | None = None,
) -> None:
    if reason not in LINK_REASONS:
        raise ValueError("Välj en motivering för ändringen.")
    with get_engine().begin() as conn:
        personnummer_hash = conn.scalar(select(supervisor_connections_table.c.user_personnummer).where(
            supervisor_connections_table.c.id == connection_id
        ))
        if personnummer_hash is None:
            raise ValueError("Kopplingen finns inte längre.")
        lock_private_account_writes(conn, personnummer_hash)
        account_ids = [account_id] if target_account_id is None else [account_id, target_account_id]
        members = {row.id: row for row in conn.execute(select(company_users_table).where(
            company_users_table.c.role == "foretagskonto", company_users_table.c.id.in_(account_ids),
        ).order_by(company_users_table.c.id).with_for_update())}
        account = members.get(account_id)
        if account is None or account.company_id != company_id:
            raise ValueError("Företagskontot finns inte hos det här företaget.")
        conditions = (
            supervisor_connections_table.c.id == connection_id,
            supervisor_connections_table.c.user_personnummer == personnummer_hash,
            supervisor_connections_table.c.supervisor_email.in_(company_email_references(account.email)),
        )
        operation: Delete | Update = supervisor_connections_table.delete().where(*conditions)
        action = "tog bort företagskoppling"
        target_details = ""
        target_references = ()
        if target_account_id is not None:
            if reason != "bekraftad" or target_account_id == account_id:
                raise ValueError("Välj ett annat företagskonto och bekräfta att samtycket kontrollerats.")
            target = members.get(target_account_id)
            if target is None or target.company_id is None:
                raise ValueError("Det valda företagskontot är inte knutet till ett företag.")
            lock_supervisor_account_writes(conn, account.email, target.email)
            target_ref = _active_company_reference(conn, target.email)
            target_references = company_email_references(target.email)
            _check_connection_available(conn, target.email, personnummer_hash)
            operation = supervisor_connections_table.update().where(*conditions).values(supervisor_email=target_ref)
            action = "flyttade företagskoppling"
            target_details = f", nytt_företagskonto_id={target_account_id}"
        result = conn.execute(operation)
        if not result.rowcount:
            raise ValueError("Kopplingen tillhör inte det valda företagskontot.")
        if target_account_id is not None:
            close_supervisor_link_requests(
                conn,
                supervisor_link_requests_table.c.supervisor_email.in_(target_references),
                supervisor_link_requests_table.c.user_personnummer == personnummer_hash,
                status="approved", actor=admin,
            )
        log_admin_action(
            admin, action,
            f"företagskonto_id={account_id}, koppling_id={connection_id}{target_details}, motivering={LINK_REASONS[reason]}",
            conn=conn,
        )


def _active_company_reference(conn: Connection, email: str) -> str:
    account = conn.scalar(select(supervisors_table.c.email).where(
        supervisors_table.c.email.in_(company_email_references(email)), supervisors_table.c.blocked.is_(False),
    ))
    if not account:
        raise ValueError("Det valda företagskontot måste vara aktivt.")
    return str(account)


def _check_connection_available(conn: Connection, email: str, identity: str) -> None:
    if conn.scalar(select(supervisor_connections_table.c.id).where(
        supervisor_connections_table.c.supervisor_email.in_(company_email_references(email)),
        supervisor_connections_table.c.user_personnummer == identity,
    )):
        raise ValueError("Det finns redan en koppling till det företagskontot.")


def add_company_account_connection(
    company_id: int, account_id: int, user_id: int, *, admin: str, reason: str,
) -> None:
    if reason != "bekraftad":
        raise ValueError("Bekräfta att underlaget om samtycke har kontrollerats.")
    with get_engine().begin() as conn:
        identity = conn.scalar(select(users_table.c.personnummer).where(users_table.c.id == user_id))
        if identity is None:
            raise ValueError("Standardkontot finns inte.")
        lock_private_account_writes(conn, identity)
        if not conn.scalar(select(users_table.c.id).where(
            users_table.c.id == user_id, users_table.c.personnummer == identity, users_table.c.blocked.is_(False),
        )):
            raise ValueError("Standardkontot måste vara aktivt.")
        account = _get_company_account(conn, company_id, account_id)
        lock_supervisor_account_writes(conn, account.email)
        reference = _active_company_reference(conn, account.email)
        _check_connection_available(conn, account.email, identity)
        conn.execute(supervisor_connections_table.insert().values(
            supervisor_email=reference, user_personnummer=identity, created_at=func.now(),
        ))
        close_supervisor_link_requests(
            conn,
            supervisor_link_requests_table.c.supervisor_email.in_(company_email_references(account.email)),
            supervisor_link_requests_table.c.user_personnummer == identity,
            status="approved", actor=admin,
        )
        log_admin_action(
            admin, "skapade företagskoppling",
            f"företagskonto_id={account_id}, standardkonto_id={user_id}, motivering={LINK_REASONS[reason]}",
            conn=conn,
        )


def search_company_connection_users(search: str) -> list[dict[str, Any]]:
    if len(search) < 2:
        return []
    search = search.lower()
    with get_engine().connect() as conn:
        return [dict(row) for row in conn.execute(select(
            users_table.c.id, users_table.c.username, users_table.c.email,
        ).where(
            users_table.c.blocked.is_(False),
            func.lower(users_table.c.username).contains(search, autoescape=True)
            | func.lower(users_table.c.email).contains(search, autoescape=True),
        ).order_by(users_table.c.username, users_table.c.id).limit(25)).mappings()]


def search_company_targets(
    search: str, *, exclude_account_id: int, limit: int = 25,
) -> tuple[list[dict[str, Any]], bool]:
    if len(search) < 2:
        return [], False
    member = company_users_table.c
    company = companies_table.c
    search = search.lower()
    matches = [
        func.lower(member.name).contains(search, autoescape=True),
        func.lower(company.name).contains(search, autoescape=True),
    ]
    if search.replace("-", "").isdigit():
        matches.append(company.orgnr.contains(search.replace("-", ""), autoescape=True))
    candidates = (
        select(company_users_table, company.name.label("company_name"))
        .join(companies_table, member.company_id == company.id)
        .where(member.role == "foretagskonto", member.id != exclude_account_id, or_(*matches))
        .order_by(func.lower(company.name), func.lower(member.name), member.id)
    )
    targets = []
    with get_engine().connect() as conn:
        with conn.execute(candidates.execution_options(yield_per=100)) as rows:
            for batch in rows.partitions():
                company_names = {row.id: row.company_name for row in batch}
                for account in _account_report(conn, list(batch)):
                    if account["status"] == "aktiv":
                        targets.append(dict(account, company_name=company_names[account["id"]]))
                        if len(targets) > limit:
                            return targets[:limit], True
    return targets, False


def list_legacy_company_accounts(search: str, page: int, page_size: int) -> tuple[list[dict[str, Any]], bool]:
    credentials = union_all(*(
        select(
            literal(kind).label("kind"), table.c.id, table.c.name, table.c.email,
            func.lower(table.c.name).label("sort_name"),
        ).where(
            func.lower(table.c.name).contains(search.lower(), autoescape=True)
            | func.lower(table.c.email).contains(search.lower(), autoescape=True)
        )
        for kind, table in (("aktiv", supervisors_table), ("vantande", pending_supervisors_table))
    )).subquery()
    ordered = select(credentials).order_by(credentials.c.sort_name, credentials.c.kind, credentials.c.id)
    memberships = (
        select(company_users_table.c.email)
        .join(companies_table, company_users_table.c.company_id == companies_table.c.id)
        .where(company_users_table.c.role == "foretagskonto")
        .execution_options(yield_per=100)
    )
    offset = (page - 1) * page_size
    unlinked = []
    with get_engine().connect() as conn:
        with conn.execute(memberships) as linked:
            linked_references = {
                reference for row in linked for reference in company_email_references(row.email)
            }
        with conn.execute(ordered.execution_options(yield_per=100)) as candidates:
            skipped = 0
            for row in candidates:
                if linked_references.isdisjoint(company_email_references(row.email)):
                    if skipped < offset:
                        skipped += 1
                        continue
                    unlinked.append({
                        "kind": row.kind, "id": row.id, "name": row.name,
                        "email": row.email if "@" in row.email else "",
                    })
                    if len(unlinked) > page_size:
                        return unlinked[:-1], True
    return unlinked, False


def attach_legacy_company_account(kind: str, credential_id: int, orgnr: str, *, admin: str) -> int:
    table = {"aktiv": supervisors_table, "vantande": pending_supervisors_table}.get(kind)
    if table is None:
        raise ValueError("Kontotypen är ogiltig.")
    normalized_orgnr = validate_orgnr(orgnr)
    with get_engine().begin() as conn:
        company_id = conn.scalar(select(companies_table.c.id).where(
            companies_table.c.orgnr == normalized_orgnr
        ).with_for_update())
        if company_id is None:
            raise ValueError("Organisationsnumret måste tillhöra ett registrerat företag.")
        credential = conn.execute(select(table.c.email, table.c.name).where(table.c.id == credential_id)).first()
        if credential is None:
            raise ValueError("Kontot finns inte längre.")
        lock_supervisor_account_writes(conn, credential.email)
        if not conn.scalar(select(table.c.id).where(table.c.id == credential_id, table.c.email == credential.email)):
            raise ValueError("Kontot har ändrats. Ladda om sidan och försök igen.")
        refs = set(company_email_references(credential.email))
        memberships = [row for row in conn.execute(select(
            company_users_table.c.id, company_users_table.c.company_id, company_users_table.c.email,
        ).where(company_users_table.c.role == "foretagskonto")) if refs.intersection(company_email_references(row.email))]
        if len(memberships) > 1:
            raise ValueError("E-postreferensen tillhör flera företagskonton och måste utredas först.")
        if memberships and memberships[0].company_id and conn.scalar(select(companies_table.c.id).where(
            companies_table.c.id == memberships[0].company_id,
        )):
            raise ValueError("Företagskontot är redan knutet till ett företag.")
        primary = conn.scalar(select(company_users_table.c.id).where(
            company_users_table.c.company_id == company_id,
            company_users_table.c.role == "foretagskonto", company_users_table.c.requires_login_email.is_(False),
        ))
        if memberships:
            membership_id = memberships[0].id
            conn.execute(company_users_table.update().where(company_users_table.c.id == membership_id).values(
                company_id=company_id, requires_login_email=primary is not None,
            ))
        else:
            result = conn.execute(company_users_table.insert().values(
                company_id=company_id, role="foretagskonto", name=credential.name, email=credential.email,
                requires_login_email=primary is not None, created_at=func.now(), updated_at=func.now(),
            ))
            membership_id = result.inserted_primary_key[0]
        log_admin_action(
            admin, "kopplade äldre företagskonto", f"företagskonto_id={membership_id}, företag_id={company_id}",
            conn=conn,
        )
    return int(company_id)


# Copyright (c) Liam Suorsa and Mika Suorsa
