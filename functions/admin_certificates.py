from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from datetime import date, datetime, time, timedelta, timezone

from sqlalchemy import Connection, Select, and_, delete, func, or_, select, update
from sqlalchemy.engine import RowMapping

from course_categories import normalize_category_slugs
from functions.admin import log_admin_action
from functions.database import (
    certificate_imports_table,
    companies_table,
    company_users_table,
    expiry_reminder_deliveries_table,
    pending_users_table,
    supervisor_connections_table,
    user_pdfs_table,
    users_table,
)
from functions.expiry_reminder_management import claim_reminder_job
from functions.hashing import email_lookup_values
from functions.pdf.service import build_editable_pdf_filename, extract_editable_pdf_name
from functions.pdf_storage import (
    PdfNotFound,
    PdfVersionConflict,
    _check_filenames_available,
    _serialize_categories,
    lock_pdf_writes,
    pdf_read_connection,
    pdf_write_transaction,
    replace_pdf_content,
)
from functions.private_account_lock import lock_private_account_writes
from functions.private_accounts import find_private_account


PAGE_SIZE = 25
EXPIRING_WITHIN_DAYS = 30
RECIPIENT_CORRECTION_REASONS = {
    "fel-mottagare": "Fel mottagare angavs vid uppladdningen",
    "dubblettkonto": "Intyget hör till mottagarens andra konto",
}
_pdf = user_pdfs_table.c
_active = users_table.c
_pending = pending_users_table.c
_company = companies_table.c
_imports = certificate_imports_table.c
_connections = supervisor_connections_table.c
_company_account = company_users_table.c


class CertificateInputError(ValueError):
    pass


def _certificates_query() -> Select:
    last_acceptance = (
        select(func.max(expiry_reminder_deliveries_table.c.accepted_at))
        .where(expiry_reminder_deliveries_table.c.pdf_id == _pdf.id)
        .correlate(user_pdfs_table)
        .scalar_subquery()
    )
    return (
        select(
            _pdf.id,
            _pdf.filename,
            _pdf.original_filename,
            _pdf.categories,
            _pdf.note,
            _pdf.expires_on,
            _pdf.uploaded_at,
            _pdf.last_expiry_reminder_sent_at,
            _pdf.last_expiry_reminder_month,
            last_acceptance.label("most_recent_acceptance"),
            _pdf.internal_import_id,
            _imports.version,
            _active.id.label("active_account_id"),
            _active.blocked.label("recipient_blocked"),
            _active.email.label("recipient_email"),
            _pending.id.label("pending_account_id"),
            func.coalesce(_active.username, _pending.username).label("recipient"),
            _company.name.label("company"),
        )
        .select_from(user_pdfs_table)
        .outerjoin(users_table, _active.personnummer == _pdf.personnummer)
        .outerjoin(pending_users_table, _pending.personnummer == _pdf.personnummer)
        .outerjoin(
            companies_table,
            _company.orgnr
            == func.coalesce(func.nullif(_active.orgnr_normalized, ""), _pending.orgnr_normalized),
        )
        .outerjoin(
            certificate_imports_table,
            and_(_imports.id == _pdf.internal_import_id, _imports.pdf_id == _pdf.id),
        )
    )


def list_admin_certificates(filters: Mapping[str, str], page: int) -> tuple[list[RowMapping], bool]:
    statement = _certificates_query()
    if term := filters.get("sok"):
        statement = statement.where(
            or_(
                _pdf.filename.icontains(term, autoescape=True),
                _active.username.icontains(term, autoescape=True),
                _pending.username.icontains(term, autoescape=True),
            )
        )
    if category := filters.get("kategori"):
        statement = statement.where(
            ("," + _pdf.categories + ",").contains(f",{category},", autoescape=True)
        )
    if company := filters.get("foretag"):
        statement = statement.where(_company_filter(company))

    today = date.today()
    if filters.get("status") == "snart":
        statement = statement.where(
            _pdf.expires_on.between(today, today + timedelta(days=EXPIRING_WITHIN_DAYS))
        )
    elif filters.get("status") == "utgangna":
        statement = statement.where(_pdf.expires_on < today)
    elif filters.get("status") == "utan-giltighet":
        statement = statement.where(_pdf.expires_on.is_(None))
    elif filters.get("status") == "utan-mottagare":
        statement = statement.where(_active.id.is_(None), _pending.id.is_(None))

    if filters.get("konto"):
        account_id = int(filters["konto"])
        account_key = _active.id if filters.get("kontostatus") == "aktiv" else _pending.id
        statement = statement.where(account_key == account_id)
    if filters.get("kalla") == "import":
        statement = statement.where(_pdf.internal_import_id.is_not(None))

    if expiry_from := filters.get("giltighet_fran"):
        statement = statement.where(_pdf.expires_on >= date.fromisoformat(expiry_from))
    if expiry_to := filters.get("giltighet_till"):
        statement = statement.where(_pdf.expires_on <= date.fromisoformat(expiry_to))

    if uploaded_from := filters.get("uppladdat_fran"):
        statement = statement.where(_pdf.uploaded_at >= _day_start(uploaded_from))
    if uploaded_to := filters.get("uppladdat_till"):
        statement = statement.where(
            _pdf.uploaded_at
            <= datetime.combine(date.fromisoformat(uploaded_to), time.max, tzinfo=timezone.utc)
        )
    orders = {
        "aldsta": _pdf.uploaded_at.asc(),
        "giltighet": _pdf.expires_on.asc().nulls_last(),
        "namn": func.lower(_pdf.filename).asc(),
    }
    statement = statement.order_by(
        orders.get(filters.get("sortering", ""), _pdf.uploaded_at.desc()), _pdf.id.desc()
    )
    with pdf_read_connection() as conn:
        rows = (
            conn.execute(statement.offset((page - 1) * PAGE_SIZE).limit(PAGE_SIZE + 1))
            .mappings()
            .all()
        )
    return list(rows[:PAGE_SIZE]), len(rows) > PAGE_SIZE


def _day_start(value: str) -> datetime:
    return datetime.combine(date.fromisoformat(value), time.min, tzinfo=timezone.utc)


def _company_filter(search: str):
    company_match = _company.name.icontains(search, autoescape=True)
    if normalized := search.replace("-", "").replace(" ", ""):
        company_match = or_(company_match, _company.orgnr.icontains(normalized, autoescape=True))
    emails_query = (
        select(_company_account.email)
        .join(companies_table, _company.id == _company_account.company_id)
        .where(_company_account.role == "foretagskonto", company_match)
        .distinct()
    )
    references = set()
    with pdf_read_connection() as conn:
        for email in conn.scalars(emails_query):
            try:
                references.update(email_lookup_values(email))
            except ValueError:
                references.add(email)
    if not references:
        return company_match
    also_connected = (
        select(1)
        .where(
            _connections.user_personnummer == _pdf.personnummer,
            _connections.supervisor_email.in_(sorted(references)),
        )
        .exists()
    )
    return or_(company_match, also_connected)


def get_admin_certificate(pdf_id: int) -> RowMapping | None:
    with pdf_read_connection() as conn:
        return conn.execute(_certificates_query().where(_pdf.id == pdf_id)).mappings().one_or_none()


def get_admin_certificate_file(pdf_id: int) -> tuple[str, bytes] | None:
    with pdf_read_connection() as conn:
        row = conn.execute(
            select(_pdf.filename, _pdf.content).where(_pdf.id == pdf_id)
        ).one_or_none()
    return (row.filename, row.content) if row is not None else None


@contextmanager
def _locked_certificate(
    pdf_id: int,
    *,
    owner: str | None = None,
    target: str | None = None,
    target_email: str | None = None,
    changes_recipient_access: bool = False,
) -> Iterator[tuple[Connection, RowMapping]]:
    claim = claim_reminder_job() if changes_recipient_access else nullcontext(True)
    with claim as available:
        if not available:
            raise PdfVersionConflict(
                "En påminnelsekörning pågår. Försök igen när körningen är klar."
            )
        with pdf_write_transaction() as conn:
            identity = conn.scalar(select(_pdf.personnummer).where(_pdf.id == pdf_id))
            if identity is None or (owner is not None and owner != identity):
                raise PdfNotFound("Intyget hittades inte.")
            identities = sorted({identity, target} if target else {identity})
            emails = (target_email,) if target_email else ()
            lock_private_account_writes(conn, *identities, emails=emails)
            for value in identities:
                lock_pdf_writes(conn, value)

            row = (
                conn.execute(
                    select(
                        _pdf.personnummer,
                        _pdf.filename,
                        _pdf.original_filename,
                        _pdf.categories,
                        _pdf.note,
                        _pdf.expires_on,
                        _pdf.internal_import_id,
                    )
                    .where(_pdf.id == pdf_id)
                    .with_for_update()
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise PdfNotFound("Intyget hittades inte.")
            if row.personnummer != identity:
                raise PdfVersionConflict("Intygets mottagare har ändrats. Ladda om sidan.")
            yield conn, row


def update_admin_certificate(
    pdf_id: int,
    categories: Sequence[str],
    admin: str,
    *,
    name: str | None = None,
    note: str | None = None,
    expires_on: date | None = None,
    owner: str | None = None,
) -> None:
    accepted = normalize_category_slugs(categories)
    with _locked_certificate(pdf_id, owner=owner) as (conn, row):
        existing = row.categories.split(",") if row.categories else []
        if any(category not in accepted and category not in existing for category in categories):
            raise CertificateInputError("Välj en giltig intygskategori.")
        values: dict[str, object] = {"categories": _serialize_categories(categories)}
        if note is not None:
            if len(note) > 300 or "\x00" in note:
                raise CertificateInputError("Ange en anteckning med högst 300 tecken.")
            values.update(note=note, expires_on=expires_on)
        if name is not None:
            current = extract_editable_pdf_name(row.filename, legacy=not row.original_filename)
            if name != current:
                filename = build_editable_pdf_filename(name)
                if filename != row.filename:
                    _check_filenames_available(conn, row.personnummer, [filename])
                    values.update(filename=filename, original_filename=True)
        changes = {key: value for key, value in values.items() if row[key] != value}
        if changes:
            conn.execute(update(user_pdfs_table).where(_pdf.id == pdf_id).values(**changes))
            log_admin_action(admin, "uppdaterade intyg", f"intyg={pdf_id}", conn=conn)


def replace_admin_certificate(pdf_id: int, content: bytes, version: int | None, admin: str) -> None:
    with _locked_certificate(pdf_id) as (conn, row):
        new_version = replace_pdf_content(
            conn,
            row.personnummer,
            pdf_id,
            content,
            import_id=row.internal_import_id,
            expected_version=version,
        )
        details = f"intyg={pdf_id}"
        if new_version is not None:
            details += f", version={new_version}"
        log_admin_action(admin, "ersatte intygets PDF", details, conn=conn)


def delete_admin_certificate(pdf_id: int, admin: str, *, owner: str | None = None) -> None:
    with _locked_certificate(pdf_id, owner=owner, changes_recipient_access=True) as (conn, _row):
        conn.execute(delete(user_pdfs_table).where(_pdf.id == pdf_id))
        log_admin_action(admin, "raderade intyg", f"intyg={pdf_id}", conn=conn)


def move_admin_certificate(pdf_id: int, target: str, email: str, reason: str, admin: str) -> None:
    if reason not in RECIPIENT_CORRECTION_REASONS:
        raise CertificateInputError("Välj skälet för mottagarkorrigeringen.")
    with _locked_certificate(
        pdf_id, target=target, target_email=email, changes_recipient_access=True
    ) as (conn, row):
        if row.internal_import_id:
            raise CertificateInputError(
                "Mottagaren för ett importerat intyg måste rättas vid källan."
            )
        if row.personnummer == target:
            raise CertificateInputError("Intyget tillhör redan det angivna kontot.")
        account = find_private_account(conn, target, email)
        if account is None:
            raise CertificateInputError("Mottagarens standardkonto hittades inte.")
        _check_filenames_available(conn, target, [row.filename])
        conn.execute(update(user_pdfs_table).where(_pdf.id == pdf_id).values(personnummer=target))
        status = "aktivt" if account.status == "active" else "väntande"
        log_admin_action(
            admin,
            "rättade intygets mottagare",
            f"intyg={pdf_id}, {status} konto={account.id}, skäl={RECIPIENT_CORRECTION_REASONS[reason]}",
            conn=conn,
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
