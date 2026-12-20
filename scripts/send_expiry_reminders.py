# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from calendar import monthrange
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import date, datetime, timedelta, timezone
import hmac
import json
import os
from time import monotonic
from typing import TypedDict

from sqlalchemy import or_, select, update
from sqlalchemy.engine import Connection, Row

from config_loader import load_environment
from course_categories import labels_for_slugs
from functions import company_users_table, companies_table, supervisor_connections_table
from functions import create_database, get_engine, user_pdfs_table, users_table
from functions.database import (
    company_reminder_preferences_table,
    company_reminder_recipients_table,
    user_reminder_preferences_table,
)
from functions.emails import service as email_service
from functions.hashing import _is_valid_hash, email_lookup_values, validate_orgnr
from functions.logging import bootstrap_logging, mask_email, mask_email_reference
from functions.private_account_lock import lock_private_account_writes
from functions.reminder_tracking import (
    MAX_DELIVERY_ATTEMPTS,
    DeliveryStates,
    claim_deliveries,
    extra_contact_key,
    finish_deliveries,
    finish_expiry_reminder_run,
    load_delivery_states,
    reminder_settings_table,
    start_expiry_reminder_run,
)
from functions.supervisors import (
    company_credential_rows,
    company_email_reference_matches,
    get_company_portal_logins,
    portal_access_references,
    supervisor_link_has_active_person,
    supervisor_people_with_access,
)


load_environment()
logger = bootstrap_logging(__name__)
MAX_MANUAL_RECIPIENTS = 5
MAX_MANUAL_CERTIFICATES = 100


@dataclass(frozen=True)
class ReminderJobResult:
    candidate_certificates: int
    skipped_current_month: int
    sent_private_emails: int
    sent_supervisor_emails: int
    updated_certificates: int
    failed_emails: int
    unresolved_private_recipients: int
    unresolved_supervisor_recipients: int
    skipped_duplicate_guard: int = 0
    uncertain_emails: int = 0
    exhausted_recipients: int = 0
    skipped_concurrent: int = 0
    suppressed_emails: int = 0
    skipped_changed: int = 0
    error_codes: tuple[str, ...] = ()
    new_uncertain_emails: int = 0
    previous_uncertain_emails: int = 0

    @property
    def had_failures(self) -> bool:
        return bool(self.failed_emails or self.uncertain_emails or self.exhausted_recipients)

    @property
    def partial(self) -> bool:
        return bool(
            self.had_failures or self.unresolved_private_recipients
            or self.unresolved_supervisor_recipients or self.skipped_concurrent
            or self.suppressed_emails or self.skipped_changed
        )


@dataclass(frozen=True)
class ReminderPreviewCertificate:
    id: int
    display_name: str
    expires_on: str
    status: str = "ready"

    def summary(self) -> dict[str, str]:
        return {"display_name": self.display_name, "expires_on": self.expires_on}


@dataclass(frozen=True)
class ReminderPreviewRecipient:
    recipient_type: str
    masked_email: str | None
    certificates: tuple[ReminderPreviewCertificate, ...]
    certificate_count: int
    status: str


@dataclass(frozen=True)
class ReminderPreview:
    enabled: bool
    sending_enabled: bool
    reminder_months: int | None
    cutoff_date: date | None
    candidate_certificates: int
    skipped_current_month: int
    skipped_duplicate_guard: int
    total_recipients: int
    recipients: tuple[ReminderPreviewRecipient, ...]
    confirmation: str | None
    page: int
    page_size: int
    manual_block_reason: str | None
    confirmation_recipients: tuple[ReminderPreviewRecipient, ...] = ()


@dataclass(frozen=True)
class ReminderCertificateDiagnostic:
    certificate_id: int
    display_name: str | None
    expires_on: date | None
    reason: str
    recipients: tuple[ReminderPreviewRecipient, ...] = ()
    recipient_count: int = 0


class ReminderSelectionChanged(ValueError):
    """The selected reminder recipients can no longer be sent as confirmed."""


class ReminderConfigurationError(ValueError):
    """An invalid reminder setting prevented the run from starting."""


@dataclass(frozen=True)
class ReminderCertificate:
    key: str
    owner_hash: str
    owner_name: str
    preview: ReminderPreviewCertificate


@dataclass(frozen=True)
class CompanyReminderRecipient:
    id: int
    name: str
    email: str | None
    company_id: int | None
    enabled: bool
    months: int | None


class SupervisorReminderGroup(TypedDict):
    user_name: str
    certificates: list[dict[str, str]]


@dataclass
class ReminderRecipient:
    recipient_type: str
    recipient_id: int | None
    recipient_reference: str
    recipient_name: str
    resolved_email: str | None
    certificates: list[ReminderCertificate]
    months: int
    company_id: int | None = None
    portal_login_id: int | None = None
    contact_key: str | None = None

    @property
    def audience(self) -> str:
        return "private" if self.recipient_type == "private" else "supervisor"

    @property
    def delivery_enabled(self) -> bool:
        return (
            self.resolved_email is not None
            and email_service.email_delivery_mode(self.resolved_email) != "disabled"
        )

    def ready_certificates(self, states: DeliveryStates) -> list[ReminderCertificate]:
        if self.recipient_id is None or self.resolved_email is None:
            return []
        return [
            certificate for certificate in self.certificates
            if self.state(certificate.key, states) == "ready"
        ]

    def state(self, certificate_key: str, states: DeliveryStates) -> str:
        if self.resolved_email is None or self.recipient_id is None:
            return "unresolved"
        key = self.contact_key or self.recipient_id
        entry = states.get((certificate_key, self.recipient_type, key))
        if not entry:
            return "ready"
        if entry.status == "failed":
            return "ready" if entry.attempts < MAX_DELIVERY_ATTEMPTS else "exhausted"
        if entry.status in ("sending", "uncertain"):
            return "uncertain"
        return entry.status

    def attempts(self, certificate_key: str, states: DeliveryStates) -> int:
        if self.recipient_id is None:
            return 0
        key = self.contact_key or self.recipient_id
        entry = states.get((certificate_key, self.recipient_type, key))
        return entry.attempts if entry else 0


@dataclass(frozen=True)
class ReminderSelection:
    today: date
    cutoff_date: date
    reminder_months: int
    duplicate_guard_minutes: int
    rows_by_owner: dict[str, list]
    recipients: list[ReminderRecipient]
    states: DeliveryStates
    skipped_current_month: int
    skipped_duplicate_guard: int
    invalid_email_references: dict[tuple[str, str], InvalidEmailReference]
    company_rows_by_reference: dict[str, object]

    @property
    def candidate_certificates(self) -> int:
        return sum(len(rows) for rows in self.rows_by_owner.values())


@dataclass(frozen=True)
class InvalidEmailReference:
    recipient_type: str
    email_reference: str
    reason: str


@dataclass(frozen=True)
class ReminderAdminIssue:
    issue_type: str
    recipient_type: str
    reason: str
    account_payload: dict[str, object]


def _add_months_to_date(base_date: date, months: int) -> date:
    absolute_month = (base_date.year * 12) + (base_date.month - 1) + months
    target_year, target_month_index = divmod(absolute_month, 12)
    target_month = target_month_index + 1
    target_day = min(base_date.day, monthrange(target_year, target_month)[1])
    return date(target_year, target_month, target_day)


def _current_reminder_month(today: date) -> str:
    return today.strftime("%Y-%m")


def _reminders_enabled() -> bool:
    return os.getenv("CERTIFICATE_EXPIRY_REMINDERS_ENABLED", "").strip().lower() == "true"


def parse_reminder_months(raw_value: str) -> int:
    try:
        months = int(raw_value)
    except ValueError:
        months = 0
    if not raw_value.isdecimal() or months <= 0:
        raise ReminderConfigurationError("Ange antalet månader som ett positivt heltal.")
    today = date.today()
    if months > (date.max.year - today.year) * 12 + date.max.month - today.month:
        raise ReminderConfigurationError("Antalet månader ger ett datum för långt fram i tiden.")
    return months


def get_reminder_months() -> int:
    with get_engine().connect() as conn:
        saved = conn.scalar(select(reminder_settings_table.c.reminder_months))
    value = str(saved) if saved is not None else os.getenv("CERTIFICATE_EXPIRY_REMINDER_MONTHS", "")
    return parse_reminder_months(value.strip() or "6")


_get_reminder_months = get_reminder_months


def _get_duplicate_guard_minutes() -> int:
    raw_value = (
        os.getenv("CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES", "60").strip()
        or "60"
    )
    try:
        minutes = int(raw_value)
    except ValueError as exc:
        raise ReminderConfigurationError(
            "CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES måste vara ett heltal."
        ) from exc
    if minutes < 0:
        raise ReminderConfigurationError(
            "CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES får inte vara negativ."
        )
    return minutes


def _deserialize_categories(raw_value: str | None) -> list[str]:
    if not raw_value:
        return []
    return [part for part in raw_value.split(",") if part]


def _certificate_display_name(filename: str, raw_categories: str | None) -> str:
    category_labels = labels_for_slugs(_deserialize_categories(raw_categories))
    if category_labels:
        return category_labels[0]
    return filename


def _normalize_delivery_email(email_reference: str | None) -> str | None:
    if not email_reference:
        return None
    normalized_reference = email_reference.strip().lower()
    if not normalized_reference or _is_valid_hash(normalized_reference):
        return None
    try:
        return email_service.normalize_valid_email(normalized_reference)
    except ValueError:
        return None


def _get_invalid_email_reason(email_reference: str | None) -> str | None:
    if not email_reference:
        return None

    normalized_reference = email_reference.strip().lower()
    if not normalized_reference or _is_valid_hash(normalized_reference):
        return None

    try:
        email_service.normalize_valid_email(normalized_reference)
    except ValueError as exc:
        return str(exc)
    return None


def _iter_email_reference_values(email_reference: str | None) -> tuple[str, ...]:
    if not email_reference:
        return tuple()
    normalized_reference = email_reference.strip().lower()
    if not normalized_reference:
        return tuple()
    if _is_valid_hash(normalized_reference):
        return (normalized_reference,)
    try:
        normalized_email = email_service.normalize_valid_email(normalized_reference)
    except ValueError:
        return tuple()
    return email_lookup_values(normalized_email)


def _record_invalid_email_reference(
    invalid_references: dict[tuple[str, str], InvalidEmailReference],
    recipient_type: str,
    email_reference: str | None,
) -> None:
    reason = _get_invalid_email_reason(email_reference)
    if not reason or not email_reference:
        return

    normalized_reference = email_reference.strip().lower()
    invalid_references[(recipient_type, normalized_reference)] = InvalidEmailReference(
        recipient_type=recipient_type,
        email_reference=normalized_reference,
        reason=reason,
    )


def _log_invalid_email_references(
    invalid_references: dict[tuple[str, str], InvalidEmailReference],
) -> None:
    if not invalid_references:
        return

    recipient_labels = {
        "private": "privatkonto",
        "supervisor": "företagskonto",
    }
    summary_lines = []
    for invalid_reference in sorted(
        invalid_references.values(),
        key=lambda item: (item.recipient_type, item.email_reference),
    ):
        recipient_label = recipient_labels.get(
            invalid_reference.recipient_type,
            invalid_reference.recipient_type,
        )
        summary_lines.append(
            f"- {recipient_label}: "
            f"{mask_email_reference(invalid_reference.email_reference)} "
            f"({invalid_reference.reason})"
        )

    logger.error(
        "Ogiltiga e-postadresser upptäcktes i utgångspåminnelsejobbet:\n%s",
        "\n".join(summary_lines),
        extra={"skip_error_email": True},
    )


def _normalize_reference_key(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = value.strip().lower()
    return normalized or None


def _iter_reference_lookup_keys(reference: str | None) -> tuple[str, ...]:
    normalized_keys = []
    seen: set[str] = set()
    candidates = []

    normalized_reference = _normalize_reference_key(reference)
    if normalized_reference is not None:
        candidates.append(normalized_reference)
    candidates.extend(_iter_email_reference_values(reference))

    for candidate in candidates:
        normalized_candidate = _normalize_reference_key(candidate)
        if normalized_candidate is None or normalized_candidate in seen:
            continue
        seen.add(normalized_candidate)
        normalized_keys.append(normalized_candidate)
    return tuple(normalized_keys)


def _normalize_admin_recipients() -> list[str]:
    raw_value = os.getenv("ADMIN_EMAIL", "")
    recipients = []
    for candidate in raw_value.split(","):
        normalized_candidate = candidate.strip()
        if not normalized_candidate:
            continue
        try:
            recipients.append(email_service.normalize_valid_email(normalized_candidate))
        except ValueError:
            logger.warning(
                "ADMIN_EMAIL innehaller en ogiltig adress som hoppas over: %s",
                mask_email(normalized_candidate),
            )
    return recipients


def _format_value_for_admin(value: object | None) -> str:
    if value is None:
        return "saknas"
    text = str(value).strip()
    return text or "saknas"


def _format_categories_for_admin(raw_categories: str | None) -> str:
    labels = labels_for_slugs(_deserialize_categories(raw_categories))
    if labels:
        return ", ".join(labels)
    return _format_value_for_admin(raw_categories)


def _format_certificate_rows_for_admin(rows: list) -> list[dict[str, str]]:
    formatted_rows = []
    for row in rows:
        formatted_rows.append(
            {
                "pdf_id": str(row.id),
                "filename": _format_value_for_admin(row.filename),
                "categories": _format_categories_for_admin(row.categories),
                "expires_on": _format_value_for_admin(row.expires_on),
                "uploaded_at": _format_value_for_admin(row.uploaded_at),
                "last_expiry_reminder_month": _format_value_for_admin(
                    row.last_expiry_reminder_month
                ),
                "last_expiry_reminder_sent_at": _format_value_for_admin(
                    row.last_expiry_reminder_sent_at
                ),
                "note": _format_value_for_admin(row.note),
            }
        )
    return formatted_rows


def _normalize_reminder_timestamp(value: object | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _was_recently_reminded(
    last_sent_at: object | None,
    *,
    now: datetime,
    duplicate_guard_window: timedelta,
) -> bool:
    if duplicate_guard_window <= timedelta(0):
        return False
    normalized_timestamp = _normalize_reminder_timestamp(last_sent_at)
    if normalized_timestamp is None:
        return False
    return normalized_timestamp > now - duplicate_guard_window


def _build_private_issue_reason(email_reference: str | None) -> str:
    invalid_reason = _get_invalid_email_reason(email_reference)
    if invalid_reason:
        return f"Ogiltig e-postadress i users.email ({invalid_reason})"
    if not email_reference:
        return "Saknar e-postadress i users.email."
    normalized_reference = email_reference.strip().lower()
    if _is_valid_hash(normalized_reference):
        return "users.email innehaller en hash i stallet for en leveransbar e-postadress."
    return "Privatkontot saknar leveransbar e-postadress."


def _build_supervisor_issue_reason(supervisor_reference: str, company_row) -> str:
    company_email = getattr(company_row, "email", None) if company_row is not None else None
    invalid_reason = _get_invalid_email_reason(company_email)
    if invalid_reason:
        return f"Ogiltig e-postadress i company_users.email ({invalid_reason})"
    if company_row is None:
        normalized_reference = supervisor_reference.strip().lower()
        if _is_valid_hash(normalized_reference):
            return (
                "supervisor_connections.supervisor_email innehaller en hash och inget "
                "matchande foretagskonto kunde hittas."
            )
        return (
            "Inget matchande foretagskonto hittades for "
            "supervisor_connections.supervisor_email."
        )
    if not company_email:
        return "Saknar e-postadress i company_users.email."
    normalized_company_email = company_email.strip().lower()
    if _is_valid_hash(normalized_company_email):
        return (
            "company_users.email innehaller en hash i stallet for en "
            "leveransbar e-postadress."
        )
    return "Foretagskontot saknar leveransbar e-postadress."


def _build_private_admin_issue(
    owner_hash: str,
    reason: str,
    expiring_rows_by_owner: dict[str, list],
) -> ReminderAdminIssue:
    account_rows = expiring_rows_by_owner.get(owner_hash, [])
    primary_row = account_rows[0] if account_rows else None
    account_payload = {
        "owner_hash": _format_value_for_admin(owner_hash),
        "username": _format_value_for_admin(getattr(primary_row, "username", None)),
        "email": _format_value_for_admin(getattr(primary_row, "email", None)),
        "orgnr_normalized": _format_value_for_admin(
            getattr(primary_row, "orgnr_normalized", None)
        ),
        "certificates": _format_certificate_rows_for_admin(account_rows),
    }
    return ReminderAdminIssue(
        issue_type="private",
        recipient_type="privatkonto",
        reason=reason,
        account_payload=account_payload,
    )


def _build_supervisor_admin_issue(
    supervisor_reference: str,
    reason: str,
    expiring_rows_by_owner: dict[str, list],
    company_rows_by_reference: dict[str, object],
) -> ReminderAdminIssue:
    normalized_reference = _normalize_reference_key(supervisor_reference)
    company_row = (
        company_rows_by_reference.get(normalized_reference)
        if normalized_reference is not None
        else None
    )
    linked_accounts = []
    for owner_hash, account_rows in sorted(expiring_rows_by_owner.items()):
        primary_row = account_rows[0] if account_rows else None
        linked_accounts.append(
            {
                "owner_hash": _format_value_for_admin(owner_hash),
                "username": _format_value_for_admin(getattr(primary_row, "username", None)),
                "email": _format_value_for_admin(getattr(primary_row, "email", None)),
                "orgnr_normalized": _format_value_for_admin(
                    getattr(primary_row, "orgnr_normalized", None)
                ),
                "certificates": _format_certificate_rows_for_admin(account_rows),
            }
        )

    account_payload = {
        "supervisor_reference": _format_value_for_admin(supervisor_reference),
        "company_user_id": _format_value_for_admin(
            getattr(company_row, "company_user_id", None)
        ),
        "company_id": _format_value_for_admin(getattr(company_row, "company_id", None)),
        "company_user_name": _format_value_for_admin(getattr(company_row, "name", None)),
        "company_user_email": _format_value_for_admin(getattr(company_row, "email", None)),
        "company_name": _format_value_for_admin(
            getattr(company_row, "company_name", None)
        ),
        "company_orgnr": _format_value_for_admin(
            getattr(company_row, "company_orgnr", None)
        ),
        "invoice_address": _format_value_for_admin(
            getattr(company_row, "invoice_address", None)
        ),
        "invoice_contact": _format_value_for_admin(
            getattr(company_row, "invoice_contact", None)
        ),
        "invoice_reference": _format_value_for_admin(
            getattr(company_row, "invoice_reference", None)
        ),
        "created_via_application_id": _format_value_for_admin(
            getattr(company_row, "created_via_application_id", None)
        ),
        "company_user_created_at": _format_value_for_admin(
            getattr(company_row, "company_user_created_at", None)
        ),
        "company_user_updated_at": _format_value_for_admin(
            getattr(company_row, "company_user_updated_at", None)
        ),
        "company_created_at": _format_value_for_admin(
            getattr(company_row, "company_created_at", None)
        ),
        "company_updated_at": _format_value_for_admin(
            getattr(company_row, "company_updated_at", None)
        ),
        "linked_accounts": linked_accounts,
    }
    return ReminderAdminIssue(
        issue_type="supervisor",
        recipient_type="foretagskonto",
        reason=reason,
        account_payload=account_payload,
    )


def _send_admin_issue_report(
    issues: list[ReminderAdminIssue],
    *,
    today: date,
    reminder_months: int,
) -> None:
    if not issues:
        return

    recipients = _normalize_admin_recipients()
    if not recipients:
        logger.warning(
            "ADMIN_EMAIL saknas eller ar ogiltig; kan inte skicka adminrapport for utgangspaminnelser."
        )
        return

    private_issue_count = sum(1 for issue in issues if issue.issue_type == "private")
    supervisor_issue_count = len(issues) - private_issue_count
    subject = "Manuell uppfoljning kravs for utgangspaminnelser"
    body = email_service.render_email(
        "reminder_report.html",
        subject,
        accent_color="#b91c1c",
        today=today,
        reminder_months=reminder_months,
        private_issue_count=private_issue_count,
        supervisor_issue_count=supervisor_issue_count,
        issues=issues,
    )
    for recipient in recipients:
        try:
            email_service.send_email(recipient, subject, body)
        except Exception:
            logger.warning(
                "Misslyckades att skicka adminrapport for utgangspaminnelser till %s",
                recipient,
                exc_info=True,
            )


_CERTIFICATE_EXCLUSION_REASONS = {
    "missing_date": "Intyget saknar utgångsdatum.",
    "expired": "Intyget har redan gått ut.",
    "outside_interval": "Intyget går ut efter gränsdatumet.",
    "inactive_owner": "Intyget saknar en aktiv ägare.",
    "missing_key": "Intygets utskickshistorik behöver kompletteras.",
    "current_month": "Intyget har redan påmints den här månaden.",
    "duplicate_guard": "Intyget ligger ännu inom spärrintervallet för nyligen skickade påminnelser.",
}


def _certificate_exclusion(
    row: Row,
    today: date,
    cutoff_date: date,
    now: datetime,
    duplicate_guard_window: timedelta,
) -> str | None:
    if row.expires_on is None:
        return "missing_date"
    if row.expires_on < today:
        return "expired"
    if row.expires_on > cutoff_date:
        return "outside_interval"
    if row.user_id is None:
        return "inactive_owner"
    if not row.reminder_key:
        return "missing_key"
    if row.last_expiry_reminder_month == _current_reminder_month(today):
        return "current_month"
    if _was_recently_reminded(
        row.last_expiry_reminder_sent_at,
        now=now,
        duplicate_guard_window=duplicate_guard_window,
    ):
        return "duplicate_guard"
    return None


def _fetch_expiring_certificate_rows(
    today: date,
    cutoff_date: date,
    *,
    pdf_ids: tuple[int, ...] | None = None,
) -> list[Row]:
    preferences = user_reminder_preferences_table
    query = (
        select(
            user_pdfs_table.c.id,
            user_pdfs_table.c.reminder_key,
            user_pdfs_table.c.personnummer,
            user_pdfs_table.c.filename,
            user_pdfs_table.c.categories,
            user_pdfs_table.c.expires_on,
            user_pdfs_table.c.uploaded_at,
            user_pdfs_table.c.last_expiry_reminder_month,
            user_pdfs_table.c.last_expiry_reminder_sent_at,
            user_pdfs_table.c.note,
            users_table.c.id.label("user_id"),
            users_table.c.username,
            users_table.c.email,
            users_table.c.orgnr_normalized,
            preferences.c.enabled,
            preferences.c.months,
        )
        .select_from(
            user_pdfs_table.join(
                users_table,
                user_pdfs_table.c.personnummer == users_table.c.personnummer,
            ).outerjoin(preferences, preferences.c.user_id == users_table.c.id)
        )
        .where(
            user_pdfs_table.c.reminder_key.is_not(None),
            user_pdfs_table.c.expires_on.is_not(None),
            user_pdfs_table.c.expires_on >= today,
            user_pdfs_table.c.expires_on <= cutoff_date,
        )
        .order_by(
            user_pdfs_table.c.expires_on.asc(),
            users_table.c.username.asc(),
            user_pdfs_table.c.id.asc(),
        )
    )
    if pdf_ids is not None:
        query = query.where(user_pdfs_table.c.id.in_(pdf_ids))
    with get_engine().connect() as conn:
        return list(conn.execute(query))


def _fetch_connection_rows(personnummer_hashes: set[str]) -> list:
    if not personnummer_hashes:
        return []
    query = select(
        supervisor_connections_table.c.supervisor_email,
        supervisor_connections_table.c.user_personnummer,
        supervisor_link_has_active_person().label("active_person"),
    ).where(supervisor_connections_table.c.user_personnummer.in_(tuple(personnummer_hashes)))
    with get_engine().connect() as conn:
        return list(conn.execute(query))


def _company_lookup_references(
    conn: Connection, supervisor_references: set[str],
) -> set[str]:
    # En enskild intygskoppling kan bara innehålla den äldre hashen.
    # Slå upp kvarvarande adresser tillsammans, oberoende av övriga intyg.
    references: set[str] = set()
    known_hashes: set[str] = set()
    for reference in supervisor_references:
        aliases = _iter_reference_lookup_keys(reference)
        references.update(aliases)
        if len(aliases) == 2:
            known_hashes.add(aliases[1])
    missing = {ref for ref in references if _is_valid_hash(ref)} - known_hashes
    if missing:
        login = company_users_table.c
        candidates = select(login.email).where(
            login.role == "foretagskonto", login.email.contains("@"),
        ).execution_options(yield_per=100)
        with conn.execute(candidates) as rows:
            for address in rows.scalars():
                aliases = _iter_email_reference_values(address)
                if len(aliases) == 2 and aliases[1] in missing:
                    references.add(aliases[0])
                    missing.remove(aliases[1])
                    if not missing:
                        break
    return references


def _fetch_company_rows(
    supervisor_references: set[str], *, recheck: ReminderRecipient | None = None,
) -> list:
    if not supervisor_references:
        return []

    preferences = company_reminder_preferences_table
    query = (
        select(
            company_users_table.c.id.label("company_user_id"),
            company_users_table.c.company_id,
            company_users_table.c.role,
            company_users_table.c.email,
            company_users_table.c.name,
            company_users_table.c.created_via_application_id,
            company_users_table.c.created_at.label("company_user_created_at"),
            company_users_table.c.updated_at.label("company_user_updated_at"),
            companies_table.c.name.label("company_name"),
            companies_table.c.orgnr.label("company_orgnr"),
            companies_table.c.invoice_address,
            companies_table.c.invoice_contact,
            companies_table.c.invoice_reference,
            companies_table.c.created_at.label("company_created_at"),
            companies_table.c.updated_at.label("company_updated_at"),
            preferences.c.enabled,
            preferences.c.months,
        )
        .select_from(
            company_users_table.outerjoin(
                companies_table,
                company_users_table.c.company_id == companies_table.c.id,
            ).outerjoin(preferences, preferences.c.company_id == companies_table.c.id)
        )
        .where(company_users_table.c.role == "foretagskonto")
    )
    with get_engine().connect() as conn:
        if recheck is None or recheck.recipient_type == "extra":
            references = _company_lookup_references(conn, supervisor_references)
        else:
            # Läs om den ursprungliga inloggningen och alla möjliga ägare
            # av samma adress, även om delurvalet bara innehåller en hash.
            references = set(_iter_email_reference_values(recheck.resolved_email))
        matches = company_email_reference_matches(
            conn, company_users_table.c.email, tuple(references), include_legacy_spellings=True,
        )
        if recheck is not None and recheck.recipient_type == "supervisor":
            matches = or_(company_users_table.c.id == recheck.recipient_id, matches)

        # Både en klartextadress och dess hash har hashen som sista nyckel.
        # Låt aldrig radordningen avgöra vilken av flera inloggningar som får intygen.
        by_reference: dict[str, list[Row]] = defaultdict(list)
        for row in conn.execute(query.where(matches)):
            keys = _iter_reference_lookup_keys(row.email)
            if keys:
                by_reference[keys[-1]].append(row)
        return [rows[0] for rows in by_reference.values() if len(rows) == 1]


def _index_company_rows(company_rows: list) -> dict[str, CompanyReminderRecipient]:
    indexed: dict[str, CompanyReminderRecipient] = {}
    for row in company_rows:
        base_record = CompanyReminderRecipient(
            id=row.company_user_id,
            name=(row.company_name or row.name or "Företagskonto").strip() or "Företagskonto",
            email=_normalize_delivery_email(row.email),
            company_id=row.company_id,
            enabled=row.enabled is not False,
            months=row.months,
        )
        for reference in _iter_email_reference_values(row.email):
            indexed[reference] = base_record
    return indexed


def _build_company_rows_by_reference(
    supervisor_references: set[str],
    company_rows: list,
) -> dict[str, object]:
    rows_by_reference = {
        normalized_reference: row
        for row in company_rows
        for normalized_reference in _iter_reference_lookup_keys(row.email)
        if normalized_reference is not None
    }

    for supervisor_reference in supervisor_references:
        normalized_supervisor_reference = _normalize_reference_key(supervisor_reference)
        if (
            normalized_supervisor_reference is None
            or normalized_supervisor_reference in rows_by_reference
        ):
            continue
        for lookup_key in _iter_reference_lookup_keys(supervisor_reference):
            company_row = rows_by_reference.get(lookup_key)
            if company_row is None:
                continue
            rows_by_reference[normalized_supervisor_reference] = company_row
            break
    return rows_by_reference


def _resolve_company_recipient(
    supervisor_reference: str,
    indexed_company_rows: dict[str, CompanyReminderRecipient],
) -> CompanyReminderRecipient | None:
    for reference in _iter_email_reference_values(supervisor_reference):
        company_row = indexed_company_rows.get(reference)
        if not company_row:
            continue
        return replace(
            company_row, email=company_row.email or _normalize_delivery_email(supervisor_reference),
        )
    return None


def _owner_company_references(
    references: set[str],
    recipients: dict[str, CompanyReminderRecipient | None],
) -> tuple[str, ...]:
    # Samma person kan ha både adressen och dess hash för en inloggning.
    # Använd bara en leveransadress som finns bland den personens kopplingar.
    selected: dict[int | str, str] = {}
    for reference in sorted(references):
        company = recipients[reference]
        if company is None:
            selected[reference] = reference
        elif company.id not in selected or company.email:
            selected[company.id] = reference
    return tuple(selected.values())


def _portal_owners(
    company_rows: list,
    recipients: dict[str, CompanyReminderRecipient | None],
    owners_by_supervisor: dict[str, set[str]],
    direct_owners: dict[str, set[str]] | None,
) -> dict[int, set[str]]:
    # Kontrollera varje inloggning en gång per urval, även vid omkontrollen före utskick.
    if not company_rows:
        return {}
    company_ids = {row.company_id for row in company_rows if row.company_id is not None}
    owners: dict[int, set[str]] = defaultdict(set)
    for reference, recipient in recipients.items():
        if recipient is not None:
            owners[recipient.id].update(owners_by_supervisor[reference])
    with get_engine().connect() as conn:
        portals = get_company_portal_logins(conn, tuple(company_ids))
        unmatched = {
            key
            for reference, recipient in recipients.items()
            if recipient is not None and recipient.company_id not in portals
            for key in _iter_email_reference_values(recipient.email or reference)
        }
        credentials = company_credential_rows(
            conn, tuple(unmatched), include_legacy_spellings=True,
        ) if unmatched else {}
        registered = {
            key for accounts in credentials.values() for account in accounts
            for key in _iter_email_reference_values(account.email)
        }

    allowed: dict[int, set[str]] = {}
    for row in company_rows:
        login_id = row.company_user_id
        portal = portals.get(row.company_id)
        if portal is None:
            # Fristående äldre medlemsrader saknar konto. En ännu inte aktiverad
            # eller felkopplad inloggning får däremot inte behandlas som fristående.
            if not registered.isdisjoint(_iter_email_reference_values(row.email)):
                allowed[login_id] = set()
        elif portal.login_id != login_id or not row.company_orgnr:
            allowed[login_id] = set()
        elif (
            direct_owners is not None
            and portal.email_reference == portal.email == row.email
            and "@" in row.email
            and owners[login_id] <= owners_by_supervisor.get(row.email, set())
        ):
            # _fetch_company_rows har redan uteslutit dubbla ägare av adress och hash.
            # Använd bara exakta kopplingar till portalens aktiva inloggning här.
            try:
                canonical = validate_orgnr(row.company_orgnr) == row.company_orgnr
            except ValueError:
                canonical = False
            allowed[login_id] = direct_owners.get(row.email, set()) if canonical else set()
        else:
            allowed[login_id] = supervisor_people_with_access(
                portal.email_reference, tuple(owners[login_id]), row.company_orgnr,
            )
    return allowed


def _sort_certificates(certificates: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(
        certificates,
        key=lambda certificate: (
            certificate["expires_on"],
            certificate["display_name"].casefold(),
        ),
    )


def _sort_supervisor_user_groups(
    users_by_personnummer: dict[str, SupervisorReminderGroup],
) -> list[dict[str, object]]:
    user_groups = []
    for entry in users_by_personnummer.values():
        user_groups.append(
            {
                "user_name": entry["user_name"],
                "certificates": _sort_certificates(entry["certificates"]),
            }
        )
    return sorted(user_groups, key=lambda entry: str(entry["user_name"]).casefold())


def _update_last_reminder_month(
    certificate_keys: list[str],
    current_month: str,
    sent_at: datetime,
) -> int:
    if not certificate_keys:
        return 0

    updated_count = 0
    chunk_size = 500
    with get_engine().begin() as conn:
        for index in range(0, len(certificate_keys), chunk_size):
            chunk = certificate_keys[index : index + chunk_size]
            result = conn.execute(
                update(user_pdfs_table)
                .where(
                    user_pdfs_table.c.reminder_key.in_(chunk),
                    or_(
                        user_pdfs_table.c.last_expiry_reminder_month.is_(None),
                        user_pdfs_table.c.last_expiry_reminder_month < current_month,
                    ),
                )
                .values(
                    last_expiry_reminder_month=current_month,
                    last_expiry_reminder_sent_at=sent_at,
                )
            )
            updated_count += int(result.rowcount or 0)
    return updated_count


def _extra_recipients(company_ids: set[int]) -> dict[int, list[tuple[int, str]]]:
    if not company_ids:
        return {}
    extra = company_reminder_recipients_table.c
    query = select(extra.company_id, extra.id, extra.email).where(
        extra.company_id.in_(company_ids), extra.status == "active",
    ).order_by(extra.id)
    addresses: dict[int, list[tuple[int, str]]] = defaultdict(list)
    with get_engine().connect() as conn:
        for row in conn.execute(query):
            email = _normalize_delivery_email(row.email)
            if email:
                addresses[row.company_id].append((row.id, email))
    return addresses


def _owner_recipients(
    owner: Row,
    references: set[str],
    companies: dict[str, CompanyReminderRecipient | None],
    portal_owners: dict[int, set[str]],
    extras: dict[int, list[tuple[int, str]]],
    default_months: int,
) -> list[ReminderRecipient]:
    recipients = []
    if owner.enabled is not False:
        recipients.append(ReminderRecipient(
            "private", owner.user_id, owner.personnummer, owner.username,
            _normalize_delivery_email(owner.email), [], owner.months or default_months,
        ))

    for reference in _owner_company_references(references, companies):
        company = companies[reference]
        if company is None:
            recipients.append(ReminderRecipient(
                "supervisor", None, reference, "Företagskonto", None, [], default_months,
            ))
            continue
        allowed = portal_owners.get(company.id)
        if allowed is not None and owner.personnummer not in allowed:
            continue
        months = company.months or default_months
        if company.enabled:
            recipients.append(ReminderRecipient(
                "supervisor", company.id, reference, company.name, company.email, [], months,
                company.company_id, company.id if allowed is not None else None,
            ))
        # Extra mottagare kräver en aktiv portal med åtkomst till just den här personen.
        if allowed is None or company.company_id is None:
            continue
        seen = set(_iter_email_reference_values(company.email or reference))
        for extra_id, email in extras.get(company.company_id, ()):
            aliases = email_lookup_values(email)
            if not seen.isdisjoint(aliases):
                continue
            seen.update(aliases)
            recipients.append(ReminderRecipient(
                "extra", extra_id, reference, company.name, email, [], months,
                company.company_id, company.id, extra_contact_key(company.company_id, email),
            ))
    return recipients


def _build_reminder_selection(
    *,
    today: date,
    now: datetime,
    reminder_months: int,
    duplicate_guard_minutes: int,
    pdf_ids: tuple[int, ...] | None = None,
    recheck: ReminderRecipient | None = None,
) -> ReminderSelection:
    duplicate_guard_window = timedelta(minutes=duplicate_guard_minutes)
    cutoff_date = _add_months_to_date(today, reminder_months)
    # Kontots egen framförhållning kan vara längre än administratörens standard.
    search_cutoff = max(cutoff_date, _add_months_to_date(today, 24))
    expiring_rows = _fetch_expiring_certificate_rows(
        today, search_cutoff, pdf_ids=pdf_ids,
    )
    connections_by_owner: dict[str, set[str]] = defaultdict(set)
    owners_by_supervisor: dict[str, set[str]] = defaultdict(set)
    direct_owners: dict[str, set[str]] = defaultdict(set)
    if recheck is None or recheck.audience == "supervisor":
        for row in _fetch_connection_rows({row.personnummer for row in expiring_rows}):
            connections_by_owner[row.user_personnummer].add(row.supervisor_email)
            owners_by_supervisor[row.supervisor_email].add(row.user_personnummer)
            if recheck is None and row.active_person and _is_valid_hash(row.user_personnummer):
                direct_owners[row.supervisor_email].add(row.user_personnummer)

    supervisor_references = set(owners_by_supervisor)
    company_rows = _fetch_company_rows(supervisor_references, recheck=recheck)
    indexed_company_rows = _index_company_rows(company_rows)
    company_rows_by_reference = _build_company_rows_by_reference(
        supervisor_references, company_rows,
    )
    company_recipients = {
        reference: _resolve_company_recipient(reference, indexed_company_rows)
        for reference in supervisor_references
    }
    # Vid omkontroll och vid äldre alias görs alltid den fullständiga portalprövningen.
    portal_owners = _portal_owners(
        company_rows, company_recipients, owners_by_supervisor,
        direct_owners if recheck is None else None,
    )
    extras = _extra_recipients({
        row.company_id for row in company_rows if portal_owners.get(row.company_user_id)
    })
    invalid_references: dict[tuple[str, str], InvalidEmailReference] = {}
    recipients: dict[tuple[str, int | str], ReminderRecipient] = {}
    expiring_rows_by_owner: dict[str, list] = defaultdict(list)
    by_owner: dict[str, list[ReminderRecipient]] = {}
    skipped_month = skipped_duplicate = 0

    for row in expiring_rows:
        if row.personnummer not in by_owner:
            by_owner[row.personnummer] = _owner_recipients(
                row, connections_by_owner[row.personnummer], company_recipients,
                portal_owners, extras, reminder_months,
            )
        targets = [
            target for target in by_owner[row.personnummer]
            if row.expires_on <= _add_months_to_date(today, target.months)
        ]
        if not targets:
            continue
        reason = _certificate_exclusion(row, today, search_cutoff, now, duplicate_guard_window)
        if reason == "current_month":
            skipped_month += 1
        elif reason == "duplicate_guard":
            skipped_duplicate += 1
        if reason:
            continue
        expiring_rows_by_owner[row.personnummer].append(row)
        certificate = ReminderCertificate(
            key=row.reminder_key,
            owner_hash=row.personnummer,
            owner_name=row.username,
            preview=ReminderPreviewCertificate(
                id=row.id,
                display_name=_certificate_display_name(row.filename, row.categories),
                expires_on=row.expires_on.isoformat(),
            ),
        )
        for target in targets:
            key: int | str = target.recipient_reference
            if target.resolved_email is None:
                _record_invalid_email_reference(
                    invalid_references, target.audience,
                    row.email if target.audience == "private" else target.recipient_reference,
                )
            elif target.recipient_id is not None:
                key = target.recipient_id
            recipient = recipients.setdefault((target.recipient_type, key), target)
            recipient.certificates.append(certificate)

    states = load_delivery_states(
        _current_reminder_month(today),
        [row.reminder_key for rows in expiring_rows_by_owner.values() for row in rows],
        earliest_recent=now - duplicate_guard_window,
    )
    return ReminderSelection(
        today, cutoff_date, reminder_months, duplicate_guard_minutes,
        expiring_rows_by_owner, list(recipients.values()), states,
        skipped_month, skipped_duplicate, invalid_references,
        company_rows_by_reference,
    )


def _manual_confirmation(
    selection: ReminderSelection, key: str | bytes,
) -> tuple[str | None, str | None, tuple[ReminderPreviewRecipient, ...]]:
    ready = [
        (recipient, certificates)
        for recipient in selection.recipients
        if recipient.delivery_enabled
        if (certificates := recipient.ready_certificates(selection.states))
    ]
    if email_service.should_disable_email_sending():
        return None, "E-postutskick är avstängda i driftmiljön.", ()
    if not ready:
        return None, "Det finns inga påminnelser som kan skickas nu.", ()
    if (
        len(ready) > MAX_MANUAL_RECIPIENTS
        or sum(len(certificates) for _, certificates in ready) > MAX_MANUAL_CERTIFICATES
    ):
        return (
            None,
            "Urvalet är för stort för manuell körning. Det ordinarie jobbet hanterar urvalet.",
            (),
        )
    payload = [
        selection.today.isoformat(),
        selection.cutoff_date.isoformat(),
        selection.duplicate_guard_minutes,
        sorted(
            (
                recipient.recipient_type,
                recipient.recipient_id,
                recipient.company_id,
                recipient.portal_login_id,
                recipient.months,
                recipient.resolved_email,
                recipient.recipient_name,
                tuple(sorted(
                    (
                        item.key, item.preview.id, item.preview.expires_on,
                        item.preview.display_name, item.owner_name,
                        recipient.attempts(item.key, selection.states),
                    )
                    for item in certificates
                )),
            )
            for recipient, certificates in ready
        ),
    ]
    confirmation = hmac.new(
        key.encode() if isinstance(key, str) else key,
        json.dumps(payload, ensure_ascii=False).encode(),
        "sha256",
    ).hexdigest()
    confirmation_recipients = tuple(
        ReminderPreviewRecipient(
            recipient.recipient_type,
            mask_email(recipient.resolved_email) if recipient.resolved_email else None,
            tuple(item.preview for item in certificates),
            len(certificates),
            "ready",
        )
        for recipient, certificates in ready
    )
    return confirmation, None, confirmation_recipients


def _preview_recipient(
    recipient: ReminderRecipient, states: DeliveryStates,
) -> ReminderPreviewRecipient:
    certificates = tuple(
        replace(item.preview, status=recipient.state(item.key, states))
        for item in recipient.certificates[:30]
    )
    statuses = {recipient.state(item.key, states) for item in recipient.certificates}
    if len(statuses) == 1:
        status = next(iter(statuses))
    else:
        status = "partial" if "ready" in statuses else "blocked"
    return ReminderPreviewRecipient(
        recipient.recipient_type,
        mask_email(recipient.resolved_email) if recipient.resolved_email else None,
        certificates,
        len(recipient.certificates),
        status,
    )


def preview_expiry_reminder_job(
    *,
    confirmation_key: str | bytes,
    page: int = 1,
    page_size: int = 30,
    today: date | None = None,
    now: datetime | None = None,
) -> ReminderPreview:
    """Read the same eligible certificates and recipients as the scheduled job."""
    page = max(1, page)
    page_size = min(50, max(1, page_size))
    sending_enabled = not email_service.should_disable_email_sending()
    reminder_months = get_reminder_months()
    if not _reminders_enabled():
        return ReminderPreview(
            False, sending_enabled, reminder_months, None, 0, 0, 0, 0, (), None, page, page_size,
            "Utgångspåminnelser är avstängda i driftmiljön.",
        )

    selection = _build_reminder_selection(
        today=today or date.today(),
        now=now or datetime.now(timezone.utc),
        reminder_months=reminder_months,
        duplicate_guard_minutes=_get_duplicate_guard_minutes(),
    )
    confirmation, block_reason, confirmation_recipients = _manual_confirmation(
        selection, confirmation_key,
    )
    start = (page - 1) * page_size
    return ReminderPreview(
        True, sending_enabled, selection.reminder_months, selection.cutoff_date,
        selection.candidate_certificates, selection.skipped_current_month,
        selection.skipped_duplicate_guard, len(selection.recipients),
        tuple(
            _preview_recipient(recipient, selection.states)
            for recipient in selection.recipients[start : start + page_size]
        ),
        confirmation, page, page_size, block_reason, confirmation_recipients,
    )


def diagnose_expiry_reminder_certificate(
    certificate_id: int, *, today: date | None = None, now: datetime | None = None,
) -> ReminderCertificateDiagnostic:
    pdf = user_pdfs_table.c
    user = users_table.c
    with get_engine().connect() as conn:
        row = conn.execute(
            select(
                pdf.filename,
                pdf.categories,
                pdf.expires_on,
                pdf.reminder_key,
                pdf.last_expiry_reminder_month,
                pdf.last_expiry_reminder_sent_at,
                user.id.label("user_id"),
            )
            .select_from(user_pdfs_table.outerjoin(users_table, pdf.personnummer == user.personnummer))
            .where(pdf.id == certificate_id)
        ).one_or_none()
    if row is None:
        return ReminderCertificateDiagnostic(certificate_id, None, None, "Intyget hittades inte.")

    display_name = _certificate_display_name(row.filename, row.categories)
    if not _reminders_enabled():
        return ReminderCertificateDiagnostic(
            certificate_id, display_name, row.expires_on,
            "Utgångspåminnelser är avstängda i driftmiljön.",
        )

    today = today or date.today()
    now = now or datetime.now(timezone.utc)
    months = get_reminder_months()
    guard_minutes = _get_duplicate_guard_minutes()
    exclusion = _certificate_exclusion(
        row, today, _add_months_to_date(today, max(months, 24)), now,
        timedelta(minutes=guard_minutes),
    )
    if exclusion is not None:
        return ReminderCertificateDiagnostic(
            certificate_id, display_name, row.expires_on, _CERTIFICATE_EXCLUSION_REASONS[exclusion],
        )

    selection = _build_reminder_selection(
        today=today, now=now, reminder_months=months,
        duplicate_guard_minutes=guard_minutes, pdf_ids=(certificate_id,),
    )
    recipients = [
        recipient for recipient in selection.recipients
        if any(certificate.key == row.reminder_key for certificate in recipient.certificates)
    ]
    if not recipients:
        reason = "Ingen aktiv mottagare har valt en påminnelse för det här datumet."
    elif email_service.should_disable_email_sending():
        reason = "Intyget ingår i urvalet. E-postutskick är avstängda i driftmiljön."
    elif any(
        recipient.delivery_enabled and recipient.ready_certificates(selection.states)
        for recipient in recipients
    ):
        reason = "Intyget ingår i urvalet och har minst en mottagare som kan få en påminnelse."
    else:
        reason = "Ingen mottagare kan få ett nytt utskick nu. Se orsaken per mottagare."
    return ReminderCertificateDiagnostic(
        certificate_id, display_name, row.expires_on, reason,
        tuple(_preview_recipient(recipient, selection.states) for recipient in recipients[:30]),
        len(recipients),
    )


def _recipient_issue(
    selection: ReminderSelection,
    recipient: ReminderRecipient,
    reason: str | None = None,
) -> ReminderAdminIssue:
    reference = recipient.recipient_reference
    keys = {item.key for item in recipient.certificates}
    rows = {
        owner: [row for row in selection.rows_by_owner[owner] if row.reminder_key in keys]
        for owner in {item.owner_hash for item in recipient.certificates}
    }
    if recipient.recipient_type == "private":
        if reason is None:
            reason = _build_private_issue_reason(rows[reference][0].email)
        return _build_private_admin_issue(reference, reason, rows)

    if reason is None:
        reason = _build_supervisor_issue_reason(
            reference,
            selection.company_rows_by_reference.get(_normalize_reference_key(reference)),
        )
    if recipient.recipient_type == "extra":
        reason = f"Extra mottagare {recipient.recipient_id}. {reason}"
    return _build_supervisor_admin_issue(
        reference, reason, rows, selection.company_rows_by_reference,
    )


def _lock_company_links(
    conn: Connection, company_id: int, portal_login_id: int | None, people: set[str],
) -> None:
    member = company_users_table.c
    link = supervisor_connections_table.c
    conn.execute(
        select(member.id).where(member.company_id == company_id)
        .order_by(member.id).with_for_update(read=True)
    ).all()
    portal = get_company_portal_logins(conn, (company_id,)).get(company_id)
    if not portal or portal.login_id != portal_login_id:
        raise ReminderSelectionChanged
    aliases = portal_access_references(
        conn, portal.email_reference, company_id=company_id, lock=True,
    )
    conn.execute(
        select(link.id).where(
            link.supervisor_email.in_(aliases), link.user_personnummer.in_(people),
        ).order_by(link.id).with_for_update(read=True)
    ).all()


@contextmanager
def _delivery_guard(
    recipient: ReminderRecipient, certificates: list[ReminderCertificate],
    selection: ReminderSelection, now: datetime,
) -> Iterator[None]:
    """Håll kopplingar, mottagare och intyg stabila under själva mejlöverlämningen."""
    company_id = recipient.company_id
    if recipient.recipient_type != "private" and (
        company_id is None or recipient.portal_login_id is None
    ):
        raise ReminderSelectionChanged
    with get_engine().connect() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        else:
            # Samma låsordning som vid delning av intyg från företagsportalen.
            people = {item.owner_hash for item in certificates}
            user = users_table.c
            pdf = user_pdfs_table.c
            if company_id is not None:
                company = companies_table.c
                conn.execute(select(company.id).where(company.id == company_id).with_for_update())
            lock_private_account_writes(conn, *people)
            # Även den första ändringen av påminnelseval låser användarraden.
            conn.execute(
                select(user.id).where(user.personnummer.in_(people))
                .order_by(user.id).with_for_update(read=True)
            ).all()
            if company_id is not None:
                _lock_company_links(conn, company_id, recipient.portal_login_id, people)
            conn.execute(
                select(pdf.id).where(pdf.id.in_([item.preview.id for item in certificates]))
                .order_by(pdf.id).with_for_update(read=True)
            ).all()
        if not _recipient_is_current(recipient, certificates, selection, now=now):
            raise ReminderSelectionChanged
        yield


def _send_reminder_recipient(
    recipient: ReminderRecipient,
    certificates: list[ReminderCertificate],
    selection: ReminderSelection,
    now: datetime,
) -> bool:
    if recipient.resolved_email is None:
        raise ValueError("Mottagaren saknar en giltig e-postadress.")
    if recipient.recipient_type == "private":
        sent = email_service.send_certificate_expiry_summary_email(
            recipient.resolved_email,
            recipient.recipient_name,
            _sort_certificates([item.preview.summary() for item in certificates]),
            months=recipient.months,
            delivery_guard=_delivery_guard(recipient, certificates, selection, now),
        )
    elif recipient.portal_login_id is None:
        # Bara fristående äldre medlemsrader får en neutral påminnelse.
        if recipient.recipient_type != "supervisor":
            raise ReminderSelectionChanged
        sent = email_service.send_supervisor_expiry_notice(recipient.resolved_email)
    else:
        users: dict[str, SupervisorReminderGroup] = {}
        for item in certificates:
            entry = users.setdefault(
                item.owner_hash, {"user_name": item.owner_name, "certificates": []},
            )
            entry["certificates"].append(item.preview.summary())
        sent = email_service.send_supervisor_expiry_summary_email(
            recipient.resolved_email, recipient.recipient_name,
            _sort_supervisor_user_groups(users), months=recipient.months,
            delivery_guard=_delivery_guard(recipient, certificates, selection, now),
        )
    # Existing callers and test doubles can return None on a successful send.
    return sent is not False


def _recipient_is_current(
    recipient: ReminderRecipient,
    certificates: list[ReminderCertificate],
    selection: ReminderSelection,
    *,
    now: datetime,
) -> bool:
    expected = {item.preview.id: item for item in certificates}
    ids = list(expected)
    for offset in range(0, len(ids), 500):
        chunk = tuple(ids[offset : offset + 500])
        current = _build_reminder_selection(
            today=selection.today,
            now=now,
            reminder_months=selection.reminder_months,
            duplicate_guard_minutes=selection.duplicate_guard_minutes,
            pdf_ids=chunk,
            recheck=recipient,
        )
        if not any(
            current_recipient.recipient_type == recipient.recipient_type
            and current_recipient.recipient_id == recipient.recipient_id
            and current_recipient.company_id == recipient.company_id
            and current_recipient.portal_login_id == recipient.portal_login_id
            and current_recipient.months == recipient.months
            and current_recipient.resolved_email == recipient.resolved_email
            and current_recipient.recipient_name == recipient.recipient_name
            and {item.preview.id: item for item in current_recipient.certificates}
            == {pdf_id: expected[pdf_id] for pdf_id in chunk}
            for current_recipient in current.recipients
        ):
            return False
    return True


_RETRYABLE_DELIVERY_CODES = frozenset({
    "smtp_konfigurationsfel", "smtp_mottagare_avvisad",
    "smtp_utskicksfel", "smtp_anslutningsfel",
})


def _execute_reminder_selection(
    selection: ReminderSelection,
    *,
    run_id: int,
    now: datetime,
    started: float,
    manual: bool,
) -> ReminderJobResult:
    # Urvalet har en fast tidpunkt. Spärren för varje utskick räknas från dess utfall.
    def delivery_time() -> datetime:
        return now + timedelta(seconds=monotonic() - started)

    period = _current_reminder_month(selection.today)
    guard_since = (
        now - timedelta(minutes=selection.duplicate_guard_minutes)
        if selection.duplicate_guard_minutes else None
    )
    admin_issues: list[ReminderAdminIssue] = []
    error_codes: set[str] = set()
    sent_emails = {"private": 0, "supervisor": 0}
    unresolved = {"private": 0, "supervisor": 0}
    failed = uncertain = exhausted = skipped_concurrent = suppressed = skipped_changed = 0
    new_uncertain = previous_uncertain = 0

    _log_invalid_email_references(selection.invalid_email_references)
    for recipient in selection.recipients:
        if recipient.resolved_email is None or recipient.recipient_id is None:
            unresolved[recipient.audience] += 1
            if not manual:
                admin_issues.append(_recipient_issue(selection, recipient))
            continue
        if manual and not recipient.delivery_enabled:
            continue
        prior_states = {
            recipient.state(item.key, selection.states)
            for item in recipient.certificates
        }
        if "exhausted" in prior_states:
            exhausted += 1
        if "uncertain" in prior_states:
            previous_uncertain += 1
            uncertain += 1
        certificates = recipient.ready_certificates(selection.states)
        if not certificates:
            continue
        expected_certificates = {
            item.key: (item.preview.id, recipient.attempts(item.key, selection.states))
            for item in certificates
        }
        if not claim_deliveries(
            period, expected_certificates, recipient.recipient_type, recipient.recipient_id,
            run_id, delivery_time(), guard_since=guard_since, contact_key=recipient.contact_key,
        ):
            skipped_concurrent += 1
            continue
        try:
            if not _recipient_is_current(recipient, certificates, selection, now=now):
                raise ReminderSelectionChanged
            sent = _send_reminder_recipient(recipient, certificates, selection, now)
        except ReminderSelectionChanged:
            skipped_changed += 1
            error_codes.add("urval_andrat")
            finish_deliveries(run_id, status="released", now=delivery_time())
            continue
        except Exception as exc:
            code = exc.code if isinstance(exc, email_service.EmailDeliveryError) else None
            status = "failed" if code in _RETRYABLE_DELIVERY_CODES else "uncertain"
            error_codes.add(code if status == "failed" else "smtp_osakert")
            failed += 1
            if status == "uncertain":
                new_uncertain += 1
                if "uncertain" not in prior_states:
                    uncertain += 1
            if not manual:
                admin_issues.append(_recipient_issue(
                    selection, recipient,
                    f"Utskick misslyckades: {type(exc).__name__}: {exc}",
                ))
            logger.warning(
                "Utgångspåminnelse för %s #%s fick status %s.",
                recipient.recipient_type, recipient.recipient_id, status,
            )
        else:
            status = "accepted" if sent else "suppressed"
            if sent:
                sent_emails[recipient.audience] += 1
            else:
                suppressed += 1
                error_codes.add("utskick_avstangda")

        finish_deliveries(run_id, status=status, now=delivery_time())

    # Reload claims because another process can complete other recipients of
    # these same certificates while our run is active.
    keys = list({
        item.key for recipient in selection.recipients for item in recipient.certificates
    })
    final_states = load_delivery_states(period, keys, earliest_recent=now)
    incomplete_keys = {
        item.key
        for recipient in selection.recipients
        for item in recipient.certificates
        if recipient.state(item.key, final_states) != "accepted"
    }
    updated = _update_last_reminder_month(
        [key for key in keys if key not in incomplete_keys], period, delivery_time(),
    )
    if not manual:
        _send_admin_issue_report(
            admin_issues, today=selection.today, reminder_months=selection.reminder_months,
        )

    return ReminderJobResult(
        selection.candidate_certificates, selection.skipped_current_month,
        sent_emails["private"], sent_emails["supervisor"], updated, failed,
        unresolved["private"], unresolved["supervisor"], selection.skipped_duplicate_guard,
        uncertain, exhausted, skipped_concurrent, suppressed, skipped_changed,
        tuple(sorted(error_codes)),
        new_uncertain_emails=new_uncertain,
        previous_uncertain_emails=previous_uncertain,
    )


def run_expiry_reminder_job(
    *,
    today: date | None = None,
    reminder_months: int | None = None,
    duplicate_guard_minutes: int | None = None,
    now: datetime | None = None,
    expected_confirmation: str | None = None,
    confirmation_key: str | bytes | None = None,
    actor_id: int | None = None,
) -> ReminderJobResult:
    manual = confirmation_key is not None or expected_confirmation is not None
    if not _reminders_enabled():
        if manual:
            raise ReminderSelectionChanged("Utgångspåminnelser är avstängda i driftmiljön.")
        logger.info("Utgångspåminnelser är avstängda. Avslutar utan utskick.")
        return ReminderJobResult(0, 0, 0, 0, 0, 0, 0, 0)

    started = monotonic()
    now = now or datetime.now(timezone.utc)
    run_id = None if manual else start_expiry_reminder_run(now, manual=False, actor_id=None)
    error_code = "ogiltig_konfiguration"
    try:
        reminder_months = get_reminder_months() if reminder_months is None else reminder_months
        duplicate_guard_minutes = (
            _get_duplicate_guard_minutes()
            if duplicate_guard_minutes is None else duplicate_guard_minutes
        )
        error_code = "internt_fel"
        selection = _build_reminder_selection(
            today=today or date.today(),
            now=now,
            reminder_months=reminder_months,
            duplicate_guard_minutes=duplicate_guard_minutes,
        )
        if run_id is None:
            if confirmation_key is None or expected_confirmation is None:
                raise ReminderSelectionChanged("Förhandsgranska urvalet innan du kör utskicket.")
            confirmation, _, _ = _manual_confirmation(selection, confirmation_key)
            if confirmation is None or not hmac.compare_digest(
                confirmation.encode(), expected_confirmation.encode(),
            ):
                raise ReminderSelectionChanged("Urvalet har ändrats. Förhandsgranska det igen.")
            run_id = start_expiry_reminder_run(now, manual=True, actor_id=actor_id)
        result = _execute_reminder_selection(
            selection, run_id=run_id, now=now, started=started, manual=manual,
        )
    except Exception:
        if run_id is not None:
            finish_expiry_reminder_run(run_id, status="failed", result={"error_codes": [error_code]})
        raise

    finish_expiry_reminder_run(
        run_id, status="partial" if result.partial else "complete",
        result=asdict(result),
    )
    logger.info(
        "Utgångspåminnelsejobb klart: %s intyg, %s privatmejl, %s företagsmejl, %s uppdaterade intyg",
        result.candidate_certificates, result.sent_private_emails,
        result.sent_supervisor_emails, result.updated_certificates,
    )
    return result


def main() -> int:
    if not _reminders_enabled():
        logger.info("Utgångspåminnelser är avstängda. Avslutar utan utskick.")
        return 0

    create_database()
    try:
        result = run_expiry_reminder_job()
    except ReminderConfigurationError as exc:
        logger.error("Ogiltig konfiguration för utgångspåminnelser: %s", str(exc))
        return 1
    if result.partial:
        logger.warning(
            "Ofullständig påminnelsekörning. Kontrollera körhistoriken före nytt försök."
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


# Copyright (c) Liam Suorsa and Mika Suorsa
