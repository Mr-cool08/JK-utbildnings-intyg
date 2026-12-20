# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import os
import ssl
import time
from contextlib import AbstractContextManager, ExitStack, nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from email import policy
from email.errors import HeaderParseError
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from smtplib import (
    SMTP,
    SMTPAuthenticationError,
    SMTPException,
    SMTPNotSupportedError,
    SMTPRecipientsRefused,
    SMTPResponseException,
    SMTPServerDisconnected,
    SMTP_SSL,
)
from typing import Any, Literal, Mapping, Sequence
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

from flask import Flask, has_request_context, render_template, request
from jinja2 import StrictUndefined

from config_loader import emails_admin_only, is_dev_mode, load_environment
from functions.database import debug_directory
from functions.logging import configure_module_logger, mask_hash

import functions


logger = configure_module_logger(__name__)

load_environment()

SUPPORT_EMAIL = "support@utbildningsintyg.se"
SMTP_CONNECT_MAX_ATTEMPTS = 3

# Bakgrundsjobb skickar också mejl och har ingen Flask-kontext.
_mail_app = Flask(__name__, static_folder=None)
_mail_app.jinja_env.undefined = StrictUndefined


@dataclass(frozen=True)
class SMTPSettings:
    server: str
    port: int
    user: str
    password: str
    timeout: int
    from_address: str


class EmailDeliveryError(RuntimeError):
    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


def load_smtp_settings() -> SMTPSettings:
    """Read SMTP configuration from environment variables."""

    smtp_server = os.getenv("smtp_server")
    smtp_user = os.getenv("smtp_user")
    smtp_password = os.getenv("smtp_password")
    smtp_from = os.getenv("smtp_from") or smtp_user

    try:
        smtp_port = int(os.getenv("smtp_port", "587"))
        smtp_timeout = int(os.getenv("smtp_timeout", "10"))
    except ValueError:
        raise EmailDeliveryError(
            "smtp_konfigurationsfel", "SMTP-porten och tidsgränsen måste vara heltal."
        ) from None
    if not 0 < smtp_port <= 65535 or smtp_timeout <= 0:
        raise EmailDeliveryError("smtp_konfigurationsfel", "Ogiltig SMTP-port eller tidsgräns.")

    if not (smtp_server and smtp_user and smtp_password):
        raise EmailDeliveryError(
            "smtp_konfigurationsfel", "Saknar env: smtp_server, smtp_user eller smtp_password"
        )

    try:
        normalized_from = normalize_valid_email(smtp_from)
    except ValueError as exc:
        raise EmailDeliveryError(
            "smtp_konfigurationsfel", "Ogiltig avsändaradress. Ange en giltig smtp_from."
        ) from exc

    return SMTPSettings(
        server=smtp_server,
        port=smtp_port,
        user=smtp_user,
        password=smtp_password,
        timeout=smtp_timeout,
        from_address=normalized_from,
    )


def normalize_valid_email(address: str) -> str:
    """Normalize an email address and ensure it appears valid."""

    normalized = functions.normalize_email(address)
    if "@" not in normalized:
        raise ValueError("Ogiltig e-postadress.")

    local_part, _, domain = normalized.partition("@")
    if not local_part or not domain:
        raise ValueError("Ogiltig e-postadress.")

    if domain.startswith("-") or domain.endswith("-") or ".." in domain:
        raise ValueError("Ogiltig e-postadress.")

    return normalized


def single_mailbox(value: str) -> str:
    """Accept one plain address without a display name or additional recipients."""
    address = normalize_valid_email(value)
    if (
        len(address) > 254
        or address.count("@") != 1
        or any(char.isspace() or not char.isprintable() for char in address)
    ):
        raise ValueError("Ogiltig e-postadress.")
    try:
        if Address(addr_spec=address).addr_spec != address:
            raise ValueError("Ogiltig e-postadress.")
    except (HeaderParseError, IndexError):
        raise ValueError("Ogiltig e-postadress.") from None
    return address


def _recipient_delivery_error(refused: Mapping[str, tuple[int, bytes]]) -> EmailDeliveryError:
    return EmailDeliveryError(
        "smtp_mottagare_avvisad",
        "E-postservern accepterade inte mottagaren.",
        retryable=any(400 <= status < 500 for status, _ in refused.values()),
    )


def send_email_message(
    msg: EmailMessage, normalized_recipient: str, settings: SMTPSettings,
    *, delivery_guard: AbstractContextManager[None] | None = None,
) -> None:
    """Send ``msg`` to ``normalized_recipient`` using ``settings``."""

    context = ssl.create_default_context()
    recipient_mask = mask_hash(functions.hash_value(normalized_recipient))
    masked_user = mask_hash(functions.hash_value(settings.user))

    def _send_using_connection(smtp: SMTP, use_ssl: bool) -> None:
        smtp.ehlo()
        if not use_ssl:
            smtp.starttls(context=context)
            logger.debug("SMTP STARTTLS initierad med kontext")
            smtp.ehlo()

        smtp.login(settings.user, settings.password)
        logger.debug("SMTP inloggning lyckades för %s", masked_user)

        try:
            # Håll eventuella behörighetslås bara under själva SMTP-överlämningen.
            with delivery_guard if delivery_guard is not None else nullcontext():
                refused = smtp.send_message(
                    msg,
                    from_addr=settings.from_address,
                    to_addrs=[normalized_recipient],
                )
        except (SMTPRecipientsRefused, SMTPResponseException):
            # The server gave a definite negative response.
            raise
        except OSError as exc:
            # The acknowledgement may have been lost after the server accepted the data.
            logger.warning("SMTP-utskickets resultat är okänt för %s.", recipient_mask)
            raise EmailDeliveryError(
                "smtp_osakert", "E-postserverns svar på utskicket kunde inte bekräftas."
            ) from exc
        logger.debug("SMTP avvisade %d mottagare", len(refused))
        if refused:
            raise SMTPRecipientsRefused(refused)

    try:
        use_ssl = settings.port == 465
        logger.info(
            "Förbereder utskick till %s via %s:%s (%s, timeout %ss)",
            recipient_mask,
            settings.server,
            settings.port,
            "SSL" if use_ssl else "STARTTLS",
            settings.timeout,
        )

        connection = ExitStack()
        smtp = connection.enter_context(
            _open_smtp_connection_with_retries(settings, context)
        )
        try:
            _send_using_connection(smtp, use_ssl)
        finally:
            # A failed QUIT must not replace the message delivery outcome.
            try:
                connection.close()
            except OSError:
                logger.warning("SMTP-sessionen kunde inte avslutas normalt.")

        logger.debug(
            "Meddelande-ID för utskick till %s: %s",
            recipient_mask,
            msg["Message-ID"],
        )

    except SMTPAuthenticationError as exc:
        logger.error("SMTP login failed for %s", masked_user)
        raise EmailDeliveryError(
            "smtp_konfigurationsfel",
            "SMTP-inloggning misslyckades",
            retryable=400 <= exc.smtp_code < 500,
        ) from exc
    except SMTPRecipientsRefused as exc:
        logger.error("SMTP server refused recipients: %s", recipient_mask)
        raise _recipient_delivery_error(exc.recipients) from exc
    except (SMTPNotSupportedError, ssl.SSLCertVerificationError) as exc:
        logger.error("SMTP-anslutningens säkerhetsinställningar är ogiltiga.")
        raise EmailDeliveryError(
            "smtp_konfigurationsfel", "SMTP-anslutningens säkerhetsinställningar är ogiltiga."
        ) from exc
    except SMTPServerDisconnected as exc:
        logger.error("Server closed the connection during SMTP session")
        raise EmailDeliveryError(
            "smtp_anslutningsfel", "Det gick inte att skicka e-post", retryable=True
        ) from exc
    except SMTPResponseException as exc:
        logger.error("SMTP avvisade utskicket med statuskod %s.", exc.smtp_code)
        raise EmailDeliveryError(
            "smtp_utskicksfel",
            "Det gick inte att skicka e-post",
            retryable=400 <= exc.smtp_code < 500,
        ) from exc
    except SMTPException as exc:
        logger.error("SMTP error when sending to %s", recipient_mask)
        raise EmailDeliveryError("smtp_utskicksfel", "Det gick inte att skicka e-post") from exc
    except OSError as exc:
        logger.error("Connection error to email server")
        raise EmailDeliveryError(
            "smtp_anslutningsfel", "Det gick inte att ansluta till e-postservern", retryable=True
        ) from exc


def open_smtp_connection(settings: SMTPSettings, context: ssl.SSLContext) -> SMTP:
    """Open an SMTP connection with the correct TLS mode for ``settings``."""

    if settings.port == 465:
        return SMTP_SSL(
            settings.server,
            settings.port,
            timeout=settings.timeout,
            context=context,
        )

    return SMTP(settings.server, settings.port, timeout=settings.timeout)


def _open_smtp_connection_with_retries(
    settings: SMTPSettings, context: ssl.SSLContext
) -> SMTP:
    """Retry transient SMTP connection setup failures a few times."""

    max_attempts = max(SMTP_CONNECT_MAX_ATTEMPTS, 1)
    for attempt in range(1, max_attempts + 1):
        try:
            return open_smtp_connection(settings, context)
        except OSError:
            if attempt == max_attempts:
                raise

            wait_seconds = attempt
            logger.warning(
                "SMTP-anslutning till %s:%s misslyckades. "
                "Försöker igen om %s sekund(er) (%s/%s).",
                settings.server,
                settings.port,
                wait_seconds,
                attempt,
                max_attempts,
            )
            time.sleep(wait_seconds)

    raise RuntimeError("SMTP-anslutning kunde inte initieras.")


def should_disable_email_sending() -> bool:
    """Return True when outbound emails should be disabled."""

    disable_emails = os.getenv("DISABLE_EMAILS", "").strip().lower()
    return disable_emails in {"1", "true", "yes", "on"}


def email_delivery_mode(recipient: str) -> Literal["disabled", "local", "smtp"]:
    """Totalstopp går före adminutskick, som i sin tur går före debugläget."""
    if should_disable_email_sending():
        return "disabled"
    if emails_admin_only():
        admins = os.getenv("ADMIN_EMAIL", "").split(",")
        address = recipient.strip().lower()
        if not address or not any(address == admin.strip().lower() for admin in admins):
            return "disabled"
        return "smtp"
    return "local" if is_dev_mode() else "smtp"


def send_email(
    recipient_email: str,
    subject: str,
    html_body: str,
    attachments: Sequence[tuple[str, bytes]] | None = None,
    attachment_content_ids: Sequence[str] | None = None,
    *,
    delivery_guard: AbstractContextManager[None] | None = None,
) -> bool:
    """Returnera True för accepterad leverans eller ett lokalt sparat testmejl."""

    normalized_email = normalize_valid_email(recipient_email)
    recipient_mask = mask_hash(functions.hash_value(normalized_email))
    logger.info(
        "Förbereder e-post till %s (bilagor: %s)",
        recipient_mask,
        len(attachments) if attachments else 0,
    )

    if attachment_content_ids is not None and len(attachment_content_ids) != len(
        attachments or ()
    ):
        raise ValueError("Antalet bilage-ID:n måste motsvara antalet bilagor.")

    mode = email_delivery_mode(normalized_email)
    if mode == "disabled":
        logger.info("E-postutskick till %s är avstängda.", recipient_mask)
        return False

    settings = load_smtp_settings() if mode == "smtp" else None
    msg = EmailMessage(policy=policy.SMTP.clone(max_line_length=1000))
    msg["Subject"] = subject
    msg["From"] = settings.from_address if settings else "utbildningsintyg@example.test"
    msg["To"] = normalized_email
    msg["Message-ID"] = make_msgid()
    msg["Date"] = format_datetime(datetime.now(timezone.utc))
    msg.set_content(html_body, subtype="html")

    if attachments:
        for index, (filename, content) in enumerate(attachments):
            content_id = (
                attachment_content_ids[index]
                if attachment_content_ids is not None
                else None
            )
            attachment_headers = {"cid": content_id} if content_id else {}
            msg.add_attachment(
                content,
                maintype="application",
                subtype="pdf",
                filename=filename,
                **attachment_headers,
            )

    if settings is None:
        # Spara även bilagor och aktiveringslänkar, men aldrig i loggen.
        outbox = debug_directory() / "post"
        outbox.mkdir(parents=True, exist_ok=True)
        filename = f"{datetime.now():%Y%m%d-%H%M%S}-{uuid4().hex}.eml"
        payload = msg.as_bytes()
        with delivery_guard if delivery_guard is not None else nullcontext():
            (outbox / filename).write_bytes(payload)
        logger.info("Testmejl sparat i den lokala brevlådan.")
        return True

    if delivery_guard is None:
        send_email_message(msg, normalized_email, settings)
    else:
        send_email_message(msg, normalized_email, settings, delivery_guard=delivery_guard)
    logger.info("E-post accepterad av SMTP för %s", recipient_mask)
    return True


def render_email(
    template_name: str,
    title: str,
    *,
    accent_color: str = "#0f766e",
    footer_text: str = (
        "Detta är ett automatiskt meddelande från utbildningsintyg.se. "
        "Svara inte på detta e-postmeddelande."
    ),
    **values: Any,
) -> str:
    """Rendera hela mejlet med Flasks automatiska HTML-kodning."""
    with _mail_app.app_context():
        return render_template(
            template_name,
            title=title,
            accent_color=accent_color,
            footer_text=footer_text,
            support_email=SUPPORT_EMAIL,
            **values,
        )


def _debug_origin() -> str:
    # Bygg adressen av kända lokala värdar och en numerisk port.
    fallback = f"http://127.0.0.1:{os.getenv('PORT') or '8000'}"
    if not has_request_context():
        return fallback
    try:
        parts = urlsplit(request.host_url)
        port = parts.port
    except ValueError:
        return fallback
    host = {"localhost": "localhost", "127.0.0.1": "127.0.0.1", "::1": "[::1]"}.get(
        parts.hostname or ""
    )
    if not host or parts.username is not None or parts.password is not None:
        return fallback
    scheme = "https" if parts.scheme == "https" else "http"
    return f"{scheme}://{host}:{port:d}" if port else f"{scheme}://{host}"


def build_app_url(path: str) -> str:
    if is_dev_mode():
        base_url = _debug_origin()
    else:
        base_url = (os.getenv("BASE_URL") or "").strip() or "https://utbildningsintyg.se"
    normalized_base_url = f"{base_url.rstrip('/')}/"
    return urljoin(normalized_base_url, path.lstrip("/"))


def send_creation_email(to_email: str, link: str, *, expires_at: datetime | None = None) -> bool:
    """Send an account creation email containing ``link``."""

    deadline = expires_at.astimezone(timezone.utc) if expires_at is not None else None
    body = render_email(
        "create_account.html",
        "Skapa ditt konto",
        accent_color="#07b91f",
        url=link,
        label="Skapa konto",
        deadline=deadline,
    )
    return send_email(to_email, "Skapa ditt konto", body)


def send_password_reset_email(
    to_email: str, link: str, *, validity_minutes: int | None = None,
) -> bool:
    """Skicka länk för att återställa lösenordet."""

    body = render_email(
        "reset_password.html",
        "Återställ ditt lösenord",
        accent_color="#2563eb",
        url=link,
        label="Återställ lösenord",
        validity="48 timmar" if validity_minutes is None else f"{validity_minutes} minuter",
    )
    return send_email(to_email, "Återställ ditt lösenord", body)


def send_account_deletion_email(to_email: str, username: str | None = None) -> bool:
    """Skicka bekräftelse på att ett konto har raderats."""

    body = render_email(
        "account_deleted.html",
        "Ditt konto har raderats",
        accent_color="#ef4444",
        display_name=(username or "").strip() or "ditt konto",
    )
    return send_email(to_email, "Ditt konto har raderats", body)


def send_organization_link_approved_email(to_email: str, company_name: str) -> bool:
    """Skicka besked om godkänd organisationskoppling."""

    company = (company_name or "").strip() or "organisationen"
    body = render_email(
        "organization_link.html",
        "Din organisationskoppling är godkänd",
        accent_color="#15803d",
        company=company,
        approved=True,
    )
    return send_email(to_email, f"Kopplingen till {company} är godkänd", body)


def send_organization_link_rejected_email(to_email: str, company_name: str) -> bool:
    """Skicka besked om avslagen organisationskoppling."""

    company = (company_name or "").strip() or "organisationen"
    body = render_email(
        "organization_link.html",
        "Din organisationskoppling avslogs",
        accent_color="#b91c1c",
        company=company,
        approved=False,
    )
    return send_email(to_email, f"Kopplingen till {company} avslogs", body)


def send_certificate_expiry_summary_email(
    to_email: str,
    recipient_name: str,
    expiring_certificates: Sequence[dict[str, str]],
    *,
    delivery_guard: AbstractContextManager[None],
    months: int = 6,
) -> bool:
    """Skicka samlingsmejl om intyg som snart går ut till ett privatkonto."""
    if delivery_guard is None:
        raise ValueError("En privat sammanfattning kräver behörighetskontroll.")
    title = "Intyg som snart går ut"
    body = render_email(
        "certificate_expiry.html",
        title,
        accent_color="#b45309",
        recipient=(recipient_name or "").strip() or "där",
        certificates=expiring_certificates,
        url=build_app_url("/dashboard"),
        label="Öppna dashboard",
    )
    return send_email(to_email, title, body, delivery_guard=delivery_guard)


_SUPERVISOR_EXPIRY_TITLE = "Påminnelse om att kontrollera intyg"


def _supervisor_expiry_body(
    company: str | None = None, users: Sequence[dict[str, Any]] = (),
) -> str:
    return render_email(
        "supervisor_expiry.html", _SUPERVISOR_EXPIRY_TITLE,
        url=build_app_url("/foretagskonto"), label="Öppna företagskonto",
        company=company, users=users,
    )


def send_supervisor_expiry_notice(to_email: str) -> bool:
    """Skicka enbart portallänken till en äldre, fristående företagsadress."""
    return send_email(to_email, _SUPERVISOR_EXPIRY_TITLE, _supervisor_expiry_body())


def send_supervisor_expiry_summary_email(
    to_email: str,
    company_name: str,
    expiring_by_user: Sequence[dict[str, Any]],
    *,
    delivery_guard: AbstractContextManager[None],
    months: int = 6,
) -> bool:
    """Skicka intygsuppgifter endast med behörighetskontroll vid överlämningen."""
    if delivery_guard is None:
        raise ValueError("En företagssammanfattning kräver behörighetskontroll.")
    body = _supervisor_expiry_body(company=company_name, users=expiring_by_user)
    return send_email(to_email, _SUPERVISOR_EXPIRY_TITLE, body, delivery_guard=delivery_guard)


def send_pdf_share_email(
    recipient_email: str,
    attachments: Sequence[tuple[str, bytes]],
    sender_name: str,
    owner_name: str | None = None,
    category_labels: Sequence[Sequence[str]] | None = None,
    *,
    delivery_guard: AbstractContextManager[None] | None = None,
) -> bool:
    """Send shared certificate emails with ``attachments``."""

    if not attachments:
        raise ValueError("Minst ett intyg krävs för delning.")
    if category_labels is not None and len(category_labels) != len(attachments):
        raise ValueError("Varje intyg måste ha motsvarande kategoriinformation.")

    sender_label = sender_name.strip() or "Ett standardkonto"
    owner_label = (owner_name or "").strip()
    attachment_content_ids = [
        make_msgid(idstring=f"intyg-{index + 1}", domain="utbildningsintyg.se")
        for index in range(len(attachments))
    ]

    certificate_sections = []
    for index, (filename, _) in enumerate(attachments):
        labels = category_labels[index] if category_labels is not None else ()
        heading = " · ".join(label.strip() for label in labels if label.strip())
        certificate_sections.append({
            "heading": heading or "Okategoriserade intyg",
            "filename": filename,
            "content_id": attachment_content_ids[index].strip("<>"),
        })

    subject_prefix = "Delade" if len(attachments) > 1 else "Delat"
    if owner_label:
        subject = f"{subject_prefix} intyg för {owner_label} från {sender_label}"
    else:
        subject = f"{subject_prefix} intyg från {sender_label}"

    body_html = render_email(
        "share_certificates.html",
        subject,
        accent_color="#a40ee9",
        sender=sender_label,
        owner=owner_label,
        certificates=certificate_sections,
    )
    return send_email(
        recipient_email,
        subject,
        body_html,
        attachments=attachments,
        attachment_content_ids=attachment_content_ids,
        delivery_guard=delivery_guard,
    )


def send_application_rejection_email(to_email: str, company_name: str, reason: str) -> bool:
    """Skicka besked om avslagen ansökan."""

    company_label = (company_name or "").strip() or "företaget"
    body = render_email(
        "application_rejected.html",
        "Din ansökan blev avslagen",
        accent_color="#ff0000",
        company=company_label,
        reason=reason,
    )
    return send_email(to_email, f"Ansökan avslogs för {company_label}", body)


def new_application_email_to_support(account_type: str) -> bool:
    """Meddela supporten om en ny ansökan."""

    body = render_email(
        "new_application.html",
        "Ny ansökan om konto",
        accent_color="#2563eb",
        account_type=account_type,
    )
    return send_email(SUPPORT_EMAIL, f"Ny ansökan om konto för {account_type}", body)


# © 2026 Liam Suorsa. All rights reserved.
