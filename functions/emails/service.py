# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import os
import ssl
import time
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from html import escape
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
from typing import Any, Mapping, Sequence
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

from flask import has_request_context, request

from config_loader import is_dev_mode, load_environment
from functions.database import debug_directory
from functions.logging import configure_module_logger, mask_hash

import functions


logger = configure_module_logger(__name__)

load_environment()

SUPPORT_EMAIL = "support@utbildningsintyg.se"
SMTP_CONNECT_MAX_ATTEMPTS = 3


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


def _recipient_delivery_error(refused: Mapping[str, tuple[int, bytes]]) -> EmailDeliveryError:
    return EmailDeliveryError(
        "smtp_mottagare_avvisad",
        "E-postservern accepterade inte mottagaren.",
        retryable=any(400 <= status < 500 for status, _ in refused.values()),
    )


def send_email_message(
    msg: EmailMessage, normalized_recipient: str, settings: SMTPSettings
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


def send_email(
    recipient_email: str,
    subject: str,
    html_body: str,
    attachments: Sequence[tuple[str, bytes]] | None = None,
    attachment_content_ids: Sequence[str] | None = None,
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

    if should_disable_email_sending():
        logger.info("E-postutskick är avstängt i aktuell miljö; hoppar över sändning")
        return False

    settings = None if is_dev_mode() else load_smtp_settings()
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
        (outbox / filename).write_bytes(msg.as_bytes())
        logger.info("Testmejl sparat i den lokala brevlådan.")
        return True

    send_email_message(msg, normalized_email, settings)
    logger.info("E-post accepterad av SMTP för %s", recipient_mask)
    return True


def format_email_html(
    title: str,
    content_html: str,
    accent_color: str = "#0f766e",
    footer_text: str = (
        "Detta är ett automatiskt meddelande från utbildningsintyg.se. "
        "Svara inte på detta e-postmeddelande."
    ),
) -> str:
    """Wrap HTML content in a shared, styled email layout."""
    safe_title = escape(title)
    safe_footer = escape(footer_text)
    return f"""
        <html>
            <body style='margin:0;padding:0;background-color:#f4f7fb;'>
                <table role='presentation' cellpadding='0' cellspacing='0' width='100%' style='background-color:#f4f7fb;padding:24px 0;'>
                    <tr>
                        <td align='center'>
                            <table role='presentation' cellpadding='0' cellspacing='0' width='600' style='width:600px;max-width:100%;background-color:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 6px 18px rgba(15,23,42,0.08);'>
                                <tr>
                                    <td style='background-color:{accent_color};padding:24px 32px;'>
                                        <h1 style='margin:0;font-family:Arial,sans-serif;font-size:22px;line-height:1.3;color:#ffffff;'>{safe_title}</h1>
                                    </td>
                                </tr>
                                <tr>
                                    <td style='padding:28px 32px;font-family:Arial,sans-serif;color:#1f2937;font-size:15px;line-height:1.6;'>
                                        {content_html}
                                    </td>
                                </tr>
                                <tr>
                                    <td style='padding:20px 32px;background-color:#f8fafc;border-top:1px solid #e2e8f0;font-family:Arial,sans-serif;font-size:12px;color:#64748b;text-align:center;'>
                                        {safe_footer}
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>
                </table>
            </body>
        </html>
    """


def _render_action_button(url: str, label: str) -> str:
    safe_url = escape(url, quote=True)
    safe_label = escape(label)
    return (
        "<table role='presentation' cellspacing='0' cellpadding='0' style='margin:16px 0 8px;'>"
        "<tr>"
        "<td align='center' style='border-radius:6px;' bgcolor='#0f766e'>"
        f"<a href='{safe_url}' "
        "style='display:inline-block;padding:12px 20px;font-family:Arial,sans-serif;"
        "font-size:15px;color:#ffffff;text-decoration:none;font-weight:bold;'>"
        f"{safe_label}</a>"
        "</td>"
        "</tr>"
        "</table>"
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

    safe_link = escape(link, quote=True)
    validity = ""
    if expires_at is not None:
        deadline = expires_at.astimezone(timezone.utc)
        validity = f"<p>Länken gäller till {deadline:%Y-%m-%d kl. %H.%M} UTC.</p>"
    content = (
        "<p>Hej,</p>"
        "<p>Vi har tagit emot en begäran om att skapa ett konto. "
        "Klicka på knappen nedan för att komma igång.</p>"
        f"{_render_action_button(link, 'Skapa konto')}"
        "<p>Om knappen inte fungerar kan du kopiera länken:</p>"
        f"<p><a href='{safe_link}'>{safe_link}</a></p>"
        f"{validity}"
        "<p>Om du inte begärde detta e-postmeddelande kan du ignorera det.</p>"
    )

    body = format_email_html("Skapa ditt konto", content, accent_color="#07b91f")
    return send_email(to_email, "Skapa ditt konto", body)


def send_password_reset_email(
    to_email: str, link: str, *, validity_minutes: int | None = None,
) -> bool:
    """Send a password reset email containing ``link``."""

    validity = "48 timmar" if validity_minutes is None else f"{validity_minutes} minuter"
    safe_link = escape(link, quote=True)
    content = (
        "<p>Hej,</p>"
        "<p>Du har begärt att återställa ditt lösenord. "
        "Använd knappen nedan för att välja ett nytt lösenord.</p>"
        f"{_render_action_button(link, 'Återställ lösenord')}"
        "<p>Om knappen inte fungerar kan du kopiera länken:</p>"
        f"<p><a href='{safe_link}'>{safe_link}</a></p>"
        f"<p>Länken är giltig i {validity}. Om du inte begärde detta kan du ignorera meddelandet.</p>"
    )

    body = format_email_html("Återställ ditt lösenord", content, accent_color="#2563eb")
    return send_email(to_email, "Återställ ditt lösenord", body)


def send_account_deletion_email(to_email: str, username: str | None = None) -> bool:
    """Return whether SMTP accepted the account deletion notification."""

    stripped = username.strip() if username is not None else ""
    display_name = escape(stripped) if stripped else "ditt konto"
    content = (
        "<p>Hej,</p>"
        f"<p>Vi vill informera dig om att {display_name} hos utbildningsintyg.se har raderats.</p>"
        "<p>Om detta inte stämmer, kontakta vår support på "
        f"<a href='mailto:{SUPPORT_EMAIL}'>{SUPPORT_EMAIL}</a>.</p>"
        "<p>Tack för att du har använt utbildningsintyg.se.</p>"
    )

    body = format_email_html("Ditt konto har raderats", content, accent_color="#ef4444")
    return send_email(to_email, "Ditt konto har raderats", body)


def send_organization_link_approved_email(to_email: str, company_name: str) -> bool:
    """Skicka besked om godkänd organisationskoppling."""

    company_label = (company_name or "").strip() or "organisationen"
    safe_company = escape(company_label)
    subject = f"Kopplingen till {company_label} \u00e4r godk\u00e4nd"
    content = (
        "<p>Hej,</p>"
        f"<p>Din koppling till {safe_company} har godk\u00e4nts.</p>"
        "<p>Logga in p\u00e5 ditt privatkonto f\u00f6r att se kopplingen. Om kontot v\u00e4ntar p\u00e5 "
        "aktivering beh\u00f6ver du aktivera det f\u00f6rst.</p>"
        "<p>Har du fr\u00e5gor \u00e4r du v\u00e4lkommen att kontakta support.</p>"
    )
    body = format_email_html(
        "Din organisationskoppling \u00e4r godk\u00e4nd",
        content,
        accent_color="#15803d",
    )
    return send_email(to_email, subject, body)


def send_organization_link_rejected_email(to_email: str, company_name: str) -> bool:
    """Skicka besked om avslagen organisationskoppling."""

    company_label = (company_name or "").strip() or "organisationen"
    safe_company = escape(company_label)
    subject = f"Kopplingen till {company_label} avslogs"
    content = (
        "<p>Hej,</p>"
        f"<p>Din f\u00f6rfr\u00e5gan om koppling till {safe_company} har avslagits.</p>"
        "<p>Om du anser att det blivit fel kan du kontakta organisationen eller v\u00e5r support.</p>"
    )
    body = format_email_html(
        "Din organisationskoppling avslogs",
        content,
        accent_color="#b91c1c",
    )
    return send_email(to_email, subject, body)


def send_certificate_expiry_summary_email(
    to_email: str,
    recipient_name: str,
    expiring_certificates: Sequence[dict[str, str]],
    *,
    months: int = 6,
) -> bool:
    """Skicka samlingsmejl om intyg som snart går ut till ett privatkonto."""

    safe_name = escape((recipient_name or "").strip() or "där")
    month_text = f"{months} månader" if months != 1 else "1 månad"
    item_list = "".join(
        (
            "<li><strong>"
            f"{escape(certificate.get('display_name', 'Intyg'))}"
            "</strong> – går ut "
            f"{escape(certificate.get('expires_on', 'okänt datum'))}</li>"
        )
        for certificate in expiring_certificates
    )
    content = (
        f"<p>Hej {safe_name},</p>"
        f"<p>Följande intyg förfaller inom kort:</p>"
        f"<ul>{item_list}</ul>"
        "<p>Logga in för att se dina intyg:</p>"
        f"{_render_action_button(build_app_url('/dashboard'), 'Öppna dashboard')}"
    )
    body = format_email_html(
        "Intyg som snart går ut",
        content,
        accent_color="#b45309",
    )
    return send_email(to_email, "Intyg som snart går ut", body)


def send_supervisor_expiry_summary_email(
    to_email: str,
    company_name: str,
    expiring_by_user: Sequence[dict[str, Any]],
    *,
    months: int = 6,
) -> bool:
    """Skicka samlingsmejl om intyg som snart går ut till ett företagskonto."""

    safe_company = escape((company_name or "").strip() or "företagskontot")
    month_text = f"{months} månader" if months != 1 else "1 månad"
    user_sections = []
    for user_entry in expiring_by_user:
        safe_user_name = escape(str(user_entry.get("user_name", "Anslutet konto")))
        certificates = user_entry.get("certificates", [])
        certificate_list = "".join(
            (
                "<li><strong>"
                f"{escape(certificate.get('display_name', 'Intyg'))}"
                "</strong> – går ut "
                f"<div style='color:red'>{escape(certificate.get('expires_on', 'okänt datum'))}</div></li>"
            )
            for certificate in certificates
        )
        user_sections.append(
            f"<p><strong>{safe_user_name}</strong></p><ul>{certificate_list}</ul>"
        )

    content = (
        "<p>Hej,</p>"
        f"<p>Följande intyg för {safe_company} förfaller inom kort:</p>"
        f"{''.join(user_sections)}"
        "<p>Logga in på företagskontot:</p>"
        f"{_render_action_button(build_app_url('/foretagskonto'), 'Öppna företagskonto')}"
    )
    body = format_email_html(
        "Intyg för anslutna konton som snart går ut",
        content,
        accent_color="#0f766e",
    )
    return send_email(
        to_email,
        "Intyg för anslutna konton som snart går ut",
        body,
    )


def send_pdf_share_email(
    recipient_email: str,
    attachments: Sequence[tuple[str, bytes]],
    sender_name: str,
    owner_name: str | None = None,
    category_labels: Sequence[Sequence[str]] | None = None,
) -> None:
    """Send shared certificate emails with ``attachments``."""

    if not attachments:
        raise ValueError("Minst ett intyg krävs för delning.")
    if category_labels is not None and len(category_labels) != len(attachments):
        raise ValueError("Varje intyg måste ha motsvarande kategoriinformation.")

    sender_label = sender_name.strip() or "Ett standardkonto"
    owner_label = (owner_name or "").strip()
    safe_sender = escape(sender_label)
    safe_owner = escape(owner_label) if owner_label else None
    attachment_content_ids = [
        make_msgid(idstring=f"intyg-{index + 1}", domain="utbildningsintyg.se")
        for index in range(len(attachments))
    ]

    certificate_sections = []
    for index, (filename, _) in enumerate(attachments):
        labels = category_labels[index] if category_labels is not None else ()
        safe_categories = [escape(label.strip()) for label in labels if label.strip()]
        category_heading = " · ".join(safe_categories) or "Okategoriserade intyg"
        safe_filename = escape(filename)
        content_id_reference = escape(
            attachment_content_ids[index].strip("<>"),
            quote=True,
        )
        certificate_sections.append(
            "<div style='margin:20px 0;'>"
            f"<h2 style='margin:0 0 8px;font-family:Arial,sans-serif;font-size:18px;"
            f"line-height:1.4;color:#4c1d95;'>{category_heading}</h2>"
            f"<p style='margin:0;'><a href='cid:{content_id_reference}' "
            "style='color:#6d28d9;font-weight:bold;text-decoration:underline;'>"
            f"{safe_filename}</a></p>"
            "</div>"
        )

    certificate_list = "".join(certificate_sections)

    subject_prefix = "Delade" if len(attachments) > 1 else "Delat"
    if owner_label:
        subject = f"{subject_prefix} intyg för {owner_label} från {sender_label}"
    else:
        subject = f"{subject_prefix} intyg från {sender_label}"

    if len(attachments) == 1:
        if safe_owner:
            sharing_line = f"<p><strong>{safe_sender}</strong> delar <strong>{safe_owner}</strong>s intyg med dig via utbildningsintyg.se.</p>"
        else:
            sharing_line = f"<p><strong>{safe_sender}</strong> har delat ett intyg med dig via utbildningsintyg.se.</p>"
        content = (
            "<p>Hej,</p>"
            + sharing_line
            + "<p>Intyget följer nedan med sin kategori som rubrik. "
            "Klicka på filnamnet för att öppna bilagan.</p>"
            + certificate_list
            + "<p>Har du inte begärt detta intyg kan du ignorera detta "
            "e-postmeddelande.</p>"
        )
    else:
        if safe_owner:
            sharing_line = f"<p><strong>{safe_sender}</strong> delar intyg som tillhör <strong>{safe_owner}</strong> med dig via utbildningsintyg.se.</p>"
        else:
            sharing_line = f"<p><strong>{safe_sender}</strong> har delat flera intyg med dig via utbildningsintyg.se.</p>"
        content = (
            "<p>Hej,</p>"
            + sharing_line
            + "<p>Intygen följer nedan med sin kategori som rubrik. "
            "Klicka på ett filnamn för att öppna bilagan.</p>"
            + certificate_list
            + "<p>Har du inte begärt dessa intyg kan du ignorera detta "
            "e-postmeddelande.</p>"
        )

    body_html = format_email_html(subject, content, accent_color="#a40ee9")
    send_email(
        recipient_email,
        subject,
        body_html,
        attachments=attachments,
        attachment_content_ids=attachment_content_ids,
    )


def send_application_rejection_email(to_email: str, company_name: str, reason: str) -> bool:
    """Skicka besked om avslagen ansökan."""

    company_label = (company_name or "").strip() or "företaget"
    safe_company = escape(company_label)
    safe_reason = escape(reason)
    subject = f"Ansökan avslogs för {company_label}"
    content = (
        "<p>Hej,</p>"
        f"<p>Vi har tyvärr inte kunnat godkänna din ansökan om konto kopplat till {safe_company}.</p>"
        "<p><strong>Motivering:</strong></p>"
        f"<p style='background-color:#fef2f2;border-left:4px solid #ef4444;padding:12px 14px;border-radius:6px;margin-top:6px;'>"
        f"{safe_reason}</p>"
        f"<p>Har du frågor är du välkommen att kontakta oss på {SUPPORT_EMAIL}.</p>"
        "<p>Vänliga hälsningar<br>utbildningsintyg.se</p>"
    )
    body = format_email_html("Din ansökan blev avslagen", content, accent_color="#ff0000")
    return send_email(to_email, subject, body)


def new_application_email_to_support(account_type: str) -> bool:
    """Notify support about a new application."""

    subject = f"Ny ansökan om konto för {account_type}"
    content = (
        "<p>Hej supportteamet,</p>"
        f"<p>En ny ansökan har inkommit för {account_type}.</p>"
        "<p>Vänligen granska ansökan i adminpanelen och vidta nödvändiga åtgärder.</p>"
        "<p>Vänliga hälsningar<br>utbildningsintyg.se</p>"
    )
    body = format_email_html("Ny ansökan om konto", content, accent_color="#2563eb")
    return send_email(SUPPORT_EMAIL, subject, body)
# © 2026 Liam Suorsa. All rights reserved.
