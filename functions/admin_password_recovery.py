from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import escape
import logging
import re
import secrets
from threading import BoundedSemaphore

from sqlalchemy import Connection, delete, select, update
from sqlalchemy.engine import RowMapping

from functions.admin import AdminActor, log_admin_action
from functions.admin_accounts import (
    AdminAccountAccessError,
    _require_current_actor,
    admin_accounts_transaction,
    new_admin_session_version,
    normalize_admin_username,
    validate_admin_password,
)
from functions.admin_mail import send_tracked_admin_mail
from functions.database import admin_accounts_table, admin_password_resets_table
from functions.emails import service as email_service
from functions.hashing import hash_password
from functions.private_accounts import normalize_private_email


logger = logging.getLogger(__name__)
_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
_DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}")
_LIFETIME = timedelta(minutes=30)
_PUBLIC_COOLDOWN = timedelta(minutes=5)
_accounts = admin_accounts_table.c
_resets = admin_password_resets_table.c
_public_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="admin-recovery")
_public_slots = BoundedSemaphore(8)


class AdminRecoveryUnavailable(ValueError):
    pass


@dataclass(frozen=True)
class _Issuance:
    account_id: int
    email: str = field(repr=False)
    token: str = field(repr=False)


def _digest(token: str) -> str:
    return sha256(token.encode("ascii")).hexdigest()


def _account_query():
    return select(
        _accounts.id,
        _accounts.username,
        _accounts.display_name,
        _accounts.email,
        _accounts.session_version,
        _accounts.active,
    )


def _issue(
    conn: Connection,
    account: RowMapping,
    email: str,
    actor: AdminActor | None,
) -> _Issuance:
    now = datetime.now(timezone.utc)
    token = secrets.token_urlsafe(32)
    conn.execute(
        admin_password_resets_table.insert().values(
            account_id=account.id,
            token_hash=_digest(token),
            session_version=account.session_version,
            created_at=now,
            expires_at=now + _LIFETIME,
        )
    )
    conn.execute(delete(admin_password_resets_table).where(_resets.expires_at <= now))
    log_admin_action(
        "självservice",
        "begärde återställning av administratörslösenord",
        f"administratörskonto={account.id}",
        conn=conn,
        actor=actor,
    )
    return _Issuance(account.id, email, token)


def _send_recovery_email(email: str, token: str) -> None:
    # Länken utgår från en konfigurerad basadress, inte anropets Host-header.
    link = email_service._build_app_url(f"/login_admin/aterstallning/{token}")
    safe_link = escape(link, quote=True)
    subject = "Återställ ditt administratörslösenord"
    content = (
        "<p>En återställning av ditt administratörslösenord har begärts.</p>"
        f"<p><a href='{safe_link}'>Välj nytt administratörslösenord</a></p>"
        "<p>Länken kan användas en gång och gäller i 30 minuter. "
        "Du kan ignorera meddelandet om du inte behöver återställa lösenordet.</p>"
    )
    email_service.send_email(email, subject, email_service.format_email_html(subject, content))


def _deliver(issuance: _Issuance) -> str:
    return send_tracked_admin_mail(
        "aterstallning-admin",
        f"admin:{issuance.account_id}",
        _send_recovery_email,
        issuance.email,
        issuance.token,
    )


def request_admin_password_recovery(account_id: int, issuer: AdminActor) -> str:
    with admin_accounts_transaction() as conn:
        try:
            issuer = _require_current_actor(conn, issuer)
        except AdminAccountAccessError as exc:
            raise AdminRecoveryUnavailable(
                "Din administratörssession har upphört. Logga in igen."
            ) from exc
        account = (
            conn.execute(_account_query().where(_accounts.id == account_id))
            .mappings()
            .one_or_none()
        )
        if account is None or not account.active:
            raise AdminRecoveryUnavailable(
                "Återställning kan bara skickas till ett aktivt administratörskonto."
            )
        try:
            email = normalize_private_email(account.email or "")
        except ValueError as exc:
            raise AdminRecoveryUnavailable(
                "Kontot behöver en giltig e-postadress för återställning."
            ) from exc
        issuance = _issue(conn, account, email, issuer)
    return _deliver(issuance)


def _process_public_recovery(username: str, email_input: str) -> None:
    try:
        if not username or not email_input:
            return
        try:
            email = normalize_private_email(email_input)
        except ValueError:
            return
        with admin_accounts_transaction() as conn:
            account = (
                conn.execute(
                    _account_query().where(
                        _accounts.username_key == normalize_admin_username(username),
                        _accounts.email == email,
                        _accounts.active.is_(True),
                    )
                )
                .mappings()
                .one_or_none()
            )
            if account is None:
                return
            cutoff = datetime.now(timezone.utc) - _PUBLIC_COOLDOWN
            recent = conn.scalar(
                select(_resets.id)
                .where(
                    _resets.account_id == account.id,
                    _resets.session_version == account.session_version,
                    _resets.created_at > cutoff,
                )
                .limit(1)
            )
            if recent is not None:
                return
            issuance = _issue(conn, account, email, None)
        _deliver(issuance)
    except Exception as exc:
        logger.error(
            "Administratörens återställningsbegäran kunde inte behandlas (%s)", type(exc).__name__
        )


def queue_public_admin_recovery(username: str, email: str) -> None:
    # Kontouppslag och SMTP körs utanför svaret så att kontots existens inte
    # påverkar svarstiden. Begränsa väntande arbete även vid flera anrop samtidigt.
    if not _public_slots.acquire(blocking=False):
        return
    try:
        job = _public_executor.submit(_process_public_recovery, username.strip(), email.strip())
    except RuntimeError:
        _public_slots.release()
        return
    job.add_done_callback(lambda _done: _public_slots.release())


def _active_claim(conn: Connection, digest: str, now: datetime) -> RowMapping | None:
    return (
        conn.execute(
            select(
                _resets.id.label("reset_id"),
                _accounts.id,
                _accounts.username,
                _accounts.display_name,
                _accounts.session_version,
            )
            .join(admin_accounts_table, _accounts.id == _resets.account_id)
            .where(
                _resets.token_hash == digest,
                _resets.used_at.is_(None),
                _resets.expires_at > now,
                _accounts.active.is_(True),
                _accounts.session_version == _resets.session_version,
            )
        )
        .mappings()
        .one_or_none()
    )


def open_admin_recovery_link(token: str) -> str | None:
    if _TOKEN_PATTERN.fullmatch(token) is None:
        return None
    digest = _digest(token)
    return digest if admin_recovery_claim_is_active(digest) else None


def admin_recovery_claim_is_active(digest: object) -> bool:
    if not isinstance(digest, str) or _DIGEST_PATTERN.fullmatch(digest) is None:
        return False
    with admin_accounts_transaction() as conn:
        return _active_claim(conn, digest, datetime.now(timezone.utc)) is not None


def redeem_admin_password_recovery(digest: str, password: str) -> bool:
    validate_admin_password(password)
    if _DIGEST_PATTERN.fullmatch(digest) is None:
        return False
    password_hash = hash_password(password)
    with admin_accounts_transaction() as conn:
        now = datetime.now(timezone.utc)
        claim = _active_claim(conn, digest, now)
        if claim is None:
            return False

        conn.execute(
            update(admin_password_resets_table)
            .where(_resets.id == claim.reset_id)
            .values(used_at=now)
        )
        conn.execute(
            update(admin_accounts_table)
            .where(_accounts.id == claim.id)
            .values(
                password_hash=password_hash,
                session_version=new_admin_session_version(),
                updated_at=now,
            )
        )
        recovering_admin = AdminActor(
            claim.id, claim.username, claim.display_name, claim.session_version
        )
        log_admin_action(
            recovering_admin.display_name,
            "återställde administratörslösenord",
            f"administratörskonto={claim.id}",
            conn=conn,
            actor=recovering_admin,
        )
    return True


# Copyright (c) Liam Suorsa and Mika Suorsa
