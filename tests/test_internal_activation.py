from datetime import datetime, timedelta, timezone
from secrets import token_hex, token_urlsafe
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, update

import app
import functions
from functions import internal_activation
from functions.emails import service as email_service


PERSONNUMMER = "9001011234"
EMAIL = "mottagare@example.com"
KEY = token_hex(32).encode("ascii")
PASSWORD = token_urlsafe(16)


@pytest.fixture
def queued_account(empty_db, monkeypatch, tmp_path):
    key_path = tmp_path / "aktivering"
    key_path.write_bytes(KEY)
    monkeypatch.setenv("INTERNAL_ACTIVATION_KEY_FILE", str(key_path))
    monkeypatch.setenv("BASE_URL", "https://utbildningsintyg.example")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    assert internal_activation.load_activation_key() == KEY
    assert functions.admin_create_user(EMAIL, "Testperson", PERSONNUMMER)
    with empty_db.begin() as conn:
        pending_id = conn.scalar(select(functions.pending_users_table.c.id))
        job_id = internal_activation.queue_activation(conn, pending_id)
    return empty_db, job_id


def _record_mail(monkeypatch):
    messages = []

    def fake_send(recipient, link, *, expires_at):
        assert expires_at.tzinfo is not None
        messages.append((recipient, link))

    monkeypatch.setattr(email_service, "send_creation_email", fake_send)
    return messages


def _activation_path(link):
    parts = urlsplit(link)
    assert parts.netloc == "utbildningsintyg.example"
    return f"{parts.path}?{parts.query}"


def test_activation_requires_signed_single_use_token_and_csrf(queued_account, monkeypatch):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    assert not internal_activation.dispatch_next_activation(KEY)
    assert len(messages) == 1 and messages[0][0] == EMAIL
    assert EMAIL not in messages[0][1]
    path = _activation_path(messages[0][1])
    old_path = f"/create_user/{functions.hash_value(PERSONNUMMER)}"
    fields = {"password": PASSWORD, "confirm": PASSWORD}

    with app.app.test_client() as client:
        assert client.get(old_path).status_code == 404
        assert client.post(old_path, data=fields).status_code == 404
        assert not functions.user_create_user(PASSWORD, functions.hash_value(PERSONNUMMER))
        assert client.head(path).status_code == 200
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["Referrer-Policy"] == "no-referrer"
        assert "default-src 'self'" in response.headers["Content-Security-Policy"]
        html = response.get_data(as_text=True)
        assert all(
            host not in html for host in ("consentmanager.net", "googletagmanager.com", "clarity.ms")
        )
        assert client.post(path, data=fields).status_code == 400
        with client.session_transaction() as browser_session:
            fields["csrf_token"] = browser_session["csrf_token"]
        tampered = path[:-1] + ("b" if path.endswith("a") else "a")
        assert client.post(tampered, data=fields).status_code == 404
        assert client.post(path, data=fields).location == "/login"
        assert client.post(path, data=fields).status_code == 404

    assert functions.check_personnummer_password(PERSONNUMMER, PASSWORD)
    with engine.connect() as conn:
        assert internal_activation.get_activation_status(conn, job_id) == (
            "accepterat_av_smtp",
            None,
        )


def test_admin_resend_rotates_token_and_uses_stored_recipient(queued_account, monkeypatch):
    _engine, _job_id = queued_account
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    original = _activation_path(messages[0][1])

    with app.app.test_client() as client:
        assert client.get(original).status_code == 200
        with client.session_transaction() as browser_session:
            browser_session["admin_logged_in"] = True
            browser_session["admin_username"] = "test_admin"
            csrf_token = browser_session["csrf_token"]
        response = client.post(
            "/admin/api/konton/skapa-losenordslank",
            json={
                "personnummer": PERSONNUMMER,
                "email": "annan@example.com",
                "csrf_token": csrf_token,
            },
        )
        assert response.status_code == 200
        assert "link" not in response.json
        assert client.get(original).status_code == 404
        assert internal_activation.dispatch_next_activation(KEY)
        assert messages[1][0] == EMAIL
        assert client.get(_activation_path(messages[1][1])).status_code == 200


def test_worker_retries_transient_failures_and_records_terminal_status(queued_account, monkeypatch):
    engine, job_id = queued_account
    storage = internal_activation.internal_activations_table

    def unavailable(*_args, **_kwargs):
        raise email_service.EmailDeliveryError("smtp_anslutningsfel", "fel", retryable=True)

    monkeypatch.setattr(email_service, "send_creation_email", unavailable)
    for delay in (1, 5, 15, 60):
        started = datetime.now(timezone.utc)
        assert internal_activation.dispatch_next_activation(KEY)
        assert not internal_activation.dispatch_next_activation(KEY)
        with engine.begin() as conn:
            assert internal_activation.get_activation_status(conn, job_id) == ("koat", None)
            next_attempt_at = conn.scalar(
                select(storage.c.next_attempt_at).where(storage.c.id == job_id)
            )
            expected = started + timedelta(minutes=delay)
            assert expected <= next_attempt_at.replace(tzinfo=timezone.utc)
            assert next_attempt_at.replace(tzinfo=timezone.utc) <= expected + timedelta(seconds=2)
            conn.execute(update(storage).values(next_attempt_at=started - timedelta(seconds=1)))

    assert internal_activation.dispatch_next_activation(KEY)
    with engine.connect() as conn:
        assert internal_activation.get_activation_status(conn, job_id) == (
            "misslyckat",
            "smtp_anslutningsfel",
        )
        assert conn.scalar(select(functions.pending_users_table.c.id)) is not None


def test_expired_invitation_cannot_activate_new_account(queued_account, monkeypatch):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    storage = internal_activation.internal_activations_table
    with engine.begin() as conn:
        conn.execute(
            update(storage)
            .where(storage.c.id == job_id)
            .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        )

    with app.app.test_client() as client:
        response = client.get(_activation_path(messages[0][1]))
        assert response.status_code == 404
        assert "gått ut" in response.get_data(as_text=True)


def test_delayed_activation_email_shows_stored_deadline(queued_account, monkeypatch):
    engine, job_id = queued_account
    storage = internal_activation.internal_activations_table
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).replace(
        second=0, microsecond=0
    )
    with engine.begin() as conn:
        conn.execute(update(storage).where(storage.c.id == job_id).values(expires_at=expires_at))
    messages = []
    monkeypatch.setattr(email_service, "send_email", lambda *args: messages.append(args))

    assert internal_activation.dispatch_next_activation(KEY)

    assert len(messages) == 1
    recipient, _subject, body = messages[0]
    assert recipient == EMAIL
    assert f"Länken gäller till {expires_at:%Y-%m-%d kl. %H.%M} UTC." in body
    assert "48 timmar" not in body


def test_activation_revalidates_invitation_after_locking_account(queued_account, monkeypatch):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    token = parse_qs(urlsplit(messages[0][1]).query)["token"][0]
    with engine.connect() as conn:
        storage = internal_activation.internal_activations_table
        pending_id = conn.scalar(select(storage.c.pending_user_id).where(storage.c.id == job_id))

    def rotate_invitation_before_lock(conn, *personnummer_hashes, emails=()):
        assert personnummer_hashes == (functions.hash_value(PERSONNUMMER),)
        assert not emails
        internal_activation.queue_activation(conn, pending_id)

    monkeypatch.setattr(
        internal_activation, "lock_private_account_writes", rotate_invitation_before_lock
    )
    assert not internal_activation.activate_with_token(token, PASSWORD)
    assert functions.check_pending_user(PERSONNUMMER)


def test_changed_email_invalidates_invitation(queued_account, monkeypatch):
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    original = _activation_path(messages[0][1])
    with app.app.test_client() as client:
        assert client.get(original).status_code == 200
        changed, _, _ = functions.admin_update_user_account(
            PERSONNUMMER, "nyadress@example.com", "Testperson"
        )
        assert changed
        assert client.get(original).status_code == 404


def test_worker_recovers_after_claim_expires(queued_account, monkeypatch):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    storage = internal_activation.internal_activations_table
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(
            update(storage)
            .where(storage.c.id == job_id)
            .values(claim_id="jobb-fran-avstangd-process", claimed_until=now + timedelta(minutes=5))
        )
    assert not internal_activation.dispatch_next_activation(KEY)
    with engine.begin() as conn:
        conn.execute(
            update(storage)
            .where(storage.c.id == job_id)
            .values(claimed_until=now - timedelta(seconds=1))
        )
    assert internal_activation.dispatch_next_activation(KEY)
    with engine.connect() as conn:
        assert internal_activation.get_activation_status(conn, job_id) == (
            "accepterat_av_smtp",
            None,
        )
    assert len(messages) == 1


# Copyright (c) Liam Suorsa and Mika Suorsa
