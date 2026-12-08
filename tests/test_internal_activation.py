import re
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from secrets import token_hex, token_urlsafe
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, update
from sqlalchemy.dialects import postgresql

from admin_test_helpers import sign_in_admin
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


def _person_detail_fields(client, path, action):
    detail = client.get(path)
    assert detail.status_code == 200
    forms = re.findall(r"<form\b[^>]*>.*?</form>", detail.get_data(as_text=True), re.DOTALL)
    form = next(candidate for candidate in forms if f'name="action" value="{action}"' in candidate)
    return dict(re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)">', form))


def _request_activation_from_person_detail(client, path):
    fields = _person_detail_fields(client, path, "activation")
    return client.post(path, data={**fields, "confirm": "yes", "email": "annan@example.com"})


def _activation_job(engine, job_id):
    storage = internal_activation.internal_activations_table
    with engine.connect() as conn:
        return conn.execute(select(storage).where(storage.c.id == job_id)).mappings().one()


def _pending_person_path(engine, job_id):
    return f"/admin/konton/pending/{_activation_job(engine, job_id)['pending_user_id']}"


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


def test_admin_resend_rotates_expired_token_and_uses_stored_recipient(queued_account, monkeypatch):
    engine, job_id = queued_account
    storage = internal_activation.internal_activations_table
    person_path = _pending_person_path(engine, job_id)
    messages = _record_mail(monkeypatch)

    with app.app.test_client() as client:
        sign_in_admin(client, "test_admin")
        queued = _activation_job(engine, job_id)
        assert _request_activation_from_person_detail(client, person_path).status_code == 303
        assert _activation_job(engine, job_id) == queued
        assert internal_activation.dispatch_next_activation(KEY)
        original = _activation_path(messages[0][1])
        assert client.get(original).status_code == 200
        accepted = _activation_job(engine, job_id)
        response = _request_activation_from_person_detail(client, person_path)
        assert response.status_code == 303
        assert _activation_job(engine, job_id) == accepted
        assert client.get(original).status_code == 200
        assert not internal_activation.dispatch_next_activation(KEY)

        with engine.begin() as conn:
            conn.execute(
                update(storage)
                .where(storage.c.id == job_id)
                .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
            )
        response = _request_activation_from_person_detail(client, person_path)
        assert response.status_code == 303
        assert urlsplit(response.location).path == person_path
        assert "token=" not in response.location
        renewed = _activation_job(engine, job_id)
        assert renewed["state"] == "koat"
        assert renewed["attempts"] == accepted["attempts"]
        assert renewed["manual_retries"] == accepted["manual_retries"]
        assert renewed["last_attempt_at"] == accepted["last_attempt_at"]
        assert client.get(original).status_code == 404
        assert internal_activation.dispatch_next_activation(KEY)
        assert [recipient for recipient, _link in messages] == [EMAIL, EMAIL]
        replacement = _activation_path(messages[1][1])
        assert replacement != original
        assert client.get(replacement).status_code == 200


@pytest.mark.parametrize("state", ["koat", "skickar", "osakert"])
def test_person_activation_rejects_claimed_or_uncertain_mail(queued_account, monkeypatch, state):
    engine, job_id = queued_account
    person_path = _pending_person_path(engine, job_id)
    attempts = []

    def ambiguous(recipient, *_args, **_kwargs):
        attempts.append(recipient)
        raise email_service.EmailDeliveryError("smtp_osakert", "Avbruten SMTP-anslutning")

    monkeypatch.setattr(email_service, "send_creation_email", ambiguous)
    if state == "osakert":
        assert internal_activation.dispatch_next_activation(KEY)
    else:
        row, claim_id = internal_activation._claim_activation()
        if state == "skickar":
            assert internal_activation._mark_delivery_started(row, claim_id)
        else:
            storage = internal_activation.internal_activations_table
            with engine.begin() as conn:
                conn.execute(
                    update(storage)
                    .where(storage.c.id == job_id)
                    .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
                )

    before = _activation_job(engine, job_id)
    assert before["state"] == state
    with app.app.test_client() as client:
        sign_in_admin(client, "test_admin")
        assert _request_activation_from_person_detail(client, person_path).status_code == 409

    assert _activation_job(engine, job_id) == before
    assert not internal_activation.dispatch_next_activation(KEY)
    assert attempts == ([EMAIL] if state == "osakert" else [])


def test_person_activation_shares_retry_cap_until_address_changes(queued_account, monkeypatch):
    engine, job_id = queued_account
    person_path = _pending_person_path(engine, job_id)
    new_email = "nyadress@example.com"
    attempts = []

    def send(recipient, *_args, **_kwargs):
        attempts.append(recipient)
        if recipient == EMAIL:
            raise email_service.EmailDeliveryError(
                "smtp_mottagare_avvisad", "Mottagaren avvisades"
            )
        return True

    monkeypatch.setattr(email_service, "send_creation_email", send)
    assert internal_activation.dispatch_next_activation(KEY)
    failed = _activation_job(engine, job_id)
    assert (failed["state"], failed["attempts"], failed["manual_retries"]) == ("misslyckat", 1, 0)
    assert failed["last_attempt_at"] is not None

    with app.app.test_client() as client:
        sign_in_admin(client, "test_admin")
        assert _request_activation_from_person_detail(client, person_path).status_code == 303
        queued = _activation_job(engine, job_id)
        assert (queued["state"], queued["attempts"], queued["manual_retries"]) == ("koat", 1, 1)
        assert queued["last_attempt_at"] == failed["last_attempt_at"]
        assert queued["invitation_id"] != failed["invitation_id"]
        assert internal_activation.dispatch_next_activation(KEY)

        exhausted = _activation_job(engine, job_id)
        assert (exhausted["state"], exhausted["attempts"], exhausted["manual_retries"]) == (
            "misslyckat", 2, 1
        )
        assert _request_activation_from_person_detail(client, person_path).status_code == 409
        assert _activation_job(engine, job_id) == exhausted
        (candidate,) = internal_activation.activation_retry_candidates([job_id])
        assert not candidate.retryable
        assert not internal_activation.dispatch_next_activation(KEY)

        fields = _person_detail_fields(client, person_path, "contact")
        updated = client.post(
            person_path, data={**fields, "name": "Testperson", "email": new_email}
        )
        assert updated.status_code == 303
        fresh = _activation_job(engine, job_id)
        assert (fresh["state"], fresh["attempts"], fresh["manual_retries"]) == ("koat", 0, 0)
        assert fresh["last_attempt_at"] == exhausted["last_attempt_at"]
        assert internal_activation.dispatch_next_activation(KEY)

    delivered = _activation_job(engine, job_id)
    assert delivered["state"] == "accepterat_av_smtp"
    assert attempts == [EMAIL, EMAIL, new_email]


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


def test_changed_email_requeues_delivered_invitation(queued_account, monkeypatch):
    engine, job_id = queued_account
    new_email = "nyadress@example.com"
    person_path = _pending_person_path(engine, job_id)
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    original = _activation_path(messages[0][1])
    with app.app.test_client() as client:
        assert client.get(original).status_code == 200
        sign_in_admin(client, "test_admin", csrf_token=None)
        fields = _person_detail_fields(client, person_path, "contact")
        response = client.post(
            person_path, data={**fields, "name": "Testperson", "email": new_email}
        )
        assert response.status_code == 303
        assert client.get(original).status_code == 404
        with engine.connect() as conn:
            assert internal_activation.get_activation_status(conn, job_id) == ("koat", None)
        assert internal_activation.dispatch_next_activation(KEY)
        assert messages[1][0] == new_email
        assert client.get(_activation_path(messages[1][1])).status_code == 200
    with engine.connect() as conn:
        assert internal_activation.get_activation_status(conn, job_id) == (
            "accepterat_av_smtp",
            None,
        )


def test_name_change_keeps_delivered_invitation(queued_account, monkeypatch):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)

    changed, _, _ = functions.admin_update_user_account(PERSONNUMMER, EMAIL, "Nytt namn")

    assert changed
    assert not internal_activation.dispatch_next_activation(KEY)
    with engine.connect() as conn:
        assert internal_activation.get_activation_status(conn, job_id) == (
            "accepterat_av_smtp",
            None,
        )
    with app.app.test_client() as client:
        assert client.get(_activation_path(messages[0][1])).status_code == 200


def test_email_change_and_requeue_roll_back_together(queued_account, monkeypatch):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)

    def fail_contact_update(*_args, **_kwargs):
        raise RuntimeError("kontaktuppdatering misslyckades")

    monkeypatch.setattr(
        "functions.users.update_organization_request_contact_details", fail_contact_update
    )
    with pytest.raises(RuntimeError, match="kontaktuppdatering misslyckades"):
        functions.admin_update_user_account(PERSONNUMMER, "nyadress@example.com", "Testperson")

    assert not internal_activation.dispatch_next_activation(KEY)
    with engine.connect() as conn:
        assert internal_activation.get_activation_status(conn, job_id) == (
            "accepterat_av_smtp",
            None,
        )
    with app.app.test_client() as client:
        assert client.get(_activation_path(messages[0][1])).status_code == 200


def test_worker_skips_claim_replaced_by_email_change(queued_account, monkeypatch):
    _engine, _job_id = queued_account
    new_email = "nyadress@example.com"
    messages = _record_mail(monkeypatch)
    claim_activation = internal_activation._claim_activation

    def claim_then_change_email():
        claimed = claim_activation()
        assert claimed is not None
        changed, _, _ = functions.admin_update_user_account(PERSONNUMMER, new_email, "Testperson")
        assert changed
        return claimed

    with monkeypatch.context() as patch:
        patch.setattr(internal_activation, "_claim_activation", claim_then_change_email)
        assert internal_activation.dispatch_next_activation(KEY)
    assert not messages
    assert internal_activation.dispatch_next_activation(KEY)
    assert [recipient for recipient, _link in messages] == [new_email]


def test_worker_does_not_finish_requeued_job_after_email_changes_during_smtp(
    queued_account, monkeypatch
):
    engine, job_id = queued_account
    new_email = "nyadress@example.com"
    messages = _record_mail(monkeypatch)
    record_mail = email_service.send_creation_email

    def change_email_during_send(recipient, link, *, expires_at):
        record_mail(recipient, link, expires_at=expires_at)
        changed, _, _ = functions.admin_update_user_account(PERSONNUMMER, new_email, "Testperson")
        assert changed

    with monkeypatch.context() as patch:
        patch.setattr(email_service, "send_creation_email", change_email_during_send)
        assert internal_activation.dispatch_next_activation(KEY)
    with engine.connect() as conn:
        assert internal_activation.get_activation_status(conn, job_id) == ("koat", None)
    assert internal_activation.dispatch_next_activation(KEY)
    assert [recipient for recipient, _link in messages] == [EMAIL, new_email]
    with app.app.test_client() as client:
        assert client.get(_activation_path(messages[0][1])).status_code == 404
        assert client.get(_activation_path(messages[1][1])).status_code == 200


def test_postgresql_worker_holds_activation_row_lock_during_smtp(queued_account, monkeypatch):
    row, claim_id = internal_activation._claim_activation()
    dialect = postgresql.dialect()
    transaction_open = False
    messages = []

    def claim_deadline(query):
        assert transaction_open
        assert str(query.compile(dialect=dialect)).endswith("FOR UPDATE OF internal_activations")
        return datetime.now(timezone.utc) + timedelta(minutes=1)

    @contextmanager
    def read_connection():
        nonlocal transaction_open
        transaction_open = True
        try:
            yield SimpleNamespace(dialect=dialect, scalar=claim_deadline)
        finally:
            transaction_open = False

    def send_mail(recipient, link, *, expires_at):
        assert transaction_open
        messages.append(recipient)

    monkeypatch.setattr(internal_activation, "pdf_read_connection", read_connection)
    monkeypatch.setattr(email_service, "send_creation_email", send_mail)

    assert internal_activation._deliver_activation(row, claim_id, KEY)

    assert messages == [EMAIL]
    assert not transaction_open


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
