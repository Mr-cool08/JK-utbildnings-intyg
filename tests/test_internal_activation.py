import re
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from secrets import token_hex, token_urlsafe
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.dialects import postgresql

from admin_test_helpers import sign_in_admin
import app
import functions
from functions import database
from functions import internal_activation, outbound_mail
from functions.emails import service as email_service
from functions import users as private_users
from services import account_email_changes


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


@pytest.fixture
def email_change_mail(monkeypatch):
    messages = {}

    def fake_send(recipient, subject, body):
        href = re.search(r"href='([^']+)'", body)
        assert href
        path = urlsplit(href[1]).path
        assert path.startswith("/kontouppgifter/epostbyte/")
        messages[recipient] = path
        return True

    monkeypatch.setattr(email_service, "send_email", fake_send)
    return messages


def _request_email_change(admin, person_path, *, email):
    fields = _person_detail_fields(admin, person_path, "email")
    assert admin.post(person_path, data={**fields, "email": email}).status_code == 303


def _confirm_email_link(path):
    recipient = app.app.test_client()
    assert recipient.get(path).status_code == 200
    with recipient.session_transaction() as browser_session:
        csrf = browser_session["csrf_token"]
    assert recipient.post(path, data={"csrf_token": csrf}).status_code == 200


def _correct_email(admin, person_path, messages, *, old_email, new_email):
    messages.clear()
    _request_email_change(admin, person_path, email=new_email)
    assert set(messages) == {old_email, new_email}
    _confirm_email_link(messages[old_email])
    _confirm_email_link(messages[new_email])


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


@pytest.mark.parametrize(("state", "minutes_left", "label"), [
    ("skickar", 5, "Sändning pågår"),
    ("skickar", -5, "Osäkert utfall"),
    ("skickar", None, "Osäkert utfall"),
    ("osakert", None, "Osäkert utfall"),
])
def test_person_and_activation_queue_show_same_delivery_status(
    queued_account, state, minutes_left, label,
):
    engine, job_id = queued_account
    storage = internal_activation.internal_activations_table
    deadline = (
        datetime.now(timezone.utc) + timedelta(minutes=minutes_left)
        if minutes_left is not None else None
    )
    with engine.begin() as conn:
        conn.execute(
            update(storage).where(storage.c.id == job_id).values(state=state, claimed_until=deadline)
        )

    client = app.app.test_client()
    sign_in_admin(client)
    for path in (_pending_person_path(engine, job_id), "/admin/utskick/aktiveringsko"):
        page = client.get(path)
        assert page.status_code == 200
        assert label in page.get_data(as_text=True)
        assert "Inte längre aktuellt" not in page.get_data(as_text=True)


def test_person_activation_shares_retry_cap_until_address_changes(
    queued_account, monkeypatch, email_change_mail,
):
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
        (retry,) = internal_activation.activation_retry_candidates([job_id])
        assert retry.last_attempt_at == failed["last_attempt_at"]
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

        _correct_email(client, person_path, email_change_mail, old_email=EMAIL, new_email=new_email)
        fresh = _activation_job(engine, job_id)
        assert (fresh["state"], fresh["attempts"], fresh["manual_retries"]) == ("koat", 0, 0)
        assert fresh["last_attempt_at"] == exhausted["last_attempt_at"]
        (new_recipient,) = internal_activation.activation_retry_candidates([job_id])
        assert new_recipient.recipient == "n***@e***"
        assert new_recipient.last_attempt_at is None
        assert internal_activation.dispatch_next_activation(KEY)

    delivered = _activation_job(engine, job_id)
    assert delivered["state"] == "accepterat_av_smtp"
    (sent,) = internal_activation.activation_retry_candidates([job_id])
    assert sent.last_attempt_at is not None
    assert sent.last_attempt_at == delivered["last_attempt_at"]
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


def test_activated_user_filter_only_applies_to_activation_history(empty_db):
    with app.app.test_client() as client:
        sign_in_admin(client)
        history = client.get("/admin/utskick?activated_user_id=88")
        activations = client.get("/admin/utskick/aktiveringsko?activated_user_id=88")
        assert history.status_code == activations.status_code == 200
        assert "aktiveringen av privatkonto 88" in activations.get_data(as_text=True)
        assert "aktiveringen av privatkonto" not in history.get_data(as_text=True)
        assert "activated_user_id" not in history.get_data(as_text=True)


def test_admin_history_explains_expiry_before_delivery(queued_account, monkeypatch):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    storage = internal_activation.internal_activations_table
    with engine.begin() as conn:
        conn.execute(
            update(storage)
            .where(storage.c.id == job_id)
            .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        )

    assert internal_activation.dispatch_next_activation(KEY)
    assert messages == []
    with app.app.test_client() as client:
        sign_in_admin(client)
        page = client.get("/admin/utskick/aktiveringsko")
        assert page.status_code == 200
        assert "Aktiveringslänken har gått ut." in page.get_data(as_text=True)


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


def test_changed_email_requeues_delivered_invitation(queued_account, monkeypatch, email_change_mail):
    engine, job_id = queued_account
    new_email = "nyadress@example.com"
    person_path = _pending_person_path(engine, job_id)
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    original = _activation_path(messages[0][1])
    with app.app.test_client() as client:
        assert client.get(original).status_code == 200
        sign_in_admin(client, "test_admin", csrf_token=None)
        _request_email_change(client, person_path, email=new_email)
        assert client.get(original).status_code == 200
        _confirm_email_link(email_change_mail[new_email])
        assert client.get(original).status_code == 200
        _confirm_email_link(email_change_mail[EMAIL])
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


def test_internal_activation_cancels_unconfirmed_email_change(queued_account, monkeypatch, email_change_mail):
    engine, job_id = queued_account
    messages = _record_mail(monkeypatch)
    assert internal_activation.dispatch_next_activation(KEY)
    path = _activation_path(messages[0][1])
    admin = app.app.test_client()
    sign_in_admin(admin)
    new_email = "nyadress@example.com"
    _request_email_change(admin, _pending_person_path(engine, job_id), email=new_email)
    _confirm_email_link(email_change_mail[new_email])

    owner = app.app.test_client()
    assert owner.get(path).status_code == 200
    with owner.session_transaction() as browser_session:
        confirm = browser_session["csrf_token"]
    result = owner.post(path, data={
        "password": PASSWORD, "confirm": PASSWORD, "csrf_token": confirm,
    })
    assert result.location == "/login"
    assert owner.get(email_change_mail[EMAIL]).status_code == 410
    with engine.connect() as conn:
        assert conn.scalar(select(functions.users_table.c.email)) == EMAIL
        assert conn.execute(select(account_email_changes._CHANGES)).first() is None


@pytest.fixture
def ordinary_activation_mail(monkeypatch):
    monkeypatch.delenv("INTERNAL_ACTIVATION_KEY_FILE", raising=False)
    monkeypatch.setenv("BASE_URL", "https://utbildningsintyg.example")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    messages = []

    def fake_send(recipient, link, *, expires_at=None):
        messages.append((recipient, link))
        return True

    def block_real_transport(*_args, **_kwargs):
        pytest.fail("Testet får inte öppna en SMTP-anslutning.")

    monkeypatch.setattr(email_service, "send_creation_email", fake_send)
    monkeypatch.setattr(email_service, "open_smtp_connection", block_real_transport)
    return messages


def _register_ordinary_private_account(client, engine):
    with client.session_transaction() as browser_session:
        browser_session["csrf_token"] = "test-token"
    response = client.post("/ansok/standardkonto", data={
        "csrf_token": "test-token",
        "name": "Testperson",
        "email": EMAIL,
        "personnummer": PERSONNUMMER,
        "terms_confirmed": "1",
    })
    assert response.status_code == 302
    assert response.location == "/ansok/standardkonto/klart"
    with engine.connect() as conn:
        return conn.execute(select(functions.pending_users_table)).one()


def _ordinary_signed_activation_path(link):
    parts = urlsplit(link)
    if "activation_token" not in parse_qs(parts.query):
        pytest.fail("En ny aktiveringslänk måste vara signerad.", pytrace=False)
    return f"{parts.path}?{parts.query}"


def _seed_legacy_pending_account(engine):
    pending = functions.pending_users_table
    with engine.begin() as conn:
        # Rader som fanns före signerade aktiveringslänkar har tom generation.
        conn.execute(pending.insert().values(
            username="Testperson", email=EMAIL, personnummer=functions.hash_value(PERSONNUMMER),
            activation_generation=None,
        ))
        return conn.execute(select(pending)).one()


@pytest.mark.allow_public_rate_limited
def test_person_history_shows_only_current_generation_after_registration(
    empty_db, ordinary_activation_mail, email_change_mail,
):
    admin = app.app.test_client()
    sign_in_admin(admin)
    account = _register_ordinary_private_account(app.app.test_client(), empty_db)
    person_path = f"/admin/konton/pending/{account.id}"
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    history = admin.get(person_path).get_data(as_text=True)
    assert "Aktivering vid privat registrering" in history
    assert "Aktivering av privatkonto" in history
    assert history.count("Accepterat av e-postservern") == 2

    _correct_email(
        admin, person_path, email_change_mail, old_email=EMAIL, new_email="ny@example.com",
    )
    corrected = admin.get(person_path).get_data(as_text=True)
    assert "Ingen utskickshistorik finns registrerad för kontot." in corrected
    assert "Accepterat av e-postservern" not in corrected
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    current = admin.get(person_path).get_data(as_text=True)
    assert "Aktivering vid privat registrering" not in current
    assert current.count("Accepterat av e-postservern") == 1


@pytest.mark.allow_public_rate_limited
@pytest.mark.parametrize("send_from_admin", [False, True], ids=["signup", "accepted-job"])
def test_ordinary_activation_uses_new_generation_after_address_correction(
    empty_db, ordinary_activation_mail, email_change_mail, send_from_admin,
):
    messages = ordinary_activation_mail
    new_email = "rattad.mottagare@example.com"
    client = app.app.test_client()
    admin = app.app.test_client()
    sign_in_admin(admin)
    original = _register_ordinary_private_account(client, empty_db)
    person_path = f"/admin/konton/pending/{original.id}"
    assert len(messages) == 1 and messages[0][0] == EMAIL
    original_path = _ordinary_signed_activation_path(messages[0][1])
    assert client.get(original_path).status_code == 200

    if send_from_admin:
        assert _request_activation_from_person_detail(admin, person_path).status_code == 303
        jobs = outbound_mail.mail_deliveries_table.c
        with empty_db.connect() as conn:
            accepted = conn.execute(select(jobs.state, jobs.attempts).where(
                jobs.kind == "private_activation", jobs.account_id == original.id,
            )).one()
        assert accepted == ("accepted", 1)

    previous_messages = list(messages)
    _correct_email(admin, person_path, email_change_mail, old_email=EMAIL, new_email=new_email)
    for recipient, old_link in previous_messages:
        assert recipient == EMAIL
        old_path = _ordinary_signed_activation_path(old_link)
        assert client.get(old_path).status_code == 404
        stale = client.post(old_path, data={
            "password": PASSWORD, "confirm": PASSWORD, "csrf_token": "test-token",
        })
        assert stale.status_code == 404

    with empty_db.connect() as conn:
        pending = conn.execute(select(functions.pending_users_table)).one()
        assert (pending.id, pending.personnummer, pending.email) == (
            original.id, original.personnummer, new_email,
        )
        assert conn.scalar(select(functions.users_table.c.id)) is None

    assert messages == previous_messages
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    assert [recipient for recipient, _ in messages[len(previous_messages):]] == [new_email]

    new_path = _ordinary_signed_activation_path(messages[-1][1])
    assert client.get(new_path).status_code == 200
    credentials = {"password": PASSWORD, "confirm": PASSWORD, "csrf_token": "test-token"}
    assert client.post(new_path, data=credentials).location == "/login"
    assert client.post(new_path, data=credentials).status_code == 404
    with empty_db.connect() as conn:
        active = conn.execute(select(functions.users_table)).one()
        assert (active.personnummer, active.email) == (original.personnummer, new_email)
        assert conn.scalar(select(functions.pending_users_table.c.id)) is None
    assert functions.check_personnummer_password(PERSONNUMMER, PASSWORD)


@pytest.mark.parametrize("stored_email_is_uppercase", [False, True])
def test_ordinary_legacy_activation_stays_valid_after_name_change(
    empty_db, ordinary_activation_mail, stored_email_is_uppercase,
):
    client = app.app.test_client()
    admin = app.app.test_client()
    sign_in_admin(admin)
    old_account = _seed_legacy_pending_account(empty_db)
    person_path = f"/admin/konton/pending/{old_account.id}"
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    (recipient, link), = ordinary_activation_mail
    parts = urlsplit(link)
    legacy_path = parts.path
    assert not parts.query
    assert (recipient, legacy_path) == (EMAIL, f"/create_user/{old_account.personnummer}")
    if stored_email_is_uppercase:
        pending = functions.pending_users_table
        with empty_db.begin() as conn:
            conn.execute(
                update(pending).where(pending.c.id == old_account.id).values(email=EMAIL.upper())
            )

    fields = _person_detail_fields(admin, person_path, "contact")
    edited = admin.post(person_path, data={**fields, "name": "Nytt namn"})
    assert edited.status_code == 303
    assert ordinary_activation_mail == [(recipient, link)]

    assert client.get(legacy_path).status_code == 200
    activated = client.post(legacy_path, data={
        "password": PASSWORD, "confirm": PASSWORD, "csrf_token": "test-token",
    })
    assert activated.location == "/login"
    with empty_db.connect() as conn:
        active = conn.execute(select(functions.users_table)).one()
        assert (active.personnummer, active.email, active.username) == (
            old_account.personnummer, EMAIL.upper() if stored_email_is_uppercase else EMAIL,
            "Nytt namn",
        )


@pytest.mark.allow_public_rate_limited
def test_ordinary_activation_rotates_each_time_address_is_corrected(
    empty_db, ordinary_activation_mail, email_change_mail,
):
    client = app.app.test_client()
    admin = app.app.test_client()
    sign_in_admin(admin)
    original = _register_ordinary_private_account(client, empty_db)
    original_path = _ordinary_signed_activation_path(ordinary_activation_mail[0][1])
    person_path = f"/admin/konton/pending/{original.id}"

    other_email = "andra.mottagaren@example.com"
    _correct_email(admin, person_path, email_change_mail, old_email=EMAIL, new_email=other_email)
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    first_corrected_path = _ordinary_signed_activation_path(ordinary_activation_mail[-1][1])
    assert client.get(first_corrected_path).status_code == 200

    _correct_email(admin, person_path, email_change_mail, old_email=other_email, new_email=EMAIL)
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    assert [recipient for recipient, _ in ordinary_activation_mail] == [EMAIL, other_email, EMAIL]
    assert client.get(original_path).status_code == 404
    assert client.get(first_corrected_path).status_code == 404
    second_corrected_path = _ordinary_signed_activation_path(ordinary_activation_mail[-1][1])
    assert client.get(second_corrected_path).status_code == 200


@pytest.mark.allow_public_rate_limited
@pytest.mark.parametrize(
    "database_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"],
)
def test_deleted_pending_accounts_links_cannot_activate_a_new_registration(
    request, database_fixture, ordinary_activation_mail, email_change_mail,
):
    engine = request.getfixturevalue(database_fixture)
    client = app.app.test_client()
    admin = app.app.test_client()
    sign_in_admin(admin)
    pending = functions.pending_users_table
    original = _seed_legacy_pending_account(engine)

    person_path = f"/admin/konton/pending/{original.id}"
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    legacy_path = urlsplit(ordinary_activation_mail[0][1]).path
    assert client.get(legacy_path).status_code == 200

    corrected_email = "rattad.mottagare@example.com"
    _correct_email(
        admin, person_path, email_change_mail, old_email=EMAIL, new_email=corrected_email,
    )
    assert _request_activation_from_person_detail(admin, person_path).status_code == 303
    corrected_path = _ordinary_signed_activation_path(ordinary_activation_mail[1][1])
    assert client.get(legacy_path).status_code == 404
    assert client.get(corrected_path).status_code == 200

    delete_fields = _person_detail_fields(admin, person_path, "delete")
    assert admin.post(person_path, data={**delete_fields, "confirm": "yes"}).status_code == 303
    with engine.connect() as conn:
        assert conn.scalar(select(pending.c.id)) is None

    replacement = _register_ordinary_private_account(client, engine)
    assert replacement.personnummer == original.personnummer
    assert [recipient for recipient, _ in ordinary_activation_mail] == [EMAIL, corrected_email, EMAIL]

    credentials = {"password": PASSWORD, "confirm": PASSWORD, "csrf_token": "test-token"}
    for old_path in (legacy_path, corrected_path):
        assert client.get(old_path).status_code == 404
        assert client.post(old_path, data=credentials).location is None
    with engine.connect() as conn:
        assert conn.scalar(select(functions.users_table.c.id)) is None

    replacement_path = _ordinary_signed_activation_path(ordinary_activation_mail[-1][1])
    assert client.get(replacement_path).status_code == 200
    assert client.post(replacement_path, data=credentials).location == "/login"
    assert client.post(replacement_path, data=credentials).status_code == 404
    with engine.connect() as conn:
        active = conn.execute(select(functions.users_table)).one()
        assert (active.personnummer, active.email) == (original.personnummer, EMAIL)
        assert conn.scalar(select(pending.c.id)) is None


def test_ordinary_activation_rechecks_generation_after_person_lock(empty_db, monkeypatch):
    assert functions.admin_create_user(EMAIL, "Testperson", PERSONNUMMER)
    identity = functions.hash_value(PERSONNUMMER)
    pending = functions.pending_users_table
    with empty_db.connect() as conn:
        original_generation = conn.scalar(select(pending.c.activation_generation))
    assert original_generation is not None
    new_email = "rattad.mottagare@example.com"
    acquire_person_lock = private_users.lock_private_account_writes

    def correct_address_as_lock_is_acquired(conn, *identities, emails=()):
        acquire_person_lock(conn, *identities, emails=emails)
        if identity not in identities:
            return
        # Låt rättningen bli synlig precis innan aktiveringen läser generationen.
        with monkeypatch.context() as correction:
            correction.setattr(private_users, "lock_private_account_writes", acquire_person_lock)
            saved, _, _ = private_users.admin_update_user_account_by_hash(
                identity, new_email, "Testperson", conn=conn,
            )
        assert saved

    monkeypatch.setattr(
        private_users, "lock_private_account_writes", correct_address_as_lock_is_acquired,
    )
    assert not functions.user_create_user(PASSWORD, identity, activation_generation=original_generation)
    with empty_db.connect() as conn:
        assert conn.scalar(select(pending.c.email)) == new_email
        assert conn.scalar(select(functions.users_table.c.id)) is None


@pytest.mark.parametrize("database_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_activation_generation_upgrade_preserves_accounts_and_is_repeatable(request, database_fixture):
    engine = request.getfixturevalue(database_fixture)
    pending = functions.pending_users_table
    migration = "0030_pending_private_activation_generation"
    versions = database.schema_migrations_table
    assert functions.admin_create_user(EMAIL, "Testperson", PERSONNUMMER)
    identity = functions.hash_value(PERSONNUMMER)

    with engine.begin() as conn:
        # Återställ just den här schemaändringen i den isolerade testdatabasen.
        conn.exec_driver_sql("ALTER TABLE pending_users DROP COLUMN activation_generation")
        conn.execute(delete(versions).where(versions.c.version == migration))

    database.run_migrations(engine)
    with engine.begin() as conn:
        restored = conn.execute(select(pending)).one()
        assert (restored.personnummer, restored.email, restored.activation_generation) == (
            identity, EMAIL, None,
        )
        conn.execute(update(pending).where(pending.c.id == restored.id).values(
            activation_generation="a" * 32,
        ))

    database.run_migrations(engine)
    with engine.connect() as conn:
        assert conn.scalar(select(pending.c.activation_generation)) == "a" * 32
        assert conn.scalars(select(versions.c.version).where(versions.c.version == migration)).all() == [
            migration,
        ]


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


def test_worker_releases_own_expired_claim_before_smtp(queued_account, monkeypatch):
    engine, job_id = queued_account
    before = _activation_job(engine, job_id)
    messages = _record_mail(monkeypatch)
    start = internal_activation._mark_delivery_started
    clock = datetime.now(timezone.utc)

    def pause_after_start(row, claim_id):
        nonlocal clock
        assert start(row, claim_id)
        clock += internal_activation.CLAIM_DURATION + timedelta(seconds=1)
        return True

    monkeypatch.setattr(internal_activation, "datetime", SimpleNamespace(now=lambda tz: clock))
    with monkeypatch.context() as patch:
        patch.setattr(internal_activation, "_mark_delivery_started", pause_after_start)
        assert internal_activation.dispatch_next_activation(KEY)

    assert not messages
    queued = _activation_job(engine, job_id)
    assert queued["state"] == "koat"
    assert queued["claim_id"] is None and queued["claimed_until"] is None
    for field in ("attempts", "last_attempt_at", "manual_retries", "invitation_id", "expires_at"):
        assert queued[field] == before[field]
    assert internal_activation.dispatch_next_activation(KEY)
    assert not internal_activation.dispatch_next_activation(KEY)
    assert [recipient for recipient, _ in messages] == [EMAIL]
    assert _activation_job(engine, job_id)["state"] == "accepterat_av_smtp"


@pytest.mark.parametrize("outcome", ["accepterat_av_smtp", "osakert"])
def test_worker_never_requeues_for_claim_expiry_during_smtp(queued_account, monkeypatch, outcome):
    engine, job_id = queued_account
    clock = datetime.now(timezone.utc)
    calls = []

    def slow_send(recipient, *_args, **_kwargs):
        nonlocal clock
        calls.append(recipient)
        clock += internal_activation.CLAIM_DURATION + timedelta(seconds=1)
        if outcome == "osakert":
            raise email_service.EmailDeliveryError("smtp_osakert", "Okänt utfall")

    monkeypatch.setattr(internal_activation, "datetime", SimpleNamespace(now=lambda tz: clock))
    monkeypatch.setattr(email_service, "send_creation_email", slow_send)
    assert internal_activation.dispatch_next_activation(KEY)
    assert not internal_activation.dispatch_next_activation(KEY)
    assert _activation_job(engine, job_id)["state"] == outcome
    assert calls == [EMAIL]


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
