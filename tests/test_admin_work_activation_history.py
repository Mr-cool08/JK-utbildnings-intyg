from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from secrets import token_hex, token_urlsafe
from threading import Barrier
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, update

import functions
from functions import internal_activation as activation
from functions.emails import service as email_service


TEST_EMAIL = "mottagare@example.com"
TEST_PERSONNUMMER = "9001011234"
KEY = token_hex(32).encode("ascii")


@pytest.fixture
def activation_job(empty_db, monkeypatch, tmp_path):
    key_path = tmp_path / "aktivering"
    key_path.write_bytes(KEY)
    monkeypatch.setenv("INTERNAL_ACTIVATION_KEY_FILE", str(key_path))
    monkeypatch.setenv("BASE_URL", "https://utbildningsintyg.example")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    assert functions.admin_create_user(TEST_EMAIL, "Testperson", TEST_PERSONNUMMER)
    with empty_db.begin() as conn:
        pending_id = conn.scalar(select(functions.pending_users_table.c.id))
        job_id = activation.queue_activation(conn, pending_id)
    return empty_db, pending_id, job_id


def test_retry_selects_current_failed_invitation_once(activation_job, monkeypatch):
    engine, pending_id, job_id = activation_job
    messages = []

    def reject(recipient, link, **_kwargs):
        messages.append((recipient, link))
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "SMTP-serverns rådata")

    monkeypatch.setattr(email_service, "send_creation_email", reject)
    assert activation.dispatch_next_activation(KEY)
    rows, total = activation.list_activation_history(failed_only=True, pending_user_id=pending_id)
    assert total == 1
    (failed,) = rows
    assert failed.id == job_id
    assert failed.status == "misslyckat"
    assert failed.error_code == "smtp_mottagare_avvisad"
    assert failed.recipient == "m***@e***"
    assert failed.queued_at is not None
    assert failed.last_attempt_at is not None
    assert failed.retryable
    assert TEST_EMAIL not in repr(failed)
    assert messages[0][1].partition("token=")[2] not in repr(failed)
    assert activation.activation_retry_candidates([job_id, job_id]) == rows

    assert "har köats" in activation.retry_activation_attempt(job_id, failed.version, "test_admin")
    assert "kan inte" in activation.retry_activation_attempt(job_id, failed.version, "test_admin")
    assert activation.dispatch_next_activation(KEY)
    assert not activation.dispatch_next_activation(KEY)
    assert len(messages) == 2
    assert messages[0][0] == messages[1][0] == TEST_EMAIL
    assert messages[0][1] != messages[1][1]

    (failed_again,) = activation.activation_retry_candidates([job_id])
    assert failed_again.status == "misslyckat"
    assert not failed_again.retryable
    assert "kan inte" in activation.retry_activation_attempt(
        job_id, failed_again.version, "test_admin"
    )
    with engine.connect() as conn:
        assert conn.scalars(select(functions.pending_users_table.c.id)).all() == [pending_id]
        assert not conn.scalars(select(functions.users_table.c.id)).all()


@pytest.mark.parametrize("stop", ["DISABLE_EMAILS", "EMAILS_ADMIN_ONLY"])
def test_activation_retry_checks_delivery_at_preview_and_confirmation(
    activation_job, monkeypatch, stop,
):
    engine, pending_id, job_id = activation_job
    sent = []

    def send(recipient, *_args, **_kwargs):
        sent.append(recipient)
        return True

    monkeypatch.setattr(email_service, "send_creation_email", send)
    monkeypatch.setenv("ADMIN_EMAIL", "admin@example.com")
    monkeypatch.setenv(stop, "true")
    assert activation.dispatch_next_activation(KEY)
    (failed,) = activation.activation_retry_candidates([job_id])
    assert failed.error_code == "smtp_avstangt"
    assert not failed.retryable

    monkeypatch.setenv(stop, "false")
    (preview,) = activation.activation_retry_candidates([job_id])
    assert preview.retryable
    monkeypatch.setenv(stop, "true")
    assert "kan inte" in activation.retry_activation_attempt(job_id, preview.version, "test_admin")
    with engine.begin() as conn, pytest.raises(activation.ActivationResendBlocked):
        activation.request_pending_activation(conn, pending_id)
    assert activation.activation_retry_candidates([job_id]) == [failed]
    assert not activation.dispatch_next_activation(KEY)
    assert sent == []

    monkeypatch.setenv(stop, "false")
    assert "har köats" in activation.retry_activation_attempt(job_id, preview.version, "test_admin")
    assert activation.dispatch_next_activation(KEY)
    assert sent == [TEST_EMAIL]


@pytest.mark.parametrize("stop_at_transport", [False, True])
def test_activation_retry_is_preserved_if_disabled_after_queueing(
    activation_job, monkeypatch, stop_at_transport,
):
    _engine, _pending_id, job_id = activation_job

    def reject(*_args, **_kwargs):
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Avvisat")

    monkeypatch.setattr(email_service, "send_creation_email", reject)
    assert activation.dispatch_next_activation(KEY)
    (failed,) = activation.activation_retry_candidates([job_id])
    assert "har köats" in activation.retry_activation_attempt(job_id, failed.version, "test_admin")
    (queued,) = activation.activation_retry_candidates([job_id])
    assert (queued.status, queued.error_code) == ("koat", None)
    if stop_at_transport:
        monkeypatch.setattr(email_service, "send_creation_email", lambda *_args, **_kwargs: False)
    else:
        monkeypatch.setenv("DISABLE_EMAILS", "true")
    assert activation.dispatch_next_activation(KEY)
    assert not activation.dispatch_next_activation(KEY)

    monkeypatch.setenv("DISABLE_EMAILS", "false")
    monkeypatch.setattr(email_service, "send_creation_email", reject)
    (blocked,) = activation.activation_retry_candidates([job_id])
    assert blocked.error_code == "smtp_avstangt"
    assert blocked.retryable
    assert "har köats" in activation.retry_activation_attempt(job_id, blocked.version, "test_admin")
    assert activation.dispatch_next_activation(KEY)
    (exhausted,) = activation.activation_retry_candidates([job_id])
    assert not exhausted.retryable


def test_disabled_automatic_retry_does_not_restore_used_manual_retry(activation_job, monkeypatch):
    engine, _pending_id, job_id = activation_job

    def reject(*_args, **_kwargs):
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Avvisat")

    def unavailable(*_args, **_kwargs):
        raise email_service.EmailDeliveryError("smtp_anslutningsfel", "Fel", retryable=True)

    monkeypatch.setattr(email_service, "send_creation_email", reject)
    assert activation.dispatch_next_activation(KEY)
    (failed,) = activation.activation_retry_candidates([job_id])
    assert "har köats" in activation.retry_activation_attempt(job_id, failed.version, "test_admin")
    monkeypatch.setattr(email_service, "send_creation_email", unavailable)
    assert activation.dispatch_next_activation(KEY)
    with engine.begin() as conn:
        conn.execute(
            update(activation.internal_activations_table)
            .where(activation.activation.id == job_id)
            .values(next_attempt_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        )
    monkeypatch.setenv("DISABLE_EMAILS", "true")
    assert activation.dispatch_next_activation(KEY)
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    (exhausted,) = activation.activation_retry_candidates([job_id])
    assert exhausted.error_code == "smtp_avstangt"
    assert not exhausted.retryable
    assert "kan inte" in activation.retry_activation_attempt(job_id, exhausted.version, "test_admin")


def test_retry_confirm_rejects_changed_pending_recipient(activation_job, monkeypatch):
    _engine, _pending_id, job_id = activation_job

    def reject(*_args, **_kwargs):
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Avvisat")

    monkeypatch.setattr(email_service, "send_creation_email", reject)
    assert activation.dispatch_next_activation(KEY)
    (failed,) = activation.activation_retry_candidates([job_id])

    changed, _, _ = functions.admin_update_user_account(
        TEST_PERSONNUMMER, "nyadress@example.com", "Testperson"
    )
    assert changed
    outcome = activation.retry_activation_attempt(job_id, failed.version, "test_admin")
    assert "har ändrats" in outcome
    (queued,) = activation.activation_retry_candidates([job_id])
    assert queued.status == "koat"
    assert queued.recipient == "n***@e***"
    assert not queued.retryable


def test_retry_confirmation_also_checks_current_address_fingerprint(activation_job, monkeypatch):
    engine, pending_id, job_id = activation_job

    def reject(*_args, **_kwargs):
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Avvisat")

    monkeypatch.setattr(email_service, "send_creation_email", reject)
    assert activation.dispatch_next_activation(KEY)
    (preview,) = activation.activation_retry_candidates([job_id], confirmation_key=KEY)
    pending = functions.pending_users_table
    with engine.begin() as conn:
        conn.execute(
            update(pending).where(pending.c.id == pending_id).values(email="mottagare2@example.com")
        )

    (changed,) = activation.activation_retry_candidates([job_id], confirmation_key=KEY)
    assert changed.version == preview.version
    assert changed.recipient == preview.recipient
    assert changed.recipient_version != preview.recipient_version
    result = activation.retry_activation_attempt(
        job_id,
        preview.version,
        "test_admin",
        expected_recipient_version=preview.recipient_version,
        confirmation_key=KEY,
    )
    assert "e-postadress har ändrats" in result
    assert not activation.dispatch_next_activation(KEY)


def test_concurrent_retry_confirmations_only_queue_one_job(activation_job, monkeypatch):
    _engine, _pending_id, job_id = activation_job

    def reject(*_args, **_kwargs):
        raise email_service.EmailDeliveryError("smtp_mottagare_avvisad", "Avvisat")

    monkeypatch.setattr(email_service, "send_creation_email", reject)
    assert activation.dispatch_next_activation(KEY)
    (failed,) = activation.activation_retry_candidates([job_id])
    original_lock = activation.lock_private_account_writes
    selections = Barrier(2, timeout=5)

    def lock_after_both_select(conn, *personnummer_hashes):
        selections.wait()
        original_lock(conn, *personnummer_hashes)

    monkeypatch.setattr(activation, "lock_private_account_writes", lock_after_both_select)
    with ThreadPoolExecutor(max_workers=2) as pool:
        confirmations = [
            pool.submit(activation.retry_activation_attempt, job_id, failed.version, actor)
            for actor in ("handlaggare1", "handlaggare2")
        ]
        outcomes = [confirmation.result(timeout=10) for confirmation in confirmations]
    assert sum("har köats" in outcome for outcome in outcomes) == 1
    assert sum("har ändrats" in outcome for outcome in outcomes) == 1


@pytest.mark.parametrize("interrupted_worker", [False, True])
def test_uncertain_activation_is_never_reclaimed(activation_job, monkeypatch, interrupted_worker):
    engine, _pending_id, job_id = activation_job
    attempts = []

    def uncertain(*_args, **_kwargs):
        attempts.append(True)
        raise email_service.EmailDeliveryError(
            "smtp_osakert", "Avbruten anslutning", retryable=True
        )

    monkeypatch.setattr(email_service, "send_creation_email", uncertain)
    if interrupted_worker:
        row, claim_id = activation._claim_activation()
        assert activation._mark_delivery_started(row, claim_id)
        with engine.begin() as conn:
            conn.execute(
                update(activation.internal_activations_table)
                .where(activation.activation.id == job_id)
                .values(claimed_until=datetime.now(timezone.utc) - timedelta(seconds=1))
            )
    else:
        assert activation.dispatch_next_activation(KEY)

    rows, count = activation.list_activation_history(failed_only=True)
    assert count == 1
    (result,) = rows
    assert (result.status, result.error_code) == ("osakert", "smtp_osakert")
    assert result.attempts == 1
    assert not result.retryable
    with engine.connect() as conn:
        assert activation.get_activation_status(conn, job_id) == ("misslyckat", "smtp_osakert")
    assert "kan inte" in activation.retry_activation_attempt(job_id, result.version, "test_admin")
    with pytest.raises(activation.ActivationResendBlocked):
        activation.requeue_internal_activation(
            functions.hash_value(TEST_PERSONNUMMER), "test_admin"
        )
    assert not activation.dispatch_next_activation(KEY)
    assert len(attempts) == (0 if interrupted_worker else 1)


def test_activation_history_links_completed_account_until_deletion(activation_job, monkeypatch):
    engine, pending_id, job_id = activation_job
    links = []

    def capture(_recipient, link, **_kwargs):
        links.append(link)
        return True

    monkeypatch.setattr(email_service, "send_creation_email", capture)
    assert activation.dispatch_next_activation(KEY)
    token = parse_qs(urlsplit(links[0]).query)["token"][0]
    assert activation.activate_with_token(token, token_urlsafe(16))
    with engine.connect() as conn:
        user_id = conn.scalar(select(functions.users_table.c.id))
    assert user_id is not None
    assert activation.list_activation_history(pending_user_id=pending_id) == ([], 0)
    rows, total = activation.list_activation_history(activated_user_id=user_id)
    assert total == 1
    (completed,) = rows
    assert completed.id == job_id
    assert completed.activated_user_id == user_id
    assert completed.status == "accepterat_av_smtp"
    assert not completed.retryable
    assert completed.recipient == "m***@e***"

    deleted, _ = functions.admin_delete_user_account(TEST_PERSONNUMMER)
    assert deleted
    assert activation.list_activation_history(activated_user_id=user_id) == ([], 0)
    (detached,) = activation.activation_retry_candidates([job_id])
    assert detached.status == "accepterat_av_smtp"
    assert detached.activated_user_id is None
    assert detached.recipient is None


def test_transport_disabled_result_is_not_recorded_as_smtp_acceptance(activation_job, monkeypatch):
    engine, _pending_id, job_id = activation_job
    monkeypatch.setattr(email_service, "send_creation_email", lambda *_args, **_kwargs: False)
    assert activation.dispatch_next_activation(KEY)
    (result,) = activation.activation_retry_candidates([job_id])
    assert (result.status, result.error_code) == ("misslyckat", "smtp_avstangt")
    with engine.connect() as conn:
        assert activation.get_activation_status(conn, job_id) == (
            "misslyckat", "smtp_konfigurationsfel"
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
