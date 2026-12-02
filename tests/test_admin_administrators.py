from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Barrier
from time import time
from urllib.parse import urlparse

import pytest
from sqlalchemy import func, inspect, select

import app
from functions.admin_accounts import (
    AdminAccountAccessError,
    StaleAdminAccountError,
    create_administrator,
    get_active_admin,
    get_administrator,
    list_administrators,
    new_admin_session_version,
    normalize_admin_username,
    set_administrator_active,
    update_administrator,
)
from functions.database import (
    _migration_0033_individual_admin_accounts,
    _migration_0035_admin_last_login,
    admin_accounts_table,
    admin_audit_log_table,
)
from functions.hashing import hash_password, verify_password


PASSWORD = "Syntetiskt-lösenord-42"


def _seed(db, username="redaktor", email="forsta@example.test"):
    version = new_admin_session_version()
    with db.begin() as conn:
        account_id = conn.execute(admin_accounts_table.insert().values(
            username=username, username_key=normalize_admin_username(username), display_name="Testredaktör",
            email=email, password_hash=hash_password(PASSWORD), session_version=version,
        )).inserted_primary_key[0]
    actor = get_active_admin(account_id, version)
    assert actor is not None
    return actor


def _client(actor):
    client = app.app.test_client()
    with client.session_transaction() as state:
        state["admin_logged_in"] = True
        state["admin_id"] = actor.id
        state["admin_session_version"] = actor.session_version
        state["admin_login_time"] = int(time())
        state["admin_username"] = "obetrott-namn"
        state["csrf_token"] = "synth-token"
    return client


def test_account_detail_shows_latest_activity_for_its_actor(empty_db):
    account = _seed(empty_db)
    other = _seed(empty_db, "granskare", "andra@example.test")
    with empty_db.begin() as conn:
        conn.execute(admin_audit_log_table.insert(), [
            {"admin": account.display_name, "admin_account_id": account.id,
             "action": "sparade en inställning", "details": "",
             "created_at": datetime(2026, 1, 2, 12, 0, tzinfo=timezone.utc)},
            {"admin": other.display_name, "admin_account_id": other.id,
             "action": "ändrade en kategori", "details": "",
             "created_at": datetime(2026, 1, 3, 12, 0, tzinfo=timezone.utc)},
        ])
    response = _client(other).get(f"/admin/administratorer/{account.id}")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "Senaste registrerade aktivitet" in body
    assert 'datetime="2026-01-02T' in body
    assert 'datetime="2026-01-03T' not in body


def test_admin_account_migration_keeps_legacy_audit_records(empty_db):
    with empty_db.begin() as conn:
        conn.exec_driver_sql("DROP TABLE admin_audit_log")
        conn.exec_driver_sql(
            "CREATE TABLE admin_audit_log (id INTEGER PRIMARY KEY, admin TEXT NOT NULL, "
            "action TEXT NOT NULL, details TEXT NOT NULL, created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)"
        )
        conn.exec_driver_sql(
            "INSERT INTO admin_audit_log (admin, action, details) VALUES ('tidigare', 'sparade', 'testpost')"
        )
        _migration_0033_individual_admin_accounts(conn)
        row = conn.execute(select(admin_audit_log_table)).one()
        indexes = inspect(conn).get_indexes("admin_audit_log")

    assert (row.admin, row.action, row.details) == ("tidigare", "sparade", "testpost")
    assert row.admin_account_id is None and row.admin_account_username is None
    assert any(index["column_names"] == ["admin_account_id"] for index in indexes)


@pytest.mark.parametrize("database_fixture", ["empty_db", "postgres_admin_db"])
def test_last_login_migration_uses_only_attributed_login_records(request, database_fixture):
    db = request.getfixturevalue(database_fixture)
    first = _seed(db)
    second = _seed(db, "kollega", "andra@example.test")
    tz = timezone.utc if db.dialect.name == "postgresql" else None
    known = datetime(2026, 8, 15, 11, 0, tzinfo=tz)
    later = datetime(2026, 8, 16, 11, 0, tzinfo=tz)
    old_account = get_administrator(first.id)
    with db.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE admin_accounts DROP COLUMN last_login_at")
        conn.execute(admin_audit_log_table.insert(), [
            dict(admin=first.username, admin_account_id=first.id, created_at=known,
                 action="loggade in som administratör", details=""),
            dict(admin=first.username, admin_account_id=first.id, created_at=later,
                 action="loggade ut som administratör", details=""),
            dict(admin=second.username, admin_account_id=None, created_at=later,
                 action="loggade in som administratör", details=""),
        ])
        _migration_0035_admin_last_login(conn)
        _migration_0035_admin_last_login(conn)
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 3

    migrated = get_administrator(first.id)
    assert migrated.last_login_at == known
    assert migrated.revision == old_account.revision
    assert migrated.created_at == old_account.created_at
    assert get_administrator(second.id).last_login_at is None


def test_filtered_admin_list_context_preserves_search_and_keeps_text_out_of_urls(empty_db):
    actor = _seed(empty_db)
    target = _seed(empty_db, "kollega", "andra@example.test")
    client = _client(actor)
    query = "andra@example.test"
    page = client.post("/admin/administratorer", data={
        "csrf_token": "synth-token", "q": query, "status": "aktiv", "sort": "last_login",
    })
    assert page.status_code == 200
    detail_url = next(
        value.split('"', 1)[0] for value in page.text.split('href="')[1:]
        if value.startswith(f"/admin/administratorer/{target.id}?lista=")
    )
    assert query not in detail_url and "andra%40example.test" not in detail_url
    account = client.get(detail_url)
    return_url = "/admin/administratorer?" + urlparse(detail_url).query
    assert return_url in account.text
    restored = client.get(return_url)
    assert f'value="{query}"' in restored.text
    assert 'value="last_login" selected' in restored.text
    assert f'/admin/administratorer/{actor.id}?' not in restored.text


def test_large_admin_list_paginates_without_repeating_accounts(empty_db):
    with empty_db.begin() as conn:
        conn.execute(admin_accounts_table.insert(), [
            dict(username=f"test-{number:03}", username_key=f"test-{number:03}",
                 display_name="Syntetisk administratör", password_hash="syntetiskt",
                 session_version="syntetisk")
            for number in range(75)
        ])

    pages = [list_administrators("test-", "aktiv", page) for page in range(1, 4)]
    assert [len(accounts) for accounts, _ in pages] == [25, 25, 25]
    assert [has_next for _, has_next in pages] == [True, True, False]
    assert [account.username for accounts, _ in pages for account in accounts] == [
        f"test-{number:03}" for number in range(75)
    ]


def test_admin_display_name_search_matches_letters_outside_ascii(empty_db):
    actor = _seed(empty_db)
    account_id = create_administrator(
        username="kansliet", display_name="Åsa Öberg", email="asa@example.test",
        password=PASSWORD, actor=actor,
    )
    for query in ("åsa", "Åsa", "ÖBERG"):
        results, _ = list_administrators(query, "aktiv", 1, sort="name")
        assert [account.id for account in results] == [account_id]


def test_create_admin_account_hashes_password_and_checks_normalized_uniqueness(empty_db):
    actor = _seed(empty_db)
    account_id = create_administrator(
        username="Åsa", display_name="Åsa Test", email="Ny@Example.test", password=PASSWORD, actor=actor,
    )
    with empty_db.connect() as conn:
        new_account = conn.execute(select(admin_accounts_table).where(admin_accounts_table.c.id == account_id)).one()
        audit = conn.execute(select(admin_audit_log_table)).one()

    assert new_account.password_hash != PASSWORD
    assert verify_password(new_account.password_hash, PASSWORD)
    assert new_account.email == "ny@example.test"
    assert audit.admin_account_id == actor.id
    assert audit.admin_account_username == actor.username
    assert PASSWORD not in audit.details and new_account.email not in audit.details
    with pytest.raises(ValueError, match="Användarnamnet används redan"):
        create_administrator(
            username="A\u030asa", display_name="Dubblett", email="ny2@example.test", password=PASSWORD, actor=actor,
        )
    with pytest.raises(ValueError, match="E-postadressen används redan"):
        create_administrator(
            username="annan", display_name="Dubblett", email="NY@EXAMPLE.TEST", password=PASSWORD, actor=actor,
        )
    accounts, _ = list_administrators("åsa", "aktiv", 1)
    assert [account.id for account in accounts] == [account_id]


def test_admin_account_rejects_addresses_that_do_not_resolve_to_one_mailbox(empty_db):
    actor = _seed(empty_db)
    with pytest.raises(ValueError, match="giltig e-postadress"):
        create_administrator(
            username="feladress", display_name="Fel adress", email="en@example.test, tva@example.test",
            password=PASSWORD, actor=actor,
        )
    assert [account.id for account in list_administrators("", "", 1)[0]] == [actor.id]


def test_admin_account_edits_guard_stale_details_and_rotate_session_on_email_change(empty_db):
    actor = _seed(empty_db)
    target = _seed(empty_db, "kollega", "andra@example.test")
    original = get_administrator(target.id)
    update_administrator(
        target.id, expected_revision=original.revision, username="kollega", display_name="Nytt namn",
        email="andra@example.test", actor=actor,
    )
    assert get_active_admin(target.id, target.session_version).display_name == "Nytt namn"
    with pytest.raises(StaleAdminAccountError):
        update_administrator(
            target.id, expected_revision=original.revision, username="kollega", display_name="Inaktuellt namn",
            email="andra@example.test", actor=actor,
        )
    current = get_administrator(target.id)
    update_administrator(
        target.id, expected_revision=current.revision, username="kollega", display_name="Nytt namn",
        email="ersatt@example.test", actor=actor,
    )
    assert get_active_admin(target.id, target.session_version) is None
    with pytest.raises(AdminAccountAccessError):
        set_administrator_active(actor.id, False, expected_revision=get_administrator(actor.id).revision, actor=target)


def test_last_active_admin_is_preserved_and_sessions_remain_revoked_after_reactivation(empty_db):
    actor = _seed(empty_db)
    with pytest.raises(ValueError, match="sista aktiva"):
        set_administrator_active(actor.id, False, expected_revision=get_administrator(actor.id).revision, actor=actor)

    target = _seed(empty_db, "kollega", "andra@example.test")
    original = get_administrator(target.id)
    assert set_administrator_active(target.id, False, expected_revision=original.revision, actor=actor)
    assert get_active_admin(target.id, target.session_version) is None
    inactive = get_administrator(target.id)
    assert set_administrator_active(target.id, True, expected_revision=inactive.revision, actor=actor)
    assert get_active_admin(target.id, target.session_version) is None
    assert get_administrator(target.id).active


def test_admin_account_change_rolls_back_if_revision_cannot_be_recorded(empty_db, monkeypatch):
    actor = _seed(empty_db)
    target = _seed(empty_db, "kollega", "andra@example.test")
    original = get_administrator(target.id)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("Simulerat fel i revisionshistoriken")

    monkeypatch.setattr("functions.admin_accounts.log_admin_action", fail_audit)
    with pytest.raises(RuntimeError, match="Simulerat fel"):
        set_administrator_active(target.id, False, expected_revision=original.revision, actor=actor)
    assert get_administrator(target.id) == original
    assert get_active_admin(target.id, target.session_version) == target


def test_competing_deactivations_leave_one_active_administrator_on_postgres(postgres_admin_db):
    first = _seed(postgres_admin_db)
    second = _seed(postgres_admin_db, "kollega", "andra@example.test")
    gate = Barrier(2, timeout=5)

    def deactivate(actor):
        revision = get_administrator(actor.id).revision
        gate.wait()
        try:
            set_administrator_active(actor.id, False, expected_revision=revision, actor=actor)
        except ValueError as exc:
            assert "sista aktiva" in str(exc)
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sorted(workers.map(deactivate, (first, second))) == [False, True]
    with postgres_admin_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(admin_accounts_table).where(admin_accounts_table.c.active.is_(True))) == 1
        assert conn.scalar(select(func.count()).select_from(admin_audit_log_table)) == 1


def test_admin_account_workflow_requires_csrf_confirmation_and_hides_credentials(empty_db):
    actor = _seed(empty_db)
    client = _client(actor)
    create_url = "/admin/administratorer/ny"
    details = {
        "anvandarnamn": "kollega", "visningsnamn": "Testkollega", "epost": "andra@example.test",
        "losenord": PASSWORD, "bekrafta_losenord": PASSWORD,
    }
    assert client.post(create_url, data=details).status_code == 400
    with empty_db.connect() as conn:
        assert conn.scalar(select(func.count()).select_from(admin_accounts_table)) == 1
    created = client.post(create_url, data=dict(details, csrf_token="synth-token"))
    assert created.status_code == 303
    url = created.headers["Location"]
    account_id = int(url.rsplit("/", 1)[1])
    target = get_administrator(account_id)
    page = client.get(url)
    assert page.status_code == 200 and "Testkollega" in page.text
    with empty_db.connect() as conn:
        data = conn.execute(select(admin_accounts_table).where(admin_accounts_table.c.id == account_id)).one()
    assert data.password_hash not in page.text and data.session_version not in page.text
    invalid_profile = client.post(url, data={
        "action": "spara", "revision": target.revision, "csrf_token": "synth-token",
        "anvandarnamn": target.username, "visningsnamn": "Namn kvar i formuläret",
        "epost": "ogiltig adress",
    })
    assert invalid_profile.status_code == 400
    assert 'value="Namn kvar i formuläret"' in invalid_profile.text
    assert get_administrator(account_id) == target
    change = {"action": "avaktivera", "revision": target.revision, "csrf_token": "synth-token"}
    assert client.post(url, data=change).status_code == 400
    assert client.post(url, data=dict(change, bekrafta="ja")).status_code == 303
    assert not get_administrator(account_id).active
    assert client.post(url, data=dict(change, bekrafta="ja")).status_code == 409


# Copyright (c) Liam Suorsa and Mika Suorsa
