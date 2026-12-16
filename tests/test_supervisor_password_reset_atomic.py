from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe
from threading import Barrier, Event, local

import pytest
from sqlalchemy import delete, event, update

import app
import functions


EMAIL = "aterstallning-foretag@example.com"
OLD_PASSWORD = token_urlsafe(24)
NEW_PASSWORD = token_urlsafe(24)
OTHER_PASSWORD = token_urlsafe(24)
INVALID_LINK = "Länken är inte giltig eller har redan använts."


def _insert_supervisor(conn):
    conn.execute(functions.supervisors_table.insert().values(
        name="Testföretaget",
        email=functions.hash_value(EMAIL),
        password=functions.hash_password(OLD_PASSWORD),
    ))


def _create_supervisor_reset(db):
    with db.begin() as conn:
        _insert_supervisor(conn)
    return functions.create_supervisor_password_reset_token(EMAIL)


def _reset_path(token):
    return f"/foretagskonto/aterstall-losenord/{token}"


def _reset_form(password):
    return {"password": password, "confirm": password}


def test_company_reset_page_get_post_and_replay(empty_db):
    token = _create_supervisor_reset(empty_db)
    with app.app.test_client() as client:
        page = client.get(_reset_path(token))
        assert page.status_code == 200
        assert 'name="password"' in page.get_data(as_text=True)
        assert functions.get_supervisor_password_reset(token)["used_at"] is None
        assert functions.verify_supervisor_credentials(EMAIL, OLD_PASSWORD)

        success = client.post(_reset_path(token), data=_reset_form(NEW_PASSWORD))
        assert success.status_code == 302
        with app.app.test_request_context():
            assert success.location == app.url_for("supervisor_login")

        rejected = client.post(_reset_path(token), data=_reset_form(OTHER_PASSWORD))
        assert rejected.status_code == 200
        assert INVALID_LINK in rejected.get_data(as_text=True)

    assert functions.verify_supervisor_credentials(EMAIL, NEW_PASSWORD)
    assert not functions.verify_supervisor_credentials(EMAIL, OTHER_PASSWORD)
    assert functions.get_supervisor_password_reset(token)["used_at"] is not None


def test_company_reset_does_not_consume_token_when_account_is_gone(empty_db):
    token = _create_supervisor_reset(empty_db)
    # Keep an orphaned token to exercise the service's missing-account branch.
    with empty_db.begin() as conn:
        conn.execute(delete(functions.supervisors_table).where(
            functions.supervisors_table.c.email == functions.hash_value(EMAIL),
        ))

    with app.app.test_client() as client:
        rejected = client.post(_reset_path(token), data=_reset_form(NEW_PASSWORD))

    assert rejected.status_code == 200
    assert INVALID_LINK in rejected.get_data(as_text=True)
    assert functions.get_supervisor_password_reset(token)["used_at"] is None
    assert not functions.verify_supervisor_credentials(EMAIL, NEW_PASSWORD)


def test_old_company_token_cannot_reset_a_recreated_account(empty_db):
    token = _create_supervisor_reset(empty_db)
    reset_records = functions.supervisor_password_resets_table
    with empty_db.begin() as conn:
        conn.execute(update(reset_records).where(
            reset_records.c.token_hash == functions.hash_value(token),
        ).values(created_at=datetime.now(timezone.utc) - timedelta(hours=1)))
        conn.execute(delete(functions.supervisors_table).where(
            functions.supervisors_table.c.email == functions.hash_value(EMAIL),
        ))
        _insert_supervisor(conn)

    assert not functions.reset_supervisor_password_with_token(token, NEW_PASSWORD)
    assert functions.get_supervisor_password_reset(token)["used_at"] is None
    assert functions.verify_supervisor_credentials(EMAIL, OLD_PASSWORD)


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_company_reset_rolls_back_token_claim_when_password_update_misses(request, db_fixture):
    db = request.getfixturevalue(db_fixture)
    token = _create_supervisor_reset(db)
    with db.begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("""
                CREATE TRIGGER skip_test_password_update BEFORE UPDATE OF password ON supervisors
                BEGIN
                    SELECT RAISE(IGNORE);
                END
            """)
        else:
            conn.exec_driver_sql("""
                CREATE FUNCTION skip_test_password_update() RETURNS trigger
                LANGUAGE plpgsql AS $$
                BEGIN
                    RETURN NULL;
                END;
                $$
            """)
            conn.exec_driver_sql("""
                CREATE TRIGGER skip_test_password_update BEFORE UPDATE OF password ON supervisors
                FOR EACH ROW EXECUTE FUNCTION skip_test_password_update()
            """)

    assert not functions.reset_supervisor_password_with_token(token, NEW_PASSWORD)
    assert functions.get_supervisor_password_reset(token)["used_at"] is None
    assert functions.verify_supervisor_credentials(EMAIL, OLD_PASSWORD)


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgresql"])
def test_concurrent_company_reset_requests_change_the_password_once(request, db_fixture):
    db = request.getfixturevalue(db_fixture)
    token = _create_supervisor_reset(db)
    barrier = Barrier(2, timeout=10)
    thread = local()

    def synchronize_reset_writes(_conn, _cursor, statement, _params, _context, _executemany):
        sql = " ".join(statement.upper().split())
        first_write = sql.startswith((
            "BEGIN IMMEDIATE", "UPDATE SUPERVISORS ", "UPDATE SUPERVISOR_PASSWORD_RESETS ",
        ))
        postgres_row_lock = " FOR UPDATE" in sql and " SUPERVISORS " in sql
        if not (first_write or postgres_row_lock) or getattr(thread, "waited", False):
            return
        # Both requests reach the first write or write reservation together.
        # Without serialization they have both already read the unused token.
        thread.waited = True
        barrier.wait()

    def reset(password):
        with app.app.test_client() as client:
            response = client.post(_reset_path(token), data=_reset_form(password))
            return response.status_code, response.get_data(as_text=True)

    event.listen(db, "before_cursor_execute", synchronize_reset_writes)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(reset, NEW_PASSWORD)
            second = pool.submit(reset, OTHER_PASSWORD)
            statuses = {
                NEW_PASSWORD: first.result(timeout=20),
                OTHER_PASSWORD: second.result(timeout=20),
            }
    finally:
        event.remove(db, "before_cursor_execute", synchronize_reset_writes)

    assert sorted(status for status, _ in statuses.values()) == [200, 302]
    for password, (status, body) in statuses.items():
        assert functions.verify_supervisor_credentials(EMAIL, password) == (status == 302)
        if status == 200:
            assert INVALID_LINK in body
    assert not functions.verify_supervisor_credentials(EMAIL, OLD_PASSWORD)
    assert functions.get_supervisor_password_reset(token)["used_at"] is not None


def test_postgres_company_reset_and_delete_lock_account_before_token(admin_postgres):
    token = _create_supervisor_reset(admin_postgres)
    email_hash = functions.hash_value(EMAIL)
    reached_lock = Event()
    locked_tables = []

    def observe_first_lock(_conn, _cursor, statement, _params, _context, _executemany):
        sql = " ".join(statement.upper().split())
        if reached_lock.is_set():
            return
        if sql.startswith("UPDATE "):
            targets = [sql.split()[1]]
        elif " FOR UPDATE" in sql:
            # A joined SELECT must explicitly lock only the account table.
            lock_clause = sql.partition(" FOR UPDATE OF ")[2]
            targets = (lock_clause or sql).replace(",", " ").split()
        else:
            return
        locked_tables.extend(
            table for table in ("SUPERVISORS", "SUPERVISOR_PASSWORD_RESETS") if table in targets
        )
        if locked_tables:
            reached_lock.set()

    event.listen(admin_postgres, "before_cursor_execute", observe_first_lock)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with admin_postgres.begin() as conn:
                # Ordinary company-account deletion removes the account before its tokens.
                conn.execute(delete(functions.supervisors_table).where(
                    functions.supervisors_table.c.email == email_hash,
                ))
                reset = pool.submit(
                    functions.reset_supervisor_password_with_token, token, NEW_PASSWORD,
                )
                assert reached_lock.wait(timeout=10)
                assert locked_tables == ["SUPERVISORS"]
                conn.execute(delete(functions.supervisor_password_resets_table).where(
                    functions.supervisor_password_resets_table.c.email == email_hash,
                ))

            assert reset.result(timeout=15) is False
    finally:
        event.remove(admin_postgres, "before_cursor_execute", observe_first_lock)

    assert functions.get_supervisor_password_reset(token) is None
    assert not functions.verify_supervisor_credentials(EMAIL, NEW_PASSWORD)


# Copyright (c) Liam Suorsa and Mika Suorsa
