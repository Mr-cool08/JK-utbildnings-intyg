# Copyright (c) Liam Suorsa and Mika Suorsa
import logging

import pytest
from sqlalchemy.exc import OperationalError

import app


def test_health_endpoint_returns_ok():
    with app.app.test_client() as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.get_json() == {"status": "ok"}


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"])
def test_ready_requires_current_schema(request, db_fixture):
    engine = request.getfixturevalue(db_fixture)
    client = app.app.test_client()
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}
    assert response.cache_control.no_store
    assert "Set-Cookie" not in response.headers

    migrations = app.functions.schema_migrations_table
    with engine.begin() as conn:
        conn.execute(migrations.delete().where(migrations.c.version == app.MIGRATIONS[-1][0]))

    unavailable = client.get("/ready")
    assert unavailable.status_code == 503
    assert unavailable.get_json() == {"status": "ej redo"}
    assert unavailable.cache_control.no_store
    assert client.get("/health").status_code == 200


def test_missing_migration_list_prevents_readiness(monkeypatch):
    monkeypatch.setattr(app, "MIGRATIONS", [])
    response = app.app.test_client().get("/ready")
    assert response.status_code == 503
    assert response.get_json() == {"status": "ej redo"}


def test_database_outage_keeps_health_alive_and_logs_only_error_type(monkeypatch, caplog):
    def offline():
        raise OperationalError("SELECT ...", {}, Exception("privat databasadress"))

    monkeypatch.setattr(app.functions, "get_engine", offline)
    monkeypatch.setattr(app, "_is_pytest_running", lambda: False)
    monkeypatch.setattr(app.logger, "propagate", True)
    client = app.app.test_client()
    with caplog.at_level(logging.DEBUG, logger="app"):
        assert client.get("/health").status_code == 200
        response = client.get("/ready")

    assert response.status_code == 503
    assert response.get_json() == {"status": "ej redo"}
    assert "Databaskontrollen misslyckades (OperationalError)." in caplog.text
    assert "privat databasadress" not in caplog.text
    assert "Begäran startad" not in caplog.text
    assert "Begäran slutförd" not in caplog.text
