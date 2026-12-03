import logging
import time

from flask import session

from app import app
from functions.admin_panel import list_context


def test_list_context_is_bound_to_view_account_session_and_expiry(monkeypatch):
    values = {"sok": "Syntetisk söktext", "sida": "2"}
    with app.test_request_context("/admin"):
        session.update(admin_id=17, csrf_token="syntetisk-session")
        reference = list_context.remember_list("standardkonton", values)
        assert "Syntetisk" not in reference
        assert list_context.remember_list("standardkonton", {"sok": "ä" * 2048}) == ""
        assert list_context.list_reference("standardkonton") == ""

    with app.test_request_context("/admin", query_string={"lista": reference}):
        session.update(admin_id=17, csrf_token="syntetisk-session")
        assert list_context.restore_list("standardkonton") == values
        assert list_context.restore_list("intyg") is None
        session.update(admin_id=18)
        assert list_context.restore_list("standardkonton") is None
        session.update(admin_id=17, csrf_token="ny-syntetisk-session")
        assert list_context.restore_list("standardkonton") is None
        session.update(csrf_token="syntetisk-session")
        later = time.time() + 13 * 60 * 60
        monkeypatch.setattr(time, "time", lambda: later)
        assert list_context.restore_list("standardkonton") is None


def test_admin_list_reference_is_redacted_from_access_logs(caplog):
    url = "/admin/konton/aktiv/37?lista=syntetisk-referens%3D&val=1"
    for name in ("werkzeug", "gunicorn.access"):
        with caplog.at_level(logging.INFO, logger=name):
            logging.getLogger(name).info("GET %s HTTP/1.1", url)
    assert caplog.text.count("lista=[skyddat]&val=1") == 2
    assert "syntetisk-referens" not in caplog.text


# Copyright (c) Liam Suorsa and Mika Suorsa
