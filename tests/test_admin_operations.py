from datetime import datetime, timedelta, timezone
from html import unescape
import re

from conftest import bind_test_admin_session
from sqlalchemy import select

from app import app
from course_categories import COURSE_CATEGORIES, labels_for_slugs, normalize_category_slugs
from functions.admin import log_admin_action
from functions.admin_mail import send_tracked_admin_mail
from functions.database import (
    admin_mail_attempts_table,
    certificate_import_errors_table,
    course_categories_table,
)
from functions.emails.service import EmailDeliveryError
from functions.internal_activation import internal_activations_table


def _client():
    client = app.test_client()
    with client.session_transaction() as browser:
        bind_test_admin_session(browser, "syntetisk-admin")
        browser["csrf_token"] = "test-csrf"
    return client


def test_admin_categories_preserve_ids_and_disabled_labels(empty_db):
    client = _client()
    with empty_db.connect() as conn:
        assert (
            set(conn.scalars(select(course_categories_table.c.slug)))
            == dict(COURSE_CATEGORIES).keys()
        )
    form = {
        "operation": "create",
        "slug": "test-nya-intyg",
        "label": "Nya intyg",
        "sort_order": "3",
        "active": "yes",
        "csrf_token": "test-csrf",
    }
    assert client.post("/admin/kategorier", data=form).status_code == 303
    assert normalize_category_slugs(["test-nya-intyg"]) == ["test-nya-intyg"]
    changed = {**form, "operation": "update", "label": "Historiska intyg", "active": ""}
    assert client.post("/admin/kategorier", data=changed).status_code == 303
    assert normalize_category_slugs(["test-nya-intyg"]) == []
    assert labels_for_slugs(["test-nya-intyg"]) == ["Historiska intyg"]
    assert client.get("/admin/kategorier").status_code == 200


def test_mail_attempts_exclude_addresses_tokens_and_raw_smtp_errors(empty_db, monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "false")

    def rejected(*args):
        raise EmailDeliveryError("smtp_mottagare_avvisad", "hemlig-text-fran-smtp")

    assert (
        send_tracked_admin_mail(
            "aktivering-standard",
            "vantande-konto:12",
            rejected,
            "syntetisk@example.test",
            "hemlig-token",
        )
        == "misslyckat"
    )
    monkeypatch.setenv("DISABLE_EMAILS", "true")
    assert (
        send_tracked_admin_mail("aktivering-standard", "vantande-konto:12", rejected) == "avstangt"
    )
    with empty_db.connect() as conn:
        rows = conn.execute(select(admin_mail_attempts_table)).all()
        assert [row.state for row in rows] == ["misslyckat", "avstangt"]
        assert rows[0].error_code == "smtp_mottagare_avvisad"
    filtered = _client().get("/admin/epost?status=misslyckat")
    assert filtered.status_code == 200
    page = filtered.get_data(as_text=True)
    assert "E-postservern avvisade mottagaren" in page
    assert "hemlig" not in page and "syntetisk@example.test" not in page


def test_public_support_and_filtered_audit_use_saved_settings(empty_db):
    client = _client()
    update = client.post(
        "/admin/installningar",
        data={
            "csrf_token": "test-csrf",
            "support_email": "kundhjalp@example.test",
        },
    )
    assert update.status_code == 303
    assert b"mailto:kundhjalp@example.test" in app.test_client().get("/").data
    log_admin_action("syntetisk-admin", "uppdaterade intyg", "pdf_id=43, token=hemlig-lank")
    audit = client.post(
        "/admin/revisionshistorik",
        data={
            "csrf_token": "test-csrf",
            "omrade": "intyg",
            "post": "43",
        },
    )
    assert audit.status_code == 200
    assert b"43" in audit.data
    assert b"hemlig-lank" not in audit.data
    assert b"installning=support-email" not in audit.data
    for path in ("/admin", "/admin/datakvalitet", "/admin/systemstatus"):
        assert client.get(path).status_code == 200, path


def test_admin_mail_paginates_attempts_and_jobs_independently(empty_db):
    now = datetime.now(timezone.utc)
    with empty_db.begin() as conn:
        conn.execute(admin_mail_attempts_table.insert(), [
            {"kind": "aktivering-standard", "target": f"syntetiskt-utskick-{index:02d}",
             "state": "misslyckat"}
            for index in range(31)
        ])
        conn.execute(internal_activations_table.insert(), [
            {"id": f"syntetiskt-jobb-{index:02d}", "state": "misslyckat", "attempts": 1,
             "expires_at": now, "last_attempt_at": now, "next_attempt_at": now}
            for index in range(31)
        ])
    client = _client()
    initial = client.post("/admin/epost", data={
        "status": "misslyckat",
        "sok": "syntetiskt-",
        "sortering": "aldst",
        "csrf_token": "test-csrf",
    })
    page = initial.get_data(as_text=True)
    assert initial.status_code == 200
    assert "syntetiskt-utskick-00" in page and "syntetiskt-jobb-00" in page
    assert "syntetiskt-utskick-30" not in page and "syntetiskt-jobb-30" not in page
    link = re.search(r'href="([^"]+&amp;sida=2#mail-attempts)"', page)
    assert link and "syntetiskt-" not in link[1]
    next_attempts = client.get(unescape(link[1])).get_data(as_text=True)
    assert "syntetiskt-utskick-30" in next_attempts and "syntetiskt-utskick-00" not in next_attempts
    assert "syntetiskt-jobb-00" in next_attempts and "syntetiskt-jobb-30" not in next_attempts


def test_admin_integration_error_history_is_paginated(empty_db):
    now = datetime.now(timezone.utc)
    with empty_db.begin() as conn:
        conn.execute(certificate_import_errors_table.insert(), [
            {"hour": now - timedelta(hours=index), "operation": "import", "code": "ogiltigt_falt",
             "status": 400, "count": 1, "last_request_id": f"syntetiskt-fel-{index:02d}"}
            for index in range(26)
        ])
    client = _client()
    first = client.get("/admin/integrationer").get_data(as_text=True)
    assert "syntetiskt-fel-00" in first and "syntetiskt-fel-25" not in first
    link = re.search(r'href="([^"]+&amp;fel_sida=2#import-errors-heading)"', first)
    assert link
    second = client.get(unescape(link[1])).get_data(as_text=True)
    assert "syntetiskt-fel-25" in second and "syntetiskt-fel-00" not in second
    assert "<details open>" in second


# Copyright (c) Liam Suorsa and Mika Suorsa
