from conftest import bind_test_admin_session
from sqlalchemy import select

from app import app
from course_categories import COURSE_CATEGORIES, labels_for_slugs, normalize_category_slugs
from functions.admin import log_admin_action
from functions.admin_mail import send_tracked_admin_mail
from functions.database import admin_mail_attempts_table, course_categories_table
from functions.emails.service import EmailDeliveryError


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


# Copyright (c) Liam Suorsa and Mika Suorsa
