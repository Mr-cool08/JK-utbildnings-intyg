import os
from threading import Thread

import pytest
from sqlalchemy import select
from werkzeug.serving import make_server

from admin_test_helpers import PDF_CONTENT
from app import app
from course_categories import COURSE_CATEGORIES
from functions.database import pending_users_table, user_pdfs_table


@pytest.fixture
def admin_page(empty_db):
    playwright = pytest.importorskip("playwright.sync_api")
    with playwright.sync_playwright() as driver:
        browser = driver.chromium.launch()
        server = make_server("127.0.0.1", 0, app)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            page = browser.new_page(
                base_url=f"http://127.0.0.1:{server.server_port}",
                locale="sv-SE", viewport={"width": 1440, "height": 960},
            )
            page.goto("/login_admin")
            page.fill("#username", os.environ["admin_username"])
            page.fill("#password", os.environ["admin_password"])
            page.get_by_role("button", name="Logga in").click()
            page.wait_for_url("**/admin")
            yield page
        finally:
            browser.close()
            server.shutdown()
            thread.join()
            server.server_close()


def _file(name, content=PDF_CONTENT):
    return {"name": name, "mimeType": "application/pdf", "buffer": content}


def _check_layout(page, tmp_path, name):
    page.get_by_role("heading", level=1).click()
    for width in (1440, 390, 320):
        page.set_viewport_size({"width": width, "height": 900})
        page.evaluate("window.scrollTo(0, 0)")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        if width != 320:
            page.screenshot(path=tmp_path / f"{name}-{width}.png", full_page=True)


def _choose_files(page):
    page.locator("[data-cert-add-row]").wait_for(state="visible")
    picker = page.locator("#cert-files")
    assert picker.get_attribute("multiple") is not None
    picker.set_input_files([_file(f"Fil-{n}.pdf") for n in range(21)])
    assert "högst 20" in page.inner_text("[data-cert-limit-error]")
    assert page.locator("[data-cert-upload-row]").count() == 0
    picker.set_input_files([_file("Arbetsmiljö.pdf"), _file("Fallskydd.pdf", b"fel")])
    assert page.locator("[data-cert-upload-row]").count() == 2
    page.select_option("[name=common_category]", COURSE_CATEGORIES[0][0])
    assert page.inner_text("[name=category_0] option:checked") == "Gemensam kategori"
    page.select_option("[name=common_expiry_mode]", "duration")
    page.fill("[name=common_expiry_years]", "2")
    page.fill("[name=common_expiry_months]", "6")
    page.fill("[name=common_note]", "Grundutbildning")
    page.select_option("[name=category_1]", COURSE_CATEGORIES[1][0])
    page.select_option("[name=expiry_mode_1]", "date")
    page.fill("[name=expires_on_1]", "2035-09-30")
    page.fill("[name=note_1]", "Praktiskt prov godkänt")
    assert page.is_checked("[name=note_override_1]")
    picker.set_input_files([_file("Extra.pdf")])
    page.locator("[data-cert-remove-row]").last.click()
    assert page.locator("[data-cert-upload-row]").count() == 2


def test_new_account_preserves_selected_files_and_row_errors(admin_page, empty_db, tmp_path):
    page = admin_page
    page.goto("/admin/konton")
    page.get_by_role("link", name="Skapa standardkonto").click()
    page.wait_for_url("**/admin/konton/nytt")
    page.fill("#name", "Kim Exempel")
    page.fill("#email", "kim@example.com")
    _choose_files(page)
    _check_layout(page, tmp_path, "standardkonto")
    page.fill("#personnummer", "19900101-1239")
    submit = page.get_by_role("button", name="Skapa konto och skicka aktiveringsmejl")
    submit.click()
    page.locator("#cert-file-status-1").wait_for(state="visible")
    assert "giltig PDF" in page.inner_text("#cert-file-status-1")
    assert page.is_hidden("#cert-file-status-0")
    first = page.locator("[name=file_0]")
    assert first.evaluate("input => input.files[0].name") == "Arbetsmiljö.pdf"
    with empty_db.connect() as conn:
        assert conn.scalar(select(pending_users_table.c.id)) is None
    page.set_input_files("[name=file_1]", _file("Fallskydd.pdf"))
    assert page.input_value("[name=note_1]") == "Praktiskt prov godkänt"
    assert page.input_value("[name=expires_on_1]") == "2035-09-30"
    submit.click()
    page.locator("[data-account-result]").wait_for(state="visible")
    assert "2 intyg" in page.inner_text("[data-account-result]")
    assert page.get_by_role("link", name="Öppna Utskick").is_visible()
    with empty_db.connect() as conn:
        files = conn.execute(select(user_pdfs_table).order_by(user_pdfs_table.c.id)).all()
    assert [row.note for row in files] == ["Grundutbildning", "Praktiskt prov godkänt"]


def test_account_form_recovers_from_field_error_and_unreadable_response(admin_page, empty_db):
    page = admin_page
    # Äldre webbläsare med flerval saknar de här hjälpmetoderna.
    page.add_init_script("Array.prototype.at = undefined; String.prototype.replaceAll = undefined;")
    page.goto("/admin/konton/nytt")
    page.fill("#name", "Kim Exempel")
    page.fill("#email", "kim@example.com")
    page.fill("#personnummer", "123")
    picker = page.locator("#cert-files")
    picker.set_input_files([_file("Fel.pdf"), _file("Andra.pdf")])
    assert page.locator("[data-cert-upload-row]").count() == 2
    page.locator("[data-cert-remove-row]").first.click()
    picker.set_input_files([_file("Första.pdf")])
    assert page.locator("[data-cert-filename]").all_text_contents() == [
        "Första.pdf", "Andra.pdf",
    ]
    page.select_option("[name=common_category]", COURSE_CATEGORIES[0][0])
    submit = page.get_by_role("button", name="Skapa konto och skicka aktiveringsmejl")
    submit.click()
    page.locator("#personnummer-error").wait_for(state="visible")
    assert page.get_attribute("#personnummer", "aria-invalid") == "true"
    assert page.is_hidden("#email-error")
    page.fill("#personnummer", "19900101-1239")
    page.route("**/admin/konton/nytt", lambda route: route.fulfill(status=502), times=1)
    submit.click()
    page.get_by_text("Svaret kunde inte läsas.", exact=False).wait_for()
    assert submit.is_enabled()
    assert page.is_hidden("#personnummer-error")
    assert page.locator("[data-cert-upload-row]").count() == 2
    submit.click()
    page.locator("[data-account-result]").wait_for(state="visible")
    with empty_db.connect() as conn:
        assert sorted(conn.scalars(select(user_pdfs_table.c.filename))) == [
            "Andra.pdf", "Första.pdf",
        ]


def test_existing_recipient_keeps_partial_success(admin_page, empty_db, tmp_path):
    page = admin_page
    with empty_db.begin() as conn:
        account_id = conn.execute(pending_users_table.insert().values(
            username="Alex Exempel", email="alex@example.com", personnummer="a" * 64,
        )).inserted_primary_key[0]
    page.goto(f"/admin/intyg/ladda-upp?owner_kind=pending&owner_id={account_id}")
    _choose_files(page)
    _check_layout(page, tmp_path, "intyg-flerval")
    page.locator("[data-cert-upload] [type=submit]").click()
    page.get_by_text("1 av 2 filer sparades.", exact=False).wait_for()
    assert page.locator("[data-cert-upload-row]").count() == 1
    assert page.input_value("[name=note_1]") == "Praktiskt prov godkänt"
    page.locator("[data-cert-add-row]").wait_for(state="visible")
    page.set_input_files("#cert-files", [_file("Fallskydd.pdf")])
    assert page.inner_text("[data-cert-filename]") == "Fallskydd.pdf"
    with page.expect_response(lambda response: response.request.method == "POST") as retry:
        page.get_by_role("button", name="Försök igen med återstående filer").click()
    assert retry.value.ok
    page.get_by_text("2 av 2 filer sparades.").wait_for()
    with empty_db.connect() as conn:
        files = conn.execute(select(user_pdfs_table).order_by(user_pdfs_table.c.id)).all()
    assert len(files) == 2
    assert files[0].expires_on and files[1].expires_on.isoformat() == "2035-09-30"


# Copyright (c) Liam Suorsa and Mika Suorsa
