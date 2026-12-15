import os
from datetime import timedelta
from threading import Thread

import pytest
from sqlalchemy import select
from werkzeug.serving import make_server

from admin_test_helpers import PDF_CONTENT
from app import app
from course_categories import COURSE_CATEGORIES
from functions.database import (
    active_accounts_table,
    companies_table,
    daily_visitors_table,
    pending_users_table,
    user_pdfs_table,
    users_table,
)
from functions.visitor_stats import now, today


@pytest.fixture
def admin_page(empty_db, monkeypatch):
    playwright = pytest.importorskip("playwright.sync_api")
    # Varje test loggar in från samma lokala adress.
    monkeypatch.setattr("functions.requests._public_form_attempts", {})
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


def test_overview_statistics_and_layout(admin_page, empty_db, tmp_path):
    with app.app_context(), empty_db.begin() as conn:
        conn.execute(daily_visitors_table.insert().values(day=today(), visitors=84))
        conn.execute(active_accounts_table.insert(), [
            {"account_key": f"{i:064x}", "expires_at": now() + timedelta(minutes=10)}
            for i in range(12)
        ])
        conn.execute(users_table.insert(), [
            {
                "username": f"Testperson {i}", "email": f"person{i}@example.test",
                "personnummer": f"{i:064x}", "password": "testhash",
            }
            for i in range(126)
        ])
        conn.execute(pending_users_table.insert(), [
            {
                "username": f"Väntande {i}", "email": f"vantande{i}@example.test",
                "personnummer": f"{i + 126:064x}",
            }
            for i in range(3)
        ])
        conn.execute(companies_table.insert(), [
            {"name": f"Testföretag {i}", "orgnr": f"556000{i:04d}"}
            for i in range(14)
        ])
        conn.execute(user_pdfs_table.insert(), [
            {
                "personnummer": f"{i % 126:064x}", "filename": f"Intyg-{i}.pdf",
                "content": PDF_CONTENT,
            }
            for i in range(350)
        ])

    admin_page.reload()
    stats = admin_page.locator("dl.overview-stats")
    assert stats.locator("dt").all_text_contents() == [
        "Aktiva användare senaste 15 min",
        "Besökare i dag", "Aktiverade privatkonton", "Företag", "Sparade intyg",
    ]
    assert stats.locator("dd").all_text_contents() == ["12", "84", "126", "14", "350"]
    _check_layout(admin_page, tmp_path, "oversikt-statistik")


def test_admin_menu_groups_and_active_links(admin_page, tmp_path):
    menu = admin_page.get_by_role("navigation", name="Administration", exact=True)
    assert menu.get_by_text("Uppföljning", exact=True).count() == 0
    for group, title, path in (
        ("Handläggning", "Faktureringsunderlag", "/admin/fakturering"),
        ("Administration", "Påminnelser", "/admin/paminnelser"),
        ("Administration", "Utskick", "/admin/utskick"),
    ):
        assert menu.get_by_role("link", name=title, exact=True).count() == 1
        section = menu.get_by_role("region", name=group, exact=True)
        link = section.get_by_role("link", name=title, exact=True)
        link.click()
        admin_page.wait_for_url(path)
        assert link.get_attribute("aria-current") == "page"
    _check_layout(admin_page, tmp_path, "utskick")


def test_mobile_menu_reveals_keyboard_focus_in_main_content(admin_page):
    from playwright.sync_api import expect

    admin_page.set_viewport_size({"width": 320, "height": 480})
    admin_page.get_by_text("Meny", exact=True).click()
    admin_page.get_by_role("link", name="Guide", exact=True).focus()
    admin_page.keyboard.press("Tab")

    upload = admin_page.locator("main").get_by_role("link", name="Ladda upp intyg")
    expect(upload).to_be_focused()
    expect(admin_page.locator(".admin-menu")).not_to_have_attribute("open", "")
    expect(upload).to_be_in_viewport(ratio=1)
    header = admin_page.locator(".admin-sidebar").bounding_box()
    assert upload.bounding_box()["y"] >= header["y"] + header["height"]


def test_company_list_filters_by_organization_number(admin_page, empty_db, tmp_path):
    from playwright.sync_api import expect

    with empty_db.begin() as conn:
        conn.execute(companies_table.insert(), [
            {"name": "Exempelbolaget AB", "orgnr": "5569668337"},
            {"name": "Annat testföretag", "orgnr": "5560160680"},
        ])
    admin_page.get_by_role("link", name="Företag", exact=True).click()
    search = admin_page.get_by_role("searchbox", name="Sök företag eller organisationsnummer")
    search.fill("556966-8337")
    admin_page.get_by_role("button", name="Sök", exact=True).click()
    results = admin_page.get_by_role("region", name="Sökresultat")
    expect(results).to_contain_text("Exempelbolaget AB")
    expect(results).not_to_contain_text("Annat testföretag")
    _check_layout(admin_page, tmp_path, "admin-organisationssok")


def test_logout_stays_visible_and_returns_to_home(admin_page):
    from playwright.sync_api import expect

    admin_page.goto("/admin/paminnelser")
    logout = admin_page.get_by_role("button", name="Logga ut", exact=True)
    for width in (1280, 320):
        admin_page.set_viewport_size({"width": width, "height": 480})
        admin_page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        assert admin_page.evaluate("window.scrollY") > 0
        expect(logout).to_be_in_viewport(ratio=1)

    admin_page.get_by_text("Meny", exact=True).click()
    admin_page.get_by_role("link", name="Guide", exact=True).scroll_into_view_if_needed()
    expect(logout).to_be_in_viewport(ratio=1)
    logout.click()
    admin_page.wait_for_url("/")
    admin_page.goto("/admin")
    admin_page.wait_for_url("/login_admin")


def test_admin_guide_search_topics_and_layout(admin_page, tmp_path):
    page = admin_page
    page.get_by_role("link", name="Guide", exact=True).click()
    page.wait_for_url("/admin/guide")
    search = page.get_by_role("searchbox", name="Sök i guiden")
    visible = page.locator(".guide-section details:visible")
    topics = page.locator(".guide-section")
    assert visible.count() == topics.count()
    assert page.locator(".guide-section details[open]").count() == 0
    total = page.locator(".guide-section details").count()
    assert page.get_by_role("status").inner_text() == f"{topics.count()} av {total} frågor"
    page.screenshot(path=tmp_path / "guide-start.png")
    page.get_by_role("button", name="Visa alla frågor").click()
    assert visible.count() == total

    # Sök i svaret, oberoende av ordning, versaler och svenska tecken.
    search.fill("  aterforsok   FORHANDSGRANSKA  ")
    assert visible.count() == 1
    assert page.get_by_role("status").inner_text() == "1 träff"
    search.fill("Förhandsgranska återförsök")
    question = visible.locator("summary")
    question.press("Enter")
    assert visible.get_by_role("link", name="Utskick", exact=True).is_visible()
    assert visible.locator("li").count() == 4
    _check_layout(page, tmp_path, "guide-sok")

    page.select_option("#guide-topic", label="Intyg")
    assert visible.count() == 0
    assert page.get_by_role("status").inner_text() == "Inga träffar"
    page.get_by_role("button", name="Rensa sökning och filter").click()
    assert search.input_value() == ""
    assert page.input_value("#guide-topic") == ""
    assert visible.count() == topics.count()

    page.set_viewport_size({"width": 1280, "height": 900})
    category = page.get_by_role("button", name="Privatkonton", exact=True)
    category.click()
    assert category.get_attribute("aria-pressed") == "true"
    assert 1 < visible.count() < total
    search.fill("byta epost")
    assert visible.count() == 1
    visible.locator("summary").click()
    visible.get_by_role("link", name="Konton", exact=True).click()
    page.wait_for_url("/admin/konton")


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
