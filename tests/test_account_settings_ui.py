import re
from html import unescape
from urllib.parse import parse_qs, urlsplit

import pytest
from flask import render_template, session

from app import app


def _settings(
    *, company=False, form=None, recipients=(), email="konto@example.org", enabled=False, **context,
):
    path = "/foretagskonto/installningar" if company else "/dashboard/installningar"
    with app.test_request_context(path, method="POST" if form else "GET", data=form):
        session.update(user_logged_in=True, supervisor_logged_in=True)
        return render_template(
            "account_settings.html",
            is_company=company,
            account_name="Exempelnamn",
            email=email,
            csrf_token="token",
            default_months=6,
            months=None,
            enabled=enabled,
            recipients=recipients,
            failed_recipient=None,
            **context,
        )


@pytest.mark.parametrize("company", [False, True])
def test_settings_navigation_support_and_forms_are_scoped_to_account(company):
    html = _settings(company=company)
    path = "/foretagskonto/installningar" if company else "/dashboard/installningar"
    account_type = "företagskonto" if company else "standardkonto"
    nav = html.split('<div class="nav-links">', 1)[1].split("</div>", 1)[0]
    assert f'href="{path}"' in nav
    assert nav.count('aria-current="page"') == 1
    assert ("Påminnelsemottagare" in html) == company
    assert ("Företagskopplingar" in html) != company
    assert html.count('name="csrf_token" value="token"') == html.count('<form method="post"')
    assert 'name="current_password"' in html
    assert 'name="confirm_password"' in html
    assert 'value="logout_all"' in html
    assert "clarity.ms" not in html

    href = re.search(r'href="(mailto:[^"]+\?[^"]+)"', html)
    assert href
    target = urlsplit(unescape(href.group(1)))
    assert target.path == "support@utbildningsintyg.se"
    query = parse_qs(target.query)
    assert account_type in query["subject"][0]
    assert f"avsluta mitt {account_type}" in query["body"][0]
    assert "Exempelnamn" not in target.query


def test_company_dashboard_marks_only_the_portal_link_as_current():
    with app.test_request_context("/foretagskonto"):
        session.update(supervisor_logged_in=True)
        html = render_template("base.html")
    nav = html.split('<div class="nav-links">', 1)[1].split("</div>", 1)[0]
    assert nav.count('aria-current="page"') == 1
    assert re.search(r'<a [^>]*aria-current="page"[^>]*>Företagsportal</a>', nav)


def test_missing_primary_address_does_not_count_as_an_active_recipient():
    html = _settings(company=True, email=None, enabled=True)
    assert "Huvudadress saknas" in html
    assert "Inga aktiva påminnelsemottagare" in html
    assert 'value="test_primary"' not in html


def test_only_verified_recipients_can_get_test_messages():
    html = _settings(
        company=True,
        recipients=[
            {"id": 1, "email": "paus@example.org", "status": "paused"},
            {"id": 2, "email": "ny@example.org", "status": "pending"},
        ],
    )
    assert "Inga aktiva påminnelsemottagare" in html
    paused = html.split("paus@example.org", 1)[1].split("</li>", 1)[0]
    pending = html.split("ny@example.org", 1)[1].split("</li>", 1)[0]
    assert 'value="test"' in paused and 'value="resume"' in paused
    assert 'value="test"' not in pending and 'value="resend"' in pending


def test_pending_primary_address_explains_existing_recipient_status():
    html = _settings(
        company=True,
        pending_email="aktiv@example.org",
        pending_email_id=9,
        recipients=[{"id": 2, "email": "aktiv@example.org", "status": "active"}],
    )
    assert 'name="pending_email_id" value="9"' in html
    assert 'value="cancel_email"' in html and 'value="resend_email"' in html
    assert 'value="change_email"' not in html
    assert "påminnelser till huvudadressen aktiverade" in " ".join(html.split())


def test_disconnect_error_is_visible_only_for_selected_connection():
    html = _settings(
        form={"connection_id": "2"},
        settings_error="Kopplingen kunde inte tas bort.",
        failed_action="disconnect",
        supervisor_connections=[
            {"connection_id": 1, "supervisor_name": "A", "action_proof": "first"},
            {"connection_id": 2, "supervisor_name": "B", "action_proof": "second"},
        ],
    )
    assert html.count("Kopplingen kunde inte tas bort.") == 1
    selected = html.split("<details open>", 1)[1].split("</details>", 1)[0]
    assert "Kopplingen kunde inte tas bort." in selected
    assert 'name="connection_proof" value="second"' in selected


def test_disconnect_error_focus_and_keyboard_navigation():
    playwright = pytest.importorskip("playwright.sync_api")
    html = _settings(
        form={"connection_id": "1"},
        settings_error="Kopplingen kunde inte tas bort. Ladda om sidan.",
        failed_action="disconnect",
        supervisor_connections=[
            {"connection_id": 1, "supervisor_name": "Exempelbolaget AB", "action_proof": "proof"},
        ],
    )
    client = app.test_client()

    def intercept(route):
        url = urlsplit(route.request.url)
        if url.hostname != "localhost":
            route.abort()
        elif url.path.startswith("/static/"):
            with client.get(url.path) as response:
                route.fulfill(body=response.get_data(), content_type=response.content_type)
        else:
            route.fulfill(status=400, body=html, content_type="text/html; charset=utf-8")

    with playwright.sync_playwright() as driver:
        browser = driver.chromium.launch()
        try:
            page = browser.new_page(locale="sv-SE")
            page.route("**/*", intercept)
            page.goto("http://localhost/dashboard/installningar")
            error = page.get_by_role("alert")
            playwright.expect(error).to_be_focused()
            playwright.expect(error).to_be_in_viewport()
            page.keyboard.press("Tab")
            button = page.get_by_role("button", name="Bekräfta borttagning")
            playwright.expect(button).to_be_focused()
            playwright.expect(button).to_have_css("background-image", "none")
        finally:
            browser.close()


def test_settings_reopens_invalid_form_without_echoing_password():
    html = _settings(
        company=True,
        form={"email": "ny@example.org", "current_password": "får-inte-visas"},
        settings_error="Fel lösenord.",
        failed_action="invite",
    )
    assert '<details class="settings-add" open>' in html
    assert "Fel lösenord." in html
    assert 'value="ny@example.org"' in html
    assert "får-inte-visas" not in html


def test_confirmation_only_displays_form_for_pending_invitation():
    with app.test_request_context("/"):
        page = "confirm_reminder_recipient.html"
        invitation = render_template(page, company_name="Exempel AB", csrf_token="token")
        success = render_template(page, message="Din adress är bekräftad.")
        error = render_template(page, error="Länken är ogiltig.")
    assert "Exempel AB" in invitation
    assert 'name="csrf_token" value="token"' in invitation
    assert "clarity.ms" not in invitation
    assert "Din adress är bekräftad." in success and "<form" not in success
    assert "Länken är ogiltig." in error and "<form" not in error


# Copyright (c) Liam Suorsa and Mika Suorsa
