from threading import Thread
from urllib.parse import parse_qs

import pytest
from werkzeug.serving import make_server

from app import app

REGISTRATION_TIMEOUT_MS = 90_000
CONTACT = {"name": "Anna Exempel", "email": "anna@example.test"}
PRIVATE = {"personnummer": "900101-0017"}
COMPANY = {
    "company_name": "Exempel AB",
    "orgnr": "556966-8337",
    "invoice_address": "Testgatan 1, 123 45 Exempelstad",
    "invoice_contact": "Anna Exempel",
    "invoice_reference": "Utbildning 123",
    "comment": "Kontakta oss via e-post.",
}


@pytest.fixture
def registration(empty_db, request):
    playwright = pytest.importorskip("playwright.sync_api")
    posts = []
    with playwright.sync_playwright() as driver:
        browser = driver.chromium.launch()
        server = make_server("127.0.0.1", 0, app, threaded=True)
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def intercept(route):
            request = route.request
            if not request.url.startswith(origin + "/"):
                route.abort()
            elif request.method == "POST":
                # Läs vad webbläsaren skickar utan att registrera någon.
                data = parse_qs(request.post_data, keep_blank_values=True)
                posts.append((request.url, data))
                route.fulfill(status=204)
            else:
                route.continue_()

        try:
            page = browser.new_page(
                base_url=origin,
                locale="sv-SE",
                reduced_motion="reduce",
                **getattr(request, "param", {}),
            )
            page.set_default_timeout(REGISTRATION_TIMEOUT_MS)
            page.route("**/*", intercept)
            page.goto("/ansok", wait_until="domcontentloaded")
            yield page, posts
        finally:
            browser.close()
            server.shutdown()
            thread.join()
            server.server_close()


@pytest.mark.parametrize(
    "registration", [{"java_script_enabled": False}], indirect=True
)
def test_account_links_work_without_javascript(registration):
    from playwright.sync_api import expect

    page, posts = registration
    root = page.locator("#registration")
    for account, path, key in [
        ("company", "/ansok/foretagskonto", "orgnr"),
        ("private", "/ansok/standardkonto", "personnummer"),
    ]:
        root.locator(f".option[data-account={account}]").click()
        page.wait_for_url(path)
        form = root.locator("form")
        expect(form).to_have_attribute("action", path)
        expect(form.locator(f"[name={key}]")).to_be_visible()
        assert form.locator("[name=csrf_token]").input_value()
        root.locator("[data-back]").click()
        page.wait_for_url("/ansok")
    assert not posts


def test_switch_account_and_return_to_cards(registration):
    from playwright.sync_api import expect

    page, posts = registration
    root = page.locator("#registration")
    private = root.locator("a[data-account=private]:visible")
    private.click()
    page.wait_for_url("/ansok/standardkonto")
    form = root.locator(".apply-form:visible")
    for key, value in (CONTACT | PRIVATE).items():
        form.locator(f"[name={key}]").fill(value)
    form.locator("[name=terms_confirmed]").check()

    root.locator("a[data-account=company]:visible").click()
    page.wait_for_url("/ansok/foretagskonto")
    expect(form.locator("[name=orgnr]")).to_be_visible()
    expect(form.locator("[name=terms_confirmed]")).not_to_be_checked()
    for key, value in CONTACT.items():
        expect(form.locator(f"[name={key}]")).to_have_value(value)
    saved = page.evaluate(
        "JSON.stringify([localStorage, sessionStorage, history.state])"
    )
    for value in (CONTACT | PRIVATE).values():
        assert value not in saved

    # Vid historiknavigering hämtas formuläret efter att adressen har ändrats.
    page.go_back()
    identifier = form.locator("[name=personnummer]")
    expect(identifier).to_have_value(
        PRIVATE["personnummer"], timeout=REGISTRATION_TIMEOUT_MS
    )
    expect(form.locator("[name=terms_confirmed]")).not_to_be_checked()
    page.go_forward()
    expect(form.locator("[name=orgnr]")).to_be_visible(timeout=REGISTRATION_TIMEOUT_MS)

    root.locator("a[data-back]:visible").click()
    page.wait_for_url("/ansok")
    private.click()
    page.wait_for_url("/ansok/standardkonto")
    for key, value in CONTACT.items():
        expect(form.locator(f"[name={key}]")).to_have_value(value)
    assert not posts


@pytest.mark.parametrize(
    ("account", "path", "fields", "number", "invalid"),
    [
        ("private", "/ansok/standardkonto", PRIVATE, "personnummer", "123"),
        ("company", "/ansok/foretagskonto", COMPANY, "orgnr", "556966-8338"),
    ],
)
def test_mobile_validation_and_submission(
    registration, account, path, fields, number, invalid
):
    from playwright.sync_api import expect

    page, posts = registration
    page.set_viewport_size({"width": 390, "height": 844})
    page.locator(f"#registration a[data-account={account}]:visible").click()
    page.wait_for_url(path)
    form = page.locator("#registration .apply-form:visible")
    submit = form.locator("button[type=submit]")
    terms = form.locator("[name=terms_confirmed]")
    token = form.locator("[name=csrf_token]").input_value()
    assert token
    for key, value in (CONTACT | fields).items():
        form.locator(f"[name={key}]").fill(value)

    identifier = form.locator(f"[name={number}]")
    identifier.fill(invalid)
    submit.click()
    expect(identifier).to_have_attribute("aria-invalid", "true")
    identifier.fill(fields[number])
    submit.click()
    expect(terms).to_have_attribute("aria-invalid", "true")
    assert not posts
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    terms.check()
    expected = CONTACT | fields | {"csrf_token": token, "terms_confirmed": "1"}
    url = page.url
    with page.expect_response(lambda res: res.request.method == "POST"):
        submit.click()
    assert posts == [(url, {key: [value] for key, value in expected.items()})]


# Copyright (c) Liam Suorsa and Mika Suorsa
