import re
from secrets import token_urlsafe
from threading import Thread

import pytest
from werkzeug.serving import make_server

from app import app
from functions.debug_data import DEBUG_LOGINS


@pytest.mark.parametrize(("path", "width"), [("/login", 1440), ("/login_admin", 390)])
def test_copy_debug_values(empty_db, monkeypatch, path, width):
    playwright = pytest.importorskip("playwright.sync_api")
    password = token_urlsafe(18)
    monkeypatch.setitem(app.config, "DEV_MODE", True)
    monkeypatch.setitem(app.jinja_env.globals, "debug_logins", DEBUG_LOGINS)
    monkeypatch.setitem(app.jinja_env.globals, "debug_password", password)

    with playwright.sync_playwright() as driver:
        browser = driver.chromium.launch()
        server = make_server("127.0.0.1", 0, app, threaded=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            page = browser.new_page(
                viewport={"width": width, "height": 900}, locale="sv-SE", has_touch=width < 600,
            )
            # Testet ska aldrig läsa eller skriva användarens riktiga urklipp.
            page.add_init_script("""
                Object.defineProperty(navigator, "clipboard", {
                    value: {writeText: async value => { window.copied = value; }}
                });
                document.execCommand = () => false;
            """)
            # Låt inte tiden mellan Playwright-anrop radera kopieringsbeskedet.
            page.clock.install(time="2026-01-01T00:00:00Z")
            page.goto(f"http://127.0.0.1:{server.server_port}{path}")
            page.clock.pause_at("2026-01-01T01:00:00Z")
            panel = page.locator("details.debug-accounts")
            panel.locator("summary").click()
            assert panel.evaluate("el => el.scrollWidth <= el.clientWidth")
            status = panel.get_by_role("status")
            values = panel.locator(".debug-copy-value")
            expected = [identifier for _, _, group in DEBUG_LOGINS for _, identifier in group]
            expected.extend([password, "instance/debug/post"])
            assert sorted(values.locator("code").all_text_contents()) == sorted(expected)

            for index, value in enumerate(values.all()):
                button = value.get_by_role("button", name=re.compile("^Kopiera"))
                if index == 0:
                    button.press("Enter")
                elif width < 600:
                    button.tap()
                else:
                    button.click()
                playwright.expect(status).to_have_text("Kopierat!")
                assert page.evaluate("window.copied") == value.locator("code").text_content()
                page.clock.fast_forward(2_000)
                playwright.expect(status).to_be_empty()

            # Första klicket får svar sist, det andra nekas åtkomst till urklipp.
            first = panel.locator("button.debug-copy").first
            page.evaluate("""
                () => {
                    navigator.clipboard.writeText = () => new Promise(resolve => {
                        window.finishFirstCopy = resolve;
                    });
                }
            """)
            first.click()
            page.evaluate("() => { navigator.clipboard.writeText = () => Promise.reject(); }")
            first.click()
            playwright.expect(status).to_have_text(re.compile("^Kunde inte kopiera"))
            page.evaluate("() => window.finishFirstCopy()")
            assert status.text_content().startswith("Kunde inte kopiera")
            assert not first.evaluate("button => button.classList.contains('is-copied')")
            assert page.evaluate("window.getSelection().toString()") == password
            page.clock.fast_forward(5_000)
            playwright.expect(status).to_be_empty()
        finally:
            browser.close()
            server.shutdown()
            thread.join()
            server.server_close()


# Copyright (c) Liam Suorsa and Mika Suorsa
