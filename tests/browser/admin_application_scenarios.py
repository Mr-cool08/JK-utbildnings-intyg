"""Verifiera ansökningsflöden i Playwright mot en isolerad lokal testserver."""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright


def _submit_public_application(page, origin, name, email, orgnr):
    page.goto(origin + "/ansok/foretagskonto")
    values = {
        "name": name, "email": email, "orgnr": orgnr, "company_name": f"{name} Testbolag",
        "invoice_address": "Testgatan 1", "invoice_contact": "Testkontakt", "invoice_reference": "TEST",
    }
    for field, value in values.items():
        page.locator(f"[name={field}]").fill(value)
    page.locator("#terms_confirmed").check()
    page.locator("form button[type=submit]").press("Enter")
    expect(page.get_by_text("Tack! Vi hör av oss så snart vi granskat ansökan.")).to_be_visible()


def main():
    origin = sys.argv[1]
    output = Path(sys.argv[2])
    if urlparse(origin).hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Ange adressen till en lokal, isolerad testserver.")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel=os.environ.get("ADMIN_TEST_BROWSER", "chrome"), headless=True, timeout=10000
        )
        page = browser.new_page(viewport={"width": 1440, "height": 960})
        page.route("**/*", lambda route: (
            route.continue_() if route.request.url.startswith(origin + "/") else route.abort()
        ))
        page.set_default_timeout(10000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        _submit_public_application(page, origin, "Robin Webbtest", "robin@example.invalid", "0000000026")
        _submit_public_application(page, origin, "Sam Webbtest", "sam@example.invalid", "0000000034")

        page.goto(origin + "/login_admin")
        page.locator("input[name=username]").fill(os.environ["admin_username"])
        page.locator("input[name=password]").fill(os.environ["admin_password"])
        page.locator("input[name=password]").press("Enter")
        page.wait_for_url(origin + "/admin")
        page.goto(origin + "/admin/ansokningar?status=pending")
        page.get_by_label("Kontotyp").select_option("foretagskonto")
        page.get_by_role("button", name="Visa ansökningar").press("Enter")
        expect(page.get_by_role("link", name="Robin Webbtest")).to_be_visible()
        expect(page.get_by_role("link", name="Sam Webbtest")).to_be_visible()
        page.screenshot(path=output / "admin-ansokningar-1440.png", full_page=True)

        page.get_by_role("link", name="Robin Webbtest").press("Enter")
        page.get_by_text("Komplettera uppgifter", exact=True).press("Enter")
        page.get_by_label("E-post", exact=True).fill("robin-korrigerad@example.invalid")
        page.get_by_role("button", name="Spara uppgifter").press("Enter")
        expect(page.get_by_role("status").filter(has_text="Ansökan uppdaterades")).to_be_visible()
        expect(page.get_by_text("robin-korrigerad@example.invalid", exact=True)).to_be_visible()
        page.get_by_label("Motivering", exact=True).fill("Uppgifterna har kontrollerats.")
        page.get_by_role("checkbox", name="Jag har granskat uppgifterna").check()
        page.get_by_role("button", name="Godkänn ansökan").press("Enter")
        expect(page.get_by_role("heading", name="Beslut", exact=True)).to_be_visible()
        expect(page.get_by_text("Uppgifterna har kontrollerats.")).to_be_visible()
        expect(page.get_by_text("E-postutskick är avstängda.")).to_be_visible()
        expect(page.get_by_role("button", name="Skicka aktiveringsmejl igen")).to_be_visible()
        page.screenshot(path=output / "admin-ansokan-beslut-1440.png", full_page=True)

        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(origin + "/admin/ansokningar?status=pending")
        page.get_by_label("Namn, e-post, företag eller ansökningsnummer").fill("Sam Webbtest")
        page.get_by_role("button", name="Visa ansökningar").press("Enter")
        assert "Sam" not in page.url
        page.get_by_role("link", name="Sam Webbtest").press("Enter")
        page.get_by_role("checkbox", name="Jag har granskat uppgifterna").check()
        page.get_by_role("button", name="Avslå ansökan").press("Enter")
        expect(page.get_by_role("alert").filter(has_text="Ange en motivering för avslaget")).to_be_visible()
        page.get_by_label("Motivering", exact=True).fill("Ansökan behöver kompletteras.")
        page.get_by_role("checkbox", name="Jag har granskat uppgifterna").check()
        page.get_by_role("button", name="Avslå ansökan").press("Enter")
        expect(page.get_by_text("Avslagen", exact=True)).to_be_visible()
        expect(page.get_by_text("Ansökan behöver kompletteras.", exact=True)).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.screenshot(path=output / "admin-ansokan-beslut-390.png", full_page=True)
        assert not errors, errors
        browser.close()
    print(f"Ansökningar verifierade i webbläsaren. Skärmbilder: {output}")


if __name__ == "__main__":
    main()


# Copyright (c) Liam Suorsa and Mika Suorsa
