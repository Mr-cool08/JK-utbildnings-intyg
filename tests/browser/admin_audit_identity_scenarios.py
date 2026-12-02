"""Verifiera revisionshistorik med två faktiska administratörssessioner på en lokal testserver."""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright


def _login(page, origin, username, password):
    page.goto(origin + "/login_admin")
    page.locator("input[name=username]").fill(username)
    page.locator("input[name=password]").fill(password)
    page.locator("input[name=password]").press("Enter")
    page.wait_for_url(origin + "/admin")


def _edit_company(page, origin, reference):
    page.goto(origin + "/admin/avancerat")
    page.get_by_label("Tabell", exact=True).select_option("companies")
    page.get_by_role("button", name="Öppna post 1").press("Enter")
    page.get_by_label("Fakturamärkning", exact=True).fill(reference)
    page.get_by_role("button", name="Spara ändringar").press("Enter")
    expect(page.get_by_role("status").filter(has_text="Posten sparades")).to_be_visible()


def main():
    origin = sys.argv[1]
    output = Path(sys.argv[2])
    if urlparse(origin).hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Ange adressen till en lokal, isolerad testserver.")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel=os.environ.get("ADMIN_TEST_BROWSER", "chrome"), headless=True, timeout=10000
        )
        first = browser.new_page(viewport={"width": 1440, "height": 960})
        second = browser.new_page(viewport={"width": 1440, "height": 960})
        errors = []
        for page in (first, second):
            page.set_default_timeout(10000)
            page.route("**/*", lambda route: (
                route.continue_() if route.request.url.startswith(origin + "/") else route.abort()
            ))
            page.on("pageerror", lambda exc: errors.append(str(exc)))

        username = os.environ["admin_username"]
        _login(first, origin, username, os.environ["admin_password"])
        first.goto(origin + "/admin/administratorer/ny")
        name, password = "syntetisk-andra", "Syntetisk lokal testfras!42"
        fields = {
            "anvandarnamn": name, "visningsnamn": username, "epost": "andra@example.invalid",
            "losenord": password, "bekrafta_losenord": password,
        }
        for key, value in fields.items():
            first.locator(f"input[name={key}]").fill(value)
        first.get_by_role("button", name="Skapa administratörskonto").press("Enter")
        first.wait_for_url(origin + "/admin/administratorer/*")
        _login(second, origin, name, password)

        _edit_company(first, origin, "Testreferens från första kontot")
        _edit_company(second, origin, "Testreferens från andra kontot")
        first.goto(origin + "/admin/revisionshistorik")
        rows = first.get_by_role("row").filter(has_text="uppdaterade post")
        expect(rows).to_have_count(2)
        expect(rows.get_by_role("cell", name="1", exact=True)).to_have_count(2)
        expect(rows.filter(has_text=f"{username} · Konto 1")).to_have_count(1)
        expect(rows.filter(has_text=f"{name} · Konto 2")).to_have_count(1)
        first.screenshot(path=output / "admin-revisionshistorik-1440.png", full_page=True)

        first.set_viewport_size({"width": 390, "height": 844})
        first.get_by_label("Administratörskonto", exact=True).select_option("2")
        first.locator("select[name=omrade]").select_option("avancerat")
        first.get_by_role("button", name="Filtrera").press("Enter")
        expect(rows).to_have_count(1)
        expect(rows.first).to_contain_text(f"{name} · Konto 2")
        assert first.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        first.screenshot(path=output / "admin-revisionshistorik-390.png", full_page=True)
        assert not errors, errors
        browser.close()
    print(f"Individuell revisionshistorik verifierad i webbläsaren. Skärmbilder: {output}")


if __name__ == "__main__":
    main()


# Copyright (c) Liam Suorsa and Mika Suorsa
