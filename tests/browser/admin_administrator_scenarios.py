"""Verifiera individuella administratörskonton i en lokal, isolerad webbläsarkörning."""

import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright


FIRST_ACCOUNT = (
    "test-administratör-a", "Testadministratör Anna", "Syntetisk lokal testfras A!42",
    "anna@example.invalid",
)
SECOND_ACCOUNT = (
    "test-administratör-b", "Testadministratör Bo", "Syntetisk lokal testfras B!42",
    "bo@example.invalid",
)


def _login(page, origin, username, password):
    page.goto(origin + "/login_admin")
    page.get_by_label("Användarnamn").fill(username)
    page.get_by_label("Lösenord", exact=True).fill(password)
    page.get_by_role("button", name="Logga in", exact=True).press("Enter")
    page.wait_for_url(origin + "/admin")
    expect(page.locator(".admin-user-label")).to_contain_text(username)


def _open_list(page):
    page.get_by_role("navigation", name="Administration").get_by_role(
        "link", name="Administratörer", exact=True,
    ).press("Enter")
    expect(page.get_by_role("heading", name="Administratörer", exact=True)).to_be_visible()


def _open_create(page):
    page.get_by_role("link", name="Skapa administratörskonto", exact=True).press("Enter")
    expect(page.get_by_role("heading", name="Skapa administratörskonto")).to_be_visible()


def _create(page, account):
    username, name, password, email = account
    for label, value in (
        ("Användarnamn", username), ("Visningsnamn", name), ("E-post", email),
        ("Lösenord", password), ("Bekräfta lösenord", password),
    ):
        page.get_by_label(label, exact=True).fill(value)
    page.get_by_role("button", name="Skapa administratörskonto").press("Enter")
    status = page.get_by_role("status").filter(has_text="Administratörskontot skapades")
    expect(status).to_be_visible()
    expect(page.get_by_role("heading", name=name, exact=True)).to_be_visible()


def _complete_account_management(first, second, third, origin, output):
    first_username = os.environ["admin_username"]
    _login(first, origin, first_username, os.environ["admin_password"])
    _open_list(first)
    bootstrap = first.get_by_role("row").filter(has_text=first_username)
    expect(bootstrap).to_contain_text("ditt konto")
    expect(bootstrap.locator("time")).to_have_count(2)
    bootstrap.get_by_role("link").press("Enter")
    first.get_by_role("checkbox", name=re.compile("förlora åtkomsten")).check()
    first.get_by_role("button", name="Avaktivera konto", exact=True).press("Enter")
    expect(first.get_by_role("alert")).to_contain_text("sista aktiva administratörskontot")
    first.get_by_role("link", name="Tillbaka till administratörer").press("Enter")

    _open_create(first)
    first.set_viewport_size({"width": 390, "height": 844})
    assert first.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    expect(first.get_by_text("Ange mellan 12 och 128 tecken.")).to_be_visible()
    first.screenshot(path=output / "admin-skapa-administrator-390.png", full_page=True)
    first.set_viewport_size({"width": 1440, "height": 960})
    first.screenshot(path=output / "admin-skapa-administrator-1440.png", full_page=True)
    _create(first, FIRST_ACCOUNT)
    _open_create(first)
    _create(first, SECOND_ACCOUNT)
    first.get_by_role("link", name="Tillbaka till administratörer").press("Enter")
    rows = first.get_by_role("table").get_by_role("row").filter(has_text="Aktivt")
    expect(rows).to_have_count(3)
    expect(rows.filter(has_text="Ingen registrerad inloggning")).to_have_count(2)

    _login(second, origin, FIRST_ACCOUNT[0], FIRST_ACCOUNT[2])
    _login(third, origin, SECOND_ACCOUNT[0], SECOND_ACCOUNT[2])
    _open_list(second)
    new_name = "Testadministratör Bo Nytt Namn"
    query = SECOND_ACCOUNT[3]
    second.get_by_label("Namn, användarnamn eller e-post").fill(query)
    second.get_by_label("Sortera på").select_option("last_login")
    second.get_by_role("button", name="Filtrera", exact=True).press("Enter")
    account = second.get_by_role("row").filter(has_text=SECOND_ACCOUNT[1])
    expect(account.locator("time")).to_have_count(2)
    account.get_by_role("link").press("Enter")
    assert "?lista=" in second.url and "example.invalid" not in second.url
    second.get_by_label("Visningsnamn").fill(new_name)
    second.get_by_role("button", name="Spara kontouppgifter").press("Enter")
    expect(second.get_by_role("heading", name=new_name)).to_be_visible()
    second.get_by_role("link", name="Tillbaka till administratörer").press("Enter")
    expect(second.get_by_label("Namn, användarnamn eller e-post")).to_have_value(query)
    expect(second.get_by_label("Sortera på")).to_have_value("last_login")
    second.get_by_role("link", name=new_name).press("Enter")
    second.screenshot(path=output / "admin-administrator-detalj-1440.png", full_page=True)
    second.set_viewport_size({"width": 390, "height": 844})
    assert second.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    second.screenshot(path=output / "admin-administrator-detalj-390.png", full_page=True)
    second.set_viewport_size({"width": 1440, "height": 960})

    second.get_by_role("checkbox", name=re.compile("förlora åtkomsten")).check()
    second.get_by_role("button", name="Avaktivera konto", exact=True).press("Enter")
    expect(second.get_by_text("Avaktiverat", exact=True)).to_be_visible()
    third.goto(origin + "/admin")
    third.wait_for_url(origin + "/login_admin")
    second.get_by_role("checkbox", name=re.compile("få tillbaka åtkomsten")).check()
    second.get_by_role("button", name="Återaktivera konto", exact=True).press("Enter")
    expect(second.get_by_text("Aktivt", exact=True)).to_be_visible()
    _login(third, origin, SECOND_ACCOUNT[0], SECOND_ACCOUNT[2])

    # Kontrollera varje aktör och behåll spårbarhet genom namnändring och avaktivering.
    audit = second.get_by_role("link", name="Revisionshistorik", exact=True)
    audit.press("Enter")
    actions = second.get_by_role("row")
    expect(actions.filter(has_text="skapade administratörskonto").filter(
        has_text=first_username,
    )).to_have_count(2)
    for action in ("redigerade", "avaktiverade", "återaktiverade"):
        row = actions.filter(has_text=f"{action} administratörskonto")
        expect(row.filter(has_text=FIRST_ACCOUNT[1])).to_have_count(1)
    third_logins = actions.filter(has_text="loggade in som administratör").filter(
        has_text=SECOND_ACCOUNT[0],
    )
    expect(third_logins).to_have_count(2)
    expect(third_logins.filter(has_text=new_name)).to_have_count(1)

    _open_list(first)
    expect(rows).to_have_count(3)
    for row in rows.all():
        expect(row.locator("time")).to_have_count(2)
    first.screenshot(path=output / "admin-administratorer-1440.png", full_page=True)
    first.set_viewport_size({"width": 768, "height": 1024})
    assert first.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    first.set_viewport_size({"width": 390, "height": 844})
    assert first.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    first.screenshot(path=output / "admin-administratorer-390.png", full_page=True)


def main():
    origin = sys.argv[1]
    output = Path(sys.argv[2])
    if urlparse(origin).hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Ange adressen till en lokal, isolerad testserver.")
    output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel=os.environ.get("ADMIN_TEST_BROWSER", "chrome"), headless=True, timeout=10000,
        )
        pages = [browser.new_page(viewport={"width": 1440, "height": 960}) for _ in range(3)]
        errors = []
        for page in pages:
            page.set_default_timeout(10000)
            page.route("**/*", lambda route: (
                route.continue_() if route.request.url.startswith(origin + "/") else route.abort()
            ))
            page.on("pageerror", lambda exc: errors.append(str(exc)))
        _complete_account_management(*pages, origin, output)
        assert not errors, errors
        browser.close()
    print(f"Tre separata administratörssessioner verifierades. Skärmbilder: {output}")


if __name__ == "__main__":
    main()


# Copyright (c) Liam Suorsa and Mika Suorsa
