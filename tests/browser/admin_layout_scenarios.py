"""Kontrollera administrationens vytyper på en lokal testserver med testdata."""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright


PUBLIC_VIEWS = {
    "inloggning": "/login_admin",
    "aterstallning": "/login_admin/aterstallning",
    "losenordsval": "/login_admin/aterstallning/valj-losenord",
}
ADMIN_VIEWS = {
    "oversikt": "/admin",
    "administratorer": "/admin/administratorer",
    "skapa-administrator": "/admin/administratorer/ny",
    "administratorkonto": "/admin/administratorer/1",
    "ansokningar": "/admin/ansokningar",
    "ansokan": "/admin/ansokningar/1",
    "standardkonton": "/admin/konton",
    "standardkonto": "/admin/konton/aktiv/1",
    "skapa-standardkonto": "/admin/konton/skapa",
    "kontoverktyg": "/admin/konton?verktyg=legacy",
    "intyg": "/admin/intyg",
    "intygsdetalj": "/admin/intyg/1",
    "foretag": "/admin/foretagskonto",
    "foretagsdetalj": "/admin/foretag/1",
    "fristaende-foretagskonton": "/admin/foretagskonto/fristaende",
    "kopplingsforfragningar": "/admin/kopplingsforfragningar",
    "fakturering": "/admin/fakturering",
    "kategorier": "/admin/kategorier",
    "epost": "/admin/epost",
    "paminnelser": "/admin/paminnelser",
    "integrationer": "/admin/integrationer",
    "datakvalitet": "/admin/datakvalitet",
    "systemstatus": "/admin/systemstatus",
    "installningar": "/admin/installningar",
    "avancerat": "/admin/avancerat",
    "revisionshistorik": "/admin/revisionshistorik",
    "guide": "/admin/guide",
    "logga-ut": "/admin/logga-ut",
}


def _layout_issues(page):
    return page.evaluate("""() => {
        const issues = [];
        const root = document.documentElement;
        if (root.scrollWidth > root.clientWidth + 1) {
            issues.push(`Horisontell skroll på sidan (${root.scrollWidth}/${root.clientWidth})`);
        }
        for (const field of document.querySelectorAll('main input, main select, main textarea')) {
            if (!field.getClientRects().length || ['button', 'submit', 'reset'].includes(field.type)) continue;
            const name = field.name || field.id || field.type;
            if (!['checkbox', 'radio'].includes(field.type) &&
                (field.getBoundingClientRect().height < 38 || getComputedStyle(field).borderRadius === '0px')) {
                issues.push(`Ofullständig fältstil: ${name}`);
            }
            if (!field.labels?.length && !field.getAttribute('aria-label') && !field.getAttribute('aria-labelledby')) {
                issues.push(`Fält saknar tillgänglig etikett: ${name}`);
            }
        }
        return issues;
    }""")


def _check_view(page, origin, path, name, width, output, problems):
    response = page.goto(origin + path)
    assert response and (response.ok or name == "losenordsval" and response.status == 400), name
    expect(page.locator("body.admin-workspace")).to_be_visible()
    assert page.locator("main h1").count() == 1, name
    if name == "avancerat":
        expect(page.locator("#tableStatus")).not_to_contain_text("Laddar poster")
    page.screenshot(path=output / f"{width}-{name}.png", full_page=True)
    for detail in page.locator("main details").all():
        if detail.is_visible():
            detail.evaluate("node => { node.open = true; }")
    for issue in _layout_issues(page):
        problems.append(f"{name} @ {width}: {issue}")


def main():
    origin, screenshots = sys.argv[1:3]
    if urlparse(origin).hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Ange adressen till en lokal, isolerad testserver.")
    output = Path(screenshots)
    output.mkdir(parents=True, exist_ok=True)
    problems = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=os.environ.get("ADMIN_TEST_BROWSER", "chrome"))
        for width, height in ((1440, 960), (820, 1024), (390, 844), (320, 720)):
            context = browser.new_context(
                viewport={"width": width, "height": height}, ignore_https_errors=True,
                is_mobile=width < 500, has_touch=width < 500,
            )
            page = context.new_page()
            page.on("pageerror", lambda issue: problems.append(f"JavaScript: {issue}"))
            for name, path in PUBLIC_VIEWS.items():
                _check_view(page, origin, path, name, width, output, problems)
            page.goto(origin + "/login_admin")
            page.get_by_label("Användarnamn").fill(os.environ["admin_username"])
            page.get_by_label("Lösenord", exact=True).fill(os.environ["admin_password"])
            page.get_by_role("button", name="Logga in", exact=True).click()
            page.wait_for_url(origin + "/admin")
            if width < 864:
                summary = page.locator(".admin-menu summary")
                summary.press("Enter")
                expect(page.get_by_role("link", name="Administratörer", exact=True)).to_be_visible()
                summary.press("Enter")
            for name, path in ADMIN_VIEWS.items():
                _check_view(page, origin, path, name, width, output, problems)
            page.goto(origin + ADMIN_VIEWS["standardkonton"])
            page.get_by_role("searchbox", name="Namn eller e-post").fill("Testdeltagare")
            page.get_by_role("button", name="Sök", exact=True).click()
            page.get_by_role("link", name="Nästa", exact=True).click()
            expect(page.get_by_text("Sida 2", exact=True)).to_be_visible()
            page.locator("tbody a").first.click()
            page.get_by_role("link", name="Tillbaka till standardkonton").click()
            expect(page.get_by_text("Sida 2", exact=True)).to_be_visible()
            expect(page.get_by_role("searchbox", name="Namn eller e-post")).to_have_value("Testdeltagare")
            assert "Testdeltagare" not in page.url
            page.goto(origin + ADMIN_VIEWS["intyg"])
            page.get_by_role("link", name="Till uppladdning").click()
            expect(page.locator("#ladda-upp")).to_have_attribute("open", "")
            page.goto(origin + ADMIN_VIEWS["kontoverktyg"])
            dialog = page.locator("#deleteAccountDialog")
            dialog.evaluate("node => node.showModal()")
            expect(dialog).to_be_in_viewport()
            page.screenshot(path=output / f"{width}-bekraftelseruta.png")
            page.keyboard.press("Escape")
            expect(dialog).not_to_be_visible()
            for public_path in ("/", "/login", "/ansok/foretagskonto"):
                page.goto(origin + public_path)
                expect(page.locator('link[href$="/css/admin.css"]')).to_have_count(0)
                expect(page.locator("body.admin-workspace")).to_have_count(0)
            context.close()
        browser.close()
    assert not problems, "\n".join(problems)
    print(f"Verifierade {len(ADMIN_VIEWS) + len(PUBLIC_VIEWS)} vytyper i fyra bredder.")


if __name__ == "__main__":
    main()


# Copyright (c) Liam Suorsa and Mika Suorsa
