import os
from pathlib import Path
import sys

from playwright.sync_api import expect, sync_playwright


def main():
    origin, screenshots = sys.argv[1:3]
    credentials = os.environ
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        for width, height in ((1440, 960), (390, 844)):
            page = browser.new_page(
                viewport={"width": width, "height": height},
                is_mobile=width < 500,
                has_touch=width < 500,
            )
            errors = []
            page.on("pageerror", lambda issue: errors.append(str(issue)))
            page.goto(f"{origin}/login_admin")
            page.get_by_label("Användarnamn").fill(credentials["admin_username"])
            page.get_by_label("Lösenord", exact=True).fill("felaktigt-testlösenord")
            page.get_by_role("button", name="Logga in").click()
            expect(page.get_by_role("alert")).to_contain_text("lösenordet är fel")
            page.get_by_label("Användarnamn").fill(credentials["admin_username"])
            page.get_by_label("Lösenord", exact=True).fill(credentials["admin_password"])
            page.get_by_role("button", name="Logga in").click()
            expect(page.get_by_role("heading", name="Översikt")).to_be_visible()
            expect(page.locator(".admin-user-label")).to_contain_text(credentials["admin_username"])
            if width < 500:
                menu = page.get_by_text("Meny", exact=True)
                menu.focus()
                menu.press("Enter")
            page.get_by_role("link", name="Standardkonton", exact=True).click()
            page.get_by_role("link", name="Skapa standardkonto").click()
            name = f"Syntetiskt testkonto {width}"
            personnummer = "19900101-0017" if width == 1440 else "19900201-0015"
            page.get_by_label("Namn", exact=True).fill(name)
            page.get_by_label("E-post", exact=True).fill(f"webb{width}@example.test")
            page.get_by_label("Personnummer", exact=True).fill(personnummer)
            page.get_by_role("button", name="Skapa konto", exact=True).click()
            expect(page.get_by_role("heading", name=name)).to_be_visible()
            expect(
                page.get_by_text("Standardkontot skapades och väntar på aktivering.")
            ).to_be_visible()
            assert personnummer not in page.url
            expect(page.get_by_text("Väntar på aktivering", exact=True)).to_be_visible()
            page.get_by_label("Jag förstår att kontot loggas ut", exact=False).check()
            page.get_by_role("button", name="Spärra kontot").click()
            expect(page.get_by_text("Spärrat", exact=True)).to_be_visible()
            page.get_by_label("Jag vill ge kontot åtkomst igen.").check()
            page.get_by_role("button", name="Återaktivera kontot").click()
            expect(page.get_by_text("Väntar på aktivering", exact=True)).to_be_visible()
            page.get_by_role("link", name="Tillbaka till standardkonton").click()
            search = page.get_by_role("searchbox", name="Namn eller e-post")
            search.fill(name)
            page.get_by_role("button", name="Sök", exact=True).click()
            page.get_by_role("link", name=name, exact=True).click()
            assert name not in page.url
            expect(page.locator(".admin-menu-links a[aria-current=location]")).to_have_text(
                "Standardkonton"
            )
            page.screenshot(
                path=Path(screenshots) / f"admin-standardkonto-{width}.png", full_page=True
            )
            page.get_by_role("link", name="Tillbaka till standardkonton").click()
            expect(search).to_have_value(name)
            page.goto(f"{origin}/admin")
            page.screenshot(path=Path(screenshots) / f"admin-oversikt-{width}.png", full_page=True)
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            assert not errors, errors
            page.close()
        browser.close()


if __name__ == "__main__":
    main()


# Copyright (c) Liam Suorsa and Mika Suorsa
