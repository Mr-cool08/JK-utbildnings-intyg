"""Kontrollera administrativa informationsvyer på en lokal testserver."""

import os
from pathlib import Path
import sys
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright


_PAGES = {
    "ansokningar": "Ansökningar",
    "revisionshistorik": "Revisionshistorik",
    "fakturering": "Fakturering",
    "kopplingsforfragningar": "Kopplingsförfrågningar",
    "integrationer": "Integrationer",
    "paminnelser": "Repetitionspåminnelser",
    "epost": "E-post och aktivering",
    "datakvalitet": "Datakvalitet",
    "systemstatus": "Systemstatus",
}


def main():
    origin, destination = sys.argv[1:3]
    output = Path(destination)
    if urlparse(origin).hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Ange adressen till en lokal, isolerad testserver.")
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            channel=os.environ.get("ADMIN_TEST_BROWSER", "chrome"), headless=True,
        )
        page = browser.new_page(viewport={"width": 1440, "height": 960})
        page.set_default_timeout(10000)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.route("**/*", lambda route: (
            route.continue_() if route.request.url.startswith(origin + "/") else route.abort()
        ))
        page.goto(origin + "/login_admin")
        page.locator("input[name=username]").fill(os.environ["admin_username"])
        password = page.locator("input[name=password]")
        password.fill(os.environ["admin_password"])
        password.press("Enter")
        page.wait_for_url(origin + "/admin")

        for width in (1440, 900, 390):
            page.set_viewport_size({"width": width, "height": 960})
            for route, heading in _PAGES.items():
                response = page.goto(origin + "/admin/" + route)
                assert response and response.ok, (route, response.status if response else None)
                expect(page.get_by_role("heading", name=heading, level=1)).to_be_visible()
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), (
                    route, width
                )
                closed_filters = [
                    options.locator("summary")
                    for options in page.locator(".admin-filter-options").all()
                    if options.get_attribute("open") is None
                ]
                for summary in closed_filters:
                    summary.click()
                for field in page.locator(".admin-filters .admin-field").all():
                    label = field.locator("label")
                    control = field.locator("input, select")
                    assert label.get_attribute("for") == control.get_attribute("id")
                    assert control.evaluate(
                        """element => {
                          const style = getComputedStyle(element);
                          return parseFloat(style.borderRadius) > 0
                            && parseFloat(style.paddingLeft) > 0
                            && element.getBoundingClientRect().height >= 36;
                        }"""
                    ), (route, width, control.get_attribute("id"))
                for summary in closed_filters:
                    summary.click()
                if width == 390:
                    for table in page.locator(".admin-card-table").all():
                        assert table.evaluate(
                            """element => {
                              const scroll = element.parentElement;
                              return scroll.scrollWidth <= scroll.clientWidth;
                            }"""
                        ), (route, width)
                if width in (1440, 390):
                    page.screenshot(path=output / f"admin-{route}-{width}.png", full_page=True)

        page.goto(origin + "/admin/fakturering")
        search = page.get_by_label("Företag eller organisationsnummer")
        search.fill("Exempelbolaget")
        page.get_by_role("button", name="Filtrera").click()
        invoice = page.get_by_role("row").filter(has_text="Exempelbolaget AB")
        expect(invoice.get_by_text("Fakturaadress", exact=True)).to_be_hidden()
        invoice.get_by_text("Visa fakturauppgifter").click()
        expect(invoice.get_by_text("Fakturaadress", exact=True)).to_be_visible()
        invoice.get_by_role("link", name="Exempelbolaget AB").click()
        page.get_by_role("link", name="Till fakturering").click()
        expect(search).to_have_value("Exempelbolaget")
        assert "Exempelbolaget" not in page.url

        page.goto(origin + "/admin/systemstatus")
        expect(page.get_by_role("table")).to_have_count(1)
        page.get_by_text("Senast observerade aktivitet", exact=True).click()
        expect(page.get_by_role("table")).to_have_count(2)
        assert not errors, errors
        browser.close()
    print(f"9 administrationsvyer verifierades vid tre fönsterbredder. Skärmbilder i {output}")


if __name__ == "__main__":
    main()


# Copyright (c) Liam Suorsa and Mika Suorsa
