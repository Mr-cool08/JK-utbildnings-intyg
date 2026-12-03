"""Kör med en isolerad testserver och Playwright mot syntetiska testuppgifter."""

import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import expect, sync_playwright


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
        page.add_init_script("""(() => {
          const fetchFromServer = window.fetch;
          window.delayedUserResponses = [];
          window.fetch = async (url, options) => {
            const pathname = new URL(url, location.href).pathname;
            if (pathname === '/admin/advanced/api/schema/users' || pathname === '/admin/advanced/api/rows/users') {
              // Simulera att två svar redan har kommit fram när anropet avbryts.
              const {signal, ...requestOptions} = options;
              const response = await fetchFromServer(url, requestOptions);
              await new Promise(resolve => window.delayedUserResponses.push(resolve));
              return response;
            }
            return fetchFromServer(url, options);
          };
        })();""")

        page.goto(origin + "/login_admin")
        page.locator("input[name=username]").fill(os.environ["admin_username"])
        page.locator("input[name=password]").fill(os.environ["admin_password"])
        page.locator("input[name=password]").press("Enter")
        page.wait_for_url(origin + "/admin")
        page.goto(origin + "/admin/avancerat")
        page.wait_for_function("window.delayedUserResponses.length === 2")
        page.get_by_label("Tabell", exact=True).select_option("companies")
        page.get_by_role("button", name="Öppna post 1").press("Enter")
        expect(page.get_by_role("heading", name="Post 1 · Företag")).to_be_focused()
        field = page.get_by_label("Fakturakontakt", exact=True)
        field.fill("Robin Webbtest")

        page.evaluate("""async () => {
          window.delayedUserResponses.forEach(resolve => resolve());
          await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        }""")
        expect(field).to_have_value("Robin Webbtest")
        expect(page.get_by_role("columnheader", name="Företagsnamn")).to_be_visible()

        with page.expect_response(lambda response: response.request.method == "PUT") as saved:
            page.get_by_role("button", name="Spara ändringar").press("Enter")
        assert saved.value.status == 200 and saved.value.url.endswith("/companies/1")
        expect(page.get_by_role("status").filter(has_text="Posten sparades.")).to_be_visible()
        expect(page.get_by_role("cell", name="Robin Webbtest")).to_be_visible()
        page.evaluate("window.scrollTo(0, 0)")
        page.screenshot(path=output / "admin-avancerat-1440.png", full_page=True)

        page.set_viewport_size({"width": 390, "height": 844})
        page.get_by_label("Rad-ID eller text").fill("Robin Webbtest")
        with page.expect_request(lambda request: request.method == "POST") as search:
            page.get_by_role("button", name="Visa poster").press("Enter")
        assert search.value.post_data_json["search"] == "Robin Webbtest"
        assert "Robin" not in search.value.url and "/sok?" in search.value.url
        expect(page.get_by_role("cell", name="Robin Webbtest")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.evaluate("window.scrollTo(0, 0)")
        page.screenshot(path=output / "admin-avancerat-390.png", full_page=True)
        assert not errors, errors
        browser.close()
    print(f"Avancerat verifierat i webbläsaren. Skärmbilder: {output}")


if __name__ == "__main__":
    main()


# Copyright (c) Liam Suorsa and Mika Suorsa
