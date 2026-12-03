import re
from pathlib import Path

import app
import functions
from course_categories import COURSE_CATEGORIES


def _client():
    return app.app.test_client()


def _extract_nav_links(body: str) -> str:
    match = re.search(r'<div class="nav-links">(.*?)</div>', body, flags=re.DOTALL)
    assert match is not None
    return match.group(1)


def _login_user(client):
    with client.session_transaction() as session:
        session["csrf_token"] = "test-token"
    response = client.post(
        "/login",
        data={
            "personnummer": "9001011234",
            "password": "secret",
            "csrf_token": "test-token",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302


def test_public_nav_shows_public_links_and_swedish_lang(empty_db):
    with _client() as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    nav_links = _extract_nav_links(body)

    assert '<html lang="sv">' in body
    assert ">Hem<" in nav_links
    assert 'href="/ansok"' in nav_links
    assert 'href="/foretagskonto/login"' in nav_links
    assert 'href="/login"' in nav_links


def test_logged_in_user_nav_shows_user_actions_only(user_db):
    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    nav_links = _extract_nav_links(body)

    assert ">Mina intyg<" in nav_links
    assert "Ladda upp intyg" in nav_links
    assert 'href="/dashboard/upload"' in nav_links
    assert 'href="/logout"' in nav_links
    assert "Privatinloggning" not in nav_links
    assert "/foretagskonto/login" not in nav_links


def test_standardkonto_form_contains_expected_ui_fields(empty_db):
    with _client() as client:
        response = client.get("/ansok/standardkonto")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Skapa privatkonto" in body
    assert 'id="name"' in body
    assert 'id="email"' in body
    assert 'type="email"' in body
    assert 'id="personnummer"' in body
    assert 'inputmode="numeric"' in body
    assert 'placeholder="ÅÅMMDDXXXX"' in body
    assert 'id="orgnr"' not in body
    assert 'id="terms_confirmed"' in body
    assert 'href="/villkor"' in body
    assert 'href="/gdpr"' in body
    assert "form_error_highlight.js" in body
    assert "Skapar konto" in body
    assert "verifieringsmejl" in body


def test_foretagskonto_form_contains_invoice_section_and_required_fields(empty_db):
    with _client() as client:
        response = client.get("/ansok/foretagskonto")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Ansök om företagskonto" in body
    assert 'id="company_name"' in body
    assert 'id="orgnr"' in body
    assert 'inputmode="numeric"' in body
    assert "556966-8337" in body
    assert 'id="invoiceSection"' in body
    assert 'id="invoice_address"' in body
    assert 'id="invoice_contact"' in body
    assert 'id="invoice_reference"' in body
    assert 'id="terms_confirmed"' in body
    assert 'href="/villkor"' in body
    assert 'href="/gdpr"' in body
    assert "form_error_highlight.js" in body


def test_public_organization_search_page_renders_form(empty_db):
    with _client() as client:
        response = client.get("/organisationer")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Sök organisationsnummer" in body
    assert 'id="orgnr"' in body
    assert "Registrerade privatkonton" not in body


def test_dashboard_ui_contains_share_modal_for_logged_in_user(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    category_slug = COURSE_CATEGORIES[0][0]
    functions.store_pdf_blob(
        personnummer_hash,
        "ui-intyg.pdf",
        b"%PDF-1.4 ui-test",
        [category_slug],
    )

    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Dela markerade intyg" in body
    assert 'id="shareModal"' in body
    assert 'id="shareRecipientEmail"' in body
    assert "Säker delning" in body
    assert "Valda intyg" in body
    assert "Intyget skickas som PDF-bilaga till mottagaren." in body
    assert 'class="share-modal__summary-name"' in body
    assert "data-share-select" in body
    assert "Mina intyg" in body
    assert "Ladda upp intyg" in body
    assert "dashboard.js" in body


def test_dashboard_ui_contains_edit_modal_for_logged_in_user(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    category_slug = COURSE_CATEGORIES[0][0]
    functions.store_pdf_blob(
        personnummer_hash,
        "1717171717_ui-intyg.pdf",
        b"%PDF-1.4 ui-test",
        [category_slug],
    )

    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert 'id="editPdfModal"' in body
    assert 'id="editPdfForm"' in body
    assert 'id="editPdfName"' in body
    assert 'id="editPdfNote"' in body
    assert 'id="editPdfExpiryMode"' in body
    assert 'id="editPdfExpiryDate"' in body
    assert 'id="editPdfExpiryYears"' in body
    assert 'id="editPdfExpiryMonths"' in body
    assert "Inget utgångsdatum" in body
    assert "Spara ändringar" in body
    assert "data-edit-pdf" in body
    assert 'data-editable-name="ui-intyg"' in body


def test_dashboard_shows_search_when_user_has_more_than_five_certificates(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    category_slug = COURSE_CATEGORIES[0][0]

    for index in range(6):
        functions.store_pdf_blob(
            personnummer_hash,
            f"intyg-{index}.pdf",
            f"%PDF-1.4 ui-test-{index}".encode(),
            [category_slug],
        )

    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Sök intyg" in body
    assert 'data-dashboard-search' in body
    assert 'id="dashboardSearch"' in body


def test_dashboard_hides_search_when_user_has_five_or_fewer_certificates(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    category_slug = COURSE_CATEGORIES[0][0]

    for index in range(5):
        functions.store_pdf_blob(
            personnummer_hash,
            f"kort-{index}.pdf",
            f"%PDF-1.4 small-{index}".encode(),
            [category_slug],
        )

    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Sök intyg" not in body
    assert 'data-dashboard-search' not in body


def test_dashboard_shows_company_connection_without_details_panel(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    supervisor_email = "foretag@example.com"
    supervisor_hash = functions.get_supervisor_email_hash(supervisor_email)
    supervisor_name = "Anna Ansvarig"
    company_name = "Byggstyrka AB"

    with user_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name=company_name,
                orgnr=functions.validate_orgnr("5569668337"),
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.supervisors_table.insert().values(
                name=supervisor_name,
                email=supervisor_hash,
                password=functions.hash_password("super-secret-1"),
            )
        )
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name=supervisor_name,
                email=supervisor_email,
            )
        )
        conn.execute(
            functions.supervisor_connections_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=personnummer_hash,
            )
        )

    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Företagskoppling" in body
    assert company_name in body
    assert supervisor_name not in body
    assert supervisor_email not in body
    assert "Ta bort koppling" in body
    assert '<details class="dashboard-secondary">' not in body


def test_dashboard_shows_company_name_in_pending_link_request(user_db):
    personnummer_hash = functions.hash_value("9001011234")
    supervisor_email = "pending@example.com"
    supervisor_hash = functions.get_supervisor_email_hash(supervisor_email)
    supervisor_name = "Bengt Chef"
    company_name = "Montagepartner AB"

    with user_db.begin() as conn:
        company_id = conn.execute(
            functions.companies_table.insert().values(
                name=company_name,
                orgnr=functions.validate_orgnr("5569668337"),
            )
        ).inserted_primary_key[0]
        conn.execute(
            functions.supervisors_table.insert().values(
                name=supervisor_name,
                email=supervisor_hash,
                password=functions.hash_password("super-secret-2"),
            )
        )
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=company_id,
                role="foretagskonto",
                name=supervisor_name,
                email=supervisor_email,
            )
        )
        conn.execute(
            functions.supervisor_link_requests_table.insert().values(
                supervisor_email=supervisor_hash,
                user_personnummer=personnummer_hash,
            )
        )

    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Kopplingsf" in body
    assert company_name in body
    assert supervisor_name not in body
    assert "Vill koppla ditt konto" in body


def test_upload_page_requires_login(empty_db):
    with _client() as client:
        response = client.get("/dashboard/upload", follow_redirects=False)

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_upload_page_renders_form_for_logged_in_user(user_db):
    with _client() as client:
        _login_user(client)
        response = client.get("/dashboard/upload")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert "Ladda upp intyg" in body
    assert 'name="csrf_token"' in body
    assert 'id="certificate"' in body
    assert 'id="category"' in body
    note_field = re.search(r'<textarea\b[^>]*\bid="note"[^>]*>', body)
    assert note_field is not None
    assert "maxlength" not in note_field.group()
    assert 'data-max-chars="300"' in note_field.group()
    assert 'aria-describedby="noteLength noteLengthError"' in note_field.group()
    assert "0 av 300 tecken" in body
    assert "Anteckningen får vara högst 300 tecken." in body
    assert 'id="expiry_mode"' in body
    assert 'id="expiry_date"' in body
    assert 'id="expiry_months"' in body
    assert 'id="expiry_years"' in body
    assert "Antal år och månader från idag" in body
    assert 'id="userUploadForm"' in body
    assert 'data-filename-check-url="' in body
    assert 'id="uploadProgress"' in body
    assert 'id="uploadProgressBar"' in body
    assert "Vi laddar upp ditt intyg" in body
    assert "Tillbaka till mina intyg" in body
    assert "Max 50 MB per uppladdning." in body
    assert 'data-max-bytes="52428800"' in body
    assert "<optgroup" not in body
    assert "Fallskydd – grund" not in body
    for slug, _label in COURSE_CATEGORIES:
        assert f'value="{slug}"' in body


def test_admin_upload_script_enforces_total_upload_limit():
    admin_js = Path("static/js/admin.js").read_text(encoding="utf-8")

    assert "const totalBytes = files.reduce((sum, file) => sum + file.size, 0);" in admin_js
    assert "if (totalBytes > MAX_BYTES)" in admin_js


def test_admin_upload_script_uses_certificate_list_url_from_form():
    admin_js = Path("static/js/admin.js").read_text(encoding="utf-8")

    assert "? form.dataset.certificateListUrl" in admin_js
    assert "window.location.assign(certificateListUrl);" in admin_js
    assert "redirect_url" not in admin_js


def test_admin_upload_script_focuses_field_after_category_mismatch():
    admin_js = Path("static/js/admin.js").read_text(encoding="utf-8")

    assert "if (categorySelects[0]) {" in admin_js
    assert "categorySelects[0].focus();" in admin_js
    assert "} else if (pdfInput) {" in admin_js
    assert "pdfInput.focus();" in admin_js


def test_home_page_exposes_motion_markers(empty_db):
    with _client() as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert 'data-motion="hero"' in body
    assert 'data-motion-group="workflow"' in body
    assert 'data-motion-group="features"' in body
    assert 'data-motion-group="benefits"' in body


def test_home_page_markets_expiry_reminders(empty_db):
    with _client() as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    description = (
        "Samla, spara och dela utbildningsintyg digitalt. Få automatiska "
        "påminnelser innan intyg går ut. Kom åt dina intyg när du behöver dem."
    )
    keywords = (
        "utbildningsintyg, intyg, lagring, delning, verifiering, påminnelse, "
        "utgångsdatum, kompetenshantering, certifikatbevakning"
    )
    reminder_item = "Få automatisk påminnelse innan ett intyg går ut"

    assert f'<meta name="description" content="{description}">' in body
    assert f'<meta name="keywords" content="{keywords}">' in body
    assert (
        '<meta property="og:title" '
        'content="Utbildningsintyg – Digitalt register med påminnelser">'
        in body
    )
    assert f'<meta property="og:description" content="{description}">' in body
    assert reminder_item in body
    assert body.index("Dela intyg säkert med arbetsgivare eller kunder") < body.index(
        reminder_item
    )
    assert body.index(reminder_item) < body.index(
        "Skydda personuppgifter med GDPR-anpassad hantering"
    )
    assert body.index("<h3>Sortera dina intyg</h3>") < body.index(
        "<h3>Missa aldrig ett utgångsdatum</h3>"
    )
    assert body.index("<h3>Missa aldrig ett utgångsdatum</h3>") < body.index(
        "<h3>Dela intyg säkert</h3>"
    )
    assert (
        "Få en automatisk påminnelse i god tid innan ett intyg löper ut, "
        "så du alltid hinner förnya i tid."
    ) in body
    reminder_card = body.split(
        "<h3>Missa aldrig ett utgångsdatum</h3>", maxsplit=1
    )[1].split("</article>", maxsplit=1)[0]
    reminder_link = (
        '<a class="feature-link" href="/paminnelse-utbildningsintyg">'
    )
    assert reminder_link in reminder_card
    assert "Så fungerar påminnelser för utbildningsintyg" in reminder_card
    assert "btn" not in reminder_card.split(reminder_link, maxsplit=1)[1].split(
        "</a>", maxsplit=1
    )[0]


def test_home_page_prioritizes_needs_shared_by_people_and_companies(empty_db):
    with _client() as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    shared_messages = (
        "Spara intyg digitalt och hitta dem snabbt",
        "Dela intyg säkert med arbetsgivare eller kunder",
        "Få automatisk påminnelse innan ett intyg går ut",
        "Skydda personuppgifter med GDPR-anpassad hantering",
    )
    for message in shared_messages:
        assert message in body

    assert "Logga in från mobil, surfplatta eller dator" not in body
    assert "Privatkonto är gratis för privatpersoner." not in body
    assert "<h3>Välj rätt konto</h3>" not in body
    assert body.count('class="feature-card" data-motion-child') == 6


def test_home_page_exposes_subtle_cta_and_checkmark_animations(empty_db):
    with _client() as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert body.count('class="btn hero-btn hero-btn--shine"') == 1
    assert body.count('class="hero-check" aria-hidden="true"') == 4
    safe_icon_markup = (
        'class="hero-check__icon" viewBox="0 0 24 24" '
        'width="16" height="16" fill="none" focusable="false"'
    )
    assert body.count(safe_icon_markup) == 4
    assert body.count('class="hero-check__path" pathLength="1"') == 4
    assert body.count('focusable="false"') == 4


def test_home_page_animation_css_uses_dedicated_checkmark_hooks():
    base_css = Path("static/css/base.css").read_text(encoding="utf-8")

    assert ".hero-btn--shine::after" in base_css
    assert "@keyframes hero-button-shine" in base_css
    assert "animation: hero-button-shine 7.2s" in base_css
    assert ".has-checkmark-motion .hero-check__path" in base_css
    assert ".has-checkmark-motion .hero-check.is-drawn" in base_css
    assert "stroke-dasharray: 1;" in base_css
    assert "stroke-dashoffset: 1;" in base_css
    assert "stroke-dashoffset: 0;" in base_css
    assert "transition: stroke-dashoffset 520ms var(--ease-out-quart);" in base_css


def test_checkmark_script_waits_for_css_and_observes_each_icon_once():
    nav_script = Path("static/js/nav.js").read_text(encoding="utf-8")
    checkmark_setup = nav_script.split("function setupCheckmarkAnimations()", maxsplit=1)[1]

    assert "setupCheckmarkAnimations();" in nav_script
    assert "document.body.classList.add('has-checkmark-motion')" in nav_script
    assert "checkmark.classList.add('is-drawn')" in nav_script
    assert "baseStylesheet.addEventListener('load', initialize" in nav_script
    assert "typeof window.matchMedia !== 'function'" in checkmark_setup
    assert checkmark_setup.index("typeof window.matchMedia") < checkmark_setup.index(
        "window.matchMedia('(prefers-reduced-motion: reduce)')"
    )
    assert "!('requestAnimationFrame' in window)" in nav_script
    assert nav_script.count("requestAnimationFrame(() =>") == 2
    assert nav_script.count("activeObserver.unobserve(entry.target)") == 2


def test_home_page_head_uses_non_blocking_assets_and_cmp_order(empty_db):
    with _client() as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    cmp_script = "https://cdn.consentmanager.net/delivery/autoblocking/79b762eac2d3b.js"
    clarity_script = "https://www.clarity.ms/tag/"
    google_script = "https://www.googletagmanager.com/gtag/js?id=G-EHG218KKPZ"

    assert body.index(cmp_script) < body.index(clarity_script)
    assert body.index(cmp_script) < body.index(google_script)
    assert 'rel="preconnect" href="https://cdn.consentmanager.net"' in body
    assert 'rel="preconnect" href="https://a.delivery.consentmanager.net"' in body
    assert 'rel="preload" href="/static/css/base.css"' in body
    assert 'media="print" onload="this.media=\'all\'"' in body
    assert 'type="text/plain" class="cmplazyload" data-cmp-vendor="s2631"' in body
    assert 'type="text/plain" class="cmplazyload" data-cmp-vendor="s26"' in body


def test_logo_asset_is_optimized_for_small_ui_slots():
    logo_path = Path("static/pictures/favicon_smaller.png")
    data = logo_path.read_bytes()

    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    assert int.from_bytes(data[16:20], "big") == 80
    assert int.from_bytes(data[20:24], "big") == 80
    assert logo_path.stat().st_size < 10_000


def test_home_page_logo_images_declare_explicit_dimensions(empty_db):
    with _client() as client:
        response = client.get("/")
        assert response.status_code == 200
        body = response.get_data(as_text=True)

    assert 'class="brand-logo"' in body
    assert 'width="40"' in body
    assert 'height="40"' in body
    assert 'width="30"' in body
    assert 'height="30"' in body


def test_apply_and_pricing_pages_expose_motion_markers(empty_db):
    with _client() as client:
        apply_response = client.get("/ansok")
        assert apply_response.status_code == 200
        apply_body = apply_response.get_data(as_text=True)

        pricing_response = client.get("/pris")
        assert pricing_response.status_code == 200
        pricing_body = pricing_response.get_data(as_text=True)

    assert 'data-motion-group="apply-options"' in apply_body
    assert 'data-motion-group="apply-steps"' in apply_body
    assert 'data-motion-group="pricing-sections"' in pricing_body
    assert 'data-motion="section"' in pricing_body


def test_motion_assets_support_reduced_motion():
    nav_script = Path("static/js/nav.js").read_text(encoding="utf-8")
    base_css = Path("static/css/base.css").read_text(encoding="utf-8")

    assert "prefers-reduced-motion: reduce" in nav_script
    assert "IntersectionObserver" in nav_script
    assert "activeObserver.unobserve(entry.target)" in nav_script
    assert ".has-motion .motion-ready" in base_css
    assert ".motion-ready.is-visible" in base_css
    assert "@media (prefers-reduced-motion: reduce)" in base_css

    reduced_motion_css = base_css.split("@media (prefers-reduced-motion: reduce)", maxsplit=1)[1]
    assert ".hero-btn--shine::after" in reduced_motion_css
    assert "animation: none !important;" in reduced_motion_css
    assert ".has-checkmark-motion .hero-check__path" in reduced_motion_css
    assert "stroke-dashoffset: 0 !important;" in reduced_motion_css


def test_base_css_exposes_compact_palette_tokens():
    base_css = Path("static/css/base.css").read_text(encoding="utf-8")

    assert "--color-primary:" in base_css
    assert "--color-secondary:" in base_css
    assert "--color-accent-soft:" in base_css
    assert "--color-info-bg:" in base_css
    assert "--status-pending:" in base_css
    assert "--status-approved:" in base_css
    assert "--status-rejected:" in base_css
    assert "--color-bg: #FAF5F4;" in base_css
    assert "--color-surface-soft: #FCF7F6;" in base_css
    assert "--color-support-ocean:" not in base_css
    assert "--color-support-sage:" not in base_css
    assert "--color-support-apricot:" not in base_css
    assert ".feature-card:nth-child(3n + 1)" in base_css
    assert ".workflow-card:nth-child(3n + 2) .step-number" in base_css
    assert ".benefit-card:nth-child(3n + 3)" in base_css


# Copyright (c) Liam Suorsa and Mika Suorsa
