"""Tester för e-postmallar."""

from __future__ import annotations

import re
from contextlib import nullcontext
from html import unescape

import pytest
from flask import Flask, current_app, request

from functions.emails import service as email_service


def _capture_send_email(monkeypatch):
    captured = {}

    def _fake_send_email(recipient, subject, body, attachments=None, *, delivery_guard=None):
        captured["delivery_guard"] = delivery_guard
        captured["recipient"] = recipient
        captured["subject"] = subject
        captured["body"] = body
        captured["attachments"] = attachments

    monkeypatch.setattr(email_service, "send_email", _fake_send_email)
    return captured


def test_email_layout_preserves_html_and_escapes_text_and_button_url_once():
    url = "https://example.test/intyg?namn=O'Neil&kurs=\"HLR\""
    body = email_service.render_email(
        "certificate_expiry.html",
        "Intyg & kurser <Väst>",
        recipient="Åsa & Örjan",
        certificates=[{"display_name": "Redo <AB>"}, {"display_name": "Test <A>"}],
        url=url,
        label="Öppna & läs <intyget>",
        footer_text="Frågor & svar <Göteborg>",
    )

    assert "<p>Hej Åsa &amp; Örjan,</p>" in body
    assert "<strong>Redo &lt;AB&gt;</strong>" in body
    assert "<strong>Test &lt;A&gt;</strong>" in body
    assert "Intyg &amp; kurser &lt;Väst&gt;" in body
    assert "Öppna &amp; läs &lt;intyget&gt;" in body
    assert "Frågor &amp; svar &lt;Göteborg&gt;" in body
    href = re.search(r"""<a\b[^>]*\bhref=['"]([^'"]+)['"]""", body)
    assert href
    assert "&amp;kurs=" in href[1]
    assert unescape(href[1]) == url


def test_creation_email_keeps_both_links_and_restores_web_context(monkeypatch):
    captured = _capture_send_email(monkeypatch)
    web = Flask(__name__)
    url = "https://example.test/aktivera?namn=Åsa&val=1"
    with web.test_request_context("/"):
        email_service.send_creation_email("test@example.test", url)
        assert current_app.name == web.name
        assert request.path == "/"

    hrefs = re.findall(r"href='([^']+)'", captured["body"])
    assert [unescape(href) for href in hrefs] == [url, url]
    assert captured["body"].count("Åsa&amp;val=1") == 3


def test_application_notification_preserves_subject_and_escapes_account_type(monkeypatch):
    captured = _capture_send_email(monkeypatch)

    email_service.new_application_email_to_support("Företag & skola <Öst>")

    assert captured["recipient"] == email_service.SUPPORT_EMAIL
    assert captured["subject"] == "Ny ansökan om konto för Företag & skola <Öst>"
    assert "Företag &amp; skola &lt;Öst&gt;" in captured["body"]
    assert "<Öst>" not in captured["body"]


def test_send_application_rejection_email_uses_branded_support_email(monkeypatch):
    captured = _capture_send_email(monkeypatch)

    email_service.send_application_rejection_email(
        "test@example.com", "AT&T AB", "Saknar underlag"
    )

    normalized_body = " ".join(captured["body"].split())

    assert captured["subject"] == "Ansökan avslogs för AT&T AB"
    assert "AT&amp;T AB" in normalized_body
    assert "support@utbildningsintyg.se" in normalized_body


def test_send_organization_link_approved_email(monkeypatch):
    captured = _capture_send_email(monkeypatch)

    email_service.send_organization_link_approved_email(
        "test@example.com",
        "AT&T AB",
    )

    assert captured["recipient"] == "test@example.com"
    assert "AT&T AB" in captured["subject"]
    assert "AT&amp;T AB" in captured["body"]
    assert "godkänd" in captured["body"]


def test_send_organization_link_rejected_email(monkeypatch):
    captured = _capture_send_email(monkeypatch)

    email_service.send_organization_link_rejected_email(
        "test@example.com",
        "AT&T AB",
    )

    assert captured["recipient"] == "test@example.com"
    assert "avslogs" in captured["subject"]
    assert "AT&T AB" in captured["subject"]
    assert "AT&amp;T AB" in captured["body"]


def test_send_certificate_expiry_summary_email(monkeypatch):
    captured = _capture_send_email(monkeypatch)
    monkeypatch.setenv("BASE_URL", "https://staging.utbildningsintyg.se")
    guard = nullcontext()

    email_service.send_certificate_expiry_summary_email(
        "test@example.com",
        "Anna",
        [
            {
                "display_name": "Truckkort",
                "expires_on": "2026-08-10",
            },
            {
                "display_name": "HLR",
                "expires_on": "2026-09-15",
            },
        ],
        months=6,
        delivery_guard=guard,
    )

    normalized_body = " ".join(captured["body"].split())

    assert captured["delivery_guard"] is guard
    assert captured["recipient"] == "test@example.com"
    assert captured["subject"] == "Intyg som snart går ut"
    assert "Hej Anna" in normalized_body
    assert "Truckkort" in normalized_body
    assert "2026-08-10" in normalized_body
    assert "https://staging.utbildningsintyg.se/dashboard" in normalized_body


@pytest.mark.parametrize("sender", [
    email_service.send_certificate_expiry_summary_email,
    email_service.send_supervisor_expiry_summary_email,
])
def test_expiry_summary_requires_delivery_guard(monkeypatch, sender):
    captured = _capture_send_email(monkeypatch)
    with pytest.raises(ValueError, match="behörighetskontroll"):
        sender("test@example.com", "Anna", [], delivery_guard=None)
    assert not captured


def test_send_supervisor_expiry_notice(monkeypatch):
    captured = _capture_send_email(monkeypatch)
    monkeypatch.setenv("BASE_URL", "https://staging.utbildningsintyg.se")

    email_service.send_supervisor_expiry_notice("foretag@example.com")

    normalized_body = " ".join(captured["body"].split())

    assert captured["recipient"] == "foretag@example.com"
    assert captured["subject"] == "Påminnelse om att kontrollera intyg"
    assert captured["attachments"] is None
    expected_text = "Logga in på företagskontot för att kontrollera intygens giltighetstider."
    assert expected_text in normalized_body
    assert re.findall(r"href='([^']+)'", normalized_body) == [
        "https://staging.utbildningsintyg.se/foretagskonto",
    ]
    for detail in ("AT&T AB", "Anna Andersson", "foretag@example.com", "Truckkort", "2026-08-10"):
        assert detail not in captured["subject"]
        assert detail not in unescape(normalized_body)


def test_send_email_skips_when_disable_emails_enabled(monkeypatch):
    monkeypatch.setenv("DISABLE_EMAILS", "true")

    called = {"load_settings": False, "send_message": False}

    def _fake_load_settings():
        called["load_settings"] = True
        raise AssertionError("SMTP-inställningar ska inte laddas när e-post är avstängt")

    def _fake_send_message(*_args, **_kwargs):
        called["send_message"] = True
        raise AssertionError("E-post ska inte skickas när e-post är avstängt")

    monkeypatch.setattr(email_service, "load_smtp_settings", _fake_load_settings)
    monkeypatch.setattr(email_service, "send_email_message", _fake_send_message)

    email_service.send_email("test@example.com", "Ämne", "<p>Hej</p>")

    assert called["load_settings"] is False
    assert called["send_message"] is False


def test_should_disable_email_sending_is_false_without_flag(monkeypatch):
    monkeypatch.delenv("DISABLE_EMAILS", raising=False)

    assert email_service.should_disable_email_sending() is False


# Copyright (c) Liam Suorsa and Mika Suorsa
