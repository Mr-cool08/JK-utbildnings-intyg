# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import hmac
import secrets
from flask import request, session


CSRF_SESSION_KEY = "csrf_token"


def ensure_csrf_token() -> str:
    """Create or reuse a CSRF-token lagrad i sessionen."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def extract_csrf_token(*, allow_query: bool = True) -> str | None:
    """Extrahera CSRF-token från JSON, headers, formulär eller query-parametrar."""
    token = request.headers.get("X-CSRF-Token")
    if token:
        return token
    if request.is_json:
        payload = request.get_json(silent=True)
        if isinstance(payload, dict) and isinstance(payload.get("csrf_token"), str):
            return payload["csrf_token"]
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        form_token = request.form.get("csrf_token")
        if form_token:
            return form_token
    return request.args.get("csrf_token") if allow_query else None


def validate_csrf_token(allow_if_absent: bool = False, *, allow_query: bool = True) -> bool:
    """Validera att ett inkommande CSRF-token matchar sessionens token.

    ``allow_if_absent`` används för bakåtkompatibilitet i flöden där en
    session ännu inte har ett token och klienten inte skickar med något, t.ex.
    ett direkt POST-anrop utan föregående GET. När både väntat token och
    kandidat saknas returnerar funktionen True om flaggan är satt.
    """
    expected = session.get(CSRF_SESSION_KEY)
    candidate = extract_csrf_token(allow_query=allow_query)

    if not expected and not candidate:
        return allow_if_absent
    if not expected or not candidate:
        return False
    try:
        return hmac.compare_digest(str(candidate), str(expected))
    except Exception:
        return False
