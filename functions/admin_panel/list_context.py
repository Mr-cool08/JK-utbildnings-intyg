from __future__ import annotations

import hmac
import json
from base64 import urlsafe_b64encode
from collections.abc import Mapping

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app, request, session

from functions.security import ensure_csrf_token


_LIST_TTL_SECONDS = 12 * 60 * 60
_MAX_FILTER_BYTES = 2048
_MAX_REFERENCE_LENGTH = 3000


def _cipher(scope: str) -> Fernet:
    secret = current_app.secret_key
    if not secret:
        raise RuntimeError("Administratörens session saknar konfigurerad nyckel.")
    if isinstance(secret, str):
        secret = secret.encode()
    binding = json.dumps([
        "admin-list-context-v1", scope, session["admin_id"], ensure_csrf_token(),
    ]).encode()
    return Fernet(urlsafe_b64encode(hmac.digest(secret, binding, "sha256")))


def remember_list(scope: str, values: Mapping[str, str]) -> str:
    # Fritext kan innehålla kontaktuppgifter. Länken bär en krypterad återgångsreferens.
    encoded = json.dumps(dict(values), ensure_ascii=False).encode()
    if len(encoded) > _MAX_FILTER_BYTES:
        return ""
    return _cipher(scope).encrypt(encoded).decode("ascii")


def restore_list(scope: str) -> dict[str, str] | None:
    reference = request.args.get("lista", "")
    if not reference or len(reference) > _MAX_REFERENCE_LENGTH:
        return None
    try:
        return json.loads(_cipher(scope).decrypt(reference, ttl=_LIST_TTL_SECONDS))
    except InvalidToken:
        return None


def list_reference(scope: str) -> str:
    return request.args["lista"] if restore_list(scope) is not None else ""


# Copyright (c) Liam Suorsa and Mika Suorsa
