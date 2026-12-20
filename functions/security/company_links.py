from __future__ import annotations

import hmac
import re
import secrets
from collections.abc import Callable
from datetime import datetime

from flask import current_app, request

from functions.supervisors import CompanyLinkApprovalIdentity


def company_link_selection_proof(
    personnummer_hash: str,
    kind: str,
    row_id: int,
    reference: str,
    created_at: datetime,
    *,
    approval_owner: CompanyLinkApprovalIdentity | None = None,
) -> str:
    key = current_app.secret_key
    if not key:
        raise RuntimeError("Sessionsnyckeln saknas.")
    secret = key.encode() if isinstance(key, str) else key
    fields = (
        "customer-company-link", personnummer_hash, kind, str(row_id),
        reference, created_at.isoformat(),
    )
    if approval_owner is not None:
        # Den saltade lösenordsversionen byts vid aktivering och lösenordsåterställning.
        fields += (
            str(approval_owner.company_id), str(approval_owner.login_id),
            approval_owner.orgnr, approval_owner.password_version,
        )
    return hmac.digest(secret, "\0".join(fields).encode(), "sha256").hex()


def company_link_form_proof(field: str) -> str | None:
    proof = request.form.get(field, "")
    return proof if re.fullmatch(r"[a-f0-9]{64}", proof) else None


def company_link_selection_verifier(
    personnummer_hash: str, kind: str, row_id: int,
) -> Callable[[str, datetime], bool] | None:
    proof = company_link_form_proof(f"{kind}_proof")
    if proof is None:
        return None

    def verify(reference: str, created_at: datetime) -> bool:
        expected = company_link_selection_proof(
            personnummer_hash, kind, row_id, reference, created_at,
        )
        return secrets.compare_digest(proof, expected)

    return verify


# Copyright (c) Liam Suorsa and Mika Suorsa
