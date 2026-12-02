from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from werkzeug.datastructures import FileStorage

from course_categories import normalize_category_slugs
from functions.admin import log_admin_action
from functions.hashing import hash_value
from functions.pdf.service import prepare_pdf_blobs
from functions.pdf_storage import pdf_write_transaction, store_new_pdf_blobs
from functions.private_accounts import (
    PrivateAccount,
    find_or_register_private_account,
    normalize_private_email,
    normalize_private_personnummer,
)


class CertificateUploadInputError(ValueError):
    pass


@dataclass(frozen=True)
class CertificateUpload:
    account: PrivateAccount
    personnummer_hash: str
    email: str


def upload_certificates(
    *,
    personnummer: str,
    email: str,
    name: str,
    categories: Sequence[str],
    files: Sequence[FileStorage],
    admin: str,
) -> CertificateUpload:
    if not name or len(name) > 200 or any(ord(char) < 32 for char in name):
        raise CertificateUploadInputError("Ange ett giltigt namn med högst 200 tecken.")
    try:
        identity = hash_value(normalize_private_personnummer(personnummer))
    except ValueError as exc:
        raise CertificateUploadInputError("Ange ett svenskt personnummer.") from exc
    try:
        if len(email) > 254:
            raise ValueError
        email = normalize_private_email(email)
    except ValueError as exc:
        raise CertificateUploadInputError("Ange en giltig e-postadress.") from exc

    if not categories:
        raise CertificateUploadInputError("Välj kategori för varje PDF.")
    if not files:
        raise CertificateUploadInputError("PDF-fil saknas.")
    if len(categories) != len(files):
        raise CertificateUploadInputError("Välj kategori för varje PDF.")
    selected = [normalize_category_slugs([category]) for category in categories]
    if any(len(slugs) != 1 for slugs in selected):
        raise CertificateUploadInputError("Välj giltig kategori för varje PDF.")
    blobs = prepare_pdf_blobs(identity, list(zip(files, selected, strict=True)))

    with pdf_write_transaction() as conn:
        account = find_or_register_private_account(conn, identity, email, name)
        ids = store_new_pdf_blobs(identity, blobs, conn=conn)
        if account.status == "created":
            log_admin_action(
                admin, "skapade standardkonto", f"väntande konto={account.id}", conn=conn
            )
        log_admin_action(
            admin,
            "laddade upp intyg",
            f"antal={len(ids)}, intyg={','.join(map(str, ids))}",
            conn=conn,
        )
    return CertificateUpload(account, identity, email)


# Copyright (c) Liam Suorsa and Mika Suorsa
