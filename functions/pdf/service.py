# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from datetime import date
import io
import logging
from mimetypes import guess_type
import os
import re
import time
from typing import Sequence

from PIL import Image
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

import functions
from course_categories import normalize_category_slugs
from functions.logging import mask_hash
from functions.pdf_storage import (
    DuplicatePdfFilenameError as DuplicatePdfFilenameError,
    PdfBlob,
    check_pdf_filenames_available,
    pdf_write_transaction,
    store_new_pdf_blobs,
)
from functions.private_account_lock import lock_private_account_writes
from functions.users import PrivateSessionCredential, get_private_session_credential
from services.pdf_scanner import ScanVerdict, scan_pdf_bytes

ALLOWED_MIMES = {"application/pdf", "image/png", "image/jpeg", "image/jpg"}
NO_UPLOAD_FILE_ERROR = "Ingen fil vald."
INVALID_UPLOAD_FILENAME_ERROR = "Filnamnet innehåller ogiltiga tecken."
UNSUPPORTED_UPLOAD_FORMAT_ERROR = "Endast PDF, PNG eller JPG tillåts."
UPLOAD_ACCOUNT_CHANGED_ERROR = "Kontot har ändrats. Logga in och försök igen."
ALLOWED_PDF_UPLOAD_ERRORS = {
    NO_UPLOAD_FILE_ERROR,
    INVALID_UPLOAD_FILENAME_ERROR,
    UNSUPPORTED_UPLOAD_FORMAT_ERROR,
    "Filen verkar inte vara en giltig PDF.",
    "Exakt en kurskategori måste väljas.",
    "Bilden kunde inte konverteras till PDF.",
    "PDF:en blockerades av säkerhetsskannern.",
}
ALLOWED_PDF_EXPIRY_ERRORS = {
    "Välj ett utgångsdatum.",
    "Välj ett giltigt utgångsdatum.",
    "Utgångsdatum kan inte vara tidigare än idag.",
    "Ange ett giltigt antal månader.",
    "Antal månader kan inte vara mindre än 0.",
    "Antal månader får vara högst 1200.",
    "Ange ett giltigt antal år.",
    "Antal år kan inte vara mindre än 0.",
    "Antal år får vara högst 100.",
    "Ange hur många månader intyget gäller.",
    "Ange hur många år intyget gäller.",
    "Ange antal år, månader eller båda.",
    "Välj ett giltigt alternativ för utgångsdatum.",
}
EDITABLE_PDF_NAME_MAX_LENGTH = 120
LEGACY_PDF_FILENAME_PATTERN = re.compile(r"^(?P<timestamp>\d{10})_(?P<name>.+)$")
LEGACY_PDF_TIMESTAMP_MIN = 946684800


class PdfRejected(ValueError):
    pass


class UploadAccountChanged(ValueError):
    pass


def _convert_image_to_pdf(file_storage: FileStorage) -> bytes:
    file_storage.stream.seek(0)
    raw_bytes = file_storage.stream.read()
    try:
        with Image.open(io.BytesIO(raw_bytes), formats=("PNG", "JPEG")) as image:
            if image.mode in ("RGBA", "LA"):
                image = image.convert("RGB")
            output = io.BytesIO()
            image.save(output, format="PDF")
            return output.getvalue()
    except Exception:
        raise ValueError("Bilden kunde inte konverteras till PDF.")


def _pdf_upload_name(filename: str | None, mimetype: str | None) -> tuple[str, str]:
    if not filename:
        raise ValueError(NO_UPLOAD_FILE_ERROR)
    if filename in {".", ".."} or re.search(r"[/\\\x00-\x1f\x7f]", filename):
        raise ValueError(INVALID_UPLOAD_FILENAME_ERROR)

    mime = mimetype.lower() if mimetype else guess_type(filename)[0]
    if mime not in ALLOWED_MIMES:
        raise ValueError(UNSUPPORTED_UPLOAD_FORMAT_ERROR)
    if mime == "application/pdf":
        return filename, mime

    stem, _extension = os.path.splitext(filename)
    return f"{stem}.pdf", mime


def ensure_pdf_upload_filenames_available(
    pnr: str, files: Sequence[tuple[str | None, str | None]]
) -> None:
    # Kontrollera filnamnen utan att behöva läsa filinnehållet.
    filenames = [_pdf_upload_name(filename, mime)[0] for filename, mime in files]
    pnr_hash = functions.hash_value(functions.normalize_personnummer(pnr))
    check_pdf_filenames_available(pnr_hash, filenames)


def _is_legacy_pdf_timestamp(raw_timestamp: str) -> bool:
    try:
        timestamp = int(raw_timestamp)
    except (TypeError, ValueError):
        return False
    return LEGACY_PDF_TIMESTAMP_MIN <= timestamp <= int(time.time())


def extract_editable_pdf_name(filename: str, *, legacy: bool = True) -> str:
    """Returnera ett användarvänligt namn för redigering av sparade PDF:er."""

    if not legacy:
        return os.path.splitext(filename)[0]

    stem, _extension = os.path.splitext((filename or "").strip())
    legacy_match = LEGACY_PDF_FILENAME_PATTERN.match(stem)
    if legacy_match and _is_legacy_pdf_timestamp(legacy_match.group("timestamp")):
        legacy_name = legacy_match.group("name").strip("._- ")
        if legacy_name:
            return legacy_name
    return stem


def build_editable_pdf_filename(raw_value: str) -> str:
    """Normalisera användarens redigerade PDF-namn till ett säkert filnamn."""

    cleaned = str(raw_value or "").strip()
    if not cleaned:
        raise ValueError("Intygsnamnet kan inte vara tomt.")

    stem, extension = os.path.splitext(cleaned)
    if extension.lower() == ".pdf":
        cleaned = stem.strip()

    safe_name = secure_filename(cleaned).strip("._- ")
    if not safe_name:
        raise ValueError("Intygsnamnet innehåller inga tillåtna tecken.")
    if len(safe_name) > EDITABLE_PDF_NAME_MAX_LENGTH:
        raise ValueError(f"Intygsnamnet får vara högst {EDITABLE_PDF_NAME_MAX_LENGTH} tecken.")
    return f"{safe_name}.pdf"


def resolve_explicit_certificate_expiry(
    raw: str, *, today: date, current: date | None = None
) -> date | None:
    value = raw.strip()
    if not value:
        return None
    try:
        expires_on = date.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("Välj ett giltigt utgångsdatum.") from exc
    if expires_on != current and expires_on < today:
        raise ValueError("Utgångsdatum kan inte vara tidigare än idag.")
    return expires_on


def prepare_pdf_blob(
    file_storage: FileStorage,
    categories: Sequence[str],
    personnummer_hash: str,
    *,
    note: str,
    expires_on: date | None,
    logger: logging.Logger,
) -> PdfBlob:
    """Förbered en fil för lagring med den ordinarie PDF-valideringen."""
    filename, mime = _pdf_upload_name(file_storage.filename, file_storage.mimetype)
    return _prepare_pdf_blob(
        file_storage,
        filename,
        mime,
        categories,
        note,
        expires_on,
        mask_hash(personnummer_hash),
        logger,
    )


def _prepare_pdf_blob(
    file_storage: FileStorage,
    filename: str,
    mime: str,
    categories: Sequence[str],
    note: str,
    expires_on: date | None,
    masked_pnr: str,
    logger: logging.Logger,
) -> PdfBlob:
    selected_categories = normalize_category_slugs(categories)
    if len(selected_categories) != 1:
        logger.warning(
            "Ogiltigt antal kategorier (%d) för hash %s",
            len(selected_categories),
            masked_pnr,
        )
        raise ValueError("Exakt en kurskategori måste väljas.")
    content = _read_upload_pdf(file_storage, mime, masked_pnr, logger)
    return PdfBlob(filename, content, selected_categories, note, expires_on)


def save_pdf_for_user(
    pnr: str,
    file_storage: FileStorage,
    categories: Sequence[str],
    note: str = "",
    expires_on: date | None = None,
    logger: logging.Logger | None = None,
    *,
    expected_credential: PrivateSessionCredential | None = None,
):
    """Validera och spara PDF i databasen för angivet personnummer."""
    return save_pdfs_for_user(
        pnr,
        [(file_storage, categories)],
        note=note,
        expires_on=expires_on,
        logger=logger,
        expected_credential=expected_credential,
    )[0]


def save_pdfs_for_user(
    pnr: str,
    uploads: Sequence[tuple[FileStorage, Sequence[str]]],
    *,
    note: str = "",
    expires_on: date | None = None,
    logger: logging.Logger | None = None,
    expected_credential: PrivateSessionCredential | None = None,
) -> list[dict]:
    """Validera samtliga PDF:er före gemensam lagring."""
    logger = logger or logging.getLogger(__name__)
    pnr_hash = functions.hash_value(functions.normalize_personnummer(pnr))
    masked_pnr = mask_hash(pnr_hash)
    names_and_mimes = [
        _pdf_upload_name(file_storage.filename, file_storage.mimetype)
        for file_storage, _categories in uploads
    ]
    check_pdf_filenames_available(pnr_hash, [name for name, _mime in names_and_mimes])

    if expires_on is not None and not isinstance(expires_on, date):
        raise ValueError("Ogiltigt utgångsdatum.")
    note = note.strip()

    blobs = [
        _prepare_pdf_blob(
            file_storage, filename, mime, categories, note, expires_on, masked_pnr, logger
        )
        for (file_storage, categories), (filename, mime) in zip(uploads, names_and_mimes)
    ]

    if expected_credential is None:
        pdf_ids = store_new_pdf_blobs(pnr_hash, blobs)
    else:
        with pdf_write_transaction() as conn:
            lock_private_account_writes(conn, pnr_hash)
            credential = get_private_session_credential(pnr_hash, conn=conn)
            if credential is None or (
                credential.id, credential.password_hash
            ) != (expected_credential.id, expected_credential.password_hash):
                raise UploadAccountChanged(UPLOAD_ACCOUNT_CHANGED_ERROR)
            pdf_ids = store_new_pdf_blobs(pnr_hash, blobs, conn=conn)
    for pdf_id in pdf_ids:
        logger.info("Sparade PDF för %s med id %s", masked_pnr, pdf_id)
    return [
        {
            "id": pdf_id,
            "filename": blob.filename,
            "categories": blob.categories,
            "note": blob.note,
            "expires_on": blob.expires_on,
        }
        for pdf_id, blob in zip(pdf_ids, blobs)
    ]


def _read_upload_pdf(
    file_storage: FileStorage,
    mime: str,
    masked_pnr: str,
    logger: logging.Logger,
) -> bytes:
    head = file_storage.stream.read(5)
    file_storage.stream.seek(0)
    if mime == "application/pdf" and head != b"%PDF-":
        logger.warning("Filen verkar inte vara en giltig PDF")
        raise ValueError("Filen verkar inte vara en giltig PDF.")

    if mime == "application/pdf":
        content = file_storage.stream.read()
    else:
        content = _convert_image_to_pdf(file_storage)
        logger.info("Konverterade %s till PDF för %s", mime, masked_pnr)

    verdict: ScanVerdict = scan_pdf_bytes(content, logger)
    logger.info(
        "PDF-skanning för %s: %s (fynd: %s)",
        masked_pnr,
        verdict.decision,
        ", ".join(verdict.findings) if verdict.findings else "inga",
    )
    if verdict.decision != "ALLOW":
        raise PdfRejected("PDF:en blockerades av säkerhetsskannern.")
    return content
