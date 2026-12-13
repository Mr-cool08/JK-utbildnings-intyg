from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from flask import current_app
from sqlalchemy import Connection, and_, delete, func, insert, or_, select, update
from sqlalchemy.sql import ColumnElement
from werkzeug.datastructures import FileStorage

from course_categories import normalize_category_slugs
from functions.admin import log_admin_action
from functions.database import admin_upload_receipts_table as receipts
from functions.database import pending_users_table, user_pdfs_table as pdfs, users_table
from functions.dates import add_months_to_date, certificate_duration_months
from functions.logging import _resolve_timezone
from functions.pdf import service as pdf
from functions.pdf_storage import (
    PdfBlob,
    _check_filenames_available,
    lock_pdf_writes,
    pdf_read_connection,
    pdf_write_transaction,
    store_new_pdf_blobs,
)
from functions.private_account_lock import lock_import_operation, lock_private_account_writes
from services.admin_certificate_queries import certificate_import_version


MAX_UPLOAD_ROWS = 20
MAX_NOTE_LENGTH = 300
UPLOAD_TOKEN_AGE = 24 * 60 * 60
RECEIPT_RETENTION = timedelta(days=2)
_LEGACY_RECEIPT_PREFIX = "i:"
_PROTECTED_RECEIPT_PREFIX = "p:"


class CertificateConflict(ValueError):
    pass


class CertificateMissing(ValueError):
    pass


class CertificateFieldError(ValueError):
    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


@dataclass(frozen=True)
class UploadTarget:
    personnummer: str = field(repr=False)
    kind: str
    account_id: int
    generation: str | None = field(repr=False)


@dataclass(frozen=True)
class UploadResult:
    pdf_id: int | None
    status: str


@dataclass(frozen=True)
class SavedUploadRow:
    index: int
    pdf_id: int | None
    filename: str | None
    status: str


def stockholm_today() -> date:
    return datetime.now(_resolve_timezone("Europe/Stockholm")).date()


def _signature(purpose: str, *parts: object) -> str:
    key = current_app.secret_key
    if isinstance(key, str):
        key = key.encode()
    if not key:
        raise RuntimeError("Sessionsnyckeln saknas.")
    content = json.dumps([purpose, *parts], ensure_ascii=True, separators=(",", ":"), default=str)
    return hmac.new(key, content.encode(), hashlib.sha256).hexdigest()


def _revision(row: Any) -> str:
    return _signature(
        "intygsrevision",
        row.id,
        row.personnummer,
        row.filename,
        row.original_filename,
        row.categories,
        row.note,
        row.expires_on,
        row.uploaded_at,
        row.internal_import_id,
        row.import_version,
    )


def revision_for_certificate(row: Any) -> str:
    return _signature("intygsrevision", *row.revision_fields)


def _editable_certificate():
    return select(
        pdfs.c.id,
        pdfs.c.personnummer,
        pdfs.c.filename,
        pdfs.c.original_filename,
        pdfs.c.categories,
        pdfs.c.note,
        pdfs.c.expires_on,
        pdfs.c.uploaded_at,
        pdfs.c.internal_import_id,
        certificate_import_version(),
    )


def _lock_certificate(conn: Connection, pdf_id: int, revision: str) -> Any:
    owner = conn.scalar(select(pdfs.c.personnummer).where(pdfs.c.id == pdf_id))
    if owner is None:
        raise CertificateMissing("Intyget finns inte längre.")
    lock_pdf_writes(conn, owner)
    row = conn.execute(
        _editable_certificate().where(pdfs.c.id == pdf_id).with_for_update(of=pdfs)
    ).one_or_none()
    if row is None:
        raise CertificateMissing("Intyget finns inte längre.")
    if not re.fullmatch(r"[a-f0-9]{64}", revision) or not hmac.compare_digest(
        _revision(row), revision
    ):
        raise CertificateConflict("Intyget har ändrats. Ladda om sidan innan du fortsätter.")
    return row


def _audit(conn: Connection, admin: str, action: str, details: str, pdf_id: int) -> None:
    log_admin_action(admin, action, details, conn=conn, object_type="intyg", object_id=pdf_id)


def category_value(raw: str) -> str:
    values = normalize_category_slugs([raw])
    if len(values) != 1:
        raise CertificateFieldError("category", "Välj en kurskategori.")
    return values[0]


def note_value(raw: str) -> str:
    value = raw.replace("\r\n", "\n").replace("\r", "\n").strip()
    if len(value) > MAX_NOTE_LENGTH:
        raise CertificateFieldError(
            "note", f"Anteckningen får vara högst {MAX_NOTE_LENGTH} tecken."
        )
    if "\x00" in value:
        raise CertificateFieldError("note", "Anteckningen innehåller ett ogiltigt tecken.")
    return value


def expiry_value(raw: str, *, current: date | None = None, allow_past: bool = False) -> date | None:
    try:
        return pdf.resolve_explicit_certificate_expiry(
            raw, today=date.min if allow_past else stockholm_today(), current=current
        )
    except ValueError as exc:
        raise CertificateFieldError("expires_on", str(exc)) from exc


def update_metadata(
    pdf_id: int,
    revision: str,
    filename_raw: str,
    category: str,
    note: str,
    expiry_raw: str,
    admin: str,
) -> bool:
    selected_category = category_value(category) if category else None
    note = note_value(note)
    with pdf_write_transaction() as conn:
        row = _lock_certificate(conn, pdf_id, revision)
        expires_on = expiry_value(expiry_raw, current=row.expires_on)
        values: dict[str, Any] = {}
        labels = []
        filename_raw = filename_raw.strip()
        editable_name = pdf.extract_editable_pdf_name(
            row.filename, legacy=not row.original_filename
        ).strip()
        if filename_raw not in {row.filename.strip(), editable_name} or not filename_raw:
            try:
                filename = pdf.build_editable_pdf_filename(filename_raw)
                if filename != row.filename:
                    _check_filenames_available(conn, row.personnummer, [filename])
                    values.update(filename=filename, original_filename=True)
                    labels.append("namn")
            except ValueError as exc:
                raise CertificateFieldError("filename", str(exc)) from exc
        for field_name, value, label in (
            ("categories", selected_category or row.categories, "kategori"),
            ("note", note, "anteckning"),
            ("expires_on", expires_on, "utgångsdatum"),
        ):
            if value != getattr(row, field_name):
                values[field_name] = value
                labels.append(label)
        if not values:
            return False
        # Påminnelsejobbet läser det nya datumet. Tidigare leveranser behåller sitt dublettskydd.
        conn.execute(update(pdfs).where(pdfs.c.id == pdf_id).values(**values))
        _audit(conn, admin, "Intyg redigerat", "Ändrade fält: " + ", ".join(labels), pdf_id)
        return True


def update_category(pdf_id: int, revision: str, category: str, admin: str) -> bool:
    with pdf_write_transaction() as conn:
        row = _lock_certificate(conn, pdf_id, revision)
        if row.categories == category:
            return False
        conn.execute(update(pdfs).where(pdfs.c.id == pdf_id).values(categories=category))
        _audit(conn, admin, "Intygskategori ändrad", "Kategori ändrad via batch.", pdf_id)
        return True


def delete_certificate(pdf_id: int, revision: str, admin: str) -> None:
    with pdf_write_transaction() as conn:
        _lock_certificate(conn, pdf_id, revision)
        conn.execute(delete(pdfs).where(pdfs.c.id == pdf_id))
        _audit(conn, admin, "Intyg raderat", "Filen och dess metadata raderades.", pdf_id)


def upload_owner_key(personnummer: str) -> str:
    return _signature("intygsmottagare", personnummer)


def upload_target_key(target: UploadTarget) -> str:
    return _signature(
        "intygskonto", target.personnummer, target.kind, target.account_id, target.generation,
    )


def _batch_receipt_row_keys(batch_id: str) -> dict[str, int]:
    return {
        f"{prefix}{batch_id}{index:02d}": index
        for prefix in (_LEGACY_RECEIPT_PREFIX, _PROTECTED_RECEIPT_PREFIX)
        for index in range(MAX_UPLOAD_ROWS)
    }


def _receipt_pdf_link(conn: Connection) -> ColumnElement[bool]:
    match = receipts.c.pdf_id == pdfs.c.id
    if conn.dialect.name == "sqlite":
        # Nya kvitton skyddas av raderingstriggern. Äldre länkar kräver en styrkt tidsordning.
        return and_(
            match,
            or_(
                receipts.c.upload_id.startswith(_PROTECTED_RECEIPT_PREFIX, autoescape=True),
                func.julianday(pdfs.c.uploaded_at) < func.julianday(receipts.c.saved_at),
            ),
        )
    return match


def _check_upload_target(conn: Connection, target: UploadTarget) -> None:
    if target.kind == "pending":
        table, other = pending_users_table, users_table
        generation = table.c.activation_generation
    elif target.kind == "active":
        table, other = users_table, pending_users_table
        generation = table.c.password
    else:
        raise CertificateConflict("Välj ett befintligt privatkonto.")
    exists = conn.scalar(
        select(table.c.id).where(
            table.c.id == target.account_id,
            table.c.personnummer == target.personnummer,
            generation == target.generation,
        )
    )
    conflict = conn.scalar(
        select(other.c.id).where(other.c.personnummer == target.personnummer)
    )
    if exists is None or conflict is not None:
        raise CertificateConflict("Mottagarens konto har ändrats. Välj mottagare på nytt.")


def _prior_upload(
    conn: Connection, batch_id: str, index: int, owner_key: str, fingerprint: str
) -> tuple[UploadResult | None, bool]:
    batch_key = f"i:{batch_id}ag"
    row_key = f"{_PROTECTED_RECEIPT_PREFIX}{batch_id}{index:02d}"
    legacy_row_key = f"{_LEGACY_RECEIPT_PREFIX}{batch_id}{index:02d}"
    matches = {
        row.upload_id: row
        for row in conn.execute(
            select(receipts.c.upload_id, receipts.c.digest).where(
                receipts.c.upload_id.in_([batch_key, row_key, legacy_row_key])
            )
        )
    }
    batch = matches.get(batch_key)
    if batch is not None and not hmac.compare_digest(batch.digest, owner_key):
        raise CertificateConflict("Uppladdningen hör till en annan mottagare.")
    row = matches.get(row_key) or matches.get(legacy_row_key)
    if row is not None:
        if not hmac.compare_digest(row.digest, fingerprint):
            raise CertificateConflict("Den här raden har redan sparats med andra uppgifter.")
        return UploadResult(None, "already_saved"), True
    return None, batch is not None


def saved_upload_rows(batch_id: str, personnummer: str) -> list[SavedUploadRow]:
    row_keys = _batch_receipt_row_keys(batch_id)
    with pdf_read_connection() as conn:
        owner = conn.scalar(
            select(receipts.c.digest).where(receipts.c.upload_id == f"i:{batch_id}ag")
        )
        if owner is None or not hmac.compare_digest(owner, upload_owner_key(personnummer)):
            return []
        rows = conn.execute(
            select(
                receipts.c.upload_id,
                receipts.c.pdf_id.label("receipt_pdf_id"),
                pdfs.c.id,
                pdfs.c.filename,
            )
            .select_from(receipts)
            .outerjoin(
                pdfs, and_(_receipt_pdf_link(conn), pdfs.c.personnummer == personnummer)
            )
            .where(receipts.c.upload_id.in_(row_keys))
        )
        saved = []
        for row in rows:
            status = "already_saved"
            if row.receipt_pdf_id is None:
                status = "deleted"
            elif row.id is None:
                status = "unverified"
            saved.append(SavedUploadRow(row_keys[row.upload_id], row.id, row.filename, status))
        return saved


def saved_upload_indexes(batch_id: str, personnummer: str) -> list[int]:
    # Uppladdningskvittot visar att raden accepterades utan att läsa från intygsregistret.
    row_keys = _batch_receipt_row_keys(batch_id)
    with pdf_read_connection() as conn:
        owner = conn.scalar(
            select(receipts.c.digest).where(receipts.c.upload_id == f"i:{batch_id}ag")
        )
        if owner is None or not hmac.compare_digest(owner, upload_owner_key(personnummer)):
            return []
        keys = conn.scalars(
            select(receipts.c.upload_id).where(receipts.c.upload_id.in_(row_keys))
        )
        return [row_keys[key] for key in keys]


@dataclass(frozen=True)
class UploadDetails:
    category: str
    note: str
    expires_on: date | None
    duration: int | None
    upload_date: date

    def prepare(self, file: FileStorage, identity: str) -> PdfBlob:
        # Kontrollera datumet först efter en eventuell kvittokontroll vid återförsök.
        if self.expires_on is not None and self.expires_on < self.upload_date:
            raise CertificateFieldError(
                "expires_on", "Utgångsdatum kan inte vara tidigare än idag."
            )
        return pdf.prepare_pdf_blob(
            file, [self.category], identity, note=self.note,
            expires_on=self.expires_on, logger=current_app.logger,
        )


def upload_details(
    category: str, note: str, mode: str, expiry: str, years: str, months: str, *, today: date
) -> UploadDetails:
    category = category_value(category)
    note = note_value(note)
    duration = None
    if mode == "duration":
        try:
            duration = certificate_duration_months(months, years)
        except ValueError as exc:
            raise CertificateFieldError("expiry_mode", str(exc)) from exc
        expires_on = add_months_to_date(today, duration)
    elif mode == "none":
        expires_on = None
    elif mode in {"", "date"}:
        # Äldre formulär har bara ett valfritt datum, utan separat lägesfält.
        expires_on = expiry_value(expiry, allow_past=True)
        if mode == "date" and expires_on is None:
            raise CertificateFieldError("expires_on", "Välj ett utgångsdatum.")
    else:
        raise CertificateFieldError("expiry_mode", "Välj ett giltigt alternativ för utgångsdatum.")
    return UploadDetails(category, note, expires_on, duration, today)


def _upload_fingerprint(
    file: FileStorage, category: str, note: str, expires_on: date | int | None
) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: file.stream.read(64 * 1024), b""):
        digest.update(chunk)
    file.stream.seek(0)
    return _signature(
        "intygsuppladdning",
        file.filename,
        file.mimetype,
        category,
        note,
        expires_on,
        digest.hexdigest(),
    )


def store_admin_blob(conn: Connection, identity: str, blob: PdfBlob) -> int:
    # Två intyg kan få samma namn när en bild konverteras till PDF.
    try:
        return store_new_pdf_blobs(identity, [blob], conn=conn)[0]
    except pdf.DuplicatePdfFilenameError:
        suffix = f"_{uuid4().hex}.pdf"
        stem = blob.filename[:-4]
        filename = stem[:pdf.EDITABLE_PDF_NAME_MAX_LENGTH - len(suffix) + 4] + suffix
        return store_new_pdf_blobs(identity, [replace(blob, filename=filename)], conn=conn)[0]


def save_upload_row(
    batch_id: str,
    index: int,
    target: UploadTarget,
    file: FileStorage,
    details: UploadDetails,
    admin: str,
) -> UploadResult:
    owner_key = upload_owner_key(target.personnummer)
    # En relativ giltighetstid ska ge samma kvitto även efter ett dygnsskifte.
    fingerprint = _upload_fingerprint(
        file, details.category, details.note, details.duration or details.expires_on
    )
    with pdf_read_connection() as conn:
        previous, _ = _prior_upload(conn, batch_id, index, owner_key, fingerprint)
    if previous is not None:
        return previous
    blob = details.prepare(file, target.personnummer)
    with pdf_write_transaction() as conn:
        lock_import_operation(conn, f"admin-intyg:{batch_id}")
        previous, existing_batch = _prior_upload(conn, batch_id, index, owner_key, fingerprint)
        if previous is not None:
            return previous
        lock_private_account_writes(conn, target.personnummer)
        _check_upload_target(conn, target)
        pdf_id = store_admin_blob(conn, target.personnummer, blob)
        conn.execute(
            insert(receipts).values(
                upload_id=f"{_PROTECTED_RECEIPT_PREFIX}{batch_id}{index:02d}",
                digest=fingerprint,
                pdf_id=pdf_id,
            )
        )
        if not existing_batch:
            conn.execute(insert(receipts).values(upload_id=f"i:{batch_id}ag", digest=owner_key))
        log_admin_action(
            admin, "Intyg uppladdat", "Filen sparades efter säkerhetsskanning.",
            conn=conn, object_type="uppladdning",
        )
    return UploadResult(pdf_id, "saved")


def prune_upload_receipts() -> None:
    cutoff = datetime.now(timezone.utc) - RECEIPT_RETENTION
    with pdf_write_transaction() as conn:
        conn.execute(
            delete(receipts).where(
                or_(
                    receipts.c.upload_id.startswith(_LEGACY_RECEIPT_PREFIX, autoescape=True),
                    receipts.c.upload_id.startswith(_PROTECTED_RECEIPT_PREFIX, autoescape=True),
                ),
                receipts.c.saved_at < cutoff,
            )
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
