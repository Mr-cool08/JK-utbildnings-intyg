from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any

from flask import current_app
from sqlalchemy import Connection, and_, delete, func, insert, literal, or_, select, union_all, update
from sqlalchemy.sql import ColumnElement
from werkzeug.datastructures import FileStorage

from course_categories import normalize_category_slugs
from functions import outbound_mail
from functions.admin import log_admin_action
from functions.database import admin_upload_receipts_table as receipts
from functions.database import pending_users_table, user_pdfs_table as pdfs, users_table
from functions.emails.service import normalize_valid_email
from functions.hashing import _hash_personnummer, email_lookup_values
from functions.logging import _resolve_timezone
from functions.pdf import service as pdf
from functions.pdf_storage import (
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
MAX_DUPLICATE_CANDIDATES = 32
MAX_DUPLICATE_COMPARE_BYTES = 16 * 1024 * 1024
PERSONNUMMER_PATTERN = re.compile(r"(?:[0-9]{2})?[0-9]{6}[-+]?[0-9]{4}")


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
    personnummer: str
    username: str = ""
    email: str = ""
    kind: str = ""
    account_id: int | None = None


@dataclass(frozen=True)
class UploadResult:
    pdf_id: int | None
    status: str
    activation_mail_id: int | None = None
    duplicate_content: bool = False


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
        for field, value, label in (
            ("categories", selected_category or row.categories, "kategori"),
            ("note", note, "anteckning"),
            ("expires_on", expires_on, "utgångsdatum"),
        ):
            if value != getattr(row, field):
                values[field] = value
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


def new_upload_target(name: str, email: str, personnummer: str) -> UploadTarget:
    name = name.strip()
    if not name or len(name) > 160 or any(ord(char) < 32 for char in name):
        raise CertificateFieldError("username", "Ange personens namn, högst 160 tecken.")
    try:
        email = normalize_valid_email(email.strip())
        if len(email) > 254:
            raise ValueError
    except ValueError as exc:
        raise CertificateFieldError("email", "Ange en giltig e-postadress.") from exc
    personnummer = personnummer.strip()
    if not PERSONNUMMER_PATTERN.fullmatch(personnummer):
        raise CertificateFieldError("personnummer", "Ange ett svenskt personnummer.")
    return UploadTarget(_hash_personnummer(personnummer), name, email, kind="new")


def upload_owner_key(personnummer: str) -> str:
    return _signature("intygsmottagare", personnummer)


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


def get_batch_owner(conn: Connection, batch_id: str, owner_key: str) -> str | None:
    # Ett väntande konto kan ha bytt internt ID när den första filen sparats.
    candidates = conn.scalars(
        select(pdfs.c.personnummer)
        .join(receipts, _receipt_pdf_link(conn))
        .where(receipts.c.upload_id.in_(_batch_receipt_row_keys(batch_id)))
        .distinct()
    )
    return next(
        (
            personnummer
            for personnummer in candidates
            if hmac.compare_digest(upload_owner_key(personnummer), owner_key)
        ),
        None,
    )


def _pending_account(
    conn: Connection, target: UploadTarget, existing_batch: bool
) -> tuple[int | None, bool]:
    if target.kind != "new":
        table = pending_users_table if target.kind == "pending" else users_table
        account = conn.scalar(
            select(table.c.id).where(
                table.c.id == target.account_id,
                table.c.personnummer == target.personnummer,
            )
        )
        if account is None:
            raise CertificateConflict("Mottagarens konto har ändrats. Välj mottagare på nytt.")
        return (int(account) if target.kind == "pending" else None), False

    emails = email_lookup_values(target.email)
    matches = []
    for table in (users_table, pending_users_table):
        same_person = table.c.personnummer == target.personnummer
        same_email = table.c.email.in_(emails)
        matches.append(
            select(
                table.c.id,
                and_(same_person, same_email).label("exact"),
                literal(table is pending_users_table).label("pending"),
            ).where(or_(same_person, same_email))
        )
    found = conn.execute(union_all(*matches).limit(2)).all()
    if found:
        if existing_batch and len(found) == 1 and found[0].exact:
            return (int(found[0].id) if found[0].pending else None), False
        raise CertificateConflict(
            "Personnumret eller e-postadressen finns redan. "
            "Kontrollera uppgifterna och välj det befintliga kontot."
        )
    if existing_batch:
        raise CertificateConflict("Mottagarens konto har ändrats. Välj mottagare på nytt.")
    account_id = conn.execute(
        insert(pending_users_table).values(
            username=target.username, email=target.email, personnummer=target.personnummer
        )
    ).inserted_primary_key[0]
    return int(account_id), True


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


def _has_identical_pdf(conn: Connection, personnummer: str, pdf_id: int, content: bytes) -> bool:
    # Läs aldrig ut befintliga PDF:er. Jämför bara ett begränsat antal lika stora filer i databasen.
    size = len(content)
    limit = min(MAX_DUPLICATE_CANDIDATES, max(1, MAX_DUPLICATE_COMPARE_BYTES // max(1, size)))
    candidates = (
        select(pdfs.c.id)
        .where(
            pdfs.c.personnummer == personnummer,
            pdfs.c.id != pdf_id,
            func.length(pdfs.c.content) == size,
        )
        .order_by(pdfs.c.id.desc())
        .limit(limit)
    )
    match = select(pdfs.c.id).where(pdfs.c.id.in_(candidates), pdfs.c.content == content).limit(1)
    return conn.scalar(match) is not None


def _upload_fingerprint(
    file: FileStorage, category: str, note: str, expires_on: date | None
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


def save_upload_row(
    batch_id: str,
    index: int,
    target: UploadTarget,
    file: FileStorage,
    category: str,
    note: str,
    expiry: str,
    admin: str,
) -> UploadResult:
    category = category_value(category)
    note = note_value(note)
    # Tolka datum innan skanning. Ett redan sparat datum får spelas upp över ett dygnsskifte.
    expires_on = expiry_value(expiry, allow_past=True)
    owner_key = upload_owner_key(target.personnummer)
    fingerprint = _upload_fingerprint(file, category, note, expires_on)
    with pdf_read_connection() as conn:
        previous, _ = _prior_upload(conn, batch_id, index, owner_key, fingerprint)
    if previous is not None:
        return previous
    expires_on = expiry_value(expiry)
    blob = pdf.prepare_pdf_blob(
        file,
        [category],
        target.personnummer,
        note=note,
        expires_on=expires_on,
        logger=current_app.logger,
    )
    with pdf_write_transaction() as conn:
        lock_import_operation(conn, f"admin-intyg:{batch_id}")
        previous, existing_batch = _prior_upload(conn, batch_id, index, owner_key, fingerprint)
        if previous is not None:
            return previous
        lock_private_account_writes(
            conn, target.personnummer, emails=(target.email,) if target.kind == "new" else ()
        )
        pending_id, created = _pending_account(conn, target, existing_batch)
        pdf_id = store_new_pdf_blobs(target.personnummer, [blob], conn=conn)[0]
        duplicate_content = _has_identical_pdf(conn, target.personnummer, pdf_id, blob.content)
        conn.execute(
            insert(receipts).values(
                upload_id=f"{_PROTECTED_RECEIPT_PREFIX}{batch_id}{index:02d}",
                digest=fingerprint,
                pdf_id=pdf_id,
            )
        )
        if not existing_batch:
            conn.execute(insert(receipts).values(upload_id=f"i:{batch_id}ag", digest=owner_key))
        _audit(conn, admin, "Intyg uppladdat", "Filen sparades efter säkerhetsskanning.", pdf_id)
        activation_mail_id = None
        if created and pending_id is not None:
            activation_mail_id = outbound_mail.queue_account_mail(
                conn, "private_activation", pending_id, request_key=f"certificate-upload:{batch_id}"
            )
            log_admin_action(
                admin,
                "Väntande privatkonto skapat",
                "Kontot skapades vid intygsuppladdning och aktiveringsmejlet köades.",
                conn=conn,
                object_type="privatkonto_vantande",
                object_id=pending_id,
            )
    return UploadResult(pdf_id, "saved", activation_mail_id, duplicate_content)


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
