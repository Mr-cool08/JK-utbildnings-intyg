from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from hmac import compare_digest
from uuid import uuid4

from flask import abort, current_app, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.datastructures import FileStorage

from course_categories import COURSE_CATEGORIES
from functions import admin_certificate_writes as writes
from functions.pdf import service as pdf
from functions.pdf_storage import PdfBlob, pdf_read_connection
from functions.requests import safe_user_error
from services import admin_certificate_queries as queries

from .core import actor_id, actor_name, csrf_token, workspace


_UPLOAD_ERROR_MESSAGES = {
    *pdf.ALLOWED_PDF_UPLOAD_ERRORS,
    *pdf.ALLOWED_PDF_EXPIRY_ERRORS,
    "Välj en kurskategori.",
    f"Anteckningen får vara högst {writes.MAX_NOTE_LENGTH} tecken.",
    "Anteckningen innehåller ett ogiltigt tecken.",
    "Välj ett befintligt privatkonto.",
    "Mottagarens konto har ändrats. Välj mottagare på nytt.",
    "Uppladdningen hör till en annan mottagare.",
    "Den här raden har redan sparats med andra uppgifter.",
}
_ADMIN_INT_MAX = 2_147_483_647


@workspace.get("/admin/intyg")
def certificates() -> ResponseReturnValue:
    return redirect(url_for("admin_work.certificate_upload"))


@workspace.route("/admin/intyg/<int:pdf_id>", methods=["GET", "POST"])
@workspace.get("/admin/intyg/<int:pdf_id>/fil")
@workspace.route("/admin/intyg/<int:pdf_id>/ta-bort", methods=["GET", "POST"])
@workspace.post("/admin/intyg/batch")
def retired_certificate_route(pdf_id: int | None = None) -> ResponseReturnValue:
    return render_template(
        "admin_work_error.html", message="Åtgärden är inte längre tillgänglig."
    ), 410


def _upload_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.secret_key, salt="admin-intyg-uppladdning-v2")


def _recipient_payload(recipient: queries.Recipient) -> dict[str, int | str]:
    return {
        "id": recipient.id,
        "kind": recipient.kind,
        "username": recipient.username,
        "email": recipient.email,
        "url": url_for(
            "admin_work.certificate_upload", owner_kind=recipient.kind, owner_id=recipient.id
        ),
    }


@dataclass
class UploadRow:
    index: int
    category: str = ""
    note: str = ""
    note_override: bool = False
    expires_on: str = ""
    expiry_mode: str = ""
    expiry_years: str = ""
    expiry_months: str = ""
    expiry_override: bool = False
    message: str = ""
    status: str = ""

    def details(self, values: dict[str, str], today: date) -> writes.UploadDetails:
        own_expiry = self.expiry_override or bool(self.expiry_mode)
        return writes.upload_details(
            self.category or values["common_category"],
            self.note if self.note_override else values["common_note"],
            self.expiry_mode if own_expiry else values["common_expiry_mode"],
            self.expires_on if own_expiry else values["common_expires_on"],
            self.expiry_years if own_expiry else values["common_expiry_years"],
            self.expiry_months if own_expiry else values["common_expiry_months"],
            today=today,
        )


def upload_context() -> dict:
    return {
        "categories": dict(COURSE_CATEGORIES),
        "csrf_token": csrf_token(),
        "max_note_chars": writes.MAX_NOTE_LENGTH,
        "max_rows": writes.MAX_UPLOAD_ROWS,
        "max_upload_mb": current_app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024),
    }


def common_upload_values() -> dict[str, str]:
    return {
        key: request.form.get(key, "")
        for key in (
            "common_category", "common_note", "common_expires_on",
            "common_expiry_mode", "common_expiry_years", "common_expiry_months",
        )
    }


class InvalidUploadForm(ValueError):
    TOO_MANY = f"Välj högst {writes.MAX_UPLOAD_ROWS} filer."
    INVALID_ROWS = "Kontrollera filraderna och försök igen."
    UNMATCHED_FILES = "Varje fil behöver en egen filrad."
    FAILED_ROWS = "Inget har sparats. Rätta de markerade filraderna och försök igen."

    def public_message(self) -> str:
        return safe_user_error(
            str(self), {self.TOO_MANY, self.UNMATCHED_FILES, self.FAILED_ROWS}, self.INVALID_ROWS
        )


def upload_rows(*, optional: bool = False) -> list[UploadRow]:
    values = request.form.getlist("row")
    allowed = {str(index): index for index in range(writes.MAX_UPLOAD_ROWS)}
    if len(values) > writes.MAX_UPLOAD_ROWS:
        raise InvalidUploadForm(InvalidUploadForm.TOO_MANY)
    if set(values) - allowed.keys() or len(set(values)) != len(values):
        raise InvalidUploadForm(InvalidUploadForm.INVALID_ROWS)
    expected = {f"file_{value}" for value in values}
    if set(request.files) - expected or any(len(files) != 1 for _, files in request.files.lists()):
        raise InvalidUploadForm(InvalidUploadForm.UNMATCHED_FILES)
    if optional and values == ["0"]:
        # Formuläret utan JavaScript har en tom valfri filrad.
        file = request.files.get("file_0")
        if file is not None and file.filename == "" and not file.stream.read(1):
            return []
    return [
        UploadRow(
            index,
            category=request.form.get(f"category_{index}", ""),
            note=request.form.get(f"note_{index}", ""),
            note_override=request.form.get(f"note_override_{index}") == "1",
            expires_on=request.form.get(f"expires_on_{index}", ""),
            expiry_mode=request.form.get(f"expiry_mode_{index}", ""),
            expiry_years=request.form.get(f"expiry_years_{index}", ""),
            expiry_months=request.form.get(f"expiry_months_{index}", ""),
            expiry_override=request.form.get(f"expiry_override_{index}") == "1",
        )
        for index in (allowed[value] for value in values)
    ]


def _process_rows(
    rows: list[UploadRow],
    values: dict[str, str],
    process: Callable[[int, FileStorage, writes.UploadDetails], None],
) -> None:
    today = writes.stockholm_today()
    for row in rows:
        file = request.files.get(f"file_{row.index}")
        try:
            if not file or not file.filename:
                raise ValueError(pdf.NO_UPLOAD_FILE_ERROR)
            process(row.index, file, row.details(values, today))
        except ValueError as exc:
            row.message = safe_user_error(
                str(exc), _UPLOAD_ERROR_MESSAGES, "Filen kunde inte laddas upp."
            )
        except Exception as exc:
            current_app.logger.error("Intygsraden kunde inte behandlas (%s).", type(exc).__name__)
            row.message = "Filen kunde inte behandlas. Försök igen."
        else:
            continue
        row.status = "error"


def prepare_account_uploads(
    rows: list[UploadRow], values: dict[str, str], identity: str
) -> list[PdfBlob]:
    blobs: list[PdfBlob] = []

    def prepare(index: int, file: FileStorage, details: writes.UploadDetails) -> None:
        blobs.append(details.prepare(file, identity))

    _process_rows(rows, values, prepare)
    return blobs


def _apply_upload(
    target: writes.UploadTarget, batch: str, values: dict[str, str]
) -> list[UploadRow]:
    submitted = upload_rows()
    rows = {row.index: row for row in submitted}

    def save(index: int, file: FileStorage, details: writes.UploadDetails) -> None:
        writes.save_upload_row(batch, index, target, file, details, actor_name())
        rows[index].status = "saved"
        rows[index].message = "Filen sparades."

    _process_rows(submitted, values, save)
    for index in writes.saved_upload_indexes(batch, target.personnummer):
        if index not in rows:
            rows[index] = UploadRow(index, message="Filen sparades.", status="saved")
    try:
        writes.prune_upload_receipts()
    except Exception as exc:
        current_app.logger.error("Uppladdningskvitton kunde inte rensas (%s).", type(exc).__name__)
    return [rows[index] for index in sorted(rows)]


@workspace.route("/admin/intyg/ladda-upp", methods=["GET", "POST"])
def certificate_upload() -> ResponseReturnValue:
    form = request.form if request.method == "POST" else request.args
    searching = request.method == "POST" and form.get("action") == "search"
    kind = form.get("owner_kind", "")
    raw_id = form.get("owner_id", "")
    if kind not in {"", "active", "pending"}:
        abort(400)
    if kind and not re.fullmatch(r"[1-9][0-9]{0,9}", raw_id):
        abort(400)
    owner_id = int(raw_id) if kind else None
    if owner_id is not None and owner_id > _ADMIN_INT_MAX:
        abort(404)
    if request.method == "POST" and (searching == (owner_id is not None)):
        abort(400)

    recipients: list[queries.Recipient] = []
    recipient = None
    search = ""
    if owner_id is not None:
        with pdf_read_connection() as conn:
            recipient = queries.get_recipient(conn, kind, owner_id)
        if recipient is None:
            abort(404)
    values: dict[str, str] = {}
    errors: dict[str, str] = {}
    results: list[UploadRow] = []
    token: str
    if recipient is None:
        search = form.get("recipient_q", "").strip()
        if search:
            try:
                with pdf_read_connection() as conn:
                    recipients = queries.find_recipients(conn, search)
            except ValueError as exc:
                errors["recipient"] = str(exc)
                search = ""
    else:
        target = writes.UploadTarget(
            personnummer=recipient.personnummer, kind=recipient.kind, account_id=recipient.id,
            generation=recipient.generation,
        )
        binding = {
            "actor": actor_id(), "owner": writes.upload_target_key(target),
            "kind": kind, "id": owner_id,
        }
        signer = _upload_signer()
        if request.method == "POST":
            token = form.get("upload_token", "")
            try:
                signed = signer.loads(token, max_age=writes.UPLOAD_TOKEN_AGE)
            except BadData:
                abort(400)
            if (
                not isinstance(signed, dict)
                or signed.get("actor") != binding["actor"]
                or (signed.get("kind"), signed.get("id")) != (kind, owner_id)
            ):
                abort(400)
            owner = signed.get("owner")
            if not isinstance(owner, str) or not compare_digest(owner, str(binding["owner"])):
                return render_template(
                    "admin_work_error.html",
                    message="Mottagarens konto har ändrats. Välj mottagare på nytt.",
                    destination=url_for("admin_work.certificate_upload"),
                ), 409
            batch = signed["batch"]
            values = common_upload_values()
            try:
                results = _apply_upload(target, batch, values)
            except InvalidUploadForm as exc:
                errors["batch"] = exc.public_message()
            if not results and not errors:
                errors["__all__"] = "Lägg till minst en fil att ladda upp."
        else:
            token = signer.dumps({**binding, "batch": uuid4().hex})

    return render_template(
        "admin_work_cert_upload.html",
        admin_section="admin_work.certificate_upload",
        recipients=[_recipient_payload(row) for row in recipients],
        recipient_q=search,
        recipient=_recipient_payload(recipient) if recipient else None,
        owner_kind=kind,
        owner_id=owner_id,
        values=values,
        errors=errors,
        upload_token=token if recipient is not None else None,
        upload_rows=results,
        **upload_context(),
    ), 400 if errors else 200


# Copyright (c) Liam Suorsa and Mika Suorsa
