from __future__ import annotations

import re
from dataclasses import dataclass
from hmac import compare_digest
from uuid import uuid4

from flask import abort, current_app, redirect, render_template, request, url_for
from flask.typing import ResponseReturnValue
from itsdangerous import BadData, URLSafeTimedSerializer

from course_categories import COURSE_CATEGORIES
from functions import admin_certificate_writes as writes
from functions.pdf import service as pdf
from functions.pdf_storage import pdf_read_connection
from services import admin_certificate_queries as queries

from .core import actor_id, actor_name, csrf_token, workspace


_UPLOAD_ERROR_MESSAGES = {
    pdf.NO_UPLOAD_FILE_ERROR,
    pdf.INVALID_UPLOAD_FILENAME_ERROR,
    pdf.UNSUPPORTED_UPLOAD_FORMAT_ERROR,
    "Filen verkar inte vara en giltig PDF.",
    "Bilden kunde inte konverteras till PDF.",
    "PDF:en blockerades av säkerhetsskannern.",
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
class _UploadRow:
    index: int
    category: str = ""
    note: str = ""
    note_override: bool = False
    expires_on: str = ""
    expiry_override: bool = False
    message: str = ""
    status: str = ""


def _upload_rows() -> list[_UploadRow]:
    values = request.form.getlist("row")
    allowed = {str(index): index for index in range(writes.MAX_UPLOAD_ROWS)}
    if set(values) - allowed.keys() or len(set(values)) != len(values):
        abort(400)
    return [
        _UploadRow(
            index,
            category=request.form.get(f"category_{index}", ""),
            note=request.form.get(f"note_{index}", ""),
            note_override=request.form.get(f"note_override_{index}") == "1",
            expires_on=request.form.get(f"expires_on_{index}", ""),
            expiry_override=request.form.get(f"expiry_override_{index}") == "1",
        )
        for index in (allowed[value] for value in values)
    ]


def _upload_row(
    row: _UploadRow, values: dict[str, str], batch: str, target: writes.UploadTarget
) -> None:
    file = request.files.get(f"file_{row.index}")
    if not file or not file.filename:
        row.status = "error"
        row.message = pdf.NO_UPLOAD_FILE_ERROR
        return
    try:
        writes.save_upload_row(
            batch, row.index, target, file, row.category or values["common_category"],
            row.note if row.note_override else values["common_note"],
            row.expires_on if row.expiry_override else values["common_expires_on"],
            actor_name(),
        )
    except (writes.CertificateConflict, writes.CertificateFieldError) as exc:
        row.message = str(exc)
    except ValueError as exc:
        row.message = (
            str(exc) if str(exc) in _UPLOAD_ERROR_MESSAGES else "Filen kunde inte laddas upp."
        )
    except Exception as exc:
        current_app.logger.error("Intygsraden kunde inte sparas (%s).", type(exc).__name__)
        row.message = "Filen kunde inte sparas. Försök igen."
    else:
        row.status = "saved"
        row.message = "Filen sparades."
        return
    row.status = "error"


def _apply_upload(
    target: writes.UploadTarget, batch: str, values: dict[str, str]
) -> list[_UploadRow]:
    rows = {row.index: row for row in _upload_rows()}
    for row in rows.values():
        _upload_row(row, values, batch, target)
    for index in writes.saved_upload_indexes(batch, target.personnummer):
        if index not in rows:
            rows[index] = _UploadRow(index, message="Filen sparades.", status="saved")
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
    upload_rows: list[_UploadRow] = []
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
            values = {
                key: form.get(key, "")
                for key in ("common_category", "common_note", "common_expires_on")
            }
            upload_rows = _apply_upload(target, batch, values)
            if not upload_rows:
                errors["__all__"] = "Lägg till minst en fil att ladda upp."
        else:
            token = signer.dumps({**binding, "batch": uuid4().hex})

    return render_template(
        "admin_work_cert_upload.html",
        admin_section="admin_work.certificate_upload",
        categories=dict(COURSE_CATEGORIES),
        csrf_token=csrf_token(),
        max_note_chars=writes.MAX_NOTE_LENGTH,
        recipients=[_recipient_payload(row) for row in recipients],
        recipient_q=search,
        recipient=_recipient_payload(recipient) if recipient else None,
        owner_kind=kind,
        owner_id=owner_id,
        values=values,
        errors=errors,
        upload_token=token if recipient is not None else None,
        upload_rows=upload_rows,
        max_rows=writes.MAX_UPLOAD_ROWS,
    ), 400 if errors else 200


# Copyright (c) Liam Suorsa and Mika Suorsa
