from __future__ import annotations

import io
import json
import re
from dataclasses import asdict, dataclass
from datetime import timedelta
from time import time
from typing import Any
from uuid import uuid4

from flask import abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask.typing import ResponseReturnValue
from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.routing import BuildError

from course_categories import COURSE_CATEGORIES
from functions import admin_certificate_writes as writes
from functions import outbound_mail
from functions.admin import log_admin_action
from functions.pdf import service as pdf
from functions.pdf_storage import pdf_read_connection
from services import admin_certificate_queries as queries

from .communications import public_mail_url
from .core import actor_id, actor_name, csrf_token, workspace


_CATEGORIES = dict(COURSE_CATEGORIES)
_UPLOAD_ERROR_MESSAGES = {
    pdf.NO_UPLOAD_FILE_ERROR,
    pdf.INVALID_UPLOAD_FILENAME_ERROR,
    pdf.UNSUPPORTED_UPLOAD_FORMAT_ERROR,
    "Filen verkar inte vara en giltig PDF.",
    "Bilden kunde inte konverteras till PDF.",
    "PDF:en blockerades av säkerhetsskannern.",
}
_ADMIN_INT_MAX = 2_147_483_647
_BATCH_LIMIT = 50
_BATCH_TOKEN_AGE = 30 * 60


def _render(name: str, **context: Any) -> str:
    return render_template(
        f"admin_work_cert_{name}.html",
        admin_section="admin_certificates",
        categories=_CATEGORIES,
        csrf_token=csrf_token(),
        max_note_chars=writes.MAX_NOTE_LENGTH,
        max_filename_chars=pdf.EDITABLE_PDF_NAME_MAX_LENGTH,
        **context,
    )


def _signer(purpose: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.secret_key, salt=f"admin-intyg-{purpose}")


def _sign(purpose: str, **values: Any) -> str:
    return _signer(purpose).dumps({"actor": actor_id(), **values})


def _signed_values(purpose: str, value: str, age: int) -> dict[str, Any]:
    try:
        values = _signer(purpose).loads(value, max_age=age)
    except BadData:
        abort(400)
    if not isinstance(values, dict) or values.get("actor") != actor_id():
        abort(400)
    return values


def _int_id(raw: str) -> int | None:
    if not re.fullmatch(r"[1-9][0-9]{0,9}", raw):
        return None
    value = int(raw)
    return value if value <= _ADMIN_INT_MAX else None


def _require_pdf_id(pdf_id: int) -> None:
    if not 0 < pdf_id <= _ADMIN_INT_MAX:
        abort(404)


def _saved_filters(raw: str) -> queries.CertificateFilters:
    try:
        values = json.loads(raw) if raw and len(raw) <= 1500 else {}
        if not isinstance(values, dict) or any(
            not isinstance(value, (str, int)) for value in values.values()
        ):
            raise ValueError
        return queries.CertificateFilters.from_query(
            {key: str(value) for key, value in values.items()}
        )
    except ValueError:
        return queries.CertificateFilters.from_query({})


def _return_state() -> tuple[str, str]:
    args = _saved_filters(request.values.get("return_state", "")).url_values()
    return json.dumps(args, ensure_ascii=False), url_for("admin_work.certificates", **args)


def _related_url(endpoint: str, **values: Any) -> str | None:
    try:
        return url_for(f"admin_work.{endpoint}", **values)
    except BuildError:
        return None


def _certificate_row(record: Any, return_state: str) -> dict[str, Any]:
    row = asdict(record)
    row.pop("revision_fields", None)
    row["owner_url"] = (
        _related_url("account_detail", kind=row["owner_kind"], account_id=row["owner_id"])
        if row.get("owner_id")
        else None
    )
    row["detail_url"] = url_for(
        "admin_work.certificate_detail", pdf_id=row["id"], return_state=return_state
    )
    return row


@workspace.get("/admin/intyg")
def certificates() -> ResponseReturnValue:
    picker = request.args.get("picker", "")
    if picker not in {"", "person", "company"}:
        abort(400)
    filter_error = None
    try:
        search_params = request.args.to_dict()
        if search_params.get("status") == "snart":
            today = writes.stockholm_today()
            search_params.setdefault("expires_from", today.isoformat())
            search_params.setdefault("expires_to", (today + timedelta(days=30)).isoformat())
        filters = (
            _saved_filters(request.args.get("return_state", ""))
            if picker
            else queries.CertificateFilters.from_query(search_params)
        )
    except ValueError as exc:
        filters = queries.CertificateFilters.from_query({})
        filter_error = str(exc)
    with pdf_read_connection() as conn:
        result = queries.list_certificates(conn, filters)
        picked_person = (
            queries.get_recipient(conn, filters.person_kind, filters.person_id)
            if filters.person_id
            else None
        )
        picked_company = (
            queries.get_company(conn, filters.company_id) if filters.company_id else None
        )
    args = filters.url_values()
    if result.page > 1:
        args["page"] = str(result.page)
    else:
        args.pop("page", None)
    return_state = json.dumps(args, ensure_ascii=False)
    rows = [_certificate_row(record, return_state) for record in result.rows]

    def page_url(page: int) -> str:
        return url_for("admin_work.certificates", **{**args, "page": page})

    return _render(
        "list",
        rows=rows,
        filters=args,
        total=result.total,
        page=result.page,
        pages=result.pages,
        page_url=page_url,
        return_state=return_state,
        filter_error=filter_error,
        selection_token=_sign("urval", ids=[row["id"] for row in rows]),
        picked_person=picked_person.username if picked_person else None,
        picked_company=picked_company.name if picked_company else None,
        clear_person_url=_clear_filters(args, "person_id", "person_kind"),
        clear_company_url=_clear_filters(args, "company_id"),
        **_filter_picker(picker, args),
    )


def _clear_filters(args: dict[str, int | str], *keys: str) -> str:
    return url_for(
        "admin_work.certificates",
        **{key: value for key, value in args.items() if key != "page" and key not in keys},
    )


def _filter_picker(picker: str, args: dict[str, int | str]) -> dict[str, Any]:
    term = ""
    error = ""
    results = []
    if picker:
        try:
            term = queries.clean_search(request.args.get("picker_q", ""))
        except ValueError as exc:
            error = str(exc)
    if term:
        args = {key: value for key, value in args.items() if key != "page"}
        with pdf_read_connection() as conn:
            if picker == "person":
                for row in queries.find_recipients(conn, term):
                    target = {**args, "person_id": row.id, "person_kind": row.kind}
                    results.append(
                        {
                            "name": row.username,
                            "label": "Väntar på aktivering"
                            if row.kind == "pending"
                            else "Aktivt konto",
                            "url": url_for("admin_work.certificates", **target),
                        }
                    )
            else:
                for company in queries.find_companies(conn, term):
                    results.append(
                        {
                            "name": company.name,
                            "label": "",
                            "url": url_for(
                                "admin_work.certificates", **{**args, "company_id": company.id}
                            ),
                        }
                    )
    return {"picker": picker, "picker_q": term, "picker_error": error, "picker_results": results}


@workspace.route("/admin/intyg/<int:pdf_id>", methods=["GET", "POST"])
def certificate_detail(pdf_id: int) -> ResponseReturnValue:
    _require_pdf_id(pdf_id)
    return_state, back_url = _return_state()
    values = {}
    errors = {}
    status = 200
    revision = None
    if request.method == "POST":
        revision = request.form.get("revision", "")
        values = {
            key: request.form.get(key, "") for key in ("filename", "category", "note", "expires_on")
        }
        try:
            changed = writes.update_metadata(
                pdf_id,
                revision,
                values["filename"],
                values["category"],
                values["note"],
                values["expires_on"],
                actor_name(),
            )
        except writes.CertificateMissing:
            abort(404)
        except writes.CertificateConflict as exc:
            errors["revision"] = str(exc)
            status = 409
        except writes.CertificateFieldError as exc:
            errors[exc.field] = str(exc)
            status = 400
        else:
            flash(
                "Ändringarna har sparats." if changed else "Intygets uppgifter är oförändrade.",
                "success",
            )
            return redirect(
                url_for("admin_work.certificate_detail", pdf_id=pdf_id, return_state=return_state),
                code=303,
            )

    with pdf_read_connection() as conn:
        record = queries.get_certificate(conn, pdf_id)
        if record is None:
            abort(404)
        company_lookup = queries.get_certificate_companies(
            conn, pdf_id, company_id=_saved_filters(return_state).company_id
        )
        history = queries.get_certificate_history(conn, pdf_id)
    certificate = _certificate_row(record, return_state)
    if not values:
        selected_categories = certificate["categories"]
        values = {
            "filename": certificate["editable_name"],
            "category": (
                selected_categories[0]
                if len(selected_categories) == 1 and selected_categories[0] in _CATEGORIES
                else ""
            ),
            "note": certificate["note"],
            "expires_on": (
                certificate["expires_on"].isoformat() if certificate["expires_on"] else ""
            ),
        }
    if revision is None:
        revision = writes.revision_for_certificate(record)
    companies = [
        {"name": company.name, "url": _related_url("company_detail", company_id=company.id)}
        for company in company_lookup.companies
    ]
    return _render(
        "detail",
        certificate=certificate,
        values=values,
        errors=errors,
        revision=revision,
        back_url=back_url,
        related_companies=companies,
        related_companies_complete=company_lookup.complete,
        history=history,
        return_state=return_state,
    ), status


@workspace.get("/admin/intyg/<int:pdf_id>/fil")
def certificate_file(pdf_id: int) -> ResponseReturnValue:
    _require_pdf_id(pdf_id)
    with pdf_read_connection() as conn:
        document = queries.get_certificate_content(conn, pdf_id)
    if document is None:
        abort(404)
    filename, content = document
    if not filename or re.search(r"[/\\\x00-\x1f\x7f]", filename):
        filename = "intyg.pdf"
    response = send_file(
        io.BytesIO(content),
        mimetype="application/pdf",
        download_name=filename,
        as_attachment=request.args.get("download") == "1",
        max_age=0,
        conditional=False,
    )
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    return response


@workspace.route("/admin/intyg/<int:pdf_id>/ta-bort", methods=["GET", "POST"])
def certificate_delete(pdf_id: int) -> ResponseReturnValue:
    _require_pdf_id(pdf_id)
    return_state, back_url = _return_state()
    errors = {}
    status = 200
    revision = None
    if request.method == "POST":
        revision = request.form.get("revision", "")
        if request.form.get("confirm") != "1":
            errors["__all__"] = "Bekräfta att intyget ska tas bort."
            status = 400
        else:
            try:
                writes.delete_certificate(pdf_id, revision, actor_name())
            except writes.CertificateMissing:
                abort(404)
            except writes.CertificateConflict as exc:
                errors["revision"] = str(exc)
                status = 409
            else:
                flash("Intyget har tagits bort.", "success")
                return redirect(back_url, code=303)
    with pdf_read_connection() as conn:
        record = queries.get_certificate(conn, pdf_id)
    if record is None:
        abort(404)
    if revision is None:
        revision = writes.revision_for_certificate(record)
    return _render(
        "delete",
        certificate=_certificate_row(record, return_state),
        revision=revision,
        back_url=back_url,
        return_state=return_state,
        errors=errors,
    ), status


def _recipient_payload(recipient: Any, return_state: str) -> dict[str, Any]:
    return {
        "id": recipient.id,
        "kind": recipient.kind,
        "username": recipient.username,
        "email": recipient.email,
        "url": url_for(
            "admin_work.certificate_upload",
            owner_kind=recipient.kind,
            owner_id=recipient.id,
            return_state=return_state,
        ),
    }


def _upload_token(
    batch_id: str, started: int, kind: str, account_id: int | None, owner_key: str
) -> str:
    return _sign(
        "uppladdning", batch=batch_id, started=started, kind=kind, id=account_id, owner=owner_key
    )


@dataclass
class _UploadRow:
    index: int
    filename: str = ""
    category: str = ""
    note: str = ""
    note_override: bool = False
    expires_on: str = ""
    expiry_override: bool = False
    message: str = ""
    status: str = ""
    pdf_url: str | None = None
    warning: str = ""


def _upload_row_indexes() -> list[int]:
    values = request.form.getlist("row")
    allowed = {str(index): index for index in range(writes.MAX_UPLOAD_ROWS)}
    if set(values) - allowed.keys() or len(set(values)) != len(values):
        abort(400)
    return [allowed[value] for value in values]


def _read_upload_row(index: int) -> _UploadRow:
    file = request.files.get(f"file_{index}")
    return _UploadRow(
        index,
        filename=(
            file.filename
            if file and file.filename
            else request.form.get(f"prior_filename_{index}", "")[:500]
        ),
        category=request.form.get(f"category_{index}", ""),
        note=request.form.get(f"note_{index}", ""),
        note_override=request.form.get(f"note_override_{index}") == "1",
        expires_on=request.form.get(f"expires_on_{index}", ""),
        expiry_override=request.form.get(f"expiry_override_{index}") == "1",
    )


def _upload_row(
    row: _UploadRow, values: dict[str, str], batch: str, target: writes.UploadTarget
) -> writes.UploadResult | None:
    file = request.files.get(f"file_{row.index}")
    result = None
    if not file or not file.filename:
        row.status = "error"
        row.message = (
            "Filen väntar på ett nytt försök." if row.filename else pdf.NO_UPLOAD_FILE_ERROR
        )
        return result
    try:
        result = writes.save_upload_row(
            batch,
            row.index,
            target,
            file,
            row.category or values["common_category"],
            row.note if row.note_override else values["common_note"],
            row.expires_on if row.expiry_override else values["common_expires_on"],
            actor_name(),
        )
    except (
        writes.CertificateConflict,
        writes.CertificateFieldError,
        pdf.DuplicatePdfFilenameError,
    ) as exc:
        row.message = str(exc)
    except ValueError as exc:
        row.message = (
            str(exc) if str(exc) in _UPLOAD_ERROR_MESSAGES else "Filen kunde inte laddas upp."
        )
    except Exception as exc:
        current_app.logger.error("Intygsraden kunde inte sparas (%s).", type(exc).__name__)
        row.message = "Filen kunde inte sparas. Försök igen."
    if result is None:
        row.status = "error"
    else:
        row.status = result.status
        row.message = "Filen sparades." if result.status == "saved" else "Filen är redan sparad."
        if result.duplicate_content:
            row.warning = "Mottagaren har redan ett intyg med identiskt innehåll."
    return result


def _restore_saved_rows(
    rows: list[_UploadRow], batch: str, personnummer: str, return_state: str
) -> list[_UploadRow]:
    by_index = {row.index: row for row in rows}
    messages = {
        "already_saved": "Filen är redan sparad.",
        "deleted": "Filen sparades tidigare och har därefter raderats.",
        "unverified": "Filen sparades tidigare. Länken kan inte verifieras.",
    }
    for saved in writes.saved_upload_rows(batch, personnummer):
        row = by_index.get(saved.index)
        if row is None:
            row = _UploadRow(saved.index)
            by_index[saved.index] = row
        elif row.status != "already_saved":
            continue
        row.status = saved.status
        row.message = messages[saved.status]
        row.filename = f"Fil {saved.index + 1}"
        row.pdf_url = None
        if saved.status == "already_saved" and saved.pdf_id is not None:
            row.filename = saved.filename or row.filename
            row.pdf_url = url_for(
                "admin_work.certificate_detail", pdf_id=saved.pdf_id, return_state=return_state
            )
    return [by_index[index] for index in sorted(by_index)]


def _dispatch_activation_mail(job_id: int) -> tuple[str, str]:
    try:
        outcome = outbound_mail.dispatch_mail(job_id, public_mail_url)
    except Exception as exc:
        current_app.logger.warning(
            "Kunde inte bekräfta status för aktiveringsutskick %s (%s).",
            job_id,
            type(exc).__name__,
        )
        return "", "Väntande privatkonto skapat. Utskickets status kunde inte bekräftas."
    feedback = f"Väntande privatkonto skapat. {outcome.message.rstrip('.')}."
    if outcome.state in {"accepted", "queued", "running"}:
        return feedback, ""
    return "", feedback


@workspace.route("/admin/intyg/ladda-upp", methods=["GET", "POST"])
def certificate_upload() -> ResponseReturnValue:
    return_state, back_url = _return_state()
    form = request.form if request.method == "POST" else request.args
    kind = form.get("owner_kind", "")
    owner_id = _int_id(form.get("owner_id", ""))
    if kind not in {"", "new", "active", "pending"}:
        abort(400)
    if kind in {"active", "pending"} and owner_id is None:
        abort(404)
    if request.method == "POST" and not kind:
        abort(400)

    search = request.args.get("recipient_q", "").strip()
    recipients = []
    recipient = None
    values: dict[str, str] = {}
    errors: dict[str, str] = {}
    upload_rows: list[_UploadRow] = []
    activation_message = activation_error = ""
    activation_history_url = None
    batch = uuid4().hex
    started = int(time())
    owner_key = ""
    if request.method == "POST":
        signed = _signed_values(
            "uppladdning", form.get("upload_token", ""), writes.UPLOAD_TOKEN_AGE
        )
        if (signed["kind"], signed["id"]) != (kind, owner_id):
            abort(400)
        batch, started, owner_key = signed["batch"], signed["started"], signed["owner"]
        if not 0 <= time() - started <= writes.UPLOAD_TOKEN_AGE:
            abort(400)
    if owner_id is not None and kind in {"active", "pending"}:
        with pdf_read_connection() as conn:
            recipient = queries.get_recipient(conn, kind, owner_id)
            if owner_key and (
                recipient is None or writes.upload_owner_key(recipient.personnummer) != owner_key
            ):
                identity = writes.get_batch_owner(conn, batch, owner_key)
                recipient = (
                    queries.get_recipient_by_personnummer(conn, identity) if identity else None
                )
        if recipient is None:
            abort(404)
        kind, owner_id = recipient.kind, recipient.id
        owner_key = writes.upload_owner_key(recipient.personnummer)
    if search and not kind:
        try:
            search = queries.clean_search(search)
            with pdf_read_connection() as conn:
                recipients = queries.find_recipients(conn, search)
        except ValueError as exc:
            errors["recipient"] = str(exc)
            search = ""

    if request.method == "POST":
        values = {
            key: form.get(key, "")
            for key in ("username", "email", "common_category", "common_note", "common_expires_on")
        }
        upload_rows = [_read_upload_row(index) for index in _upload_row_indexes()]
        if recipient is not None:
            target: writes.UploadTarget | None = writes.UploadTarget(
                recipient.personnummer, kind=recipient.kind, account_id=recipient.id
            )
        else:
            try:
                target = writes.new_upload_target(
                    values["username"], values["email"], form.get("personnummer", "")
                )
            except writes.CertificateFieldError as exc:
                target = None
                errors[exc.field] = str(exc)

        if target is not None and upload_rows:
            activation_mail_id = None
            saved_something = False
            accepted = False
            for row in upload_rows:
                result = _upload_row(row, values, batch, target)
                accepted |= result is not None
                if result and result.status == "saved" and result.pdf_id is not None:
                    saved_something = True
                    if result.activation_mail_id is not None:
                        activation_mail_id = result.activation_mail_id
                    row.pdf_url = url_for(
                        "admin_work.certificate_detail",
                        pdf_id=result.pdf_id,
                        return_state=return_state,
                    )
            if kind == "new" and accepted:
                with pdf_read_connection() as conn:
                    recipient = queries.get_recipient_by_personnummer(conn, target.personnummer)
                if recipient is not None:
                    kind, owner_id = recipient.kind, recipient.id
                    owner_key = writes.upload_owner_key(recipient.personnummer)
            upload_rows = _restore_saved_rows(upload_rows, batch, target.personnummer, return_state)
            if activation_mail_id is not None:
                activation_message, activation_error = _dispatch_activation_mail(activation_mail_id)
                activation_history_url = url_for(
                    "admin_work.mail_history",
                    kind="private_activation",
                    object_id=owner_id if kind == "pending" else None,
                )
            if saved_something:
                try:
                    writes.prune_upload_receipts()
                except Exception as exc:
                    current_app.logger.error(
                        "Uppladdningskvitton kunde inte rensas (%s).", type(exc).__name__
                    )
        elif not upload_rows:
            errors["__all__"] = "Lägg till minst en fil att ladda upp."

    return _render(
        "upload",
        recipients=[_recipient_payload(row, return_state) for row in recipients],
        recipient_q=search,
        recipient=_recipient_payload(recipient, return_state) if recipient else None,
        owner_kind=kind,
        owner_id=owner_id,
        values=values,
        errors=errors,
        upload_token=_upload_token(batch, started, kind, owner_id, owner_key),
        upload_rows=upload_rows,
        return_state=return_state,
        back_url=back_url,
        activation_message=activation_message,
        activation_error=activation_error,
        activation_history_url=activation_history_url,
        max_rows=writes.MAX_UPLOAD_ROWS,
    ), 400 if errors else 200


def _batch_csv(rows: list[Any]) -> ResponseReturnValue:
    from functions.admin_csv import csv_line

    output = [csv_line(["Intygs-ID", "Intyg", "Kategori", "Uppladdat", "Utgångsdatum"])]
    for row in rows:
        output.append(csv_line(
            [
                row.id,
                row.editable_name,
                ", ".join(row.category_labels),
                row.uploaded_at.date().isoformat(),
                row.expires_on.isoformat() if row.expires_on else "",
            ]
        ))
    log_admin_action(
        actor_name(),
        "Intyg exporterade",
        "Exporterade intygs-ID: " + ", ".join(str(row.id) for row in rows),
        object_type="intyg",
    )
    response = send_file(
        io.BytesIO("".join(output).encode("utf-8-sig")),
        mimetype="text/csv",
        download_name="intyg.csv",
        as_attachment=True,
        max_age=0,
        conditional=False,
    )
    response.headers["Cache-Control"] = "private, no-store"
    return response


@workspace.post("/admin/intyg/batch")
def certificate_batch() -> ResponseReturnValue:
    return_state, back_url = _return_state()
    token = request.form.get("batch_token")
    if token:
        selection = _signed_values("batch", token, _BATCH_TOKEN_AGE)
        operation = selection["operation"]
        category = selection["category"]
        revisions = selection["revisions"]
        ids = [int(value) for value in revisions]
        with pdf_read_connection() as conn:
            found = queries.get_selected_certificates(conn, ids)
        rows = [found[pdf_id] for pdf_id in ids if pdf_id in found]
        if operation == "export":
            if len(rows) != len(ids) or any(
                writes.revision_for_certificate(row) != revisions[str(row.id)] for row in rows
            ):
                return _render(
                    "batch",
                    errors={"batch": "Urvalet har ändrats. Välj intygen på nytt."},
                    back_url=back_url,
                ), 409
            return _batch_csv(rows)

        known = {row.id: row.filename for row in rows}
        results = []
        for pdf_id in ids:
            try:
                changed = writes.update_category(
                    pdf_id, revisions[str(pdf_id)], category, actor_name()
                )
            except (writes.CertificateConflict, writes.CertificateMissing) as exc:
                message, status = str(exc), "error"
            except Exception as exc:
                current_app.logger.error(
                    "Intygskategorin kunde inte sparas (%s).", type(exc).__name__
                )
                message, status = "Kategorin kunde inte sparas.", "error"
            else:
                message = "Kategorin sparades." if changed else "Kategorin är oförändrad."
                status = "saved"
            results.append(
                {
                    "filename": known.get(pdf_id, f"Intyg {pdf_id}"),
                    "message": message,
                    "status": status,
                }
            )
        return _render("batch", results=results, back_url=back_url)

    selection = _signed_values("urval", request.form.get("selection_token", ""), _BATCH_TOKEN_AGE)
    raw_ids = request.form.getlist("ids")
    selected_ids = [_int_id(value) for value in raw_ids]
    allowed = set(selection["ids"])
    if not selected_ids:
        return _render(
            "batch",
            errors={"batch": "Markera minst ett intyg på sidan."},
            back_url=back_url,
        ), 400
    if len(selected_ids) > _BATCH_LIMIT or len(set(selected_ids)) != len(selected_ids):
        abort(400)
    if not set(selected_ids) <= allowed:
        abort(400)
    ids = [pdf_id for pdf_id in selected_ids if pdf_id is not None]
    operation = request.form.get("operation", "")
    category = ""
    if operation == "category":
        try:
            category = writes.category_value(request.form.get("category", ""))
        except writes.CertificateFieldError as exc:
            return _render("batch", errors={"batch": str(exc)}, back_url=back_url), 400
    elif operation != "export":
        abort(400)
    with pdf_read_connection() as conn:
        found = queries.get_selected_certificates(conn, ids)
    rows = [found[pdf_id] for pdf_id in ids if pdf_id in found]
    if len(rows) != len(ids):
        return _render(
            "batch",
            errors={"batch": "Urvalet har ändrats. Välj intygen på nytt."},
            back_url=back_url,
        ), 409
    token = _sign(
        "batch",
        operation=operation,
        category=category,
        revisions={str(row.id): writes.revision_for_certificate(row) for row in rows},
    )
    return _render(
        "batch",
        rows=[_certificate_row(row, return_state) for row in rows],
        operation=operation,
        category_label=_CATEGORIES.get(category, ""),
        batch_token=token,
        back_url=back_url,
        return_state=return_state,
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
