from __future__ import annotations

from datetime import date
from io import BytesIO
import logging

from flask import (
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from sqlalchemy import select
from werkzeug.exceptions import RequestEntityTooLarge

from course_categories import list_course_categories
from functions.admin import log_admin_action
from functions.admin_certificate_uploads import CertificateUploadInputError, upload_certificates
from functions.admin_certificates import (
    EXPIRING_WITHIN_DAYS,
    RECIPIENT_CORRECTION_REASONS,
    CertificateInputError,
    delete_admin_certificate,
    get_admin_certificate,
    get_admin_certificate_file,
    list_admin_certificates,
    move_admin_certificate,
    replace_admin_certificate,
    update_admin_certificate,
)
from functions.database import get_engine, users_table
from functions.emails import service as email_service
from functions.hashing import hash_value
from functions.pdf import service as pdf
from functions.pdf_storage import PdfNotFound, PdfVersionConflict
from functions.private_accounts import (
    PrivateAccountConflict,
    normalize_private_email,
    normalize_private_personnummer,
)
from services.pdf_scanner import PdfScannerUnavailable

from .http import (
    ALLOWED_PDF_UPLOAD_ERRORS,
    _api_error_response,
    _require_admin,
    _safe_user_error,
    blueprint,
)
from .list_context import list_reference, remember_list, restore_list


logger = logging.getLogger(__name__)

_PERSONNUMMER_REQUIRED = "Ange ett svenskt personnummer."
_INVALID_CERTIFICATE_ID = "Ogiltigt intygs- eller konto-ID."
_UPLOAD_INPUT_ERRORS = {
    "Ange ett giltigt namn med högst 200 tecken.",
    _PERSONNUMMER_REQUIRED,
    "Ange en giltig e-postadress.",
    "Välj kategori för varje PDF.",
    "PDF-fil saknas.",
    "Välj giltig kategori för varje PDF.",
}
_LEGACY_INPUT_ERRORS = {
    _PERSONNUMMER_REQUIRED,
    _INVALID_CERTIFICATE_ID,
    "Välj en giltig intygskategori.",
}
_LEGACY_CONFLICT_ERRORS = {
    "En påminnelsekörning pågår. Försök igen när körningen är klar.",
    "Intygets mottagare har ändrats. Ladda om sidan.",
}


@blueprint.post("/admin")
def admin_upload_certificates():
    admin = _require_admin()
    try:
        upload = upload_certificates(
            email=request.form.get("email", "").strip(),
            name=request.form.get("username", "").strip(),
            personnummer=request.form.get("personnummer", "").strip(),
            categories=request.form.getlist("categories"),
            files=request.files.getlist("pdf"),
            admin=admin,
        )
    except PrivateAccountConflict:
        return _api_error_response(
            "Personnummer och e-post matchar inte samma privatkonto.", 409
        )
    except pdf.DuplicatePdfFilenameError:
        return _api_error_response("Det finns redan ett intyg med det här filnamnet.", 409)
    except CertificateUploadInputError as exc:
        message = _safe_user_error(str(exc), _UPLOAD_INPUT_ERRORS, "Felaktiga användardata.")
        return _api_error_response(message, 400, error=exc)
    except PdfScannerUnavailable:
        return jsonify(
            {"status": "error", "message": "PDF-skannern är tillfälligt otillgänglig."}
        ), 503
    except ValueError as exc:
        message = _safe_user_error(str(exc), ALLOWED_PDF_UPLOAD_ERRORS, "Felaktiga användardata.")
        return _api_error_response(message, 400, error=exc)
    except RequestEntityTooLarge:
        raise
    except Exception as exc:
        logger.error("Kunde inte spara intyg (%s)", type(exc).__name__)
        return jsonify({"status": "error", "message": "Intygen kunde inte sparas."}), 500

    messages = {
        "active": "PDF:er uppladdade för befintligt standardkonto",
        "pending": "Standardkontot väntar redan på aktivering. PDF:er uppladdade.",
        "created": "Intygen har sparats och standardkontot har skapats.",
    }
    response = {"status": "success", "message": messages[upload.account.status]}
    if upload.account.status == "created":
        link = url_for("create_user", pnr_hash=upload.personnummer_hash, _external=True)
        try:
            email_service.send_creation_email(upload.email, link)
        except RuntimeError:
            logger.warning("Kunde inte skicka aktiveringsmejl efter intygsuppladdning")
            response["email_warning"] = (
                "Aktiveringsmejlet kunde inte skickas. Skicka om det från Konton."
            )
    if request.form.get("visa_intyg") == "1":
        flash(response["message"])
        if email_warning := response.get("email_warning"):
            flash(email_warning, "error")
        response["redirect_url"] = url_for("admin.admin_certificates")
    return jsonify(response)


@blueprint.post("/admin/api/intyg/verifiera")
def admin_verify_certificate():
    _require_admin()
    payload = request.get_json(silent=True) if request.is_json else request.form.to_dict()
    personnummer = payload.get("personnummer") if isinstance(payload, dict) else None
    if not isinstance(personnummer, str):
        return _api_error_response(_PERSONNUMMER_REQUIRED, 400)
    try:
        identity = hash_value(normalize_private_personnummer(personnummer.strip()))
    except ValueError as exc:
        return _api_error_response(_PERSONNUMMER_REQUIRED, 400, error=exc)
    with get_engine().connect() as conn:
        account_id = conn.scalar(
            select(users_table.c.id).where(users_table.c.personnummer == identity)
        )
    if account_id is None:
        return jsonify(
            {"status": "error", "message": "Standardkontots certifikat är inte verifierat."}
        ), 404
    return jsonify({"status": "success", "verified": True})


def _positive_id(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise CertificateInputError(_INVALID_CERTIFICATE_ID)
    try:
        result = int(value)
    except ValueError as exc:
        raise CertificateInputError(_INVALID_CERTIFICATE_ID) from exc
    if not 1 <= result <= 2_147_483_647:
        raise CertificateInputError(_INVALID_CERTIFICATE_ID)
    return result


def _date(value: str) -> date | None:
    if not value:
        return None
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise CertificateInputError("Ange datum som ÅÅÅÅ-MM-DD.") from exc
    if parsed.isoformat() != value:
        raise CertificateInputError("Ange datum som ÅÅÅÅ-MM-DD.")
    return parsed


@blueprint.route("/admin/intyg", methods=["GET", "POST"])
def admin_certificates():
    _require_admin()
    form = request.form if request.method == "POST" else request.args
    saved = restore_list("intyg") if request.method == "GET" else None
    source = saved if saved is not None else form
    filters = {
        field: source.get(field, "").strip()[:160]
        for field in (
            "sok",
            "kategori",
            "foretag",
            "status",
            "sortering",
            "uppladdat_fran",
            "uppladdat_till",
            "giltighet_fran",
            "giltighet_till",
            "konto",
            "kontostatus",
            "kalla",
        )
    }
    if request.method == "GET" and saved is None:
        filters.update(sok="", foretag="")
    try:
        page = max(1, min(100_000, int(source.get("sida", "1"))))
    except ValueError:
        page = 1
    category_options = {
        "categories": list_course_categories(include_inactive=True),
        "upload_categories": list_course_categories(),
        "today": date.today(),
    }
    try:
        lower = _date(filters["uppladdat_fran"])
        upper = _date(filters["uppladdat_till"])
        if lower and upper and lower > upper:
            raise CertificateInputError("Från-datum får inte vara senare än till-datum.")
        expiry_from = _date(filters["giltighet_fran"])
        expiry_through = _date(filters["giltighet_till"])
        if expiry_from and expiry_through and expiry_from > expiry_through:
            raise CertificateInputError("Slutdatum från får inte vara senare än slutdatum till.")
        if filters["konto"]:
            _positive_id(filters["konto"])
            if filters["kontostatus"] not in {"aktiv", "vantande"}:
                raise CertificateInputError("Ogiltig kontostatus.")
        rows, has_next = list_admin_certificates(filters, page)
    except CertificateInputError as exc:
        flash(str(exc), "error")
        return render_template(
            "admin_certificates.html",
            rows=[],
            filters=filters,
            page=page,
            has_next=False,
            expiring_days=EXPIRING_WITHIN_DAYS,
            **category_options,
        ), 400
    list_ref = list_reference("intyg") if saved is not None else ""
    if not list_ref and rows and (any(filters.values()) or page > 1):
        list_ref = remember_list("intyg", {**filters, "sida": str(page)})
    return render_template(
        "admin_certificates.html",
        rows=rows,
        filters=filters,
        page=page,
        has_next=has_next,
        list_ref=list_ref,
        expiring_days=EXPIRING_WITHIN_DAYS,
        **category_options,
    )


def _certificate_list():
    for scope, endpoint, label in (
        ("intyg", "admin.admin_certificates", "Till intygslistan"),
        ("integrationer", "admin.admin_integrations", "Till integrationer"),
        ("paminnelser", "admin.admin_reminders", "Till påminnelser"),
    ):
        reference = list_reference(scope)
        if reference:
            return url_for(endpoint, lista=reference), label, reference
    return url_for("admin.admin_certificates"), "Till intygslistan", ""


def _detail(pdf_id: int, error: str = "", status: int = 200):
    certificate = get_admin_certificate(pdf_id)
    if certificate is None:
        abort(404)
    list_url, list_label, list_ref = _certificate_list()
    submitted_action = request.form.get("atgard") if error else None
    selected_categories = certificate.categories.split(",") if certificate.categories else []
    display_name = pdf.extract_editable_pdf_name(
        certificate.filename, legacy=not certificate.original_filename
    )
    form_values = {
        "name": display_name,
        "expiry": certificate.expires_on.isoformat() if certificate.expires_on else "",
        "categories": selected_categories,
        "note": certificate.note,
    }
    if submitted_action == "metadata":
        form_values = {
            "name": request.form.get("namn", "")[:240],
            "expiry": request.form.get("giltigt_till", "")[:10],
            "categories": request.form.getlist("kategorier"),
            "note": request.form.get("anteckning", "")[:300],
        }
    return render_template(
        "admin_certificate_detail.html",
        certificate=certificate,
        form_values=form_values,
        selected_categories=selected_categories,
        categories=list_course_categories(),
        historical_categories=dict(list_course_categories(include_inactive=True)),
        correction_reasons=RECIPIENT_CORRECTION_REASONS,
        account_details_available="admin.admin_account_detail" in current_app.view_functions,
        detail_error=error,
        submitted_action=submitted_action,
        list_url=list_url,
        list_label=list_label,
        list_ref=list_ref,
    ), status


@blueprint.get("/admin/intyg/<int:pdf_id>")
def admin_certificate_detail(pdf_id: int):
    _require_admin()
    if not 1 <= pdf_id <= 2_147_483_647:
        abort(404)
    return _detail(pdf_id)


@blueprint.get("/admin/intyg/<int:pdf_id>/pdf")
def admin_certificate_pdf(pdf_id: int):
    admin = _require_admin()
    if not 1 <= pdf_id <= 2_147_483_647:
        abort(404)
    stored = get_admin_certificate_file(pdf_id)
    if stored is None:
        abort(404)
    filename, content = stored
    download = request.args.get("ladda_ned") == "1"
    response = send_file(
        BytesIO(content),
        mimetype="application/pdf",
        as_attachment=download,
        download_name=filename,
        conditional=False,
    )
    if request.method == "GET":
        action = "laddade ner intyg" if download else "förhandsgranskade intyg"
        log_admin_action(admin, action, f"intyg={pdf_id}")
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@blueprint.post("/admin/intyg/<int:pdf_id>")
def admin_change_certificate(pdf_id: int):
    admin = _require_admin()
    if not 1 <= pdf_id <= 2_147_483_647:
        abort(404)
    form = request.form
    operation = form.get("atgard")
    message = "Intyget har uppdaterats."
    try:
        if operation == "metadata":
            update_admin_certificate(
                pdf_id,
                form.getlist("kategorier"),
                admin,
                name=form.get("namn", "").strip(),
                note=form.get("anteckning", "").strip(),
                expires_on=_date(form.get("giltigt_till", "")),
            )
        elif operation == "ersatt":
            version = _positive_id(raw_version) if (raw_version := form.get("version")) else None
            file = request.files.get("pdf")
            if file is None or not file.filename:
                raise CertificateInputError("Välj den nya PDF-filen.")
            pdf._pdf_upload_name(file.filename, file.mimetype)
            if file.mimetype != "application/pdf" or not file.filename.lower().endswith(".pdf"):
                raise CertificateInputError("Välj en PDF-fil med ändelsen .pdf.")
            content = pdf._read_upload_pdf(file, "application/pdf", "adminersättning", logger)
            replace_admin_certificate(pdf_id, content, version, admin)
            message = "PDF-filen har ersatts."
        elif operation in {"radera", "flytta"}:
            if form.get("bekrafta") != "ja":
                raise CertificateInputError("Bekräfta åtgärden innan du fortsätter.")
            if operation == "radera":
                delete_admin_certificate(pdf_id, admin)
                flash("Intyget har raderats.")
                return redirect(_certificate_list()[0], code=303)
            target = hash_value(
                normalize_private_personnummer(form.get("personnummer", "").strip())
            )
            email = normalize_private_email(form.get("epost", "").strip())
            move_admin_certificate(pdf_id, target, email, form.get("skal", ""), admin)
            message = "Intygets mottagare har rättats."
        else:
            raise CertificateInputError("Välj en giltig intygsåtgärd.")
    except PdfNotFound:
        abort(404)
    except (PdfVersionConflict, pdf.DuplicatePdfFilenameError, PrivateAccountConflict) as exc:
        return _detail(pdf_id, str(exc), 409)
    except PdfScannerUnavailable:
        return _detail(pdf_id, "PDF-skannern är tillfälligt otillgänglig.", 503)
    except CertificateInputError as exc:
        return _detail(pdf_id, str(exc), 400)
    except ValueError as exc:
        return _detail(
            pdf_id,
            _safe_user_error(
                str(exc), ALLOWED_PDF_UPLOAD_ERRORS, "Kontrollera uppgifterna och försök igen."
            ),
            400,
        )
    flash(message)
    _, _, list_ref = _certificate_list()
    return redirect(url_for(
        "admin.admin_certificate_detail", pdf_id=pdf_id, lista=list_ref or None,
    ), code=303)


@blueprint.post("/admin/api/radera-pdf")
def admin_delete_pdf():
    admin = _require_admin()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or payload.get("bekrafta") is not True:
        return jsonify({"status": "error", "message": "Bekräfta att intyget ska raderas."}), 400
    try:
        owner = _legacy_owner(payload.get("personnummer"))
        delete_admin_certificate(_positive_id(payload.get("pdf_id")), admin, owner=owner)
    except PdfNotFound:
        return jsonify({"status": "error", "message": "PDF kunde inte hittas."}), 404
    except ValueError as exc:
        return _legacy_certificate_error(exc)
    return jsonify({"status": "success", "message": "PDF borttagen."})


def _legacy_owner(personnummer: object) -> str:
    if not isinstance(personnummer, str):
        raise CertificateInputError(_PERSONNUMMER_REQUIRED)
    return hash_value(normalize_private_personnummer(personnummer.strip()))


def _legacy_certificate_error(exc: ValueError):
    if isinstance(exc, PdfVersionConflict):
        message = _safe_user_error(
            str(exc), _LEGACY_CONFLICT_ERRORS, "Intyget har ändrats. Ladda om sidan."
        )
        return _api_error_response(message, 409, error=exc)
    message = _safe_user_error(
        str(exc), _LEGACY_INPUT_ERRORS, "Kontrollera uppgifterna och försök igen."
    )
    return _api_error_response(message, 400, error=exc)


@blueprint.post("/admin/api/uppdatera-pdf")
def admin_update_pdf():
    admin = _require_admin()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"status": "error", "message": "Ogiltig begäran."}), 400
    categories = payload.get("categories")
    if not isinstance(categories, list) or not all(isinstance(item, str) for item in categories):
        return jsonify({"status": "error", "message": "Kategorier måste vara en lista."}), 400
    try:
        owner = _legacy_owner(payload.get("personnummer"))
        update_admin_certificate(
            _positive_id(payload.get("pdf_id")),
            [item.strip().lower() for item in categories if item.strip()],
            admin,
            owner=owner,
        )
    except PdfNotFound:
        return jsonify({"status": "error", "message": "PDF kunde inte uppdateras."}), 404
    except ValueError as exc:
        return _legacy_certificate_error(exc)
    return jsonify({"status": "success", "message": "Kategorier uppdaterade."})


# Copyright (c) Liam Suorsa and Mika Suorsa
