from __future__ import annotations

from .http import _api_error_response
from .http import _require_admin
from .http import _safe_user_error
from .http import blueprint
from .list_context import list_reference, remember_list, restore_list
from flask import abort, flash
from course_categories import labels_for_slugs, list_course_categories
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import request
from flask import url_for
from sqlalchemy import select
from functions import internal_activation
from functions.emails import service as email_service
from functions.logging import mask_hash
from functions.security import ensure_csrf_token
from functions.security import validate_csrf_token
from sqlalchemy.exc import SQLAlchemyError
import functions
import logging
from collections.abc import Mapping

from functions.admin_private_accounts import (
    correct_private_identity,
    create_standard_account,
    list_standard_accounts,
    read_standard_account,
    set_private_account_blocked,
)
from functions.admin_mail import MAIL_STATES, send_tracked_admin_mail
from functions.hashing import email_lookup_values
from functions.password_resets import create_private_reset_token
from functions.private_accounts import PrivateAccountConflict, normalize_private_email
from functions.database import get_engine, pending_users_table
from functions.users import update_private_account_by_hash

logger = logging.getLogger(__name__)
_LIST_SCOPE = "standardkonton"
_ACTIVATION_INPUT_ERRORS = {
    "Det väntande kontot är spärrat.",
    "Ogiltig e-postadress.",
    "Ange en giltig e-postadress.",
}
_LIST_ORIGINS = (
    (_LIST_SCOPE, "admin.admin_accounts", "Tillbaka till standardkonton"),
    ("epost", "admin.admin_mail", "Tillbaka till e-post och aktivering"),
    ("integrationer", "admin.admin_integrations", "Tillbaka till integrationer"),
)


def _account_text_fields(payload: dict, *names: str) -> tuple[str, ...] | None:
    fields = []
    for name in names:
        value = payload.get(name)
        if value is not None and not isinstance(value, str):
            return None
        fields.append((value or "").strip())
    return tuple(fields)


@blueprint.route("/admin/konton", methods=["GET", "POST"])
def admin_accounts():  # pragma: no cover
    if request.args.get("verktyg") == "legacy":
        return render_template(
            "admin_accounts.html",
            categories=list_course_categories(),
            csrf_token=ensure_csrf_token(),
        )
    posted = request.method == "POST"
    restored = None if posted else restore_list(_LIST_SCOPE)
    values: Mapping[str, str] = request.form if posted else request.args
    if restored is not None:
        values = restored
    status = values.get("status", "")
    search = values.get("sok", "").strip()[:100] if posted or restored is not None else ""
    order = values.get("sortering", "namn")
    raw_page = values.get("sida", "1")
    page = max(1, min(100_000, int(raw_page))) if raw_page.isdecimal() and len(raw_page) <= 6 else 1
    accounts, has_next = list_standard_accounts(status, search, order, page)
    filters = {"status": status, "sok": search, "sortering": order}
    reference = remember_list(_LIST_SCOPE, dict(filters, sida=str(page)))
    return render_template(
        "admin_account_list.html",
        accounts=accounts,
        status=status,
        search=search,
        order=order,
        page=page,
        list_reference=reference,
        previous_reference=remember_list(_LIST_SCOPE, dict(filters, sida=str(page - 1))) if page > 1 else "",
        next_reference=remember_list(_LIST_SCOPE, dict(filters, sida=str(page + 1))) if has_next else "",
    )


@blueprint.route("/admin/konton/skapa", methods=["GET", "POST"])
def admin_create_account():
    reference = list_reference(_LIST_SCOPE) or None
    if request.method != "POST":
        return render_template("admin_account_create.html", list_reference=reference)
    name = request.form.get("namn", "").strip()
    email = request.form.get("epost", "").strip()
    personnummer = request.form.get("personnummer", "").strip()
    admin_name = _require_admin()
    try:
        account_id = create_standard_account(personnummer, email, name, admin_name)
    except ValueError as exc:
        return render_template(
            "admin_account_create.html", error=str(exc), name=name, email=email,
            list_reference=reference,
        ), (409 if isinstance(exc, PrivateAccountConflict) else 400)
    flash("Standardkontot skapades och väntar på aktivering.", "success")
    if request.form.get("skicka") == "ja":
        account = read_standard_account("vantande", account_id)
        if account:
            _send_private_activation(account, admin_name)
    return redirect(
        url_for("admin.admin_account_detail", status="vantande", account_id=account_id, lista=reference),
        code=303,
    )


def _send_private_activation(account: dict, admin_name: str) -> None:
    try:
        state = _deliver_private_activation(account, admin_name)
    except Exception as exc:
        logger.warning("Aktiveringsmejl kunde inte skickas: %s", type(exc).__name__)
        flash(
            "Aktiveringsmejlet kunde inte skickas. Kontrollera e-postadressen och försök igen.",
            "error",
        )
        return
    flash(
        f"Aktiveringsmejl. {MAIL_STATES[state]}.",
        "success" if state in {"accepterat_av_smtp", "koat"} else "error",
    )


def _deliver_private_activation(account: dict, admin_name: str, requested_email: str = "") -> str:
    identity = account["personnummer"]
    if account["blocked"]:
        raise ValueError("Det väntande kontot är spärrat.")
    if internal_activation.requeue_internal_activation(identity, admin_name):
        return "koat"
    if requested_email.strip():
        try:
            candidate = normalize_private_email(requested_email)
        except ValueError:
            raise ValueError("Ogiltig e-postadress.") from None
        if account["email"] not in email_lookup_values(candidate):
            raise PrivateAccountConflict("E-postadressen matchar inte kontot.")
    email = normalize_private_email(account["email"])
    path = url_for("create_user", pnr_hash=identity)
    link = email_service._build_app_url(path)
    functions.log_admin_action(
        admin_name, "begärde aktiveringsmejl", f"konto=vantande:{account['id']}"
    )
    return send_tracked_admin_mail(
        "aktivering-standard",
        f"vantande-konto:{account['id']}",
        email_service.send_creation_email,
        email,
        link,
    )


@blueprint.route("/admin/konton/<status>/<int:account_id>", methods=["GET", "POST"])
def admin_account_detail(status: str, account_id: int):
    account = read_standard_account(status, account_id)
    if account is None:
        abort(404)
    if request.method != "POST":
        return _render_account_detail(status, account)

    admin_name = _require_admin()
    identity = account["personnummer"]
    action = request.form.get("atgard")
    confirmed = request.form.get("bekrafta") == "ja"
    try:
        if action == "uppdatera":
            email = normalize_private_email(request.form.get("epost", "").strip())
            name = request.form.get("namn", "").strip()
            if not name or len(name) > 160:
                raise ValueError("Ange ett namn med högst 160 tecken.")
            updated, _, reason = update_private_account_by_hash(
                identity, email, name, admin=admin_name
            )
            if not updated:
                message = (
                    "E-postadressen används redan."
                    if reason == "email_in_use"
                    else "Kontot har ändrats."
                )
                return _render_account_detail(status, account, message), 409
            flash("Kontouppgifterna sparades.", "success")
        elif action in {"sparra", "ateraktivera"} and confirmed:
            blocked = action == "sparra"
            if not set_private_account_blocked(status, account_id, identity, blocked, admin_name):
                return _render_account_detail(status, account, "Kontots status har ändrats."), 409
            flash("Kontot spärrades." if blocked else "Kontot återaktiverades.", "success")
        elif action == "aktivering" and status == "vantande" and not account["blocked"]:
            _send_private_activation(account, admin_name)
        elif action == "aterstallning" and status == "aktiv" and not account["blocked"]:
            _send_private_reset(account, admin_name)
        elif action == "ratta-identitet" and status == "aktiv" and confirmed:
            correct_private_identity(
                account_id,
                identity,
                request.form.get("personnummer", "").strip(),
                request.form.get("orsak", ""),
                admin_name,
            )
            flash("Personnumret rättades och befintliga sessioner avslutades.", "success")
        elif action == "radera" and confirmed:
            deleted, _, _ = functions.admin_delete_user_account_by_hash(identity, admin=admin_name)
            if not deleted:
                abort(404)
            flash("Kontot och dess tillhörande poster raderades.", "success")
            return redirect(_account_list_return()[0], code=303)
        else:
            return _render_account_detail(
                status, account, "Välj och bekräfta en giltig åtgärd."
            ), 400
    except PrivateAccountConflict as exc:
        return _render_account_detail(status, account, str(exc)), 409
    except ValueError as exc:
        return _render_account_detail(status, account, str(exc)), 400
    return redirect(
        url_for(
            "admin.admin_account_detail", status=status, account_id=account_id,
            lista=_account_list_return()[2],
        ),
        code=303,
    )


def _account_list_return() -> tuple[str, str, str | None]:
    for scope, endpoint, label in _LIST_ORIGINS:
        reference = list_reference(scope)
        if reference:
            return url_for(endpoint, lista=reference), label, reference
    _, endpoint, label = _LIST_ORIGINS[0]
    return url_for(endpoint), label, None


def _render_account_detail(status: str, account: dict, error: str | None = None):
    public = {key: value for key, value in account.items() if key != "personnummer"}
    if public["legacy_email"]:
        public["email"] = ""
    return_url, return_label, _ = _account_list_return()
    return render_template(
        "admin_account_detail.html", account=public, status=status, error=error,
        return_url=return_url, return_label=return_label,
        failed_action=request.form.get("atgard") if error else None,
    )


def _send_private_reset(account: dict, admin_name: str) -> None:
    email = normalize_private_email(account["email"])
    token = create_private_reset_token(account["personnummer"], email, admin=admin_name)
    link = email_service._build_app_url(url_for("password_reset", token=token))
    state = send_tracked_admin_mail(
        "aterstallning-standard",
        f"aktivt-konto:{account['id']}",
        email_service.send_password_reset_email,
        email,
        link,
    )
    flash(
        f"Lösenordsåterställning. {MAIL_STATES[state]}.",
        "success" if state == "accepterat_av_smtp" else "error",
    )


@blueprint.post("/admin/api/oversikt")
def admin_user_overview():  # pragma: no cover
    admin_name = _require_admin()
    payload = request.get_json(silent=True) or {}
    fields = _account_text_fields(payload, "personnummer")
    if fields is None:
        return _api_error_response("Ange personnummer som text.", 400)
    (personnummer,) = fields
    if not personnummer:
        logger.debug("Admin overview without personnummer", extra={"admin": admin_name})
        return jsonify({"status": "error", "message": "Ange personnummer."}), 400
    try:
        normalized_personnummer = functions.normalize_personnummer(personnummer)
    except ValueError:
        personnummer_masked = mask_hash(functions.hash_value(personnummer))
        logger.debug(
            "Admin overview with invalid personnummer hash: %s",
            personnummer_masked,
            extra={"admin": admin_name},
        )
        return jsonify({"status": "error", "message": "Ogiltigt personnummer."}), 400

    pnr_hash = functions.hash_value(normalized_personnummer)
    pdfs = functions.get_user_pdfs(pnr_hash)
    overview = []
    for pdf in pdfs:
        uploaded_at = pdf.get("uploaded_at")
        expires_on = pdf.get("expires_on")
        overview.append(
            {
                "id": pdf["id"],
                "filename": pdf["filename"],
                "categories": pdf.get("categories") or [],
                "category_labels": labels_for_slugs(pdf.get("categories") or []),
                "expires_on": expires_on.isoformat()
                if (expires_on and hasattr(expires_on, "isoformat"))
                else None,
                "uploaded_at": uploaded_at.isoformat()
                if (uploaded_at and hasattr(uploaded_at, "isoformat"))
                else None,
            }
        )

    user_row = functions.get_user_info(normalized_personnummer)
    pending = functions.check_pending_user(normalized_personnummer)
    response = {
        "status": "success",
        "data": {
            "personnummer_hash": pnr_hash,
            "username": user_row.username if user_row else None,
            "email_hash": user_row.email if user_row else None,
            "pending": pending,
            "pdfs": overview,
            "categories": [
                {"slug": slug, "label": label} for slug, label in list_course_categories()
            ],
        },
    }
    if user_row is not None:
        audit_details = f"konto=aktiv:{user_row.id}"
    elif pending:
        with get_engine().connect() as conn:
            pending_id = conn.scalar(select(pending_users_table.c.id).where(
                pending_users_table.c.personnummer == pnr_hash
            ))
        audit_details = f"konto=vantande:{pending_id}" if pending_id is not None else "status=saknas"
    else:
        audit_details = "status=saknas"
    functions.log_admin_action(admin_name, "visade användaröversikt", audit_details)
    logger.debug(
        "Admin overview for %s with %d pdfs",
        mask_hash(pnr_hash),
        len(pdfs),
        extra={"admin": admin_name},
    )
    return jsonify(response)


@blueprint.post("/admin/api/radera-konto")
def admin_delete_account():  # pragma: no cover
    admin_name = _require_admin()
    if not validate_csrf_token():
        return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), 400
    payload = request.get_json(silent=True) or {}
    if payload.get("bekrafta") is not True:
        return jsonify({"status": "error", "message": "Bekräfta att kontot ska raderas."}), 400
    fields = _account_text_fields(payload, "personnummer", "personnummer_hash", "email")
    if fields is None:
        return _api_error_response("Ange kontouppgifterna som text.", 400)
    personnummer, personnummer_hash, notify_email = fields
    if not personnummer:
        if not personnummer_hash:
            logger.debug(
                "Admin delete_account without personnummer",
                extra={"admin": admin_name},
            )
            return jsonify({"status": "error", "message": "Välj ett konto att radera."}), 400
    personnummer_masked = (
        mask_hash(functions.hash_value(personnummer)) if personnummer else "saknas"
    )
    try:
        if personnummer:
            normalized_personnummer = functions.normalize_personnummer(personnummer)
            personnummer_hash = functions.hash_value(normalized_personnummer)
        elif not functions._is_valid_hash(personnummer_hash):
            raise ValueError("Ogiltig hash")
    except ValueError:
        logger.debug(
            "Admin delete_account with invalid personnummer: %s",
            personnummer_masked,
            extra={"admin": admin_name},
        )
        return jsonify({"status": "error", "message": "Ogiltiga uppgifter."}), 400

    normalized_email = None
    if notify_email:
        try:
            normalized_email = email_service.normalize_valid_email(notify_email)
        except ValueError:
            return jsonify({"status": "error", "message": "Ogiltig e-postadress."}), 400

    try:
        deleted, summary, username = functions.admin_delete_user_account_by_hash(
            personnummer_hash,
            admin=admin_name,
        )
    except Exception:
        logger.error(
            "Misslyckades att radera konto för %s",
            personnummer_masked,
        )
        return jsonify({"status": "error", "message": "Kunde inte radera kontot."}), 500

    if not deleted:
        return jsonify({"status": "error", "message": "Kontot hittades inte."}), 404

    email_warning = None
    if normalized_email:
        try:
            email_service.send_account_deletion_email(normalized_email, username)
        except Exception:
            logger.error("Misslyckades att skicka raderingsmejl")
            email_warning = "Kontot raderades, men mejlet kunde inte skickas."

    response_payload = {
        "status": "success",
        "message": (
            "Kontot har raderats och mejl har skickats."
            if normalized_email
            else "Kontot har raderats."
        ),
        "data": summary,
    }
    if email_warning:
        response_payload["email_warning"] = email_warning
        response_payload["message"] = "Kontot har raderats."
    return jsonify(response_payload)


@blueprint.get("/admin/api/konton/lista")
def admin_list_accounts():  # pragma: no cover
    _require_admin()
    accounts = functions.list_admin_accounts()
    return jsonify({"status": "success", "data": accounts})


@blueprint.get("/admin/api/epost-hashar/lista")
def admin_list_legacy_email_hashes():  # pragma: no cover
    _require_admin()
    references = functions.list_legacy_email_references()
    return jsonify({"status": "success", "data": references})


@blueprint.post("/admin/api/epost-hashar/komplettera")
def admin_complete_legacy_email_hash():  # pragma: no cover
    admin_name = _require_admin()
    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    elif not isinstance(payload, dict):
        return jsonify({"status": "error", "message": "Ogiltig begäran."}), 400
    if not validate_csrf_token():
        return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), 400
    fields = _account_text_fields(payload, "reference_type", "email_hash", "email", "personnummer_hash")
    if fields is None:
        return _api_error_response("Ange referensen och e-postadressen som text.", 400)
    reference_type, email_hash, email, reference_identity = fields
    personnummer_hash = reference_identity or None
    if not reference_type or not email_hash or not email:
        return jsonify({"status": "error", "message": "Välj referens och ange e-post."}), 400

    try:
        success, summary, error = functions.complete_legacy_email_reference(
            reference_type,
            email_hash,
            email,
            personnummer_hash,
            admin=admin_name,
        )
    except ValueError:
        return jsonify({"status": "error", "message": "Ogiltig e-postadress."}), 400

    if not success:
        messages = {
            "invalid_hash": "Ogiltig e-postreferens.",
            "invalid_personnummer": "Ogiltig personnummerreferens.",
            "invalid_type": "Ogiltig referenstyp.",
            "hash_mismatch": "E-postadressen matchar inte den valda hashen.",
            "missing": "Referensen hittades inte.",
            "email_in_use": "E-postadressen används redan av ett annat konto.",
        }
        status_code = 404 if error == "missing" else 409 if error == "email_in_use" else 400
        return (
            jsonify(
                {
                    "status": "error",
                    "message": messages.get(error or "", "Kunde inte komplettera e-post."),
                }
            ),
            status_code,
        )

    summary = summary or {}
    return jsonify(
        {
            "status": "success",
            "message": "E-postadressen har kompletterats.",
            "data": summary,
        }
    )


@blueprint.post("/admin/api/konton/uppdatera")
def admin_update_account():  # pragma: no cover
    admin_name = _require_admin()
    if not validate_csrf_token():
        return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), 400
    payload = request.get_json(silent=True) or {}
    fields = _account_text_fields(payload, "personnummer", "email", "username")
    if fields is None:
        return _api_error_response("Ange kontouppgifterna som text.", 400)
    personnummer, email, username = fields
    if not personnummer or not email or not username:
        return jsonify({"status": "error", "message": "Fyll i personnummer, namn och e-post."}), 400

    try:
        normalized_personnummer = functions.normalize_personnummer(personnummer)
        normalized_email = functions.normalize_email(email)
    except ValueError:
        return jsonify({"status": "error", "message": "Ogiltiga uppgifter."}), 400

    success, summary, error = update_private_account_by_hash(
        functions.hash_value(normalized_personnummer),
        normalized_email,
        username,
        admin=admin_name,
    )
    if not success:
        if error == "missing_account":
            return jsonify({"status": "error", "message": "Kontot hittades inte."}), 404
        if error == "email_in_use":
            return jsonify({"status": "error", "message": "E-postadressen används redan."}), 409
        return jsonify({"status": "error", "message": "Kunde inte uppdatera kontot."}), 400
    if summary is None:
        return jsonify({"status": "error", "message": "Kunde inte uppdatera kontot."}), 400

    return jsonify(
        {
            "status": "success",
            "message": "Kontot har uppdaterats.",
            "data": summary,
        }
    )


@blueprint.post("/admin/api/konton/losenord-status")
def admin_password_status():  # pragma: no cover
    admin_name = _require_admin()
    if not validate_csrf_token():
        return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), 400
    payload = request.get_json(silent=True) or {}
    fields = _account_text_fields(payload, "personnummer", "email")
    if fields is None:
        return _api_error_response("Ange personnummer och e-postadress som text.", 400)
    personnummer, email = fields

    if not personnummer:
        logger.debug(
            "Admin password_status without personnummer",
            extra={"admin": admin_name},
        )
        return jsonify({"status": "error", "message": "Ange personnummer."}), 400

    try:
        result = functions.get_admin_password_status(personnummer, email)
    except ValueError:
        return jsonify({"status": "error", "message": "Ogiltiga uppgifter."}), 400

    if not result:
        return (
            jsonify(
                {
                    "status": "error",
                    "message": "Uppgifterna matchar inget standardkonto eller väntande konto.",
                }
            ),
            404,
        )

    if result["password_created"]:
        message = "Lösenord är redan skapat för kontot."
    else:
        message = "Lösenord är inte skapat ännu. Skicka en skapa-konto-länk till användaren."

    return jsonify(
        {
            "status": "success",
            "message": message,
            "data": result,
        }
    )


@blueprint.post("/admin/api/konton/skapa-losenordslank")
def admin_send_create_password_link():
    admin_name = _require_admin()
    payload = request.get_json(silent=True) or {}
    personnummer = payload.get("personnummer", "")
    requested_email = payload.get("email", "")
    if not isinstance(personnummer, str) or not personnummer.strip():
        return jsonify({"status": "error", "message": "Ange personnummer."}), 400
    try:
        identity = functions.get_pending_user_personnummer_hash(personnummer)
    except ValueError:
        return jsonify({"status": "error", "message": "Ogiltiga uppgifter."}), 400
    table = pending_users_table.c
    with get_engine().connect() as conn:
        account = (
            conn.execute(
                select(table.id, table.personnummer, table.email, table.blocked).where(
                    table.personnummer == identity
                )
            )
            .mappings()
            .one_or_none()
        )
    if account is None:
        return jsonify(
            {"status": "error", "message": "Inget väntande konto matchar uppgifterna."}
        ), 404
    if not isinstance(requested_email, str):
        return jsonify({"status": "error", "message": "Ogiltig e-postadress."}), 400
    try:
        state = _deliver_private_activation(dict(account), admin_name, requested_email)
    except PrivateAccountConflict:
        return _api_error_response("E-postadressen matchar inte kontot.", 409)
    except ValueError as exc:
        message = _safe_user_error(str(exc), _ACTIVATION_INPUT_ERRORS, "")
        if message:
            return _api_error_response(message, 400)
        return _api_error_response("Kunde inte köa skapa-konto-länken.", 503, severity="error", error=exc)
    except SQLAlchemyError:
        return jsonify({"status": "error", "message": "Kunde inte köa skapa-konto-länken."}), 503
    if state == "koat":
        message = "En ny skapa-konto-länk har köats till kontots sparade e-postadress."
    else:
        message = MAIL_STATES[state] + "."
    return jsonify({"status": "success", "message": message, "delivery": state})


@blueprint.post("/admin/api/skicka-aterstallning")
def admin_send_password_reset():
    admin_name = _require_admin()
    payload = request.get_json(silent=True) or {}
    account_type = payload.get("account_type", "standard")
    personnummer = payload.get("personnummer", "")
    email = payload.get("email", "")
    if not all(isinstance(value, str) for value in (account_type, personnummer, email)):
        return _api_error_response("Ogiltig begäran.", 400)
    if not email.strip() or (account_type == "standard" and not personnummer.strip()):
        message = (
            "Ange både personnummer och e-post."
            if account_type == "standard"
            else "Ange e-postadressen för företagskontot."
        )
        return _api_error_response(message, 400)
    try:
        email = normalize_private_email(email.strip())
    except ValueError:
        return _api_error_response("Ange en giltig e-postadress.", 400)
    if account_type == "foretagskonto":
        table = functions.supervisors_table.c
        with get_engine().connect() as conn:
            account_id = conn.scalar(
                select(table.id).where(table.email.in_(email_lookup_values(email)))
            )
        if account_id is None:
            return _api_error_response("Företagskontot hittades inte.", 404)
        try:
            token = functions.create_supervisor_password_reset_token(email, admin=admin_name)
        except ValueError:
            return _api_error_response("Företagskontot hittades inte.", 404)
        destination = "supervisor_password_reset"
        target = f"foretagskonto:{account_id}"
        kind = "aterstallning-foretag"
    elif account_type == "standard":
        try:
            identity = functions.hash_value(functions.normalize_personnummer(personnummer))
        except ValueError:
            return _api_error_response("Ogiltigt personnummer.", 400)
        try:
            token = create_private_reset_token(identity, email, admin=admin_name)
        except ValueError as exc:
            if str(exc) == "Kontot är inte aktiverat ännu.":
                return _api_error_response("Kontot är inte aktiverat ännu.", 409)
            return _api_error_response("Uppgifterna matchar inget aktivt standardkonto.", 404)
        with get_engine().connect() as conn:
            table = functions.users_table.c
            account_id = conn.scalar(select(table.id).where(table.personnummer == identity))
        if account_id is None:
            return _api_error_response("Uppgifterna matchar inget aktivt standardkonto.", 404)
        destination = "password_reset"
        target = f"aktivt-konto:{account_id}"
        kind = "aterstallning-standard"
    else:
        return _api_error_response("Välj en giltig kontotyp.", 400)
    link = email_service._build_app_url(url_for(destination, token=token))
    state = send_tracked_admin_mail(
        kind, target, email_service.send_password_reset_email, email, link
    )
    return jsonify({"status": "success", "delivery": state, "message": MAIL_STATES[state] + "."})


# Copyright (c) Liam Suorsa and Mika Suorsa
