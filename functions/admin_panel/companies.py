from __future__ import annotations

import csv
import io

from .http import _api_error_response, _require_admin, _safe_user_error, blueprint
from .list_context import list_reference, remember_list, restore_list
from flask import Response
from flask import abort
from flask import flash
from flask import jsonify
from flask import redirect
from flask import render_template
from flask import request
from flask import session
from werkzeug.datastructures import MultiDict
from flask import url_for
from functions.admin_mail import send_tracked_admin_mail
from functions.company_administration import (
    COMPANY_ACCOUNT_STATUS,
    LINK_REASONS,
    add_company_account_connection,
    attach_legacy_company_account,
    delete_admin_company,
    delete_admin_company_account,
    edit_admin_company_account,
    get_admin_company,
    get_company_account_email,
    get_company_account_report,
    list_admin_companies,
    list_legacy_company_accounts,
    move_company_membership,
    register_admin_company_account,
    remove_company_account_connection,
    save_admin_company,
    search_company_connection_users,
    search_company_targets,
    set_company_account_blocked,
)
from functions.database import get_engine
from functions.emails import service as email_service
from functions.link_requests import LINK_REQUEST_STATUS, cancel_admin_link_request, list_admin_link_requests
from functions.logging import mask_email_reference
from functions.logging import mask_hash
from functions.security import ensure_csrf_token
from functions.security import validate_csrf_token
from functions.supervisors import admin_move_supervisor_connection, admin_unlink_supervisor_from_user
from sqlalchemy.exc import SQLAlchemyError
import functions
import logging


logger = logging.getLogger(__name__)
PAGE_SIZE = 25

_ORGANIZATION_VALIDATION_ERRORS = {
    "Organisationsnummer saknas.",
    "Organisationsnumret måste bestå av exakt tio siffror, till exempel 5569668337.",
    "Ogiltigt organisationsnummer. Kontrollera siffrorna och försök igen.",
}
_REGISTRATION_CONFLICTS = {
    "E-postadressen är redan registrerad.",
    "Företagskontot finns redan eller väntar på aktivering.",
}
_REGISTRATION_ERRORS = _ORGANIZATION_VALIDATION_ERRORS | _REGISTRATION_CONFLICTS | {
    "Ange ett namn för företagskontot.",
    "Ange ett namn på högst 200 tecken.",
    "E-postadressen matchar flera företagskonton.",
    "Företaget finns inte.",
    "Ogiltig e-postadress: adressen får inte innehålla radbrytningar.",
    "Ogiltig e-postadress: ange en adress med @ och domän, till exempel namn@example.com.",
    "Ogiltig e-postadress: kontrollera stavningen och inkludera domännamn, "
    "till exempel namn@example.com.",
    "Organisationsnumret måste tillhöra ett registrerat företag.",
}
_CONNECTION_ERRORS = _ORGANIZATION_VALIDATION_ERRORS | {
    "Bekräfta ändringen och välj en motivering.",
    "Bekräfta att underlaget om samtycke har kontrollerats.",
    "Ogiltigt personnummerformat.",
    "Standardkontots identitet är ogiltig.",
}
_DELETION_ERRORS = _ORGANIZATION_VALIDATION_ERRORS | {
    "E-postreferensen tillhör flera företagskonton och måste utredas först.",
    "Öppna företaget och välj vilket konto som ska raderas.",
}


def _company_form(company_id: int | None, admin_name: str) -> int:
    return save_admin_company(
        admin=admin_name,
        company_id=company_id,
        orgnr=request.form.get("orgnr"),
        name=request.form.get("name", ""),
        invoice_address=request.form.get("invoice_address", ""),
        invoice_contact=request.form.get("invoice_contact", ""),
        invoice_reference=request.form.get("invoice_reference", ""),
    )


def _send_company_access(account_id: int, email: str, token: str, *, activation: bool) -> str:
    target = f"foretagskonto:{account_id}"
    if activation:
        endpoint = url_for("supervisor_create", activation_token=token, _external=True)
        return send_tracked_admin_mail(
            "aktivering-foretag", target, email_service.send_creation_email, email, endpoint
        )
    endpoint = url_for("supervisor_password_reset", token=token, _external=True)
    return send_tracked_admin_mail(
        "aterstallning-foretag", target, email_service.send_password_reset_email, email, endpoint
    )


def _access_message(state: str) -> str:
    return {
        "accepterat_av_smtp": "Meddelandet har accepterats av e-postservern.",
        "avstangt": "E-postutskick är avstängda i miljön.",
        "misslyckat": "Meddelandet kunde inte skickas. Du kan försöka igen från företagskontot.",
    }[state]


def _confirmed_link_reason(payload: dict, *, consent: bool = False) -> str:
    reason = payload.get("reason")
    if payload.get("confirmed") is not True or not isinstance(reason, str) or reason not in LINK_REASONS:
        raise ValueError("Bekräfta ändringen och välj en motivering.")
    if consent and reason != "bekraftad":
        raise ValueError("Bekräfta att underlaget om samtycke har kontrollerats.")
    return LINK_REASONS[reason]


@blueprint.get("/admin/foretagskonto")
def admin_company_accounts():  # pragma: no cover
    if not session.get("admin_logged_in"):
        logger.warning("Obehörigt admin company accounts-GET-anrop")
        return redirect("/login_admin")
    saved = restore_list("foretag")
    source = saved if saved is not None else request.args
    search = source.get("q", "").strip()[:200]
    status = source.get("status", "")[:30]
    sort = source.get("sort", "name")[:30]
    try:
        page = max(1, min(100000, int(source.get("page", "1"))))
    except ValueError:
        page = 1
    companies, has_next = list_admin_companies(search, status, sort, page, page_size=PAGE_SIZE)
    list_ref = list_reference("foretag") if saved is not None else ""
    if not list_ref and (search or status or sort != "name" or page > 1):
        list_ref = remember_list("foretag", {
            "q": search, "status": status, "sort": sort, "page": str(page),
        })
    return render_template(
        "admin_company_accounts.html", csrf_token=ensure_csrf_token(), companies=companies,
        search=search, status=status, sort=sort, page=page, has_next=has_next,
        account_statuses=COMPANY_ACCOUNT_STATUS, list_ref=list_ref,
    )


@blueprint.post("/admin/foretagskonto")
def admin_create_company():
    admin_name = _require_admin()
    list_ref = list_reference("foretag") or None
    try:
        company_id = _company_form(None, admin_name)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.admin_company_accounts", lista=list_ref), code=303)
    flash("Företaget skapades.", "success")
    return redirect(url_for(
        "admin.admin_company_detail", company_id=company_id, lista=list_ref,
    ), code=303)


@blueprint.get("/admin/foretag/<int:company_id>")
def admin_company_detail(company_id: int):
    _require_admin()
    return _render_company_detail(company_id)


def _company_list():
    for scope, endpoint, label in (
        ("foretag", "admin.admin_company_accounts", "Till företagslistan"),
        (
            "fristaaende-foretagskonton", "admin.admin_legacy_company_accounts",
            "Till fristående företagskonton",
        ),
        ("fakturering", "admin.admin_invoicing", "Till fakturering"),
        (
            "kopplingsforfragningar", "admin.admin_link_requests",
            "Till kopplingsförfrågningar",
        ),
    ):
        reference = list_reference(scope)
        if reference:
            return url_for(endpoint, lista=reference), label, reference
    return url_for("admin.admin_company_accounts"), "Till företagslistan", ""


def _render_company_detail(
    company_id: int, search: str = "", *, target_connection: int | None = None,
    target_search: str = "",
):
    company = get_admin_company(company_id)
    if company is None:
        abort(404)
    targets, more_targets = [], False
    if target_connection is not None:
        relation = next((row for row in company["connections"] if row["id"] == target_connection), None)
        if relation is None:
            abort(404)
        targets, more_targets = search_company_targets(
            target_search, exclude_account_id=relation["account_id"],
        )
    list_url, list_label, list_ref = _company_list()
    return render_template(
        "admin_company_detail.html", company=company, account_statuses=COMPANY_ACCOUNT_STATUS,
        reasons=LINK_REASONS, csrf_token=ensure_csrf_token(),
        target_connection=target_connection, target_search=target_search,
        target_accounts=targets, more_targets=more_targets,
        user_search=search, matching_users=search_company_connection_users(search),
        list_url=list_url, list_label=list_label, list_ref=list_ref,
    )


@blueprint.post("/admin/foretag/<int:company_id>/standardkonton")
def admin_find_company_connection_user(company_id: int):
    _require_admin()
    target_connection = request.form.get("target_connection", type=int)
    if target_connection is not None:
        return _render_company_detail(
            company_id, target_connection=target_connection,
            target_search=request.form.get("target_q", "").strip()[:200],
        )
    return _render_company_detail(company_id, request.form.get("q", "").strip()[:200])


@blueprint.get("/admin/foretagskonto/fristaende")
def admin_legacy_company_accounts():
    _require_admin()
    saved = restore_list("fristaaende-foretagskonton")
    source = saved if saved is not None else request.args
    search = source.get("q", "").strip()[:200]
    try:
        page = max(1, min(100000, int(source.get("page", "1"))))
    except ValueError:
        page = 1
    accounts, has_next = list_legacy_company_accounts(search, page, PAGE_SIZE)
    list_ref = list_reference("fristaaende-foretagskonton") if saved is not None else ""
    if not list_ref and (search or page > 1):
        list_ref = remember_list("fristaaende-foretagskonton", {"q": search, "page": str(page)})
    return render_template(
        "admin_legacy_company_accounts.html", accounts=accounts, page=page, search=search,
        has_next=has_next, csrf_token=ensure_csrf_token(), account_statuses=COMPANY_ACCOUNT_STATUS,
        list_ref=list_ref,
    )


@blueprint.post("/admin/foretagskonto/fristaende/<kind>/<int:credential_id>")
def admin_attach_legacy_company_account(kind: str, credential_id: int):
    admin_name = _require_admin()
    list_ref = list_reference("fristaaende-foretagskonton") or None
    try:
        if request.form.get("confirm") != "yes":
            raise ValueError("Bekräfta att kontot tillhör det angivna företaget.")
        company_id = attach_legacy_company_account(
            kind, credential_id, request.form.get("orgnr", ""), admin=admin_name,
        )
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin.admin_legacy_company_accounts", lista=list_ref), code=303)
    flash("Kontot kopplades till företaget. Det befintliga lösenordet och aktiveringslänken är kvar.", "success")
    return redirect(url_for(
        "admin.admin_company_detail", company_id=company_id, lista=list_ref,
    ), code=303)


@blueprint.post("/admin/foretag/<int:company_id>")
def admin_update_company(company_id: int):
    admin_name = _require_admin()
    list_url, _, list_ref = _company_list()
    action = request.form.get("action")
    try:
        if action == "spara":
            _company_form(company_id, admin_name)
            flash("Företagsuppgifterna sparades.", "success")
        elif action == "radera" and request.form.get("confirm") == "yes":
            delete_admin_company(company_id, admin=admin_name)
            flash("Företaget raderades.", "success")
            return redirect(list_url, code=303)
        elif action == "nytt-konto":
            email = functions.normalize_email(request.form.get("email", ""))
            registration = register_admin_company_account(
                admin=admin_name, company_id=company_id, name=request.form.get("name", ""), email=email,
            )
            flash("Företagskontot skapades.", "success")
            if registration.activation_token:
                state = _send_company_access(
                    registration.account_id, email, registration.activation_token, activation=True
                )
                flash(_access_message(state), "success" if state == "accepterat_av_smtp" else "warning")
        elif action == "koppla-konto" and request.form.get("confirm") == "yes":
            account_id = request.form.get("account_id", type=int)
            user_id = request.form.get("user_id", type=int)
            if not account_id or not user_id:
                raise ValueError("Välj ett företagskonto och ett standardkonto.")
            add_company_account_connection(
                company_id, account_id, user_id, admin=admin_name, reason=request.form.get("reason", ""),
            )
            flash("Standardkontot kopplades till det valda företagskontot.", "success")
        else:
            flash("Välj en åtgärd och bekräfta eventuell radering.", "error")
    except ValueError as exc:
        flash(str(exc), "error")
    except SQLAlchemyError:
        logger.error("Databasfel i företagsadministrationen")
        flash("Det gick inte att spara företagsuppgifterna.", "error")
    return redirect(url_for(
        "admin.admin_company_detail", company_id=company_id, lista=list_ref or None,
    ), code=303)


@blueprint.post("/admin/foretag/<int:company_id>/konto/<int:account_id>")
def admin_update_company_account(company_id: int, account_id: int):
    admin_name = _require_admin()
    _, _, list_ref = _company_list()
    action = request.form.get("action")
    confirmed = request.form.get("confirm") == "yes"
    try:
        if action == "spara":
            edit_admin_company_account(
                company_id, account_id, request.form.get("name", ""), request.form.get("email", ""),
                admin=admin_name,
            )
            flash("Kontouppgifterna sparades.", "success")
        elif action in {"sparra", "ateraktivera"} and confirmed:
            blocked = action == "sparra"
            set_company_account_blocked(company_id, account_id, blocked, admin=admin_name)
            flash("Företagskontot spärrades." if blocked else "Företagskontot återaktiverades.", "success")
        elif action == "radera" and confirmed:
            delete_admin_company_account(company_id, account_id, admin=admin_name)
            flash("Företagskontot och dess kopplingar raderades.", "success")
        elif action == "byt-organisation" and confirmed and request.form.get("reason") == "rattelse":
            target_id = move_company_membership(
                company_id, account_id, request.form.get("target_orgnr", ""), admin=admin_name,
            )
            flash("Företagskontot kopplades till det nya företaget.", "success")
            return redirect(url_for(
                "admin.admin_company_detail", company_id=target_id, lista=list_ref or None,
            ), code=303)
        elif action in {"ta-bort-koppling", "flytta-koppling"} and confirmed:
            connection_id = request.form.get("connection_id", type=int)
            if not connection_id:
                raise ValueError("Välj vilken koppling som ska ändras.")
            target_id = request.form.get("target_id", type=int) if action == "flytta-koppling" else None
            if action == "flytta-koppling" and target_id is None:
                raise ValueError("Välj det företagskonto som ska ta över kopplingen.")
            remove_company_account_connection(
                company_id, account_id, connection_id, admin=admin_name,
                reason=request.form.get("reason", ""), target_account_id=target_id,
            )
            flash("Kopplingen flyttades." if target_id else "Kopplingen togs bort.", "success")
        elif action in {"aktivering", "aterstallning"}:
            email = get_company_account_email(company_id, account_id)
            activation = action == "aktivering"
            token = (
                functions.ensure_pending_supervisor_activation_token(
                    email, admin=admin_name, membership_id=account_id
                ) if activation else functions.create_supervisor_password_reset_token(
                    email, admin=admin_name, membership_id=account_id
                )
            )
            state = _send_company_access(account_id, email, token, activation=activation)
            flash(_access_message(state), "success" if state == "accepterat_av_smtp" else "warning")
        else:
            flash("Välj en åtgärd och bekräfta ändringar av kontots åtkomst.", "error")
    except ValueError as exc:
        flash(str(exc), "error")
    except SQLAlchemyError:
        logger.error("Databasfel vid ändring av företagskonto")
        flash("Det gick inte att spara ändringen.", "error")
    return redirect(url_for(
        "admin.admin_company_detail", company_id=company_id, lista=list_ref or None,
    ), code=303)


@blueprint.route("/admin/fakturering", methods=["GET", "POST"])
def admin_invoicing():  # pragma: no cover
    if not session.get("admin_logged_in"):
        return redirect("/login_admin")
    saved = restore_list("fakturering") if request.method == "GET" else None
    if saved is not None:
        filters = MultiDict(saved)
    else:
        filters = request.form if request.method == "POST" else request.args
    search = filters.get("q", "").strip()[:200]
    only_missing = filters.get("underlag") == "saknas"
    sort = "orgnr" if filters.get("sort") == "orgnr" else "name"
    raw_page = request.args.get("page", type=int) if saved else None
    page = max(1, min(100000, raw_page or filters.get("page", 1, type=int)))
    export = filters.get("export") == "csv"
    companies = functions.list_companies_for_invoicing(
        search=search, missing_only=only_missing, sort=sort,
        limit=None if export else PAGE_SIZE + 1, offset=0 if export else (page - 1) * PAGE_SIZE,
    )
    has_next = len(companies) > PAGE_SIZE
    if not export:
        companies = companies[:PAGE_SIZE]
    by_id = {company["id"]: company for company in companies}
    for company in companies:
        company["status_counts"] = {status: 0 for status in _INVOICING_ACTIVATION_STATUSES}
        company["blocked_count"] = 0
    with get_engine().connect() as conn:
        for account in get_company_account_report(conn, list(by_id)):
            company = by_id[account["company_id"]]
            company["status_counts"][account["activation_status"]] += 1
            company["blocked_count"] += int(account["status"] == "sparrat")
    if export:
        response = _invoicing_csv(companies)
        if request.method != "HEAD":
            functions.log_admin_action(
                _require_admin(), "exporterade fakturaunderlag", f"antal_företag={len(companies)}",
            )
        return response
    state = {
        "q": search, "underlag": "saknas" if only_missing else "",
        "sort": sort, "page": str(page),
    }
    list_ref = (
        list_reference("fakturering") if saved == state else remember_list("fakturering", state)
    )
    return render_template(
        "admin_invoicing.html", companies=companies, account_statuses=_INVOICING_ACTIVATION_STATUSES,
        search=search, only_missing=only_missing, sort=sort, page=page, has_next=has_next,
        list_ref=list_ref,
    )


_INVOICING_ACTIVATION_STATUSES = {
    key: COMPANY_ACCOUNT_STATUS[key] for key in ("aktiv", "vantande", "saknas")
}


def _csv_text(value: str | None) -> str:
    text = value or ""
    formula_starters = ("=", "+", "-", "@", "＝", "＋", "－", "＠")
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(formula_starters):
        return "'" + text
    return text


def _invoicing_csv(companies: list[dict]) -> Response:
    output = io.StringIO(newline="")
    writer = csv.writer(output, delimiter=";")
    writer.writerow([
        "Företag", "Organisationsnummer", "Fakturaadress", "Fakturakontakt", "Fakturamärkning",
        "Företagskonton", "Unika kopplade användare", *_INVOICING_ACTIVATION_STATUSES.values(),
        "Spärrade företagskonton",
    ])
    for company in companies:
        writer.writerow([
            *(_csv_text(company[field]) for field in ("name", "orgnr", "invoice_address", "invoice_contact", "invoice_reference")),
            company["foretagskonto_count"], company["user_count"],
            *(company["status_counts"][key] for key in _INVOICING_ACTIVATION_STATUSES),
            company["blocked_count"],
        ])
    return Response(
        output.getvalue().encode("utf-8-sig"), content_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="faktureringsunderlag.csv"'},
    )


@blueprint.route("/admin/kopplingsforfragningar", methods=["GET", "POST"])
def admin_link_requests():
    _require_admin()
    saved = restore_list("kopplingsforfragningar") if request.method == "GET" else None
    if saved is not None:
        filters = MultiDict(saved)
    else:
        filters = request.form if request.method == "POST" else request.args
    status = filters.get("status", "pending")
    if status not in LINK_REQUEST_STATUS:
        status = ""
    username = filters.get("anvandare", "").strip()[:200]
    orgnr = filters.get("orgnr", "").strip()[:24]
    sort = "oldest" if filters.get("sort") == "oldest" else "latest"
    raw_page = request.args.get("page", type=int) if saved else None
    page = max(1, min(100000, raw_page or filters.get("page", 1, type=int)))
    records, has_next = list_admin_link_requests(status, username, orgnr, sort, page, page_size=PAGE_SIZE)
    state = {
        "status": status, "anvandare": username, "orgnr": orgnr,
        "sort": sort, "page": str(page),
    }
    list_ref = (
        list_reference("kopplingsforfragningar") if saved == state
        else remember_list("kopplingsforfragningar", state)
    )
    return render_template(
        "admin_link_requests.html", records=records, status=status, statuses=LINK_REQUEST_STATUS,
        username=username, orgnr=orgnr, sort=sort, page=page, has_next=has_next,
        csrf_token=ensure_csrf_token(), reasons=LINK_REASONS,
        list_ref=list_ref,
    )


@blueprint.post("/admin/kopplingsforfragningar/<kind>/<int:request_id>/avbryt")
def admin_cancel_link_request(kind: str, request_id: int):
    admin_name = _require_admin()
    try:
        if request.form.get("confirm") != "yes":
            raise ValueError("Bekräfta att förfrågan ska avbrytas.")
        cancel_admin_link_request(kind, request_id, admin=admin_name, reason=request.form.get("reason", ""))
        flash("Kopplingsförfrågan avbröts.", "success")
    except ValueError as exc:
        flash(str(exc), "error")
    list_ref = list_reference("kopplingsforfragningar")
    return redirect(url_for(
        "admin.admin_link_requests", lista=list_ref or None,
        _anchor="request-results-title" if list_ref else None,
    ), code=303)


@blueprint.post("/admin/api/foretagskonto/skapa")
def admin_create_supervisor_route():  # pragma: no cover
    admin_name = _require_admin()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not all(
        isinstance(payload.get(key), str) and payload[key].strip()
        for key in ("email", "name", "orgnr")
    ):
        return jsonify({"status": "error", "message": "Ange namn, e-post och organisationsnummer."}), 400
    try:
        email = functions.normalize_email(payload["email"])
        registration = register_admin_company_account(
            admin=admin_name, orgnr=payload["orgnr"], name=payload["name"], email=email,
        )
    except UnicodeError:
        return jsonify({
            "status": "error",
            "message": "Kontouppgifterna innehåller tecken som inte kan behandlas.",
        }), 400
    except ValueError as exc:
        message = _safe_user_error(
            str(exc), _REGISTRATION_ERRORS,
            "Kontrollera kontouppgifterna och försök igen.",
        )
        status = 409 if message in _REGISTRATION_CONFLICTS else 400
        return _api_error_response(message, status, error=exc)
    state = (
        _send_company_access(registration.account_id, email, registration.activation_token, activation=True)
        if registration.activation_token else "misslyckat"
    )
    return jsonify({
        "status": "success", "message": "Företagskonto skapat. " + _access_message(state),
        "account_id": registration.account_id, "email_status": state,
    })


@blueprint.post("/admin/api/foretagskonto/koppla")
def admin_link_supervisor_route():  # pragma: no cover
    admin_name = _require_admin()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not all(
        isinstance(payload.get(key), str) and payload[key].strip() for key in ("orgnr", "personnummer")
    ):
        return jsonify(
            {"status": "error", "message": "Ange organisationsnummer och personnummer."}
        ), 400

    try:
        motive = _confirmed_link_reason(payload, consent=True)
        success, reason, _ = functions.admin_link_supervisor_to_user(
            payload["orgnr"], payload["personnummer"], admin=admin_name, reason=motive,
        )
    except ValueError as exc:
        message = _safe_user_error(
            str(exc), _CONNECTION_ERRORS, "Kontrollera uppgifterna för kopplingen.",
        )
        return _api_error_response(message, 400, error=exc)

    if not success:
        status_code = 400
        message = "Åtgärden kunde inte utföras."
        if reason == "missing_supervisor":
            status_code = 404
            message = "Företagskontot finns inte."
        elif reason == "missing_user":
            status_code = 404
            message = "Standardkontot finns inte."
        elif reason == "exists":
            status_code = 409
            message = "Kopplingen finns redan."
        logger.debug("Admin link_supervisor failed: %s", reason, extra={"admin": admin_name})
        return jsonify({"status": "error", "message": message}), status_code

    return jsonify(
        {"status": "success", "message": "Företagskontot har kopplats till standardkontot."}
    )


@blueprint.post("/admin/api/foretagskonto/oversikt")
def admin_supervisor_overview():  # pragma: no cover
    admin_name = _require_admin()
    payload = request.get_json(silent=True)
    orgnr = payload.get("orgnr") if isinstance(payload, dict) else None
    if not isinstance(orgnr, str) or not orgnr.strip():
        logger.debug("Admin supervisor_overview without orgnr", extra={"admin": admin_name})
        return jsonify({"status": "error", "message": "Ange organisationsnummer."}), 400

    try:
        details = functions.get_supervisor_login_details_for_orgnr(orgnr)
    except ValueError:
        logger.debug("Ogiltigt organisationsnummer vid företagsuppslag", extra={"admin": admin_name})
        return jsonify({"status": "error", "message": "Ogiltigt organisationsnummer."}), 400

    if not details:
        return jsonify({"status": "error", "message": "Företagskontot hittades inte."}), 404

    email_hash = details["email_hash"]
    overview = functions.get_supervisor_overview(email_hash)
    if not overview:
        logger.debug(
            "Admin supervisor_overview not found for email reference: %s",
            mask_email_reference(email_hash),
            extra={"admin": admin_name},
        )
        return jsonify({"status": "error", "message": "Företagskontot hittades inte."}), 404

    functions.log_admin_action(
        admin_name,
        "visade företagskontoöversikt",
        f"org_ref={mask_hash(functions.hash_value(details['orgnr']))}, email_ref={mask_email_reference(email_hash)}",
    )
    logger.debug(
        "Admin supervisor_overview for %s with %d users",
        mask_email_reference(email_hash),
        len(overview.get("connections", [])),
        extra={"admin": admin_name},
    )
    connections = [
        {"id": row["id"], "username": row["username"]} for row in overview["connections"]
    ]
    return jsonify({"status": "success", "data": {"name": overview["name"], "connections": connections}})


@blueprint.post("/admin/api/foretagskonto/ta-bort")
def admin_remove_supervisor_connection():  # pragma: no cover
    admin_name = _require_admin()
    if not validate_csrf_token():
        return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), 403
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"status": "error", "message": "Ogiltiga uppgifter."}), 400
    orgnr = payload.get("orgnr", "")
    personnummer = payload.get("personnummer", "")
    identity = payload.get("personnummer_hash", "")
    if not all(isinstance(value, str) for value in (orgnr, personnummer, identity)) or not orgnr.strip() or not (personnummer or identity):
        return jsonify(
            {
                "status": "error",
                "message": "Ange organisationsnummer och personnummer eller hash.",
            }
        ), 400

    try:
        motive = _confirmed_link_reason(payload)
        if personnummer:
            identity = functions.hash_value(functions.normalize_personnummer(personnummer))
        status = admin_unlink_supervisor_from_user(orgnr, identity.strip(), admin=admin_name, reason=motive)
    except ValueError as exc:
        message = _safe_user_error(
            str(exc), _CONNECTION_ERRORS, "Kontrollera uppgifterna för kopplingen.",
        )
        return _api_error_response(message, 400, error=exc)
    if status == "missing_supervisor":
        return jsonify({"status": "error", "message": "Företagskontot hittades inte."}), 404
    if status == "missing_connection":
        return jsonify({"status": "error", "message": "Kopplingen hittades inte."}), 404
    return jsonify({"status": "success", "message": "Kopplingen har tagits bort."})


@blueprint.post("/admin/api/foretagskonto/uppdatera-koppling")
def admin_change_supervisor_connection():  # pragma: no cover
    admin_name = _require_admin()
    if not validate_csrf_token():
        return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), 403
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"status": "error", "message": "Ogiltiga uppgifter."}), 400
    from_orgnr = payload.get("from_orgnr")
    to_orgnr = payload.get("to_orgnr")
    personnummer = payload.get("personnummer")
    if not all(
        isinstance(value, str) and value.strip()
        for value in (from_orgnr, to_orgnr, personnummer)
    ):
        return jsonify(
            {
                "status": "error",
                "message": "Ange nuvarande organisationsnummer, nytt organisationsnummer och personnummer.",
            }
        ), 400

    try:
        motive = _confirmed_link_reason(payload, consent=True)
        outcome = admin_move_supervisor_connection(from_orgnr, to_orgnr, personnummer, admin=admin_name, reason=motive)
    except ValueError as exc:
        message = _safe_user_error(
            str(exc), _CONNECTION_ERRORS, "Kontrollera uppgifterna för kopplingen.",
        )
        return _api_error_response(message, 400, error=exc)
    except SQLAlchemyError:
        logger.error("Databasfel vid ändring av företagskoppling", extra={"admin": admin_name})
        return jsonify(
            {"status": "error", "message": "Kopplingen kunde inte sparas. Försök igen."}
        ), 500

    if outcome == "changed":
        return jsonify({"status": "success", "message": "Kopplingen har uppdaterats."})
    message, status = {
        "missing_supervisor": ("Företagskontot hittades inte.", 404),
        "missing_user": ("Standardkontot hittades inte.", 404),
        "missing_connection": ("Den gamla kopplingen hittades inte.", 404),
        "exists": ("Det finns redan en koppling till det valda företagskontot.", 409),
    }[outcome]
    return jsonify({"status": "error", "message": message}), status


@blueprint.post("/admin/api/foretagskonto/radera")
def admin_delete_supervisor_account_route():  # pragma: no cover
    admin_name = _require_admin()
    if not validate_csrf_token():
        return jsonify({"status": "error", "message": "Ogiltig CSRF-token."}), 403
    payload = request.get_json(silent=True)
    orgnr = payload.get("orgnr") if isinstance(payload, dict) else None
    if not isinstance(orgnr, str) or not orgnr.strip():
        return jsonify({"status": "error", "message": "Ange organisationsnummer."}), 400
    if payload.get("confirmed") is not True:
        return jsonify({"status": "error", "message": "Bekräfta att företagskontot ska raderas."}), 400

    try:
        deleted, summary, _ = functions.admin_delete_supervisor_account(orgnr, admin=admin_name)
    except ValueError as exc:
        message = _safe_user_error(
            str(exc), _DELETION_ERRORS, "Kunde inte radera företagskontot.",
        )
        return _api_error_response(message, 400, error=exc)
    except Exception:
        logger.error("Misslyckades att radera företagskonto")
        return jsonify({"status": "error", "message": "Kunde inte radera företagskontot."}), 500

    if not deleted:
        return jsonify({"status": "error", "message": "Företagskontot hittades inte."}), 404

    return jsonify(
        {
            "status": "success",
            "message": "Företagskontot har raderats.",
            "data": summary,
        }
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
