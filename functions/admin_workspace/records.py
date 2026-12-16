from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from secrets import token_urlsafe
from typing import Any, Literal, overload

from flask import (
    Response,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    stream_with_context,
    url_for,
)
from itsdangerous import BadData, URLSafeTimedSerializer
from sqlalchemy import select

from functions import outbound_mail
from functions.applications import ApplicationAlreadyDecided, ApplicationNotFound
from functions.database import admin_audit_log_table, get_engine
from functions.hashing import _is_valid_hash
from services import (
    account_email_changes as email_changes,
    admin_work_applications as applications,
    admin_work_companies as companies,
    admin_work_legacy_company_logins as legacy_logins,
    admin_work_people as people,
)

from . import certificates
from .communications import ACTIVATION_LABELS, public_mail_url
from .core import actor_id, actor_name, csrf_token, local_admin_time, workspace


PAGE_SIZE = 25
_LISTS = {
    "applications": ("q", "status", "account_type", "sort"),
    "people": ("q", "status", "sort"),
    "companies": ("q", "status", "sort", "person", "person_kind"),
    "billing": ("q", "missing", "sort"),
}
_APPLICATION_STATUSES = {
    "pending": "Obehandlad",
    "approved": "Godkänd",
    "rejected": "Avslagen",
}
_PERSON_STATUSES = {
    "active": "Aktivt",
    "pending": "Väntar på aktivering",
    "missing": "Konto saknas",
}
_ACCOUNT_FIELD_ERRORS = {
    (400, "name"): {"name": "Ange ett giltigt namn på högst 200 tecken."},
    (400, "email"): {"email": "Ange en giltig e-postadress."},
    (400, "personnummer"): {"personnummer": "Ogiltigt personnummerformat."},
    (409, "email"): {"email": "E-postadressen används redan för ett befintligt konto."},
    (409, "personnummer"): {"personnummer": "Det finns redan ett privatkonto med detta personnummer."},
}
_DELETION_NOTICE_FEEDBACK = {
    "accepted": "E-posttjänsten accepterade raderingsbeskedet.",
    "disabled": "E-postutskick är avstängda.",
    "failed": "Raderingsbeskedet kunde inte skickas.",
    "rejected": "E-posttjänsten avvisade raderingsbeskedet.",
    "unavailable": (
        "Privatkontot saknade en giltig och entydigt registrerad e-postadress för raderingsbeskedet."
    ),
    "uncertain": "Raderingsbeskedets sändningsutfall är osäkert.",
}
_APPLICATION_TYPES = {"foretagskonto": "Företag", "standard": "Äldre privatansökan"}
_MAIL_STATUSES = {
    **ACTIVATION_LABELS,
    "pending": "Väntar på försök",
    "queued": "Kölagt",
    "sending": "Pågående försök",
    "accepted": "Accepterat av e-posttjänsten",
    "sent": "Accepterat av e-posttjänsten",
    "failed": "Misslyckat försök",
    "unknown": "Osäkert utfall",
    "cancelled": "Avbrutet",
    "skipped": "Inget utskick behövs",
    "running": "Pågående försök",
    "uncertain": "Osäkert utfall",
    "obsolete": "Inte längre aktuellt",
    "disabled": "Utskick avstängt",
    "changed": "Utskicket har ändrats",
    "link_created": "Återställningslänk skapad",
}
_COMPANY_STATUSES = {
    "active": "Har aktiv inloggning",
    "pending": "Väntar på aktivering",
    "missing": "Saknar inloggning",
    "review": "Behöver granskas",
}
_LINK_STATUSES = {
    "pending": "Väntar på beslut", "approved": "Godkänd", "rejected": "Avslagen",
}
_LINK_ACTIONS = {
    "add": "Koppling lades till", "move": "Koppling byttes", "remove": "Koppling togs bort",
    "approve": "Godkände kopplingen", "reject": "Avslog kopplingen",
}
_NAVIGATION = {
    "applications": "admin_applications",
    "application": "admin_applications",
    "people": "admin_accounts",
    "person": "admin_accounts",
    "companies": "admin_company_accounts",
    "company": "admin_company_accounts",
    "company_move": "admin_company_accounts",
    "company_new": "admin_company_accounts",
    "legacy_company_logins": "admin_company_accounts",
    "legacy_company_login": "admin_company_accounts",
    "legacy_company_attach": "admin_company_accounts",
    "billing": "admin_invoicing",
}


def _record_time(value: datetime | str | None) -> str:
    if not value:
        return "Uppgift saknas"
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return "Uppgift saknas"
    return local_admin_time(value)


def _related_url(endpoint: str, **values: Any) -> str | None:
    return url_for(endpoint, **values) if endpoint in current_app.view_functions else None


def _render(name: str, **context: Any) -> str:
    return render_template(
        f"admin_work_record_{name}.html",
        record_csrf=csrf_token(),
        mail_operation=token_urlsafe(24),
        record_time=_record_time,
        link_reason_max_length=companies.LINK_REASON_MAX_LENGTH,
        related_url=_related_url,
        admin_section=_NAVIGATION.get(context.get("listing", name)),
        application_statuses=_APPLICATION_STATUSES,
        application_types=_APPLICATION_TYPES,
        person_statuses=_PERSON_STATUSES,
        mail_statuses=_MAIL_STATUSES,
        **context,
    )


def _page(key: str = "page") -> int:
    return min(max(request.args.get(key, 1, type=int), 1), 100_000)


def _filters(list_name: str) -> dict[str, str]:
    filters = {
        key: request.args.get(key, "").strip()[:160]
        for key in _LISTS[list_name]
    }
    if list_name == "people" and (
        people.query_is_personnummer(filters["q"]) or _is_valid_hash(filters["q"])
    ):
        filters["q"] = ""
    if list_name == "companies":
        person_id = request.args.get("person", type=int)
        filters["person"] = str(person_id) if person_id and 0 < person_id <= 2_147_483_647 else ""
        if not filters["person"] or filters["person_kind"] != "pending":
            filters["person_kind"] = ""
    return filters


def _list_state(list_name: str) -> dict[str, str | int]:
    filters = {key: value for key, value in _filters(list_name).items() if value}
    page = _page()
    return {**filters, **({"page": page} if page > 1 else {})}


def _pager(endpoint: str, page: int, total: int, **args: Any) -> dict[str, Any]:
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    return {
        "page": page,
        "pages": pages,
        "previous": url_for(endpoint, **args, page=page - 1) if page > 1 else None,
        "next": url_for(endpoint, **args, page=page + 1) if page < pages else None,
    }


def _history(object_type: str, object_id: int | None) -> list[dict[str, Any]]:
    if object_id is None:
        return []
    table = admin_audit_log_table
    object_type_col = table.c.get("object_type")
    object_id_col = table.c.get("object_id")
    if object_type_col is None or object_id_col is None:
        return []
    statement = (
        select(table.c.admin, table.c.action, table.c.created_at, table.c.result)
        .where(object_type_col == object_type, object_id_col == object_id)
        .order_by(table.c.created_at.desc(), table.c.id.desc())
        .limit(10)
    )
    with get_engine().connect() as conn:
        return [dict(row) for row in conn.execute(statement).mappings()]


class _FormError(ValueError):
    status = 400


def _require_confirmation() -> None:
    if request.form.get("confirm") != "yes":
        raise _FormError("Bekräfta åtgärden innan du fortsätter.")


def _mail_operation() -> str:
    key = request.form.get("mail_operation", "")
    if not 16 <= len(key) <= 128 or not key.isascii():
        raise _FormError("Öppna formuläret på nytt och bekräfta utskicket.")
    return key


@overload
def _form_id(key: str, *, optional: Literal[False] = False) -> int: ...


@overload
def _form_id(key: str, *, optional: bool) -> int | None: ...


def _form_id(key: str, *, optional: bool = False) -> int | None:
    raw = request.form.get(key, "").strip()
    if optional and not raw:
        return None
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 10:
        raise _FormError("Ange ett giltigt internt ID.")
    value = int(raw)
    if not 0 < value <= 2_147_483_647:
        raise _FormError("Ange ett giltigt internt ID.")
    return value


def _error_fields(error: ValueError) -> dict[str, Any]:
    return {
        "error": str(error),
        "error_field": getattr(error, "field", None),
        "form": request.form,
        "failed_action": request.form.get("action"),
    }


@workspace.get("/admin/ansokningar")
def applications_list() -> str:
    values = _filters("applications")
    sort_options = {
        "newest": "Senast inkomna",
        "oldest": "Äldst först",
        "name": "Sökandens namn",
    }
    if values["sort"] not in sort_options:
        values["sort"] = "newest"
    if values["status"] not in _APPLICATION_STATUSES:
        values["status"] = ""
    if values["account_type"] not in _APPLICATION_TYPES:
        values["account_type"] = ""
    page = _page()
    rows, total = applications.list_applications(
        query=values["q"], status=values["status"],
        account_type=values["account_type"], sort=values["sort"],
        page=page, per_page=PAGE_SIZE, mail_deliveries=outbound_mail.mail_deliveries_table,
    )
    return _render(
        "list", heading="Ansökningar", listing="applications", rows=rows,
        total=total, filters=values, sorts=sort_options,
        pager=_pager("admin_work.applications_list", page, total, **values),
        state=_list_state("applications"),
    )


def _application_detail(application_id: int, **context: Any) -> str:
    item = applications.get_application(
        application_id, mail_deliveries=outbound_mail.mail_deliveries_table,
    )
    if item is None:
        abort(404)
    mail = None
    if mail_id := item.get("mail_id"):
        mail_items, _ = outbound_mail.list_mail_history(
            object_id=application_id, scope="application",
        )
        mail = next((row for row in mail_items if row["id"] == mail_id), None)
    return _render(
        "application", item=item, history=_history("application", application_id),
        mail=mail,
        state=_list_state("applications"), **context,
    )


def _queue_application_mail(conn: Any, kind: str, application_id: int) -> int | None:
    return outbound_mail.queue_application_mail(
        conn, application_id,
        activated_account_needed=kind in {"company_activation", "private_activation"},
    )


@workspace.route("/admin/ansokningar/<int:application_id>", methods=["GET", "POST"])
def application_detail(application_id: int) -> Any:
    if request.method == "POST":
        try:
            _require_confirmation()
            action = request.form.get("action")
            if action not in {"approved", "rejected"}:
                abort(400)
            result = applications.decide_application(
                application_id, action, request.form.get("reason", ""),
                actor_id=actor_id(), actor_name=actor_name(),
                queue_mail=_queue_application_mail,
            )
        except ApplicationNotFound:
            abort(404)
        except ApplicationAlreadyDecided as error:
            return _application_detail(application_id, **_error_fields(error)), 409
        except ValueError as error:
            return _application_detail(application_id, **_error_fields(error)), 400
        outcome = _dispatch(result["mail_id"])
        flash("Beslutet har sparats. " + _mail_feedback(outcome), "status")
        return redirect(url_for(
            "admin_work.application_detail", application_id=application_id,
            **_list_state("applications"),
        ), code=303)
    return _application_detail(application_id)


def _mail_feedback(result: Any) -> str:
    status = result.get("status") if isinstance(result, dict) else getattr(result, "state", result)
    feedback = {
        "accepted": "E-posttjänsten accepterade meddelandet.",
        "sent": "E-posttjänsten accepterade meddelandet.",
        "queued": "Utskicket har kölagts.",
        "pending": "Utskicket väntar på ett försök.",
        "failed": "Mejlutskicket misslyckades. Kontrollera utskicksstatus för återförsök.",
        "unknown": "Utskickets utfall är osäkert.",
        "uncertain": "Utskickets utfall är osäkert.",
        "skipped": "Inget utskick behövs i ärendet.",
        "disabled": "Utskicket är sparat. Utskick är för närvarande avstängda.",
        "obsolete": "Utskicket är inte längre aktuellt.",
        "changed": "Utskicket har ändrats. Granska aktuell information innan du fortsätter.",
    }
    return feedback.get(status, "Utskickets status visas i ärendet.")


def _dispatch(job_id: int | None) -> outbound_mail.DeliveryResult | str:
    if job_id is None:
        return "skipped"
    return outbound_mail.dispatch_mail(job_id, public_mail_url)


@workspace.get("/admin/konton")
def people_list() -> str:
    values = _filters("people")
    if values["status"] not in {"active", "pending", "aldre-epost"}:
        values["status"] = ""
    sort_options = {"name": "Namn A–Ö", "newest": "Senast registrerade ID"}
    if values["sort"] not in sort_options:
        values["sort"] = "name"
    page = _page()
    rows, total = people.list_people(
        query=values["q"], status=values["status"], sort=values["sort"],
        page=page, per_page=PAGE_SIZE,
    )
    return _render(
        "list", heading="Privatkonton", listing="people", rows=rows,
        total=total, filters=values, sorts=sort_options,
        pager=_pager("admin_work.people_list", page, total, **values),
        state=_list_state("people"),
    )


@workspace.route("/admin/konton/nytt", methods=["GET", "POST"])
def person_create() -> Any:
    values = certificates.common_upload_values()
    errors: dict[str, str] = {}
    rows: list[certificates.UploadRow] = []
    status = 200
    success = ""
    mail_url = ""
    if request.method == "POST":
        for key in ("name", "email", "personnummer"):
            values[key] = request.form.get(key, "")
        try:
            rows = certificates.upload_rows(optional=True)
            account = people.validate_standard_account(
                values["name"], values["email"], values["personnummer"],
            )
            blobs = certificates.prepare_account_uploads(rows, values, account.identity)
            if any(row.status == "error" for row in rows):
                raise certificates.InvalidUploadForm(certificates.InvalidUploadForm.FAILED_ROWS)
            pending_id, mail_id = people.create_standard_account(
                account, blobs=blobs, admin=actor_id(),
            )
        except certificates.InvalidUploadForm as exc:
            errors["__all__"] = exc.public_message()
            status = 400
        except people.PeopleError as exc:
            status = exc.status
            errors.update(_ACCOUNT_FIELD_ERRORS.get(
                (status, exc.field or ""),
                {"__all__": "Kontrollera kontouppgifterna och försök igen."},
            ))
        except Exception as exc:
            current_app.logger.error("Standardkontot kunde inte sparas (%s).", type(exc).__name__)
            errors["__all__"] = "Kontot kunde inte sparas. Försök igen."
            status = 500
        else:
            # Kontot och utskicket är redan sparade även om e-posttjänsten inte svarar.
            try:
                feedback = _mail_feedback(_dispatch(mail_id))
            except Exception as exc:
                current_app.logger.error("Okänd utskicksstatus (%s).", type(exc).__name__)
                feedback = "Kontrollera aktiveringsmejlets status under Utskick."
            success = f"Standardkontot skapades med {len(blobs)} intyg. {feedback}"
            mail_url = url_for(
                "admin_work.mail_history", kind="private_activation", object_id=pending_id,
            )
        response_format = request.accept_mimetypes.best_match(["text/html", "application/json"])
        if response_format == "application/json":
            if success:
                return jsonify(success=success, mail_url=mail_url)
            row_errors = {str(row.index): row.message for row in rows if row.status == "error"}
            return jsonify(errors=errors, row_errors=row_errors), status

    return render_template(
        "admin_work_record_person_new.html",
        values=values, errors=errors, upload_rows=rows, success=success, mail_url=mail_url,
        **certificates.upload_context(),
    ), status


@workspace.post("/admin/konton/sok")
def people_search() -> Any:
    query = request.form.get("q", "").strip()[:160]
    if people.query_is_personnummer(query) or _is_valid_hash(query):
        return render_template(
            "admin_work_error.html", message="Sök efter namn, e-post eller internt ID.",
            destination=url_for("admin_work.people_list"),
        ), 400
    state = {
        key: request.form.get(key, "").strip()[:160]
        for key in ("status", "sort")
    }
    return redirect(url_for("admin_work.people_list", q=query, **state), code=303)


@workspace.post("/admin/konton/personnummer")
def person_lookup() -> Any:
    return render_template(
        "admin_work_error.html", message="Sök efter namn, e-post eller internt ID.",
        destination=url_for("admin_work.people_list"),
    ), 410


def _person_detail(status: str, person_id: int, **context: Any) -> str:
    proposals_page = _page("proposals_page") if status == "active" else 1
    item = people.person_detail(status, person_id, proposals_page=proposals_page)
    if item is None:
        abort(404)
    return _render(
        "person", item=item, history=_history("person", item.get("audit_id")),
        tracked_messages=item["tracked_messages"],
        proposals_page=proposals_page,
        state=_list_state("people"), **context,
    )


def _change_note(
    object_type: str, object_id: int, action: str, *, status: str | None = None,
) -> None:
    if action == "note":
        people.add_note(
            object_type, object_id, status=status, author_id=actor_id(),
            admin=actor_name(), body=request.form.get("body", ""),
            follow_up=request.form.get("follow_up") == "yes",
        )
        flash("Den interna anteckningen har sparats.", "status")
    else:
        people.close_note(
            object_type, object_id, _form_id("note_id"), status=status, admin=actor_id(),
        )
        flash("Uppföljningen har markerats som klar.", "status")


@workspace.route(
    "/admin/konton/<any(active,pending):account_status>/<int:person_id>",
    methods=["GET", "POST"],
)
@workspace.get(
    "/admin/konton/<any(active,pending):kind>/<int:account_id>",
    endpoint="account_detail", build_only=True,
)
def person_detail(account_status: str, person_id: int) -> Any:
    status = account_status
    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if action == "contact":
                people.update_contact_name(
                    status, person_id, name=request.form.get("name", ""),
                    version=request.form.get("version", ""), admin=actor_id(),
                )
                flash("Namnet har sparats.", "status")
            elif action == "email":
                flash(email_changes.request_change(
                    status, person_id, request.form.get("email", ""),
                    actor=actor_id(), version=request.form.get("version", ""),
                ), "status")
            elif action == "delete":
                _require_confirmation()
                result = people.delete_person_with_notice(
                    status, person_id, version=request.form.get("version", ""),
                    admin=actor_id(), notify=request.form.get("notify_deletion") == "yes",
                )
                flash("Privatkontot har raderats.", "status")
                if feedback := _DELETION_NOTICE_FEEDBACK.get(result.notice_status):
                    flash(feedback, "status" if result.notice_status == "accepted" else "warning")
                return redirect(url_for(
                    "admin_work.people_list", **_list_state("people"),
                ), code=303)
            elif action in {"activation", "reset"}:
                _require_confirmation()
                mail = people.send_person_message(
                    status, person_id, action=action, admin=actor_id(),
                    request_key=_mail_operation(), version=request.form.get("version", ""),
                )
                job_id = mail.get("mail_id")
                flash(_mail_feedback(_dispatch(job_id) if isinstance(job_id, int) else mail), "status")
            else:
                abort(400)
        except (people.PeopleError, email_changes.EmailChangeError, _FormError) as error:
            return _person_detail(status, person_id, **_error_fields(error)), error.status
        return redirect(url_for(
            "admin_work.person_detail", account_status=status, person_id=person_id,
            **_list_state("people"),
        ), code=303)
    return _person_detail(status, person_id)


def _company_form_values(*keys: str) -> dict[str, str]:
    return {key: request.form.get(key, "") for key in keys}


@workspace.get("/admin/foretag")
def companies_list() -> str:
    values = _filters("companies")
    if values["status"] not in _COMPANY_STATUSES:
        values["status"] = ""
    sort_options = {"name": "Företagsnamn A–Ö", "newest": "Senast skapade"}
    if values["sort"] not in sort_options:
        values["sort"] = "name"
    page = _page()
    rows, total = companies.list_companies(
        q=values["q"], status=values["status"], sort=values["sort"],
        page=page, per_page=PAGE_SIZE,
    )
    return _render(
        "list", heading="Företag", listing="companies", rows=rows,
        total=total, filters=values, sorts=sort_options,
        company_statuses=_COMPANY_STATUSES,
        link_person=_link_person(values),
        pager=_pager("admin_work.companies_list", page, total, **values),
        state=_list_state("companies"),
    )


@workspace.get("/admin/foretag/aldre-inloggningar")
def legacy_company_logins() -> str:
    query = request.args.get("q", "").strip()[:160]
    page = _page()
    rows, total = legacy_logins.list_logins(q=query, page=page, per_page=PAGE_SIZE)
    filters = {"q": query} if query else {}
    return _render(
        "legacy_company_logins", query=query, rows=rows, company_statuses=_COMPANY_STATUSES,
        pager=_pager("admin_work.legacy_company_logins", page, total, **filters),
    )


def _legacy_login(account_status: str, login_id: int) -> dict[str, Any]:
    item = legacy_logins.get_login(account_status, login_id)
    if item is None:
        abort(404)
    return item


def _legacy_attachment_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(
        current_app.secret_key, salt="admin-anslut-fristaende-foretagsinloggning",
    )


def _preview_legacy_attachment(account_status: str, login_id: int) -> str:
    item = _legacy_login(account_status, login_id)
    if item["version"] != request.form.get("version") or not item["can_attach"]:
        raise companies.CompanyError("Inloggningen behöver granskas igen före anslutning.", 409)
    destination = legacy_logins.get_attach_target(request.form.get("orgnr", ""))
    confirmation = _legacy_attachment_signer().dumps({
        "actor": actor_id(),
        "status": account_status,
        "login_id": login_id,
        "version": item["version"],
        "company_id": destination["id"],
        "company_version": destination["version"],
    })
    return _render(
        "legacy_company_attach", item=item, destination=destination, confirmation=confirmation,
    )


def _attach_legacy_login(account_status: str, login_id: int) -> int:
    _require_confirmation()
    try:
        data = _legacy_attachment_signer().loads(
            request.form.get("attachment_confirmation", ""), max_age=600,
        )
    except BadData as error:
        raise _FormError("Granska företaget på nytt innan du bekräftar anslutningen.") from error
    if (
        not isinstance(data, dict)
        or data.get("actor") != actor_id()
        or data.get("status") != account_status
        or data.get("login_id") != login_id
    ):
        raise _FormError("Förhandsgranskningen gäller ett annat ärende.")
    company_id = data["company_id"]
    legacy_logins.attach_login(
        account_status, login_id, company_id, actor=actor_id(), version=data["version"],
        company_version=data["company_version"], reason=request.form.get("reason", ""),
    )
    return company_id


@workspace.route(
    "/admin/foretag/aldre-inloggningar/<any(active,pending):account_status>/<int:login_id>",
    methods=["GET", "POST"],
)
def legacy_company_login(account_status: str, login_id: int) -> Any:
    context: dict[str, Any] = {}
    status = 200
    if request.method == "POST":
        action = request.form.get("action")
        version = request.form.get("version", "")
        try:
            if action == "preview_attach":
                return _preview_legacy_attachment(account_status, login_id)
            if action == "attach":
                company_id = _attach_legacy_login(account_status, login_id)
                flash("Inloggningen har anslutits till företaget.", "status")
                return redirect(url_for(
                    "admin_work.company_detail", company_id=company_id, _anchor="inloggningar",
                ), code=303)
            if action in {"contact", "email"}:
                if action == "contact":
                    legacy_logins.update_login(
                        account_status, login_id, _company_form_values("name"),
                        actor=actor_id(), version=version,
                    )
                    flash("Namnet har sparats.", "status")
                else:
                    flash(email_changes.request_change(
                        f"legacy_{account_status}", login_id, request.form.get("email", ""),
                        actor=actor_id(), version=version,
                    ), "status")
                return redirect(url_for(
                    "admin_work.legacy_company_login", account_status=account_status,
                    login_id=login_id,
                ), code=303)
            if action == "delete":
                _require_confirmation()
                legacy_logins.delete_login(
                    account_status, login_id, actor=actor_id(), version=version,
                )
                flash("Den fristående företagsinloggningen har raderats.", "status")
                return redirect(url_for("admin_work.legacy_company_logins"), code=303)
            abort(400)
        except (companies.CompanyError, email_changes.EmailChangeError, _FormError) as error:
            context = _error_fields(error)
            status = error.status
    item = legacy_logins.get_login(account_status, login_id)
    if item is None:
        if status == 409 and context.get("failed_action") == "attach":
            return _render(
                "legacy_company_login", item=None,
                error="Inloggningen är inte längre fristående. Kontrollera företagens inloggningar.",
            ), 409
        abort(404)
    return _render(
        "legacy_company_login", item=item, company_statuses=_COMPANY_STATUSES,
        history=_history(f"company_login_{account_status}", login_id), **context,
    ), status


_COMPANY_FIELDS = ("name", "invoice_address", "invoice_contact", "invoice_reference")


def _link_person(state: Mapping[str, int | str]) -> dict[str, Any] | None:
    if (person := state.get("person")) and state.get("person_kind") != "pending":
        return companies.get_link_person(int(person))
    return None


@workspace.route("/admin/foretag/nytt", methods=["GET", "POST"])
def company_create() -> Any:
    if request.method == "POST":
        try:
            company_id = companies.create_company(
                _company_form_values(*_COMPANY_FIELDS, "orgnr", "login_name", "email"),
                actor=actor_id(),
            )
        except companies.CompanyError as error:
            return _render("company_new", **_error_fields(error)), error.status
        flash("Företaget har sparats. Aktiveringen hanteras från företagsdetaljen.", "status")
        return redirect(url_for("admin_work.company_detail", company_id=company_id), code=303)
    return _render("company_new")


def _company_detail(company_id: int, **context: Any) -> str:
    people_page, requests_page = _page("people_page"), _page("requests_page")
    proposals_page = _page("proposals_page")
    state = _list_state("companies")
    person = state.get("person")
    item = companies.get_company(
        company_id, people_page=people_page, requests_page=requests_page,
        per_page=PAGE_SIZE, proposals_page=proposals_page,
        person_id=int(person) if person else None, pending_person=state.get("person_kind") == "pending",
    )
    if item is None:
        abort(404)
    return _render(
        "company", item=item, company_statuses=_COMPANY_STATUSES,
        history=_history("company", company_id),
        notes=people.list_notes("company", company_id), state=state,
        people_page=people_page, requests_page=requests_page,
        proposals_page=proposals_page,
        page_size=PAGE_SIZE, link_statuses=_LINK_STATUSES, link_actions=_LINK_ACTIONS,
        link_person=_link_person(state),
        person_lookup_attempted=bool(request.args.get("person")),
        **context,
    )


def _move_signer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.secret_key, salt="admin-foretagskoppling-flytt")


def _preview_company_move(
    company_id: int, *, move: dict[str, Any] | None = None, **context: Any
) -> str:
    connection_id = move["connection_id"] if move else _form_id("connection_id")
    target_id = move["target_company_id"] if move else _form_id("target_company_id")
    version = move["connection_version"] if move else request.form.get("connection_version")
    people_page, requests_page = _page("people_page"), _page("requests_page")
    state = _list_state("companies")
    person = state.get("person")
    company = companies.get_company(
        company_id, people_page=people_page, requests_page=requests_page, per_page=PAGE_SIZE,
        person_id=int(person) if person else None, pending_person=state.get("person_kind") == "pending",
    )
    if company is None:
        abort(404)
    connection = next(
        (row for row in company["connections"] if row["id"] == connection_id), None
    )
    if connection is None or connection["version"] != version:
        raise companies.CompanyError("Kopplingen har ändrats. Öppna den igen.", 409)

    destination = companies.get_connection_destination(target_id)
    if connection["login_id"] == destination["login_id"]:
        raise _FormError("Välj ett företag med en annan portalinloggning.")
    selection = {
        "actor": actor_id(),
        "company": company_id,
        "connection_id": connection_id,
        "connection_version": connection["version"],
        "target_company_id": destination["company_id"],
        "target_login_id": destination["login_id"],
        "target_login_version": destination["login_version"],
    }
    if move is not None:
        # Behåll tidsgräns och mottagare även när bara motiveringen behöver rättas.
        if move != selection:
            raise companies.CompanyError("Mottagaren har ändrats. Granska flytten på nytt.", 409)
        confirmation = request.form["move_confirmation"]
    else:
        confirmation = _move_signer().dumps(selection)
    return _render(
        "company_move", item=company, connection=connection, destination=destination,
        confirmation=confirmation, state=state,
        people_page=people_page, requests_page=requests_page, **context,
    )


def _confirmed_company_move(company_id: int) -> dict[str, Any]:
    try:
        move = _move_signer().loads(request.form.get("move_confirmation", ""), max_age=600)
    except BadData as error:
        raise _FormError("Förhandsgranska flytten på nytt innan du bekräftar.") from error
    if (
        not isinstance(move, dict)
        or move.get("actor") != actor_id()
        or move.get("company") != company_id
    ):
        raise _FormError("Förhandsgranskningen gäller ett annat ärende.")
    return move


def _send_company_message(
    company_id: int, login_id: int, action: str,
) -> outbound_mail.DeliveryResult | str:
    request_key = _mail_operation()
    kind = f"company_{action}"
    with get_engine().begin() as conn:
        account_id = companies.company_mail_target(
            company_id, login_id, kind, conn=conn, version=request.form.get("version", ""),
        )
        try:
            job = outbound_mail.queue_account_mail(conn, kind, account_id, request_key=request_key)
        except ValueError as error:
            raise _FormError(str(error)) from error
    return _dispatch(job)


def _submit_company_move(company_id: int) -> tuple[str, int] | None:
    move = _confirmed_company_move(company_id)
    try:
        _require_confirmation()
        companies.change_connection(
            company_id, actor=actor_id(), operation="move",
            reason=request.form.get("reason", ""),
            connection_id=move["connection_id"], connection_version=move["connection_version"],
            target_company_id=move["target_company_id"], target_login_id=move["target_login_id"],
            target_login_version=move["target_login_version"],
        )
    except (companies.CompanyError, _FormError) as error:
        if isinstance(error, companies.CompanyError) and error.field != "reason":
            raise
        return _preview_company_move(company_id, move=move, **_error_fields(error)), error.status
    flash("Flyttförslaget väntar på privatkontots godkännande.", "status")
    return None


def _company_action(company_id: int, action: str) -> None:
    actor = actor_id()
    version = request.form.get("version", "")
    if action == "company":
        companies.update_company(
            company_id, _company_form_values(*_COMPANY_FIELDS),
            actor=actor, version=version,
        )
        flash("Företagets uppgifter har sparats.", "status")
    elif action == "login":
        companies.update_login_name(
            company_id, _form_id("login_id"), request.form.get("name", ""),
            actor=actor, version=version,
        )
        flash("Namnet har sparats.", "status")
    elif action == "login_email":
        flash(email_changes.request_change(
            "company", _form_id("login_id"), request.form.get("email", ""),
            company_id=company_id, actor=actor, version=version,
        ), "status")
    elif action == "add_login":
        companies.add_login(
            company_id, _company_form_values("name", "email"), actor=actor,
        )
        flash("Den nya företagsinloggningen har sparats.", "status")
    elif action == "delete_login":
        _require_confirmation()
        companies.delete_login(company_id, _form_id("login_id"), actor=actor, version=version)
        flash("Företagsinloggningen och dess åtkomst har tagits bort.", "status")
    elif action in {"add", "remove"}:
        _require_confirmation()
        companies.change_connection(
            company_id, actor=actor, operation=action,
            reason=request.form.get("reason", ""),
            person_id=_form_id("person_id", optional=action != "add"),
            person_version=request.form.get("person_version", "") if action == "add" else None,
            connection_id=_form_id("connection_id", optional=action == "add"),
            target_login_id=_form_id("target_login_id", optional=action != "add"),
            target_login_version=(
                request.form.get("target_login_version", "") if action == "add" else None
            ),
            connection_version=request.form.get("connection_version", ""),
        )
        flash(
            "Kopplingsförslaget väntar på privatkontots godkännande." if action == "add"
            else "Kopplingen och företagets åtkomst har tagits bort.",
            "status",
        )
    elif action in {"approve", "reject"}:
        _require_confirmation()
        source = request.form.get("source", "")
        job_id = companies.resolve_request(
            company_id, source, _form_id("request_id"),
            actor=actor, decision=action, reason=request.form.get("reason", ""),
            request_version=request.form.get("request_version", ""),
            login_id=_form_id("login_id", optional=action != "approve"),
            target_login_version=(
                request.form.get("target_login_version", "") if action == "approve" else None
            ),
            queue_mail=outbound_mail.queue_organization_link_mail,
        )
        flash(
            (
                "Kopplingsförslaget väntar på privatkontots godkännande."
                if source == "company" and action == "approve"
                else "Kopplingsärendet har handlagts."
            )
            + (f" {_mail_feedback(_dispatch(job_id))}" if job_id is not None else ""),
            "status",
        )
    elif action == "withdraw_proposal":
        _require_confirmation()
        companies.withdraw_link_proposal(company_id, _form_id("proposal_id"), actor=actor)
        flash("Kopplingsförslaget har återkallats.", "status")
    elif action in {"activation", "reset"}:
        _require_confirmation()
        result = _send_company_message(company_id, _form_id("login_id"), action)
        flash(_mail_feedback(result), "status")
    elif action in {"note", "close_note"}:
        _change_note("company", company_id, action)
    else:
        abort(400)


@workspace.route("/admin/foretag/<int:company_id>", methods=["GET", "POST"])
def company_detail(company_id: int) -> Any:
    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if action == "preview_move":
                return _preview_company_move(company_id)
            if action == "delete":
                _require_confirmation()
                companies.delete_company(
                    company_id, actor=actor_id(), version=request.form.get("version", ""),
                )
                flash("Företaget och dess åtkomst har tagits bort.", "status")
                return redirect(url_for(
                    "admin_work.companies_list", **_list_state("companies"),
                ), code=303)
            if action == "move":
                invalid_move = _submit_company_move(company_id)
                if invalid_move:
                    return invalid_move
            else:
                _company_action(company_id, action)
        except (companies.CompanyError, people.PeopleError, email_changes.EmailChangeError, _FormError) as error:
            if error.status == 404:
                abort(404)
            return _company_detail(company_id, **_error_fields(error)), error.status
        return redirect(url_for(
            "admin_work.company_detail", company_id=company_id,
            **_list_state("companies"), people_page=_page("people_page"),
            requests_page=_page("requests_page"),
        ), code=303)
    return _company_detail(company_id)


def _billing_filters() -> tuple[dict[str, str], dict[str, str]]:
    values = _filters("billing")
    sorts = {"name": "Företagsnamn A–Ö", "orgnr": "Organisationsnummer", "newest": "Senast skapade"}
    if values["sort"] not in sorts:
        values["sort"] = "name"
    return values, sorts


@workspace.get("/admin/fakturering")
def billing_list() -> str:
    values, sorts = _billing_filters()
    page = _page()
    rows, total = companies.list_billing(
        q=values["q"], missing_only=values["missing"] == "yes", sort=values["sort"],
        page=page, per_page=PAGE_SIZE,
    )
    return _render(
        "list", heading="Faktureringsunderlag", listing="billing", rows=rows,
        total=total, filters=values, sorts=sorts,
        pager=_pager("admin_work.billing_list", page, total, **values),
        state=_list_state("billing"), retrieved_at=datetime.now(timezone.utc),
    )


@workspace.get("/admin/fakturering/export")
def billing_export() -> Response:
    values, _ = _billing_filters()
    csv = companies.billing_csv(
        q=values["q"], missing_only=values["missing"] == "yes", sort=values["sort"],
    )
    return Response(
        stream_with_context(csv), mimetype="text/csv",
        headers={
            "Content-Disposition": 'attachment; filename="faktureringsunderlag.csv"',
            "Cache-Control": "no-store",
        },
    )


@workspace.get("/admin/fakturering/<int:company_id>")
def billing_detail(company_id: int) -> str:
    item = companies.get_company(company_id, per_page=1)
    if item is None:
        abort(404)
    page = _page("billing_page")
    rows, total = companies.get_billing_people(company_id, page=page, per_page=PAGE_SIZE)
    return _render(
        "billing", item=item, rows=rows, total=total, page=page,
        pages=max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE),
        state=_list_state("billing"), retrieved_at=datetime.now(timezone.utc),
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
