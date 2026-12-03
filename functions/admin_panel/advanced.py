from __future__ import annotations

import logging

from flask import Response, jsonify, redirect, render_template, request, session
from sqlalchemy.exc import SQLAlchemyError

from functions.table_admin import (
    ADVANCED_INPUT_MESSAGES,
    AdvancedInputError,
    StaleTableRow,
    UnknownAdvancedTable,
    fetch_table_rows,
    get_table_schema,
    list_advanced_tables,
    update_table_row,
)

from .http import _require_admin, _safe_user_error, blueprint

logger = logging.getLogger(__name__)


def _error(message: str, status: int) -> tuple[Response, int]:
    return jsonify({"status": "error", "message": message}), status


@blueprint.get("/admin/avancerat")
def admin_advanced():
    if not session.get("admin_logged_in"):
        return redirect("/login_admin")
    return render_template("admin_advanced.html", tables=list_advanced_tables())


@blueprint.get("/admin/advanced/api/schema/<table_name>")
def admin_advanced_schema(table_name: str):
    _require_admin()
    try:
        schema = get_table_schema(table_name)
    except UnknownAdvancedTable:
        return _error("Okänd tabell.", 404)
    return jsonify({"status": "success", "schema": schema})


@blueprint.post("/admin/advanced/api/rows/<table_name>/sok")
@blueprint.get("/admin/advanced/api/rows/<table_name>")
def admin_advanced_rows(table_name: str):
    _require_admin()
    if "sok" in request.args:
        return _error("Sök via formuläret i Avancerat.", 400)
    search = ""
    if request.method == "POST":
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or set(payload) != {"search"}:
            return _error("Ange ett sökvärde.", 400)
        search = payload["search"]
    try:
        page = int(request.args.get("page", "1"))
        limit = int(request.args.get("limit", "50"))
    except ValueError:
        return _error("Ange ett giltigt sidnummer och antal poster.", 400)
    try:
        rows, has_next = fetch_table_rows(
            table_name,
            search,
            limit,
            page=page,
            sort=request.args.get("sort", "id"),
            direction=request.args.get("direction", "asc"),
        )
    except UnknownAdvancedTable:
        return _error("Okänd tabell.", 404)
    except AdvancedInputError as exc:
        return _error(_safe_user_error(
            str(exc), ADVANCED_INPUT_MESSAGES, "Kontrollera sökfälten och försök igen.",
        ), 400)
    except (ValueError, SQLAlchemyError) as exc:
        logger.error("Kunde inte läsa tabellposter i Avancerat (%s).", type(exc).__name__)
        return _error("Kunde inte läsa poster. Försök igen.", 503)
    return jsonify(
        {"status": "success", "rows": rows, "page": page, "per_page": limit, "has_next": has_next}
    )


@blueprint.post("/admin/advanced/api/rows/<table_name>")
def admin_advanced_create(table_name: str):
    _require_admin()
    return _error("Skapa poster via respektive arbetsvy.", 405)


@blueprint.put("/admin/advanced/api/rows/<table_name>/<int:row_id>")
def admin_advanced_update(table_name: str, row_id: int):
    admin = _require_admin()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"revision", "values"}:
        return _error("Välj posten från tabellen innan du sparar.", 400)
    try:
        row = update_table_row(
            table_name, row_id, payload["values"], revision=payload["revision"], admin=admin
        )
    except UnknownAdvancedTable:
        return _error("Okänd tabell.", 404)
    except StaleTableRow:
        return _error("Posten har ändrats. Ladda om den innan du sparar.", 409)
    except AdvancedInputError as exc:
        return _error(_safe_user_error(
            str(exc), ADVANCED_INPUT_MESSAGES, "Kontrollera uppgifterna och försök igen.",
        ), 400)
    except (ValueError, SQLAlchemyError) as exc:
        logger.error("Kunde inte spara en tabellpost i Avancerat (%s).", type(exc).__name__)
        return _error("Det gick inte att spara posten. Försök igen.", 503)
    if row is None:
        return _error("Posten hittades inte.", 404)
    return jsonify({"status": "success", "row": row})


@blueprint.delete("/admin/advanced/api/rows/<table_name>/<int:row_id>")
def admin_advanced_delete(table_name: str, row_id: int):
    _require_admin()
    return _error("Radera poster via respektive arbetsvy.", 405)


# Copyright (c) Liam Suorsa and Mika Suorsa
