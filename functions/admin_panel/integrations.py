from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re

from flask import abort, render_template, request
from sqlalchemy import and_, func, or_, select
from werkzeug.datastructures import MultiDict

from functions.database import (
    certificate_import_errors_table,
    certificate_import_operations_table,
    certificate_imports_table,
    get_engine,
    pending_users_table,
    user_pdfs_table,
    users_table,
)
from functions.internal_activation import internal_activations_table

from .http import _require_admin, blueprint
from .list_context import list_reference, remember_list, restore_list


_PAGE_SIZE = 25
_IMPORT_SEARCH = re.compile(r"[0-9a-fA-F-]{1,36}")
_ACTIVATION_LABELS = {
    "koat": "Köad",
    "accepterat_av_smtp": "Accepterad av e-postservern",
    "misslyckat": "Misslyckad",
    "ej_aktuellt": "Ej aktuell",
}
_ACTIVATION_ERRORS = {
    "smtp_konfigurationsfel": "E-postkonfigurationen behöver ses över.",
    "smtp_mottagare_avvisad": "E-postservern avvisade mottagaren.",
    "smtp_utskicksfel": "E-postservern kunde inte ta emot utskicket.",
}
_IMPORT_ERRORS = {
    "ateranvand_nyckel": "En tidigare idempotensnyckel återanvändes för andra uppgifter.",
    "filnamn_finns": "Ett intyg med det filnamnet finns redan.",
    "intyg_hittades_inte": "Intyget kunde inte hittas.",
    "kontokonflikt": "Personnummer och e-post matchar olika kontouppgifter.",
    "ogiltigt_falt": "Ett importfält hade ogiltigt innehåll.",
    "pdf_blockerad": "Säkerhetsskannern blockerade PDF-filen.",
    "saknat_falt": "Ett obligatoriskt fält saknades.",
    "skanning_otillganglig": "PDF-skanningen var tillfälligt otillgänglig.",
    "versionskonflikt": "Intyget hade en annan version än anropet angav.",
}


@blueprint.route("/admin/integrationer", methods=["GET", "POST"])
def admin_integrations():
    _require_admin()
    restored = restore_list("integrationer") if request.method == "GET" else None
    if restored is not None:
        filters = MultiDict(restored)
    else:
        filters = request.form if request.method == "POST" else request.args
    requested = filters.get("sok", "").strip()
    if requested and not _IMPORT_SEARCH.fullmatch(requested):
        abort(400, description="Ange ett import-ID eller intygs-ID.")
    status = filters.get("status", "")
    if status not in {"saknas", "aktivering", "mottagare"}:
        status = ""
    order = "aldst" if filters.get("sortering") == "aldst" else ""
    raw_page = request.args.get("sida", type=int) if restored else None
    raw_error_page = request.args.get("fel_sida", type=int) if restored else None
    page = max(1, min(100_000, raw_page or filters.get("sida", 1, type=int)))
    error_page = max(1, min(100_000, raw_error_page or filters.get("fel_sida", 1, type=int)))
    state = {
        "sok": requested, "status": status, "sortering": order,
        "sida": str(page), "fel_sida": str(error_page),
    }
    list_ref = (
        list_reference("integrationer") if restored == state
        else remember_list("integrationer", state)
    )
    imports = certificate_imports_table.c
    operations = certificate_import_operations_table.c
    pdfs = user_pdfs_table.c
    active = users_table.c
    pending = pending_users_table.c
    activation = internal_activations_table.c
    history = (
        select(
            operations.import_id,
            func.min(operations.created_at).label("first_import"),
            func.max(operations.created_at).label("last_operation"),
        )
        .group_by(operations.import_id)
        .subquery()
    )
    statement = (
        select(
            imports.id,
            imports.pdf_id,
            imports.version,
            imports.activation_id.is_not(None).label("has_activation"),
            history.c.first_import,
            history.c.last_operation,
            pdfs.filename,
            active.id.label("active_account_id"),
            pending.id.label("pending_account_id"),
            func.coalesce(active.username, pending.username).label("recipient"),
            activation.state.label("activation_state"),
            activation.error_code,
            activation.attempts,
        )
        .select_from(certificate_imports_table)
        .outerjoin(history, history.c.import_id == imports.id)
        .outerjoin(
            user_pdfs_table, and_(pdfs.id == imports.pdf_id, pdfs.internal_import_id == imports.id)
        )
        .outerjoin(users_table, active.personnummer == pdfs.personnummer)
        .outerjoin(pending_users_table, pending.personnummer == pdfs.personnummer)
        .outerjoin(internal_activations_table, activation.id == imports.activation_id)
    )
    if requested:
        matching = imports.id.icontains(requested, autoescape=True)
        if requested.isascii() and requested.isdigit() and int(requested) <= 2_147_483_647:
            matching = or_(matching, imports.pdf_id == int(requested))
        statement = statement.where(matching)
    if status == "saknas":
        statement = statement.where(pdfs.id.is_(None))
    elif status == "aktivering":
        statement = statement.where(activation.state == "misslyckat")
    elif status == "mottagare":
        statement = statement.where(pdfs.id.is_not(None), active.id.is_(None), pending.id.is_(None))
    if order == "aldst":
        statement = statement.order_by(history.c.first_import.asc().nulls_last(), imports.id)
    else:
        statement = statement.order_by(history.c.first_import.desc().nulls_last(), imports.id)
    with get_engine().connect() as conn:
        rows = (
            conn.execute(statement.offset((page - 1) * _PAGE_SIZE).limit(_PAGE_SIZE + 1))
            .mappings()
            .all()
        )
        errors = (
            conn.execute(
                select(certificate_import_errors_table)
                .where(
                    certificate_import_errors_table.c.hour
                    >= datetime.now(timezone.utc) - timedelta(days=30)
                )
                .order_by(
                    certificate_import_errors_table.c.hour.desc(),
                    certificate_import_errors_table.c.code,
                    certificate_import_errors_table.c.operation,
                )
                .offset((error_page - 1) * _PAGE_SIZE)
                .limit(_PAGE_SIZE + 1)
            )
            .mappings()
            .all()
        )
    return render_template(
        "admin_integrations.html",
        imports=rows[:_PAGE_SIZE],
        requested=requested,
        status=status,
        order=order,
        page=page,
        has_next=len(rows) > _PAGE_SIZE,
        list_ref=list_ref,
        activation_labels=_ACTIVATION_LABELS,
        activation_errors=_ACTIVATION_ERRORS,
        import_errors=errors[:_PAGE_SIZE],
        error_page=error_page,
        errors_have_next=len(errors) > _PAGE_SIZE,
        error_messages=_IMPORT_ERRORS,
    )


# Copyright (c) Liam Suorsa and Mika Suorsa
