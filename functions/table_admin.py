from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date
from typing import Any, Mapping

from sqlalchemy import Date, String, Table, or_, select, update

from course_categories import list_course_categories, normalize_category_slugs
from functions.admin import log_admin_action
from functions.database import (
    companies_table,
    get_engine,
    pending_supervisors_table,
    pending_users_table,
    supervisors_table,
    user_pdfs_table,
    users_table,
)
from functions.organization_links import update_organization_request_contact_details
from functions.private_account_lock import lock_private_account_writes


@dataclass(frozen=True)
class _Field:
    label: str
    editable: bool = False
    max_length: int | None = None


@dataclass(frozen=True)
class _TableView:
    table: Table
    label: str
    fields: Mapping[str, _Field]


_ID = _Field("Rad-ID")
_ACCOUNT_NAME = _Field("Namn", editable=True, max_length=255)

# Lägg bara till fält som får läsas i webbläsaren. Systemfält och relationer
# följer sina ordinarie arbetsflöden.
_VIEWS = {
    view.table.name: view
    for view in (
        _TableView(users_table, "Standardkonton", {"id": _ID, "username": _ACCOUNT_NAME}),
        _TableView(
            pending_users_table,
            "Väntande standardkonton",
            {"id": _ID, "username": _ACCOUNT_NAME},
        ),
        _TableView(supervisors_table, "Företagskonton", {"id": _ID, "name": _Field("Namn")}),
        _TableView(
            pending_supervisors_table,
            "Väntande företagskonton",
            {"id": _ID, "name": _Field("Namn")},
        ),
        _TableView(
            companies_table,
            "Företag",
            {
                "id": _ID,
                "name": _Field("Företagsnamn", editable=True, max_length=255),
                "orgnr": _Field("Organisationsnummer"),
                "invoice_address": _Field("Fakturaadress", editable=True, max_length=1000),
                "invoice_contact": _Field("Fakturakontakt", editable=True, max_length=255),
                "invoice_reference": _Field("Fakturamärkning", editable=True, max_length=255),
            },
        ),
        _TableView(
            user_pdfs_table,
            "Intyg",
            {
                "id": _ID,
                "filename": _Field("Filnamn"),
                "categories": _Field("Kategorier", editable=True, max_length=1000),
                "note": _Field("Anteckning", editable=True, max_length=2000),
                "expires_on": _Field("Giltigt till", editable=True),
            },
        ),
    )
}
_MAX_ID = 2_147_483_647

_EDITABLE_FIELDS = {
    field for view in _VIEWS.values() for field in view.fields.values() if field.editable
}
ADVANCED_INPUT_MESSAGES = {
    "Ange mellan 1 och 100 poster per sida.",
    "Ange ett giltigt sidnummer.",
    "Ogiltig sortering.",
    "Sökningen måste vara text med högst 200 tecken.",
    "Ange minst ett fält att uppdatera.",
    "Ett eller flera fält får inte ändras här.",
    "Ange giltighetsdatum som ÅÅÅÅ-MM-DD.",
    "Välj posten från tabellen innan du sparar.",
    "Ange endast giltiga intygskategorier.",
} | {
    f"Ange text i fältet {field.label.lower()}." for field in _EDITABLE_FIELDS
} | {
    f"{field.label} får innehålla högst {field.max_length} tecken."
    for field in _EDITABLE_FIELDS if field.max_length is not None
} | {
    f"Ange {field.label.lower()}."
    for view in _VIEWS.values() for name, field in view.fields.items()
    if name in {"name", "username"} and field.editable
}


class UnknownAdvancedTable(ValueError):
    pass


class StaleTableRow(ValueError):
    pass


class AdvancedInputError(ValueError):
    pass


def list_advanced_tables() -> dict[str, str]:
    return {name: view.label for name, view in _VIEWS.items()}


def _get_view(table_name: str) -> _TableView:
    view = _VIEWS.get(table_name)
    if view is None:
        raise UnknownAdvancedTable("Okänd tabell.")
    return view


def get_table_schema(table_name: str) -> list[dict[str, Any]]:
    view = _get_view(table_name)
    choices = []
    if "categories" in view.fields:
        active = {slug for slug, _ in list_course_categories()}
        choices = [
            {"value": slug, "label": label, "active": slug in active}
            for slug, label in list_course_categories(include_inactive=True)
        ]
    return [
        {
            "name": name,
            "label": field.label,
            "type": type(view.table.c[name].type).__name__,
            "nullable": view.table.c[name].nullable,
            "primary_key": view.table.c[name].primary_key,
            "editable": field.editable,
            "max_length": field.max_length,
            **(
                {"choices": choices}
                if name == "categories"
                else {}
            ),
        }
        for name, field in view.fields.items()
    ]


def _wire_row(table_name: str, values: Mapping[str, Any]) -> dict[str, Any]:
    row = {
        key: value.isoformat() if isinstance(value, date) else value
        for key, value in values.items()
    }
    snapshot = json.dumps([table_name, row], sort_keys=True, ensure_ascii=False)
    row["revision"] = hashlib.sha256(snapshot.encode("utf-8")).hexdigest()
    return row


def fetch_table_rows(
    table_name: str,
    search: str = "",
    limit: int = 50,
    *,
    page: int = 1,
    sort: str = "id",
    direction: str = "asc",
) -> tuple[list[dict[str, Any]], bool]:
    view = _get_view(table_name)
    if type(limit) is not int or not 1 <= limit <= 100:
        raise AdvancedInputError("Ange mellan 1 och 100 poster per sida.")
    if type(page) is not int or not 1 <= page <= _MAX_ID:
        raise AdvancedInputError("Ange ett giltigt sidnummer.")
    if not isinstance(sort, str) or sort not in view.fields or direction not in ("asc", "desc"):
        raise AdvancedInputError("Ogiltig sortering.")
    if not isinstance(search, str) or len(search) > 200 or "\0" in search:
        raise AdvancedInputError("Sökningen måste vara text med högst 200 tecken.")

    columns = [view.table.c[name] for name in view.fields]
    stmt = select(*columns)
    search = search.strip()
    if search:
        conditions = [
            column.icontains(search, autoescape=True)
            for column in columns
            if isinstance(column.type, String)
        ]
        if search.isascii() and search.isdecimal():
            target_id = int(search)
            if 1 <= target_id <= _MAX_ID:
                conditions.append(view.table.c.id == target_id)
        stmt = stmt.where(or_(*conditions))

    sort_column = view.table.c[sort]
    sort_order = sort_column.desc() if direction == "desc" else sort_column.asc()
    stmt = stmt.order_by(sort_order)
    if sort != "id":
        stmt = stmt.order_by(view.table.c.id.asc())
    stmt = stmt.limit(limit + 1).offset((page - 1) * limit)
    with get_engine().connect() as conn:
        rows = conn.execute(stmt).mappings().all()
    return [_wire_row(table_name, row) for row in rows[:limit]], len(rows) > limit


def _prepare_values(view: _TableView, values: object) -> dict[str, Any]:
    if not isinstance(values, dict) or not values:
        raise AdvancedInputError("Ange minst ett fält att uppdatera.")
    if any(name not in view.fields or not view.fields[name].editable for name in values):
        raise AdvancedInputError("Ett eller flera fält får inte ändras här.")

    prepared: dict[str, Any] = {}
    for name, value in values.items():
        column = view.table.c[name]
        field = view.fields[name]
        if value is None and column.nullable:
            prepared[name] = None
            continue
        if not isinstance(value, str) or "\0" in value:
            raise AdvancedInputError(f"Ange text i fältet {field.label.lower()}.")
        cleaned = value.strip()
        if isinstance(column.type, Date):
            try:
                parsed_date = date.fromisoformat(cleaned)
                if parsed_date.isoformat() != cleaned:
                    raise ValueError
            except ValueError:
                raise AdvancedInputError("Ange giltighetsdatum som ÅÅÅÅ-MM-DD.") from None
            prepared[name] = parsed_date
            continue
        if field.max_length is not None and len(cleaned) > field.max_length:
            raise AdvancedInputError(f"{field.label} får innehålla högst {field.max_length} tecken.")
        if name in ("name", "username") and not cleaned:
            raise AdvancedInputError(f"Ange {field.label.lower()}.")
        prepared[name] = None if column.nullable and not cleaned else cleaned
    return prepared


def update_table_row(
    table_name: str,
    row_id: int,
    values: object,
    *,
    revision: object,
    admin: str,
) -> dict[str, Any] | None:
    view = _get_view(table_name)
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{64}", revision):
        raise AdvancedInputError("Välj posten från tabellen innan du sparar.")
    assignments = _prepare_values(view, values)
    if not 1 <= row_id <= _MAX_ID:
        return None

    table = view.table
    selected_row = select(*(table.c[name] for name in view.fields)).where(table.c.id == row_id)
    engine = get_engine()
    private_identity = None
    with engine.connect() as conn:
        current = conn.execute(selected_row).mappings().one_or_none()
        if current is not None and table in (users_table, pending_users_table):
            private_identity = conn.scalar(select(table.c.personnummer).where(table.c.id == row_id))
            if private_identity is None:
                raise StaleTableRow("Posten har ändrats. Ladda om den innan du sparar.")
    if current is None:
        return None
    row = _wire_row(table_name, current)
    if row["revision"] != revision:
        raise StaleTableRow("Posten har ändrats. Ladda om den innan du sparar.")

    if "categories" in assignments:
        requested = [slug.strip() for slug in assignments["categories"].split(",") if slug.strip()]
        previous = set(current["categories"].split(","))
        available = set(normalize_category_slugs(requested))
        if any(slug not in previous and slug not in available for slug in requested):
            raise AdvancedInputError("Ange endast giltiga intygskategorier.")
        assignments["categories"] = ",".join(dict.fromkeys(requested))

    changes = {name: value for name, value in assignments.items() if current[name] != value}
    if not changes:
        return row

    # Villkoren jämför den tidigare lästa raden även om en skrivning sker efter läsningen.
    # Läsningen använder en egen anslutning för att undvika att uppgradera ett läslås i SQLite.
    matching_snapshot = [table.c[name].is_not_distinct_from(value) for name, value in current.items()]
    with engine.begin() as conn:
        if private_identity is not None:
            lock_private_account_writes(conn, private_identity)
            matching_snapshot.append(table.c.personnummer == private_identity)
        result = conn.execute(update(table).where(*matching_snapshot).values(**changes))
        if result.rowcount != 1:
            raise StaleTableRow("Posten har ändrats. Ladda om den innan du sparar.")
        if private_identity is not None and "username" in changes:
            update_organization_request_contact_details(
                private_identity, changes["username"], user_email=None, conn=conn
            )
        log_admin_action(
            admin,
            "uppdaterade post",
            f"tabell={table_name}, id={row_id}, fält={','.join(sorted(changes))}",
            conn=conn,
        )
        updated = conn.execute(selected_row).mappings().one()
    return _wire_row(table_name, updated)


# Copyright (c) Liam Suorsa and Mika Suorsa
