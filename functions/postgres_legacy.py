"""Återställ förlorade tabellregler i äldre PostgreSQL-kopior."""

from collections import defaultdict

from sqlalchemy import MetaData, Table, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import DDL


# Frys reglerna för tabellerna till och med 0025. Första nyckeln är primärnyckeln.
_KEYS = {
    "admin_audit_log": (("id",),),
    "application_requests": (("id",),),
    "companies": (("id",), ("orgnr",)),
    "company_users": (("id",), ("email", "role")),
    "internal_activations": (("id",), ("pending_user_id",), ("invitation_id",)),
    "internal_certificate_import_operations": (("idempotency_key",),),
    "internal_certificate_imports": (("id",),),
    "organization_link_requests": (("id",), ("orgnr_normalized", "user_personnummer")),
    "password_resets": (("id",), ("token_hash",)),
    "pending_supervisors": (("id",), ("email",)),
    "pending_users": (("id",), ("personnummer",)),
    "schema_migrations": (("id",), ("version",)),
    "supervisor_connections": (("id",), ("supervisor_email", "user_personnummer")),
    "supervisor_link_requests": (("id",), ("supervisor_email", "user_personnummer")),
    "supervisor_password_resets": (("id",), ("token_hash",)),
    "supervisors": (("id",), ("email",)),
    "user_pdfs": (("id",),),
    "users": (("id",), ("email",), ("personnummer",)),
}

_CREATED = {"created_at": "CURRENT_TIMESTAMP"}
_UPDATED = {**_CREATED, "updated_at": "CURRENT_TIMESTAMP"}
_REQUEST = {**_UPDATED, "status": "'pending'"}
_DEFAULTS = {
    "admin_audit_log": _CREATED,
    "application_requests": _REQUEST,
    "companies": _UPDATED,
    "company_users": _UPDATED,
    "internal_certificate_import_operations": _CREATED,
    "organization_link_requests": _REQUEST,
    "password_resets": _CREATED,
    "pending_supervisors": _CREATED,
    "pending_users": {"orgnr_normalized": "''"},
    "schema_migrations": {"applied_at": "CURRENT_TIMESTAMP"},
    "supervisor_connections": _CREATED,
    "supervisor_link_requests": _CREATED,
    "supervisor_password_resets": _CREATED,
    "supervisors": _CREATED,
    "user_pdfs": {
        "uploaded_at": "CURRENT_TIMESTAMP",
        "original_filename": "FALSE",
        "categories": "''",
        "note": "''",
    },
    "users": {"orgnr_normalized": "''"},
}


def _column_changes(name: str, columns: list[tuple[str, bool, bool]]) -> list[str]:
    defaults = _DEFAULTS.get(name, {})
    required = set(_KEYS[name][0])
    if name == "internal_activations":
        required.add("state")
    if name == "internal_certificate_import_operations":
        required.update(("fingerprint", "import_id"))

    changes = []
    for column, not_null, has_default in columns:
        if column in required and not not_null:
            changes.append(f"ALTER COLUMN {column} SET NOT NULL")
        if column in defaults and not has_default:
            changes.append(f"ALTER COLUMN {column} SET DEFAULT {defaults[column]}")
    return changes


def _table_changes(conn: Connection) -> dict[str, list[str]]:
    columns: dict[str, list[tuple[str, bool, bool]]] = defaultdict(list)
    for name, column, not_null, has_default in conn.execute(text("""
        SELECT t.relname, a.attname, a.attnotnull, a.atthasdef OR a.attidentity <> ''
        FROM pg_class t JOIN pg_attribute a ON a.attrelid = t.oid
        WHERE t.relname::text = ANY(:names) AND pg_table_is_visible(t.oid)
          AND t.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
    """), {"names": list(_KEYS)}):
        columns[name].append((column, not_null, has_default))

    # Partiella index skyddar inte alla rader. INCLUDE-kolumner ingår inte i nyckeln.
    primary = set()
    existing: dict[str, set[frozenset[str]]] = defaultdict(set)
    for name, is_primary, immediate, keys in conn.execute(text("""
        SELECT t.relname, i.indisprimary, i.indimmediate, array_agg(a.attname::text)
        FROM pg_index i
        JOIN pg_class t ON t.oid = i.indrelid
        CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(num, pos)
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.num
        WHERE t.relname::text = ANY(:names) AND pg_table_is_visible(t.oid)
          AND k.pos <= i.indnkeyatts AND i.indisunique AND i.indisvalid
          AND i.indpred IS NULL AND i.indexprs IS NULL
        GROUP BY t.relname, i.indexrelid, i.indisprimary, i.indimmediate
    """), {"names": list(_KEYS)}):
        if is_primary:
            primary.add(name)
        if immediate:
            existing[name].add(frozenset(keys))

    changes = {}
    for name in sorted(columns):
        changes[name] = _column_changes(name, columns[name])
        for position, key in enumerate(_KEYS[name]):
            if frozenset(key) not in existing[name]:
                kind = "PRIMARY KEY" if position == 0 and name not in primary else "UNIQUE"
                changes[name].append(f"ADD {kind} ({', '.join(key)})")
    return changes


def restore_legacy_constraints(conn: Connection) -> None:
    # Kör inom migreringens låsta transaktion. Ändra aldrig befintliga rader.
    if conn.dialect.name != "postgresql":
        return
    tables = MetaData()
    for name, changes in _table_changes(conn).items():
        if not changes:
            continue
        ddl = DDL("ALTER TABLE %(fullname)s %(changes)s", context={"changes": ", ".join(changes)})
        try:
            conn.execute(ddl.against(Table(name, tables)))
        except IntegrityError:
            raise RuntimeError(
                f"Kan inte återställa tabellreglerna för {name}. "
                "Kontrollera dubbletter och saknade värden mot en verifierad backup."
            ) from None


# Copyright (c) Liam Suorsa and Mika Suorsa
