# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

import importlib.util
import os
import re
import secrets
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from urllib.parse import quote_plus
from uuid import uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    case,
    cast,
    create_engine as sqlalchemy_create_engine,
    event,
    false,
    func,
    insert,
    inspect,
    select,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.engine.url import make_url
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.pool import StaticPool
from sqlalchemy.schema import CreateIndex, DDL

from config_loader import is_dev_mode, load_environment
from course_categories import migrate_legacy_category_slugs
from functions.logging import configure_module_logger, mask_sql_parameters


logger = configure_module_logger(__name__)

if importlib.util.find_spec("pysqlite3") is not None:
    import sys

    import pysqlite3 as sqlite3

    sys.modules["sqlite3"] = sqlite3


load_environment()

APP_ROOT = str(Path(__file__).resolve().parent.parent)
logger.debug("Application root directory: %s", APP_ROOT)

metadata = MetaData()
SQL_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

pending_users_table = Table(
    "pending_users",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("username", String, nullable=False),
    Column("email", String, nullable=False),
    Column("personnummer", String, nullable=False, unique=True),
    Column("orgnr_normalized", String, nullable=False, server_default="", index=True),
    # Befintliga NULL-värden behåller äldre länkar. Appen ger nya rader ett eget värde.
    Column("activation_generation", String(32), default=lambda: uuid4().hex),
)

users_table = Table(
    "users",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("username", String, nullable=False),
    Column("email", String, nullable=False, unique=True),
    Column("password", String, nullable=False),
    Column("personnummer", String, nullable=False, unique=True),
    Column("orgnr_normalized", String, nullable=False, server_default="", index=True),
    Column("session_version", Integer, nullable=False, server_default="0"),
    Column("last_login_at", DateTime(timezone=True)),
    Column("previous_login_at", DateTime(timezone=True)),
    Column("password_check_failures", Integer, nullable=False, server_default="0"),
    Column("password_check_started_at", DateTime(timezone=True)),
)

user_pdfs_table = Table(
    "user_pdfs",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("personnummer", String, nullable=False, index=True),
    Column("filename", String, nullable=False),
    Column("original_filename", Boolean, nullable=False, server_default=false()),
    Column("content", LargeBinary, nullable=False),
    Column("categories", String, nullable=False, server_default=""),
    Column("note", String, nullable=False, server_default=""),
    Column("expires_on", Date, nullable=True),
    Column("last_expiry_reminder_month", String, nullable=True),
    Column("last_expiry_reminder_sent_at", DateTime(timezone=True), nullable=True),
    Column("internal_import_id", String(36), nullable=True),
    Column("reminder_key", String(32), default=lambda: secrets.token_hex(16)),
    Column(
        "uploaded_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Index("ix_user_pdfs_reminder_key", "reminder_key", unique=True),
)

certificate_imports_table = Table(
    "internal_certificate_imports",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("pdf_id", Integer, nullable=False),
    Column("activation_id", String(36), nullable=True),
    Column("version", Integer, nullable=False),
)

certificate_import_operations_table = Table(
    "internal_certificate_import_operations",
    metadata,
    Column("idempotency_key", String(36), primary_key=True),
    Column("fingerprint", String(64), nullable=False),
    Column("import_id", String(36), nullable=False),
    Column("version", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

pending_supervisors_table = Table(
    "pending_supervisors",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String, nullable=False),
    Column("email", String, nullable=False, unique=True),
    Column("activation_token", String, nullable=True, index=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
)

supervisors_table = Table(
    "supervisors",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String, nullable=False),
    Column("email", String, nullable=False, unique=True),
    Column("password", String, nullable=False),
    Column("session_version", Integer, nullable=False, server_default="0"),
    Column("last_login_at", DateTime(timezone=True)),
    Column("previous_login_at", DateTime(timezone=True)),
    Column("password_check_failures", Integer, nullable=False, server_default="0"),
    Column("password_check_started_at", DateTime(timezone=True)),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
)

supervisor_connections_table = Table(
    "supervisor_connections",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("supervisor_email", String, nullable=False, index=True),
    Column("user_personnummer", String, nullable=False, index=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    UniqueConstraint(
        "supervisor_email",
        "user_personnummer",
        name="uq_supervisor_connections_pair",
    ),
)

supervisor_link_requests_table = Table(
    "supervisor_link_requests",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("supervisor_email", String, nullable=False, index=True),
    Column("user_personnummer", String, nullable=False, index=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    UniqueConstraint(
        "supervisor_email",
        "user_personnummer",
        name="uq_supervisor_link_requests_pair",
    ),
)

organization_link_requests_table = Table(
    "organization_link_requests",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("request_generation", String(32), default=lambda: uuid4().hex),
    Column("orgnr_normalized", String, nullable=False, index=True),
    Column("user_personnummer", String, nullable=False, index=True),
    Column("user_name", String, nullable=False),
    Column("user_email", String, nullable=False),
    Column("status", String, nullable=False, server_default="pending", index=True),
    Column("handled_by_supervisor_email", String, index=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
    Column("handled_at", DateTime(timezone=True)),
    UniqueConstraint(
        "orgnr_normalized",
        "user_personnummer",
        name="uq_organization_link_requests_pair",
    ),
)

password_resets_table = Table(
    "password_resets",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("personnummer", String, nullable=False, index=True),
    Column("email", String, nullable=False),
    Column("token_hash", String, nullable=False, unique=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column("used_at", DateTime(timezone=True)),
)

supervisor_password_resets_table = Table(
    "supervisor_password_resets",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("email", String, nullable=False, index=True),
    Column("token_hash", String, nullable=False, unique=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column("used_at", DateTime(timezone=True)),
)

admin_accounts_table = Table(
    "admin_accounts",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("username", String(120), nullable=False),
    Column("username_key", String(120), nullable=False, unique=True),
    Column("display_name", String(160), nullable=False),
    Column("recovery_email", String(254), unique=True),
    Column("password_hash", String, nullable=False),
    Column("active", Boolean, server_default=text("TRUE"), nullable=False),
    Column("version", Integer, server_default="1", nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("last_used_at", DateTime(timezone=True)),
)

admin_write_guard_table = Table(
    "admin_write_guard",
    metadata,
    Column("id", Integer, primary_key=True),
)

admin_recovery_tokens_table = Table(
    "admin_recovery_tokens",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("account_id", ForeignKey("admin_accounts.id", ondelete="CASCADE"), nullable=False),
    Column("token_digest", String(64), unique=True, nullable=False),
    Column("account_version", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
    Index("ix_admin_recovery_account_time", "account_id", "created_at"),
)

admin_case_notes_table = Table(
    "admin_case_notes",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("subject_type", String(12), nullable=False),
    Column("subject_key", String(64), nullable=False),
    Column("author_id", ForeignKey("admin_accounts.id", ondelete="RESTRICT"), nullable=False),
    Column("author_name", String(160), nullable=False),
    Column("content", String(2000), nullable=False),
    Column("follow_up", Boolean, server_default=text("FALSE"), nullable=False),
    Column("created_at", DateTime(timezone=True), server_default=func.now(), nullable=False),
    Index("ix_admin_case_notes_subject", "subject_type", "subject_key", "id"),
)

admin_upload_receipts_table = Table(
    "admin_upload_receipts",
    metadata,
    Column("upload_id", String(36), primary_key=True),
    Column("digest", String(64), nullable=False),
    Column("pdf_id", ForeignKey("user_pdfs.id", ondelete="SET NULL"), index=True),
    Column("saved_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

admin_audit_log_table = Table(
    "admin_audit_log",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("admin", String, nullable=False),
    Column("action", String, nullable=False),
    Column("details", String, nullable=False),
    Column("admin_id", Integer),
    Column("object_type", String(40)),
    Column("object_id", Integer),
    Column("result", String(24)),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
)

daily_visitors_table = Table(
    "daily_visitors",
    metadata,
    Column("day", Date, primary_key=True),
    Column("visitors", Integer, nullable=False),
)

active_accounts_table = Table(
    "active_accounts",
    metadata,
    Column("account_key", String(64), primary_key=True),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
)

schema_migrations_table = Table(
    "schema_migrations",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("version", String, nullable=False, unique=True),
    Column(
        "applied_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
)

companies_table = Table(
    "companies",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String, nullable=False),
    Column("orgnr", String, nullable=False, unique=True, index=True),
    Column("invoice_address", String),
    Column("invoice_contact", String),
    Column("invoice_reference", String),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

application_requests_table = Table(
    "application_requests",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("account_type", String, nullable=False),
    Column("name", String, nullable=False),
    Column("email", String, nullable=False),
    Column("orgnr_normalized", String, nullable=False, index=True),
    Column("company_name", String, nullable=False),
    Column("invoice_address", String),
    Column("invoice_contact", String),
    Column("invoice_reference", String),
    Column("comment", String),
    Column("personnummer_hash", String, index=True),
    Column("status", String, nullable=False, server_default="pending"),
    Column("reviewed_by", String),
    Column("reviewed_at", DateTime(timezone=True)),
    Column("decision_reason", String),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
)

company_users_table = Table(
    "company_users",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("company_id", Integer, nullable=True, index=True),
    Column("role", String, nullable=False),
    Column("name", String, nullable=False),
    Column("email", String, nullable=False),
    Column("created_via_application_id", Integer, index=True),
    Column(
        "created_at",
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    ),
    Column(
        "updated_at",
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    ),
    UniqueConstraint("email", "role", name="uq_company_users_email_role"),
)

admin_company_link_proposals_table = Table(
    "admin_company_link_proposals",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("person_id", ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("person_version", String(64), nullable=False),
    Column("company_id", ForeignKey("companies.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("login_id", ForeignKey("company_users.id", ondelete="CASCADE"), nullable=False),
    Column("target_version", String(64), nullable=False),
    Column("source_company_id", ForeignKey("companies.id", ondelete="CASCADE"), index=True),
    Column("source_login_id", ForeignKey("company_users.id", ondelete="CASCADE")),
    Column(
        "source_connection_id",
        ForeignKey("supervisor_connections.id", ondelete="CASCADE"),
    ),
    Column("source_version", String(64)),
    Column("actor_id", Integer, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("person_id", "company_id", name="uq_admin_company_link_proposal"),
    sqlite_autoincrement=True,
)

user_reminder_preferences_table = Table(
    "user_reminder_preferences",
    metadata,
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("enabled", Boolean, nullable=False, server_default=true()),
    Column("months", Integer),
    CheckConstraint("months BETWEEN 1 AND 24"),
)

company_reminder_preferences_table = Table(
    "company_reminder_preferences",
    metadata,
    Column("company_id", ForeignKey("companies.id", ondelete="CASCADE"), primary_key=True),
    Column("enabled", Boolean, nullable=False, server_default=true()),
    Column("months", Integer),
    Column("mail_window", BigInteger),
    Column("mail_count", Integer, nullable=False, server_default="0"),
    CheckConstraint("months BETWEEN 1 AND 24"),
)

company_reminder_recipients_table = Table(
    "company_reminder_recipients",
    metadata,
    Column("id", Integer, primary_key=True),
    Column("company_id", ForeignKey("companies.id", ondelete="CASCADE"), nullable=False),
    Column("email", String(254), nullable=False),
    Column("status", String(12), nullable=False),
    Column("token_hash", String(64), unique=True),
    Column("expires_at", BigInteger),
    UniqueConstraint("company_id", "email"),
    CheckConstraint("status IN ('pending', 'active', 'paused')"),
    sqlite_autoincrement=True,
)

TABLE_REGISTRY: dict[str, Table] = {
    table.name: table
    for table in (
        pending_users_table,
        users_table,
        user_pdfs_table,
        pending_supervisors_table,
        supervisors_table,
        supervisor_connections_table,
        supervisor_link_requests_table,
        organization_link_requests_table,
        password_resets_table,
        admin_audit_log_table,
        schema_migrations_table,
        companies_table,
        application_requests_table,
        company_users_table,
    )
}

MigrationFn = Callable[[Connection], None]


def _migration_0001_companies(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if companies_table.name not in existing_tables:
        companies_table.create(bind=conn)
    if application_requests_table.name not in existing_tables:
        application_requests_table.create(bind=conn)
    if company_users_table.name not in existing_tables:
        company_users_table.create(bind=conn)


def _drop_column_if_exists(conn: Connection, table_name: str, column: str) -> None:
    inspector = inspect(conn)
    columns = {col["name"] for col in inspector.get_columns(table_name)}
    if column not in columns:
        return
    conn.execute(text(f"ALTER TABLE {table_name} DROP COLUMN {column}"))


def _migration_0002_remove_phone_columns(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if application_requests_table.name in existing_tables:
        _drop_column_if_exists(conn, application_requests_table.name, "phone")
    if company_users_table.name in existing_tables:
        _drop_column_if_exists(conn, company_users_table.name, "phone")


def _add_column_if_missing(
    conn: Connection, table_name: str, column: str, column_type: str
) -> None:
    inspector = inspect(conn)
    existing_columns = {col["name"] for col in inspector.get_columns(table_name)}
    if column in existing_columns:
        return
    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {column} {column_type}"))


def _postgres_constraint_exists(
    conn: Connection, table_name: str, constraint_name: str
) -> bool:
    row = conn.execute(
        text(
            """
            SELECT 1
            FROM pg_constraint
            WHERE conname = :constraint_name
              AND conrelid = to_regclass(:table_name)
            """
        ),
        {"constraint_name": constraint_name, "table_name": table_name},
    ).scalar_one_or_none()
    return row is not None


def _table_has_index_for_columns(
    conn: Connection, table_name: str, columns: list[str]
) -> bool:
    inspector = inspect(conn)
    expected_columns = list(columns)
    for index in inspector.get_indexes(table_name):
        if list(index.get("column_names") or []) == expected_columns:
            return True
    return False


def _table_has_unique_for_columns(
    conn: Connection, table_name: str, columns: list[str]
) -> bool:
    inspector = inspect(conn)
    expected_columns = list(columns)
    for constraint in inspector.get_unique_constraints(table_name):
        if list(constraint.get("column_names") or []) == expected_columns:
            return True
    for index in inspector.get_indexes(table_name):
        if index.get("unique") and list(index.get("column_names") or []) == expected_columns:
            return True
    return False


def _validate_sql_identifier(value: str, label: str) -> str:
    if not SQL_IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"Ogiltig SQL-identifierare för {label}: {value!r}")
    return value


def _quote_sql_identifier(conn: Connection, value: str, label: str) -> str:
    validated_value = _validate_sql_identifier(value, label)
    return conn.dialect.identifier_preparer.quote(validated_value)


def _compile_sql_type(conn: Connection, sqlalchemy_type: Any) -> str:
    # Use the active SQLAlchemy dialect so raw ALTER TABLE statements get valid type names.
    return str(sqlalchemy_type.compile(dialect=conn.dialect))


def _build_runtime_table(
    table_name: str,
    columns: list[str],
    *,
    include_id: bool = False,
) -> Table:
    validated_table_name = _validate_sql_identifier(table_name, "tabellnamn")
    validated_columns = [
        _validate_sql_identifier(column_name, "kolumnnamn")
        for column_name in columns
    ]

    runtime_columns = []
    if include_id:
        runtime_columns.append(Column("id", Integer))

    for column_name in validated_columns:
        if include_id and column_name == "id":
            continue
        runtime_columns.append(Column(column_name, String))

    return Table(validated_table_name, MetaData(), *runtime_columns)


def _ensure_index(
    conn: Connection,
    table_name: str,
    index_name: str,
    columns: list[str],
) -> None:
    if _table_has_index_for_columns(conn, table_name, columns):
        return
    runtime_table = _build_runtime_table(table_name, columns)
    index = Index(
        _validate_sql_identifier(index_name, "indexnamn"),
        *(runtime_table.c[column_name] for column_name in columns),
    )
    conn.execute(CreateIndex(index, if_not_exists=True))


def _ensure_unique_columns(
    conn: Connection,
    table_name: str,
    constraint_name: str,
    columns: list[str],
) -> None:
    if _table_has_unique_for_columns(conn, table_name, columns):
        return

    dialect = conn.dialect.name
    runtime_table = _build_runtime_table(table_name, columns)
    unique_index = Index(
        _validate_sql_identifier(constraint_name, "unikhetsnamn"),
        *(runtime_table.c[column_name] for column_name in columns),
        unique=True,
    )

    if dialect == "sqlite" or dialect.startswith("postgresql"):
        conn.execute(CreateIndex(unique_index, if_not_exists=True))
        return

    raise RuntimeError(
        f"Migrationen stöder inte dialekten '{dialect}'. Lägg till hantering eller kör via Alembic."
    )


def _delete_duplicate_rows_for_unique_pair(
    conn: Connection,
    table_name: str,
    columns: list[str],
) -> None:
    runtime_table = _build_runtime_table(table_name, ["id", *columns], include_id=True)
    duplicate_ids = select(func.min(runtime_table.c.id)).group_by(
        *(runtime_table.c[column_name] for column_name in columns)
    )
    conn.execute(
        runtime_table.delete().where(runtime_table.c.id.not_in(duplicate_ids))
    )


def _rebuild_sqlite_table_with_non_null_orgnr(conn: Connection, table_name: str) -> None:
    conn.execute(text("PRAGMA foreign_keys=OFF"))
    try:
        if table_name == pending_users_table.name:
            conn.execute(
                text(
                    """
                    CREATE TABLE pending_users_new (
                        id INTEGER PRIMARY KEY,
                        username VARCHAR NOT NULL,
                        email VARCHAR NOT NULL,
                        personnummer VARCHAR NOT NULL UNIQUE,
                        orgnr_normalized VARCHAR DEFAULT '' NOT NULL
                    )
                    """
                )
            )
            conn.execute(
                text(
                    """
                    INSERT INTO pending_users_new (
                        id,
                        username,
                        email,
                        personnummer,
                        orgnr_normalized
                    )
                    SELECT
                        id,
                        username,
                        email,
                        personnummer,
                        COALESCE(orgnr_normalized, '')
                    FROM pending_users
                    """
                )
            )
            conn.execute(text("DROP TABLE pending_users"))
            conn.execute(text("ALTER TABLE pending_users_new RENAME TO pending_users"))
            return

        if table_name == users_table.name:
            conn.execute(
                text(
                    """
                    CREATE TABLE users_new (
                        id INTEGER PRIMARY KEY,
                        username VARCHAR NOT NULL,
                        email VARCHAR NOT NULL UNIQUE,
                        password VARCHAR NOT NULL,
                        personnummer VARCHAR NOT NULL UNIQUE,
                        orgnr_normalized VARCHAR DEFAULT '' NOT NULL
                    )
                    """
                )
            )
            conn.execute(
                text(
                    """
                    INSERT INTO users_new (
                        id,
                        username,
                        email,
                        password,
                        personnummer,
                        orgnr_normalized
                    )
                    SELECT
                        id,
                        username,
                        email,
                        password,
                        personnummer,
                        COALESCE(orgnr_normalized, '')
                    FROM users
                    """
                )
            )
            conn.execute(text("DROP TABLE users"))
            conn.execute(text("ALTER TABLE users_new RENAME TO users"))
            return
    finally:
        conn.execute(text("PRAGMA foreign_keys=ON"))

    raise RuntimeError(
        f"SQLite-ombyggnad för orgnr_normalized stöds inte för tabellen '{table_name}'."
    )


def _ensure_orgnr_column_not_null(conn: Connection, table_name: str) -> None:
    runtime_table = _build_runtime_table(table_name, ["orgnr_normalized"])
    conn.execute(
        runtime_table.update()
        .where(runtime_table.c.orgnr_normalized.is_(None))
        .values(orgnr_normalized="")
    )
    inspector = inspect(conn)
    column = next(
        (
            item
            for item in inspector.get_columns(table_name)
            if item["name"] == "orgnr_normalized"
        ),
        None,
    )
    if not column:
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        default = str(column.get("default") or "").strip()
        if column.get("nullable", True) is not False or default not in {"''", '""'}:
            _rebuild_sqlite_table_with_non_null_orgnr(conn, table_name)
        return

    if dialect.startswith("postgresql"):
        quoted_table_name = _quote_sql_identifier(conn, table_name, "tabellnamn")
        quoted_column_name = _quote_sql_identifier(
            conn, "orgnr_normalized", "kolumnnamn"
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_column_name} SET DEFAULT ''"
            )
        )
        if column.get("nullable", True) is False:
            return
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_column_name} SET NOT NULL"
            )
        )
        return

    raise RuntimeError(
        f"Migrationen stöder inte dialekten '{dialect}'. Lägg till hantering eller kör via Alembic."
    )


def _migration_0003_add_invoice_fields(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if companies_table.name in existing_tables:
        _add_column_if_missing(conn, companies_table.name, "invoice_address", "TEXT")
        _add_column_if_missing(conn, companies_table.name, "invoice_contact", "TEXT")
        _add_column_if_missing(conn, companies_table.name, "invoice_reference", "TEXT")
    if application_requests_table.name in existing_tables:
        _add_column_if_missing(conn, application_requests_table.name, "invoice_address", "TEXT")
        _add_column_if_missing(conn, application_requests_table.name, "invoice_contact", "TEXT")
        _add_column_if_missing(conn, application_requests_table.name, "invoice_reference", "TEXT")


def _migration_0004_make_company_id_nullable(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if company_users_table.name not in existing_tables:
        return

    columns = inspector.get_columns(company_users_table.name)
    company_id_column = next((column for column in columns if column["name"] == "company_id"), None)
    if not company_id_column or company_id_column.get("nullable", False):
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        conn.execute(text("PRAGMA foreign_keys=OFF"))
        try:
            conn.execute(
                text(
                    """
                    CREATE TABLE company_users_new (
                        id INTEGER PRIMARY KEY,
                        company_id INTEGER,
                        role VARCHAR NOT NULL,
                        name VARCHAR NOT NULL,
                        email VARCHAR NOT NULL UNIQUE,
                        created_via_application_id INTEGER,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
                    )
                    """
                )
            )
            conn.execute(
                text(
                    """
                    INSERT INTO company_users_new (
                        id,
                        company_id,
                        role,
                        name,
                        email,
                        created_via_application_id,
                        created_at,
                        updated_at
                    )
                    SELECT
                        id,
                        company_id,
                        role,
                        name,
                        email,
                        created_via_application_id,
                        created_at,
                        updated_at
                    FROM company_users
                    """
                )
            )
            conn.execute(text("DROP TABLE company_users"))
            conn.execute(text("ALTER TABLE company_users_new RENAME TO company_users"))
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_company_users_company_id ON company_users(company_id)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_company_users_created_via_application_id ON company_users(created_via_application_id)"
                )
            )
        finally:
            conn.execute(text("PRAGMA foreign_keys=ON"))
        return
    if dialect.startswith("postgresql"):
        conn.execute(text("ALTER TABLE company_users ALTER COLUMN company_id DROP NOT NULL"))
        return
    raise RuntimeError(
        f"Migration 0004 stöder inte dialekten '{dialect}'. Lägg till hantering eller kör via Alembic."
    )


def _migration_0005_add_supervisor_link_requests(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if supervisor_link_requests_table.name not in existing_tables:
        supervisor_link_requests_table.create(bind=conn)


def _migration_0006_add_application_personnummer_hash(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if application_requests_table.name in existing_tables:
        _add_column_if_missing(conn, application_requests_table.name, "personnummer_hash", "TEXT")


def _migration_0007_add_supervisor_password_resets(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if supervisor_password_resets_table.name not in existing_tables:
        supervisor_password_resets_table.create(bind=conn)


def _migration_0008_company_users_email_role_unique(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if company_users_table.name not in existing_tables:
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        conn.execute(text("PRAGMA foreign_keys=OFF"))
        try:
            conn.execute(
                text(
                    """
                    CREATE TABLE company_users_new (
                        id INTEGER PRIMARY KEY,
                        company_id INTEGER,
                        role VARCHAR NOT NULL,
                        name VARCHAR NOT NULL,
                        email VARCHAR NOT NULL,
                        created_via_application_id INTEGER,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                        UNIQUE (email, role)
                    )
                    """
                )
            )
            conn.execute(
                text(
                    """
                    INSERT INTO company_users_new (
                        id,
                        company_id,
                        role,
                        name,
                        email,
                        created_via_application_id,
                        created_at,
                        updated_at
                    )
                    SELECT
                        id,
                        company_id,
                        role,
                        name,
                        email,
                        created_via_application_id,
                        created_at,
                        updated_at
                    FROM company_users
                    """
                )
            )
            conn.execute(text("DROP TABLE company_users"))
            conn.execute(text("ALTER TABLE company_users_new RENAME TO company_users"))
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_company_users_company_id ON company_users(company_id)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_company_users_created_via_application_id ON company_users(created_via_application_id)"
                )
            )
        finally:
            conn.execute(text("PRAGMA foreign_keys=ON"))
        return

    if dialect.startswith("postgresql"):
        conn.execute(
            text("ALTER TABLE company_users DROP CONSTRAINT IF EXISTS company_users_email_key")
        )
        if not _postgres_constraint_exists(
            conn, company_users_table.name, "uq_company_users_email_role"
        ):
            conn.execute(
                text(
                    "ALTER TABLE company_users ADD CONSTRAINT uq_company_users_email_role UNIQUE (email, role)"
                )
            )
        return

    raise RuntimeError(
        f"Migration 0008 stöder inte dialekten '{dialect}'. Lägg till hantering eller kör via Alembic."
    )


def _migration_0009_add_user_pdf_note(conn: Connection) -> None:
    # Lägg till anteckningsfält för användarens uppladdade intyg.
    inspector = inspect(conn)
    columns = {col["name"] for col in inspector.get_columns("user_pdfs")}
    if "note" in columns:
        return
    conn.execute(text("ALTER TABLE user_pdfs ADD COLUMN note TEXT DEFAULT '' NOT NULL"))


def _migration_0010_add_orgnr_to_users_and_org_requests(conn: Connection) -> None:
    # Lägg till organisationsnummer på privatkonton och tabell för org-förfrågningar.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if pending_users_table.name in existing_tables:
        _add_column_if_missing(
            conn,
            pending_users_table.name,
            "orgnr_normalized",
            "TEXT DEFAULT '' NOT NULL",
        )
        _ensure_orgnr_column_not_null(conn, pending_users_table.name)
        _ensure_index(
            conn,
            pending_users_table.name,
            "ix_pending_users_orgnr_normalized",
            ["orgnr_normalized"],
        )
    if users_table.name in existing_tables:
        _add_column_if_missing(
            conn,
            users_table.name,
            "orgnr_normalized",
            "TEXT DEFAULT '' NOT NULL",
        )
        _ensure_orgnr_column_not_null(conn, users_table.name)
        _ensure_index(
            conn,
            users_table.name,
            "ix_users_orgnr_normalized",
            ["orgnr_normalized"],
        )
    if supervisor_link_requests_table.name in existing_tables:
        _delete_duplicate_rows_for_unique_pair(
            conn,
            supervisor_link_requests_table.name,
            ["supervisor_email", "user_personnummer"],
        )
        _ensure_unique_columns(
            conn,
            supervisor_link_requests_table.name,
            "uq_supervisor_link_requests_pair",
            ["supervisor_email", "user_personnummer"],
        )
    if organization_link_requests_table.name not in existing_tables:
        organization_link_requests_table.create(bind=conn)
    else:
        _delete_duplicate_rows_for_unique_pair(
            conn,
            organization_link_requests_table.name,
            ["orgnr_normalized", "user_personnummer"],
        )
        _ensure_unique_columns(
            conn,
            organization_link_requests_table.name,
            "uq_organization_link_requests_pair",
            ["orgnr_normalized", "user_personnummer"],
        )


def _migration_0011_add_user_pdf_expires_on(conn: Connection) -> None:
    # Lägg till valfritt utgångsdatum för intyg. Befintliga rader lämnas som NULL.
    inspector = inspect(conn)
    columns = {col["name"] for col in inspector.get_columns("user_pdfs")}
    if "expires_on" in columns:
        return
    conn.execute(text("ALTER TABLE user_pdfs ADD COLUMN expires_on DATE"))


def _migration_0012_add_user_pdf_last_expiry_reminder_month(conn: Connection) -> None:
    # LÃ¤gg till enkel mÃ¥nadsmarkÃ¶r fÃ¶r senaste utgÃ¥ngspÃ¥minnelse.
    inspector = inspect(conn)
    columns = {col["name"] for col in inspector.get_columns("user_pdfs")}
    if "last_expiry_reminder_month" in columns:
        return
    conn.execute(text("ALTER TABLE user_pdfs ADD COLUMN last_expiry_reminder_month TEXT"))


def _migration_0013_add_user_pdf_last_expiry_reminder_sent_at(conn: Connection) -> None:
    # Lägg till tidsstämpel för senast lyckade utgångspåminnelse.
    inspector = inspect(conn)
    columns = {col["name"] for col in inspector.get_columns("user_pdfs")}
    if "last_expiry_reminder_sent_at" in columns:
        return
    datetime_type = _compile_sql_type(conn, DateTime(timezone=True))
    conn.execute(
        text(
            "ALTER TABLE user_pdfs "
            f"ADD COLUMN last_expiry_reminder_sent_at {datetime_type}"
        )
    )


def _migration_0014_fix_organization_link_request_defaults(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if organization_link_requests_table.name not in existing_tables:
        return

    columns = {
        column["name"] for column in inspector.get_columns(organization_link_requests_table.name)
    }
    required_columns = {"status", "created_at", "updated_at"}
    if not required_columns.issubset(columns):
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        conn.execute(
            text(
                "UPDATE organization_link_requests "
                "SET status = 'pending' "
                "WHERE status IS NULL"
            )
        )
        conn.execute(
            text(
                "UPDATE organization_link_requests "
                "SET created_at = COALESCE(created_at, updated_at, CURRENT_TIMESTAMP) "
                "WHERE created_at IS NULL"
            )
        )
        conn.execute(
            text(
                "UPDATE organization_link_requests "
                "SET updated_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP) "
                "WHERE updated_at IS NULL"
            )
        )
        return

    if dialect.startswith("postgresql"):
        quoted_table_name = _quote_sql_identifier(
            conn, organization_link_requests_table.name, "tabellnamn"
        )
        quoted_status = _quote_sql_identifier(conn, "status", "kolumnnamn")
        quoted_created_at = _quote_sql_identifier(conn, "created_at", "kolumnnamn")
        quoted_updated_at = _quote_sql_identifier(conn, "updated_at", "kolumnnamn")

        conn.execute(
            DDL(
                f"UPDATE {quoted_table_name} "
                f"SET {quoted_status} = 'pending' "
                f"WHERE {quoted_status} IS NULL"
            )
        )
        conn.execute(
            DDL(
                f"UPDATE {quoted_table_name} "
                f"SET {quoted_created_at} = COALESCE("
                f"{quoted_created_at}, {quoted_updated_at}, CURRENT_TIMESTAMP"
                f") WHERE {quoted_created_at} IS NULL"
            )
        )
        conn.execute(
            DDL(
                f"UPDATE {quoted_table_name} "
                f"SET {quoted_updated_at} = COALESCE("
                f"{quoted_updated_at}, {quoted_created_at}, CURRENT_TIMESTAMP"
                f") WHERE {quoted_updated_at} IS NULL"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_status} SET DEFAULT 'pending'"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET DEFAULT CURRENT_TIMESTAMP"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_updated_at} SET DEFAULT CURRENT_TIMESTAMP"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_status} SET NOT NULL"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET NOT NULL"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_updated_at} SET NOT NULL"
            )
        )
        return

    raise RuntimeError(
        f"Migrationen stÃ¶der inte dialekten '{dialect}'. LÃ¤gg till hantering eller kÃ¶r via Alembic."
    )


def _migration_0015_fix_user_pdf_uploaded_at_defaults(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if user_pdfs_table.name not in existing_tables:
        return

    columns = {column["name"] for column in inspector.get_columns(user_pdfs_table.name)}
    if "uploaded_at" not in columns:
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        conn.execute(
            text(
                "UPDATE user_pdfs "
                "SET uploaded_at = CURRENT_TIMESTAMP "
                "WHERE uploaded_at IS NULL"
            )
        )
        return

    if dialect.startswith("postgresql"):
        quoted_table_name = _quote_sql_identifier(conn, user_pdfs_table.name, "tabellnamn")
        quoted_uploaded_at = _quote_sql_identifier(conn, "uploaded_at", "kolumnnamn")

        conn.execute(
            DDL(
                f"UPDATE {quoted_table_name} "
                f"SET {quoted_uploaded_at} = CURRENT_TIMESTAMP "
                f"WHERE {quoted_uploaded_at} IS NULL"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_uploaded_at} SET DEFAULT CURRENT_TIMESTAMP"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_uploaded_at} SET NOT NULL"
            )
        )
        return

    raise RuntimeError(
        f"Migrationen stÃƒÂ¶der inte dialekten '{dialect}'. LÃƒÂ¤gg till hantering eller kÃƒÂ¶r via Alembic."
    )


def _migration_0016_remove_standard_from_company_users(conn: Connection) -> None:
    # Ta bort "standard"-rader från company_users. De hör hemma i users-tabellen istället.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if company_users_table.name not in existing_tables:
        return

    result = conn.execute(
        text(
            "DELETE FROM company_users "
            "WHERE role = 'standard'"
        )
    )
    deleted_count = result.rowcount or 0
    if deleted_count > 0:
        logger.info(
            "Migrering 0016: Tog bort %d 'standard'-rader från company_users",
            deleted_count,
        )


def _migration_0017_fix_schema_migrations_duplicate_ids(conn: Connection) -> None:
    # Normalisera schema_migrations-id:n till en kompakt, unik sekvens.
    # Använd inte versionsprefix som mål-id eftersom äldre databaser kan ha
    # borttagna migreringar eller flera versioner med samma prefix.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if schema_migrations_table.name not in existing_tables:
        return

    migration_order = {
        version_name: index
        for index, (version_name, _migration_fn) in enumerate(MIGRATIONS, start=1)
    }

    rows = conn.execute(
        select(
            schema_migrations_table.c.version,
            schema_migrations_table.c.id,
        )
    ).all()

    def _sort_key(row: Any) -> tuple[int, int, int, int, str]:
        version_prefix = row.version.split("_", 1)[0]
        numeric_prefix = int(version_prefix) if version_prefix.isdigit() else 10**9
        configured_position = migration_order.get(row.version)
        return (
            numeric_prefix,
            0 if configured_position is None else 1,
            configured_position or 0,
            row.id,
            row.version,
        )

    ordered_rows = sorted(rows, key=_sort_key)
    temporary_base = min((row.id for row in ordered_rows), default=0) - len(ordered_rows) - 1

    pending_updates = []
    for desired_id, row in enumerate(ordered_rows, start=1):
        if row.id == desired_id:
            continue

        pending_updates.append(
            {
                "version_name": row.version,
                "old_id": row.id,
                "correct_id": desired_id,
                "temporary_id": temporary_base - desired_id,
            }
        )

    if not pending_updates:
        return

    for update in pending_updates:
        conn.execute(
            text(
                "UPDATE schema_migrations SET id = :temporary_id "
                "WHERE version = :version_name"
            ),
            update,
        )
        logger.info(
            "Migrering 0017: Parkerade ID för '%s' från %s till %s",
            update["version_name"],
            update["old_id"],
            update["temporary_id"],
        )

    for update in pending_updates:
        conn.execute(
            text(
                "UPDATE schema_migrations SET id = :correct_id "
                "WHERE version = :version_name"
            ),
            update,
        )
        logger.info(
            "Migrering 0017: Fixade ID för '%s' från %s till %s",
            update["version_name"],
            update["old_id"],
            update["correct_id"],
        )

    if conn.dialect.name == "postgresql":
        _sync_postgres_id_sequence(conn, schema_migrations_table.c.id)


def _migration_0018_fix_supervisor_password_resets_created_at(conn: Connection) -> None:
    # Fixa DEFAULT för created_at i supervisor_password_resets. Måste vara explicit på PostgreSQL.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if supervisor_password_resets_table.name not in existing_tables:
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        return

    if dialect.startswith("postgresql"):
        quoted_table_name = _quote_sql_identifier(
            conn, supervisor_password_resets_table.name, "tabellnamn"
        )
        quoted_created_at = _quote_sql_identifier(conn, "created_at", "kolumnnamn")

        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET DEFAULT CURRENT_TIMESTAMP"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET NOT NULL"
            )
        )
        return

    raise RuntimeError(
        f"Migrering 0018 stöder inte dialekten '{dialect}'. Lägg till hantering eller kör via Alembic."
    )


def _migration_0019_add_pending_supervisor_activation_token(conn: Connection) -> None:
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if pending_supervisors_table.name not in existing_tables:
        return

    _add_column_if_missing(conn, pending_supervisors_table.name, "activation_token", "TEXT")
    _ensure_index(
        conn,
        pending_supervisors_table.name,
        "ix_pending_supervisors_activation_token",
        ["activation_token"],
    )

    rows = conn.execute(
        select(
            pending_supervisors_table.c.id,
            pending_supervisors_table.c.activation_token,
        )
    ).fetchall()
    for row in rows:
        if row.activation_token:
            continue
        conn.execute(
            pending_supervisors_table.update()
            .where(pending_supervisors_table.c.id == row.id)
            .values(activation_token=secrets.token_urlsafe(32))
        )


def _migration_0020_fix_orgnr_column_defaults(conn: Connection) -> None:
    # Säkra defaultvärden för äldre databaser där kolumnen redan fanns utan default.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    for table_name in (pending_users_table.name, users_table.name):
        if table_name not in existing_tables:
            continue
        columns = {column["name"] for column in inspector.get_columns(table_name)}
        if "orgnr_normalized" not in columns:
            continue
        _ensure_orgnr_column_not_null(conn, table_name)


def _migration_0021_fix_company_users_timestamp_defaults(conn: Connection) -> None:
    # Fixa DEFAULT för tidsstämplar i company_users efter import av äldre scheman.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if company_users_table.name not in existing_tables:
        return

    columns = {column["name"] for column in inspector.get_columns(company_users_table.name)}
    required_columns = {"created_at", "updated_at"}
    if not required_columns.issubset(columns):
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        conn.execute(
            text(
                "UPDATE company_users "
                "SET created_at = COALESCE(created_at, updated_at, CURRENT_TIMESTAMP) "
                "WHERE created_at IS NULL"
            )
        )
        conn.execute(
            text(
                "UPDATE company_users "
                "SET updated_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP) "
                "WHERE updated_at IS NULL"
            )
        )
        return

    if dialect.startswith("postgresql"):
        quoted_table_name = _quote_sql_identifier(
            conn, company_users_table.name, "tabellnamn"
        )
        quoted_created_at = _quote_sql_identifier(conn, "created_at", "kolumnnamn")
        quoted_updated_at = _quote_sql_identifier(conn, "updated_at", "kolumnnamn")

        conn.execute(
            DDL(
                f"UPDATE {quoted_table_name} "
                f"SET {quoted_created_at} = COALESCE("
                f"{quoted_created_at}, {quoted_updated_at}, CURRENT_TIMESTAMP"
                f") WHERE {quoted_created_at} IS NULL"
            )
        )
        conn.execute(
            DDL(
                f"UPDATE {quoted_table_name} "
                f"SET {quoted_updated_at} = COALESCE("
                f"{quoted_updated_at}, {quoted_created_at}, CURRENT_TIMESTAMP"
                f") WHERE {quoted_updated_at} IS NULL"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET DEFAULT CURRENT_TIMESTAMP"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_updated_at} SET DEFAULT CURRENT_TIMESTAMP"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET NOT NULL"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_updated_at} SET NOT NULL"
            )
        )
        return

    raise RuntimeError(
        f"Migrering 0021 stöder inte dialekten '{dialect}'. Lägg till hantering eller kör via Alembic."
    )


def _migration_0022_fix_supervisor_connections_created_at_default(
    conn: Connection,
) -> None:
    # Fixa DEFAULT för created_at i supervisor_connections efter import av äldre scheman.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if supervisor_connections_table.name not in existing_tables:
        return

    columns = {
        column["name"]
        for column in inspector.get_columns(supervisor_connections_table.name)
    }
    if "created_at" not in columns:
        return

    dialect = conn.dialect.name
    if dialect == "sqlite":
        conn.execute(
            text(
                "UPDATE supervisor_connections "
                "SET created_at = CURRENT_TIMESTAMP "
                "WHERE created_at IS NULL"
            )
        )
        return

    if dialect.startswith("postgresql"):
        quoted_table_name = _quote_sql_identifier(
            conn, supervisor_connections_table.name, "tabellnamn"
        )
        quoted_created_at = _quote_sql_identifier(conn, "created_at", "kolumnnamn")

        conn.execute(
            DDL(
                f"UPDATE {quoted_table_name} "
                f"SET {quoted_created_at} = CURRENT_TIMESTAMP "
                f"WHERE {quoted_created_at} IS NULL"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET DEFAULT CURRENT_TIMESTAMP"
            )
        )
        conn.execute(
            DDL(
                f"ALTER TABLE {quoted_table_name} "
                f"ALTER COLUMN {quoted_created_at} SET NOT NULL"
            )
        )
        return

    raise RuntimeError(
        f"Migrering 0022 stöder inte dialekten '{dialect}'. Lägg till hantering eller kör via Alembic."
    )


def _migration_0023_migrate_legacy_course_categories(conn: Connection) -> None:
    # Flytta lagrade detaljkategorier till de nya breda kurskategorierna.
    inspector = inspect(conn)
    existing_tables = set(inspector.get_table_names())
    if user_pdfs_table.name not in existing_tables:
        return

    columns = {
        column["name"] for column in inspector.get_columns(user_pdfs_table.name)
    }
    if not {"id", "categories"}.issubset(columns):
        return

    rows = conn.execute(
        select(user_pdfs_table.c.id, user_pdfs_table.c.categories)
    ).all()
    for row in rows:
        stored_categories = row.categories or ""
        migrated_categories = ",".join(
            migrate_legacy_category_slugs(stored_categories.split(","))
        )
        if migrated_categories == stored_categories:
            continue
        conn.execute(
            user_pdfs_table.update()
            .where(user_pdfs_table.c.id == row.id)
            .values(categories=migrated_categories)
        )


def _migration_0024_mark_original_pdf_filenames(conn: Connection) -> None:
    # Befintliga intyg kan ha tidsstämpeln kvar i filnamnet.
    inspector = inspect(conn)
    if user_pdfs_table.name not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns(user_pdfs_table.name)}
    if "original_filename" not in columns:
        conn.execute(
            text("ALTER TABLE user_pdfs ADD COLUMN original_filename BOOLEAN DEFAULT FALSE NOT NULL")
        )


def _migration_0025_internal_certificate_imports(conn: Connection) -> None:
    from functions.internal_activation import internal_activations_table

    _add_column_if_missing(conn, user_pdfs_table.name, "internal_import_id", "VARCHAR(36)")
    certificate_imports_table.create(bind=conn, checkfirst=True)
    certificate_import_operations_table.create(bind=conn, checkfirst=True)
    internal_activations_table.create(bind=conn, checkfirst=True)


def _migration_0026_admin_identities(conn: Connection) -> None:
    for table in (admin_accounts_table, admin_write_guard_table, admin_recovery_tokens_table):
        table.create(conn, checkfirst=True)
    if conn.scalar(select(admin_write_guard_table.c.id).where(admin_write_guard_table.c.id == 1)) is None:
        conn.execute(admin_write_guard_table.insert().values(id=1))
    for name, kind in (
        ("admin_id", "INTEGER"), ("object_type", "VARCHAR(40)"),
        ("object_id", "INTEGER"), ("result", "VARCHAR(24)"),
    ):
        _add_column_if_missing(conn, admin_audit_log_table.name, name, kind)
    conn.exec_driver_sql(
        "CREATE INDEX IF NOT EXISTS ix_admin_audit_object "
        "ON admin_audit_log (object_type, object_id, id)"
    )
    conn.exec_driver_sql(
        "CREATE INDEX IF NOT EXISTS ix_admin_audit_actor ON admin_audit_log (admin_id, id)"
    )


def _migration_0027_admin_case_notes(conn: Connection) -> None:
    from services import admin_work_companies, admin_work_people

    admin_case_notes_table.create(conn, checkfirst=True)
    admin_work_people.migrate(conn)
    admin_work_companies.migrate(conn)


def _migration_0028_admin_upload_receipts(conn: Connection) -> None:
    admin_upload_receipts_table.create(conn, checkfirst=True)
    conn.exec_driver_sql(
        "CREATE INDEX IF NOT EXISTS ix_admin_pdf_uploaded ON user_pdfs (uploaded_at, id)"
    )
    conn.exec_driver_sql(
        "CREATE INDEX IF NOT EXISTS ix_admin_pdf_expiry ON user_pdfs (expires_on, id)"
    )


def _migration_0029_admin_delivery_history(conn: Connection) -> None:
    from functions.internal_activation import internal_activations_table
    from functions.outbound_mail import mail_deliveries_table
    from functions.reminder_tracking import legacy_reminder_deliveries_table, reminder_runs_table

    mail_deliveries_table.create(conn, checkfirst=True)
    reminder_runs_table.create(conn, checkfirst=True)
    legacy_reminder_deliveries_table.create(conn, checkfirst=True)
    datetime_type = "TIMESTAMP WITH TIME ZONE" if conn.dialect.name == "postgresql" else "DATETIME"
    for column, sql_type in (
        ("queued_at", datetime_type),
        ("last_attempt_at", datetime_type),
        ("history_version", "INTEGER NOT NULL DEFAULT 0"),
        ("manual_retries", "INTEGER NOT NULL DEFAULT 0"),
        ("activated_user_id", "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
    ):
        _add_column_if_missing(conn, internal_activations_table.name, column, sql_type)
    conn.exec_driver_sql(
        "CREATE INDEX IF NOT EXISTS ix_internal_activations_activated_user_id "
        "ON internal_activations (activated_user_id)"
    )
    activation = internal_activations_table
    conn.execute(
        activation.update().where(
            activation.c.state == "koat", activation.c.claim_id.is_not(None),
        ).values(state="osakert", error_code="smtp_osakert", claim_id=None, claimed_until=None)
    )


def _migration_0030_pending_private_activation_generation(conn: Connection) -> None:
    _add_column_if_missing(conn, pending_users_table.name, "activation_generation", "VARCHAR(32)")


def _migration_0031_expiry_reminder_document_keys(conn: Connection) -> None:
    from functions.reminder_tracking import (
        legacy_reminder_deliveries_table,
        reminder_deliveries_table,
        reminder_runs_table,
    )

    pdf = user_pdfs_table.c
    legacy = legacy_reminder_deliveries_table.c
    run = reminder_runs_table.c
    _add_column_if_missing(conn, user_pdfs_table.name, pdf.reminder_key.name, "VARCHAR(32)")
    if conn.dialect.name == "postgresql":
        conn.exec_driver_sql(
            "ALTER TABLE user_pdfs ALTER COLUMN reminder_key "
            "SET DEFAULT replace(gen_random_uuid()::text, '-', '')"
        )
        new_key = func.replace(cast(func.gen_random_uuid(), String), "-", "")
        upload_time = pdf.uploaded_at
        run_start = run.started_at
        receipt_time = legacy.changed_at
        marker_time = pdf.last_expiry_reminder_sent_at
        insert_deliveries = postgresql_insert(reminder_deliveries_table)
    else:
        conn.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS trg_user_pdfs_reminder_key "
            "AFTER INSERT ON user_pdfs WHEN NEW.reminder_key IS NULL "
            "BEGIN UPDATE user_pdfs SET reminder_key = lower(hex(randomblob(16))) "
            "WHERE id = NEW.id; END"
        )
        new_key = func.lower(func.hex(func.randomblob(16)))
        # SQLite lagrar ordinarie uppladdningstid med sekundprecision.
        timestamp_format = "%Y-%m-%d %H:%M:%S"
        upload_time = func.strftime(timestamp_format, pdf.uploaded_at)
        run_start = func.strftime(timestamp_format, run.started_at)
        receipt_time = func.strftime(timestamp_format, legacy.changed_at)
        marker_time = func.strftime(timestamp_format, pdf.last_expiry_reminder_sent_at)
        insert_deliveries = sqlite_insert(reminder_deliveries_table)

    legacy_with_run = legacy_reminder_deliveries_table.outerjoin(
        reminder_runs_table, legacy.run_id == run.id,
    )
    # Ändringstiden kan vara från slutet av utskicket, efter att ID:t redan återanvänts.
    belongs_to_document = (
        run.id.is_not(None) & (upload_time < run_start) & (run_start <= receipt_time)
    )
    has_unbound_delivery = (
        select(legacy.pdf_id)
        .select_from(legacy_with_run)
        .where(
            legacy.pdf_id == pdf.id,
            legacy.period == pdf.last_expiry_reminder_month,
            belongs_to_document.is_not(True),
        )
        .exists()
    )
    # Ett gammalt jobb kan ha märkt ersättningsintyget trots en senare markeringsklocka.
    # Giltiga delutskick bevaras i den nya mottagarhistoriken.
    stale_marker = (marker_time < upload_time) | has_unbound_delivery

    conn.execute(
        user_pdfs_table.update()
        .where(pdf.reminder_key.is_(None))
        .values(reminder_key=new_key)
    )
    conn.exec_driver_sql(
        "CREATE UNIQUE INDEX IF NOT EXISTS ix_user_pdfs_reminder_key "
        "ON user_pdfs (reminder_key)"
    )
    conn.execute(
        user_pdfs_table.update()
        .where(stale_marker)
        .values(last_expiry_reminder_month=None, last_expiry_reminder_sent_at=None)
    )
    reminder_deliveries_table.create(conn, checkfirst=True)
    legacy_deliveries = (
        select(
            legacy.period, pdf.reminder_key, legacy.pdf_id, legacy.recipient_type,
            legacy.recipient_id, legacy.attempts, legacy.status, legacy.changed_at, legacy.run_id,
        )
        .select_from(legacy_with_run.join(user_pdfs_table, pdf.id == legacy.pdf_id))
        .where(belongs_to_document)
    )
    # Den gamla tabellen bevaras även när leveransen saknar en säker intygsreferens.
    conn.execute(
        insert_deliveries.from_select(
            (
                "period", "certificate_key", "pdf_id", "recipient_type",
                "recipient_id", "attempts", "status", "changed_at", "run_id",
            ),
            legacy_deliveries,
        ).on_conflict_do_nothing()
    )


def _migration_0032_admin_upload_receipt_sqlite_unlink(conn: Connection) -> None:
    if conn.dialect.name == "sqlite":
        # Kvittot behöver bryta länken vid radering även utan aktiverade främmande nycklar.
        conn.exec_driver_sql(
            "CREATE TRIGGER IF NOT EXISTS trg_admin_upload_receipts_unlink_pdf "
            "AFTER DELETE ON user_pdfs FOR EACH ROW "
            "BEGIN UPDATE admin_upload_receipts SET pdf_id = NULL WHERE pdf_id = OLD.id; END"
        )
        receipts = admin_upload_receipts_table
        # Bryt bara länkar där det nuvarande intyget är yngre än kvittot.
        later_pdf = (
            select(user_pdfs_table.c.id)
            .where(
                user_pdfs_table.c.id == receipts.c.pdf_id,
                func.julianday(user_pdfs_table.c.uploaded_at) > func.julianday(receipts.c.saved_at),
            )
            .exists()
        )
        conn.execute(receipts.update().where(later_pdf).values(pdf_id=None))


def _migration_0033_admin_company_link_proposals(conn: Connection) -> None:
    admin_company_link_proposals_table.create(conn, checkfirst=True)


def _migration_0034_account_email_changes(conn: Connection) -> None:
    from services.account_email_changes import migrate

    migrate(conn)


def _migration_0035_overview_statistics(conn: Connection) -> None:
    daily_visitors_table.create(conn, checkfirst=True)
    active_accounts_table.create(conn, checkfirst=True)


def _migration_0036_organization_request_generation(conn: Connection) -> None:
    # Äldre utskick saknar säker bindning när ett ärende-id har återanvänts.
    _add_column_if_missing(
        conn, organization_link_requests_table.name, "request_generation", "VARCHAR(32)"
    )


def _migration_0037_expiry_reminder_settings(conn: Connection) -> None:
    from functions.reminder_tracking import reminder_settings_table

    reminder_settings_table.create(conn, checkfirst=True)


def _migration_0038_company_email_lookups(conn: Connection) -> None:
    from functions.supervisors import migrate_company_email_lookups

    migrate_company_email_lookups(conn)


def _migration_0039_postgres_legacy_constraints(conn: Connection) -> None:
    from functions.postgres_legacy import restore_legacy_constraints

    restore_legacy_constraints(conn)


def _migration_0040_account_settings(conn: Connection) -> None:
    from functions.reminder_tracking import reminder_contact_index, reminder_deliveries_table
    from services import account_security

    account_security.migrate(conn)
    _add_column_if_missing(conn, reminder_deliveries_table.name, "contact_key", "VARCHAR(64)")
    reminder_contact_index.create(conn, checkfirst=True)
    for table in (
        user_reminder_preferences_table,
        company_reminder_preferences_table,
        company_reminder_recipients_table,
    ):
        table.create(conn, checkfirst=True)
    if conn.dialect.name == "sqlite":
        # Även äldre SQLite-anslutningar utan foreign_keys får samma städning.
        conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS delete_user_reminder_preferences
            AFTER DELETE ON users BEGIN
                DELETE FROM user_reminder_preferences WHERE user_id = OLD.id;
            END
        """)
        conn.exec_driver_sql("""
            CREATE TRIGGER IF NOT EXISTS delete_company_reminder_preferences
            AFTER DELETE ON companies BEGIN
                DELETE FROM company_reminder_recipients WHERE company_id = OLD.id;
                DELETE FROM company_reminder_preferences WHERE company_id = OLD.id;
            END
        """)


MIGRATIONS: List[Tuple[str, MigrationFn]] = [
    ("0001_companies", _migration_0001_companies),
    ("0002_remove_phone_columns", _migration_0002_remove_phone_columns),
    ("0003_add_invoice_fields", _migration_0003_add_invoice_fields),
    ("0004_make_company_id_nullable", _migration_0004_make_company_id_nullable),
    ("0005_add_supervisor_link_requests", _migration_0005_add_supervisor_link_requests),
    ("0006_add_application_personnummer_hash", _migration_0006_add_application_personnummer_hash),
    ("0007_add_supervisor_password_resets", _migration_0007_add_supervisor_password_resets),
    ("0008_company_users_email_role_unique", _migration_0008_company_users_email_role_unique),
    ("0009_add_user_pdf_note", _migration_0009_add_user_pdf_note),
    ("0010_add_orgnr_to_users_and_org_requests", _migration_0010_add_orgnr_to_users_and_org_requests),
    ("0011_add_user_pdf_expires_on", _migration_0011_add_user_pdf_expires_on),
    (
        "0012_add_user_pdf_last_expiry_reminder_month",
        _migration_0012_add_user_pdf_last_expiry_reminder_month,
    ),
    (
        "0013_add_user_pdf_last_expiry_reminder_sent_at",
        _migration_0013_add_user_pdf_last_expiry_reminder_sent_at,
    ),
    (
        "0014_fix_organization_link_request_defaults",
        _migration_0014_fix_organization_link_request_defaults,
    ),
    (
        "0015_fix_user_pdf_uploaded_at_defaults",
        _migration_0015_fix_user_pdf_uploaded_at_defaults,
    ),
    (
        "0016_remove_standard_from_company_users",
        _migration_0016_remove_standard_from_company_users,
    ),
    (
        "0017_fix_schema_migrations_duplicate_ids",
        _migration_0017_fix_schema_migrations_duplicate_ids,
    ),
    (
        "0018_fix_supervisor_password_resets_created_at",
        _migration_0018_fix_supervisor_password_resets_created_at,
    ),
    (
        "0019_add_pending_supervisor_activation_token",
        _migration_0019_add_pending_supervisor_activation_token,
    ),
    (
        "0020_fix_orgnr_column_defaults",
        _migration_0020_fix_orgnr_column_defaults,
    ),
    (
        "0021_fix_company_users_timestamp_defaults",
        _migration_0021_fix_company_users_timestamp_defaults,
    ),
    (
        "0022_fix_supervisor_connections_created_at_default",
        _migration_0022_fix_supervisor_connections_created_at_default,
    ),
    (
        "0023_migrate_legacy_course_categories",
        _migration_0023_migrate_legacy_course_categories,
    ),
    ("0024_mark_original_pdf_filenames", _migration_0024_mark_original_pdf_filenames),
    ("0025_internal_certificate_imports", _migration_0025_internal_certificate_imports),
    ("0026_admin_identities", _migration_0026_admin_identities),
    ("0027_admin_case_notes", _migration_0027_admin_case_notes),
    ("0028_admin_upload_receipts", _migration_0028_admin_upload_receipts),
    ("0029_admin_delivery_history", _migration_0029_admin_delivery_history),
    (
        "0030_pending_private_activation_generation",
        _migration_0030_pending_private_activation_generation,
    ),
    ("0031_expiry_reminder_document_keys", _migration_0031_expiry_reminder_document_keys),
    ("0032_admin_upload_receipt_sqlite_unlink", _migration_0032_admin_upload_receipt_sqlite_unlink),
    ("0033_admin_company_link_proposals", _migration_0033_admin_company_link_proposals),
    ("0034_account_email_changes", _migration_0034_account_email_changes),
    ("0035_overview_statistics", _migration_0035_overview_statistics),
    ("0036_organization_request_generation", _migration_0036_organization_request_generation),
    ("0037_expiry_reminder_settings", _migration_0037_expiry_reminder_settings),
    ("0038_company_email_lookups", _migration_0038_company_email_lookups),
    ("0039_postgres_legacy_constraints", _migration_0039_postgres_legacy_constraints),
    ("0040_account_settings", _migration_0040_account_settings),
]


def _ensure_postgres_id_generator(conn: Connection, table_name: str) -> None:
    table = metadata.tables[table_name]
    owned_sequence = func.pg_get_serial_sequence(table_name, "id")
    sequence = conn.scalar(select(func.quote_literal(owned_sequence)))
    if sequence:
        # DROP DEFAULT kan lämna kvar en ägd sekvens med redan utdelade ID:n.
        statement = DDL(
            "ALTER TABLE %(fullname)s ALTER COLUMN id SET DEFAULT nextval(%(sequence)s)",
            context={"sequence": sequence},
        )
    else:
        statement = DDL(
            "ALTER TABLE %(fullname)s ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY"
        )
    conn.execute(statement.against(table))


def _ensure_postgres_reference_keys(conn: Connection) -> None:
    # create_all behöver giltiga mål för främmande nycklar redan före migreringarna.
    columns = conn.execute(text("""
        SELECT t.relname, NOT a.attnotnull, a.atthasdef OR a.attidentity <> '',
               EXISTS (
                   SELECT 1 FROM pg_index i
                   WHERE i.indrelid = t.oid AND i.indkey[0] = a.attnum
                     AND i.indnkeyatts = 1 AND i.indpred IS NULL
                     AND i.indisunique AND i.indisvalid AND i.indimmediate
               )
        FROM pg_class t
        JOIN pg_attribute a ON a.attrelid = t.oid AND a.attname = 'id'
        WHERE t.relname IN (
            'admin_audit_log', 'application_requests', 'companies', 'company_users',
            'organization_link_requests', 'password_resets', 'pending_supervisors',
            'pending_users', 'schema_migrations', 'supervisor_connections',
            'supervisor_link_requests', 'supervisor_password_resets', 'supervisors',
            'user_pdfs', 'users'
        )
          AND t.relkind IN ('r', 'p') AND pg_table_is_visible(t.oid)
        ORDER BY t.relname
    """))
    inspector = inspect(conn)
    for name, nullable, has_generator, unique in columns:
        table = _quote_sql_identifier(conn, name, "tabellnamn")
        changes = []
        if nullable:
            changes.append("ALTER COLUMN id SET NOT NULL")
        # Äldre dubbletter i migrationshistoriken hanteras av migrering 0017.
        if not unique and name != schema_migrations_table.name:
            primary_key = inspector.get_pk_constraint(name)
            key = "UNIQUE" if primary_key["constrained_columns"] else "PRIMARY KEY"
            changes.append(f"ADD {key} (id)")
        if changes:
            try:
                conn.exec_driver_sql(f"ALTER TABLE {table} {', '.join(changes)}")
            except IntegrityError:
                raise RuntimeError(
                    f"Kan inte återställa {name}.id. "
                    "Kontrollera om det finns tomma eller dubblerade ID:n."
                ) from None
        if not has_generator:
            _ensure_postgres_id_generator(conn, name)
        if name == schema_migrations_table.name or changes or not has_generator:
            _sync_postgres_id_sequence(conn, metadata.tables[name].c.id)


def _ensure_activation_reference(conn: Connection) -> None:
    # När en primärnyckel tidigare tagits bort med CASCADE kan även relationen saknas.
    constraints = conn.execute(text("""
        SELECT c.conname, c.convalidated,
               c.confrelid = to_regclass('pending_users') AND target.attname = 'id'
               AND c.confdeltype = 'n' AND c.confupdtype = 'a' AS expected
        FROM pg_constraint c
        JOIN pg_attribute source ON source.attrelid = c.conrelid
                                AND c.conkey = ARRAY[source.attnum]
        JOIN pg_attribute target ON target.attrelid = c.confrelid
                                AND c.confkey = ARRAY[target.attnum]
        WHERE c.contype = 'f' AND c.conrelid = to_regclass('internal_activations')
          AND source.attname = 'pending_user_id'
    """)).all()
    if any(not row.expected for row in constraints):
        raise RuntimeError(
            "Felaktig främmande nyckel för internal_activations.pending_user_id. "
            "Kontrollera kopplingen till pending_users.id före uppgradering."
        )
    try:
        if not constraints:
            conn.exec_driver_sql(
                "ALTER TABLE internal_activations ADD FOREIGN KEY (pending_user_id) "
                "REFERENCES pending_users(id) ON DELETE SET NULL"
            )
        for row in constraints:
            if not row.convalidated:
                name = conn.dialect.identifier_preparer.quote(row.conname)
                conn.exec_driver_sql(f"ALTER TABLE internal_activations VALIDATE CONSTRAINT {name}")
    except IntegrityError:
        raise RuntimeError(
            "Det finns rader i internal_activations som saknar motsvarande post i "
            "pending_users. Kontrollera aktiveringarna mot säkerhetskopian."
        ) from None


@contextmanager
def _schema_transaction(engine: Engine) -> Iterator[Connection]:
    dev_mode = is_dev_mode()
    if dev_mode and not is_debug_database(engine):
        raise RuntimeError("Debugläget kräver en isolerad databas.")
    with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            # Samma lås som äldre versioner tar vid sekvenssynk.
            lock_key = func.hashtext("jk_utbildnings_intyg:pk_sequence_sync")
            conn.execute(select(func.pg_advisory_xact_lock(lock_key)))
            _ensure_postgres_reference_keys(conn)
        elif conn.dialect.name == "sqlite":
            # Ta skrivlåset före schemaläsningen även för en vanlig SQLite-fil.
            conn.execute(text("BEGIN IMMEDIATE"))
        yield conn


def run_migrations(engine: Engine) -> None:
    with _schema_transaction(engine) as conn:
        _apply_migrations(conn)


def _apply_migrations(conn: Connection) -> None:
    schema_migrations_table.create(bind=conn, checkfirst=True)
    applied_versions = set(conn.scalars(select(schema_migrations_table.c.version)))
    for version, migration_fn in MIGRATIONS:
        if version in applied_versions:
            continue
        migration_fn(conn)
        conn.execute(insert(schema_migrations_table).values(version=version, applied_at=func.now()))

    if conn.dialect.name == "postgresql":
        _ensure_activation_reference(conn)


_ENGINE: Optional[Engine] = None
_ENGINE_DEV_MODE = False


def _is_truthy(value: Optional[str]) -> bool:
    # Return True when the provided string represents a truthy value.
    if value is None:
        return False

    return value.strip().lower() in {
        "1",
        "ja",
        "on",
        "sant",
        "true",
        "t",
        "yes",
        "y",
        "True",
        "TRUE",
        "Ja",
        "JA",
        "On",
        "ON",
        "Sant",
        "SANT",
    }


def debug_directory() -> Path:
    directory = Path(APP_ROOT).resolve() / "instance" / "debug"
    if not is_dev_mode():
        return directory
    for path in (directory.parent, directory, directory / "post"):
        if path.is_symlink() or path.resolve() != path:
            raise RuntimeError("Debuglagringen kräver separata lokala kataloger utan länkar.")
    return directory


def _debug_database_path() -> Path:
    path = debug_directory() / "utbildningsintyg.sqlite3"
    if not is_dev_mode():
        # Utanför debugläget används sökvägen bara för jämförelse med DATABASE_URL.
        return path
    # SQLite kan även skriva journalen och filer för delat minne bredvid databasen.
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = path.with_name(path.name + suffix)
        if candidate.is_symlink() or (candidate.exists() and candidate.stat().st_nlink > 1):
            raise RuntimeError("Debugdatabasen måste vara en separat lokal fil.")
    return path


def is_debug_database(engine: Engine) -> bool:
    # Kontrollera också den faktiska motorn innan testdata skrivs.
    return (
        is_dev_mode()
        and engine.url.get_backend_name() == "sqlite"
        and engine.url.database == str(_debug_database_path())
    )


def _build_engine() -> Engine:
    db_url = os.getenv("DATABASE_URL")
    if db_url and db_url.startswith("sqlite"):
        configured_path = make_url(db_url).database
        if (
            configured_path and configured_path != ":memory:"
            and Path(configured_path).resolve() == _debug_database_path().resolve()
        ):
            raise RuntimeError("Debugdatabasen får inte anges som DATABASE_URL.")
    if is_dev_mode():
        # Välj databas före första anslutningen, oavsett produktionsinställningar.
        path = _debug_database_path()
        db_url = f"sqlite:///{path}"
        logger.info("Använder isolerad debugdatabas i %s", path)
    elif not db_url:
        host = os.getenv("POSTGRES_HOST")
        if not host:
            raise RuntimeError(
                "Sätt DATABASE_URL, aktivera DEV_MODE "
                "eller ange POSTGRES_HOST med PostgreSQL-uppgifter"
            )

        user = os.getenv("POSTGRES_USER")
        password = os.getenv("POSTGRES_PASSWORD", "")
        database = os.getenv("POSTGRES_DB")
        port = os.getenv("POSTGRES_PORT", "5432")

        if not user:
            logger.error("POSTGRES_USER måste vara satt när POSTGRES_HOST är konfigurerad")
            raise RuntimeError("POSTGRES_USER måste vara satt när POSTGRES_HOST är konfigurerad")
        if not database:
            logger.error("POSTGRES_DB måste vara satt när POSTGRES_HOST är konfigurerad")
            raise RuntimeError("POSTGRES_DB måste vara satt när POSTGRES_HOST är konfigurerad")

        encoded_user = quote_plus(user)
        encoded_password = quote_plus(password)
        encoded_db = quote_plus(database)
        credentials = encoded_user if password == "" else f"{encoded_user}:{encoded_password}"
        port_segment = f":{port}" if port else ""
        db_url = f"postgresql://{credentials}@{host}{port_segment}/{encoded_db}"
    url = make_url(db_url)
    logger.debug("Skapar engine för %s", url.render_as_string(hide_password=True))

    if url.get_backend_name() == "postgresql":
        driver = url.get_driver_name() or ""
        if driver in ("", "psycopg2"):
            psycopg_available = False
            import_error = None
            if importlib.util.find_spec("psycopg") is not None:
                try:
                    importlib.import_module("psycopg")
                except ImportError as exc:
                    import_error = exc
                else:
                    psycopg_available = True
            if psycopg_available:
                url = url.set(drivername="postgresql+psycopg")
                logger.debug("Använder psycopg-drivrutin för PostgreSQL-anslutningar")
            else:
                logger.warning(
                    "psycopg-drivrutinen är inte tillgänglig; faller tillbaka till %s%s",
                    driver or "default driver",
                    f" ({import_error})" if import_error else "",
                )

    engine_kwargs: Dict[str, Any] = {"future": True}

    if url.get_backend_name() == "postgresql":
        # Validate pooled PostgreSQL connections before use to avoid stale sockets.
        # This protects requests from intermittent libpq state errors after long idle periods.
        engine_kwargs["pool_pre_ping"] = True
        # Recycle connections periodically to reduce risk of server/network timeout reuse.
        engine_kwargs["pool_recycle"] = int(os.getenv("POSTGRES_POOL_RECYCLE_SECONDS", "1800"))

    if url.get_backend_name() == "sqlite":
        database = url.database or ""
        if database not in ("", ":memory:"):
            os.makedirs(os.path.dirname(database), exist_ok=True)
        connect_args = engine_kwargs.setdefault("connect_args", {})
        connect_args["check_same_thread"] = False
        if is_dev_mode():
            # Första starten skapar bland annat alla lösenord under samma skrivlås.
            connect_args["timeout"] = 60
        if database in ("", ":memory:"):
            engine_kwargs["poolclass"] = StaticPool
    try:
        from functions import create_engine as create_engine_fn
    except Exception:
        create_engine_fn = sqlalchemy_create_engine

    engine = create_engine_fn(url, **engine_kwargs)
    if is_dev_mode() and isinstance(engine, Engine):
        # SQLAlchemy öppnar filen först när en riktig anslutning behövs.
        @event.listens_for(engine, "do_connect")
        def _check_debug_storage(_dialect, _record, _args, _params):
            if not is_debug_database(engine):
                raise RuntimeError("Debugläget kräver en isolerad databas.")

    _attach_query_logger(engine)
    return engine


def _attach_query_logger(engine: Engine) -> None:
    # Logga SQL-frågor och maskerad parameterstruktur för felsökning.
    if not isinstance(engine, Engine):
        logger.debug("Hoppar över SQL-loggning för okänd engine-typ: %s", type(engine))
        return

    @event.listens_for(engine, "before_cursor_execute")
    def _log_query(
        conn,
        cursor,
        statement,
        parameters,
        context,
        executemany,
    ) -> None:
        logger.debug(
            "SQL körs: %s | parametrar=%s",
            statement,
            mask_sql_parameters(parameters),
        )


def reset_engine() -> None:
    # Reset the cached SQLAlchemy engine.
    global _ENGINE
    if _ENGINE is not None:
        try:
            # Dispose all pooled connections
            _ENGINE.dispose()
            # Brief pause to allow any in-flight operations to complete
            import time

            time.sleep(0.2)
        except Exception:
            logger.error("Kunde inte stänga databasmotorn vid återställning")
    _ENGINE = None


def get_engine() -> Engine:
    global _ENGINE, _ENGINE_DEV_MODE
    dev_mode = is_dev_mode()
    if _ENGINE is not None and _ENGINE_DEV_MODE != dev_mode:
        reset_engine()
    if _ENGINE is None:
        _ENGINE = _build_engine()
        _ENGINE_DEV_MODE = dev_mode
    return _ENGINE


def _postgres_sequence_restart(
    conn: Connection, column: Column, sequence: Table
) -> int | None:
    maximum = conn.scalar(select(func.max(column)))
    if maximum is None:
        return None
    current, called = conn.execute(select(sequence.c.last_value, sequence.c.is_called)).one()
    if current > maximum or (current == maximum and called):
        return None
    return int(maximum) + 1


def _sync_postgres_id_sequence(conn: Connection, column: Column) -> None:
    table = column.table
    owned_sequence = func.pg_get_serial_sequence(table.name, column.name)
    parts = conn.scalar(select(func.parse_ident(owned_sequence)))
    if not parts:
        return
    schema, name = parts
    sequence = Table(
        name, MetaData(), Column("last_value", Integer), Column("is_called", Boolean), schema=schema
    )
    if _postgres_sequence_restart(conn, column, sequence) is None:
        return

    # Vänta in pågående skrivningar och läs om läget under lås. RESTART kan rullas tillbaka.
    conn.execute(DDL("LOCK TABLE %(fullname)s IN SHARE ROW EXCLUSIVE MODE").against(table))
    restart = _postgres_sequence_restart(conn, column, sequence)
    if restart is not None:
        statement = DDL(
            "ALTER SEQUENCE %(fullname)s RESTART WITH %(restart)s", context={"restart": restart}
        )
        conn.execute(statement.against(sequence))
        logger.info("Synkroniserade ID-sekvensen för %s.%s", table.name, column.name)


def _sync_postgres_primary_key_sequences(conn: Connection) -> None:
    if conn.dialect.name != "postgresql":
        return

    for table in metadata.sorted_tables:
        columns = list(table.primary_key.columns)
        if len(columns) == 1 and isinstance(columns[0].type, Integer):
            _sync_postgres_id_sequence(conn, columns[0])


def _ensure_legacy_schema(conn: Connection) -> None:
    inspector = inspect(conn)
    columns = {col["name"] for col in inspector.get_columns("user_pdfs")}
    if "categories" not in columns:
        conn.execute(
            text("ALTER TABLE user_pdfs ADD COLUMN categories TEXT DEFAULT '' NOT NULL")
        )
    if "note" not in columns:
        conn.execute(text("ALTER TABLE user_pdfs ADD COLUMN note TEXT DEFAULT '' NOT NULL"))
    if "expires_on" not in columns:
        conn.execute(text("ALTER TABLE user_pdfs ADD COLUMN expires_on DATE"))
    if "last_expiry_reminder_month" not in columns:
        conn.execute(
            text("ALTER TABLE user_pdfs ADD COLUMN last_expiry_reminder_month TEXT")
        )
    if "last_expiry_reminder_sent_at" not in columns:
        datetime_type = _compile_sql_type(conn, DateTime(timezone=True))
        conn.execute(
            text(
                "ALTER TABLE user_pdfs "
                f"ADD COLUMN last_expiry_reminder_sent_at {datetime_type}"
            )
        )
    existing_tables = set(inspector.get_table_names())
    for table in (
        password_resets_table,
        supervisor_password_resets_table,
        admin_audit_log_table,
    ):
        if table.name not in existing_tables:
            table.create(bind=conn)


def create_database() -> None:
    # Create required tables if they do not exist.
    attempts = int(os.getenv("DATABASE_INIT_MAX_ATTEMPTS", "5"))
    max_attempts = max(attempts, 1)
    for attempt in range(1, max_attempts + 1):
        engine = get_engine()
        try:
            with _schema_transaction(engine) as conn:
                metadata.create_all(conn)
                _apply_migrations(conn)
                _ensure_legacy_schema(conn)
                _sync_postgres_primary_key_sequences(conn)
            break
        except OperationalError as exc:
            switched_host = _switch_postgres_host_after_dns_error(engine, exc)
            if attempt == max_attempts:
                raise
            wait_seconds = min(2 * attempt, 10)
            if switched_host:
                logger.warning(
                    "Databasens värdnamn kunde inte översättas. Nytt försök om %s sekunder "
                    "med alternativ värd (försök %s/%s)",
                    wait_seconds,
                    attempt,
                    max_attempts,
                )
            else:
                logger.warning(
                    "Databasen svarar inte ännu, försöker igen om %s sekunder (försök %s/%s)",
                    wait_seconds,
                    attempt,
                    max_attempts,
                )
            time.sleep(wait_seconds)
    logger.info("Databasen har initialiserats")


def _is_postgres_dns_error(error: OperationalError) -> bool:
    # Match common DNS resolution failures emitted by libpq/psycopg on different platforms.
    error_message = str(getattr(error, "orig", error)).lower()
    known_dns_error_fragments = (
        "could not translate host name",
        "name or service not known",
        "temporary failure in name resolution",
        "nodename nor servname provided, or not known",
        "getaddrinfo failed",
    )
    return any(fragment in error_message for fragment in known_dns_error_fragments)


def _switch_postgres_host_after_dns_error(engine: Engine, error: OperationalError) -> bool:
    # Byt till alternativ PostgreSQL-värd vid DNS-fel för ökad robusthet i varierande miljöer.
    if engine.url.get_backend_name() != "postgresql":
        return False

    if not _is_postgres_dns_error(error):
        return False

    current_host = engine.url.host or ""
    configured_fallback_hosts = os.getenv("POSTGRES_FALLBACK_HOSTS")
    fallback_hosts = []
    if configured_fallback_hosts:
        fallback_hosts = [
            host.strip() for host in configured_fallback_hosts.split(",") if host.strip()
        ]
    if not fallback_hosts:
        return False
    for fallback_host in fallback_hosts:
        if fallback_host == current_host:
            continue

        new_url = engine.url.set(host=fallback_host)
        os.environ["DATABASE_URL"] = new_url.render_as_string(hide_password=False)
        reset_engine()
        logger.warning(
            "DNS-fel mot databasvärden '%s'. Växlar till '%s' för nästa anslutningsförsök.",
            current_host,
            fallback_host,
        )
        return True

    return False
