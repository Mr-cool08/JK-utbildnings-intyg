import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event, insert, inspect as sqlalchemy_inspect, select, text
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError, OperationalError

import functions
import functions.database as database_module


@pytest.fixture
def sqlite_engine():
    engine = create_engine("sqlite:///:memory:", future=True)
    try:
        yield engine
    finally:
        engine.dispose()


def _postgres_engine(host="postgres"):
    return SimpleNamespace(
        url=SimpleNamespace(
            get_backend_name=lambda: "postgresql",
            host=host,
            set=lambda **kwargs: SimpleNamespace(
                render_as_string=lambda hide_password=False: (
                    f"postgresql://user:pass@{kwargs['host']}:5432/testdb"
                )
            ),
        )
    )


def _dns_error():
    return OperationalError(
        "SELECT 1",
        {},
        Exception('could not translate host name "postgres" to address'),
    )


def test_run_migrations_creates_schema_migrations_table(sqlite_engine, monkeypatch):
    monkeypatch.setattr(database_module, "MIGRATIONS", [])

    database_module.run_migrations(sqlite_engine)

    inspector = sqlalchemy_inspect(sqlite_engine)
    assert database_module.schema_migrations_table.name in inspector.get_table_names()


def test_non_debug_sqlite_serializes_schema_updates(tmp_path, monkeypatch):
    monkeypatch.setenv("DEV_MODE", "false")
    url = f"sqlite:///{tmp_path / 'normal.sqlite3'}"
    first = create_engine(url)
    other = create_engine(url, connect_args={"timeout": 0})
    applied = []

    def migration(_conn):
        # En andra anslutning får inte börja skriva efter att versionerna lästs.
        with other.connect() as competitor:
            with pytest.raises(OperationalError, match="locked"):
                competitor.exec_driver_sql("BEGIN IMMEDIATE")
        applied.append("test")

    monkeypatch.setattr(database_module, "MIGRATIONS", [("test", migration)])
    try:
        database_module.run_migrations(first)
        database_module.run_migrations(other)
        assert applied == ["test"]
        with other.connect() as conn:
            versions = conn.scalars(select(database_module.schema_migrations_table.c.version))
            assert versions.all() == ["test"]
    finally:
        first.dispose()
        other.dispose()


def test_run_migrations_skips_applied_versions(sqlite_engine, monkeypatch):
    with sqlite_engine.begin() as conn:
        database_module.schema_migrations_table.create(bind=conn)
        conn.execute(
            insert(database_module.schema_migrations_table).values(version="0001_dummy")
        )

    applied = []

    def _migration_0001(_conn):
        applied.append("0001_dummy")

    def _migration_0002(_conn):
        applied.append("0002_dummy")

    monkeypatch.setattr(
        database_module,
        "MIGRATIONS",
        [("0001_dummy", _migration_0001), ("0002_dummy", _migration_0002)],
    )

    database_module.run_migrations(sqlite_engine)

    with sqlite_engine.connect() as conn:
        versions = conn.execute(
            select(database_module.schema_migrations_table.c.version)
        ).scalars().all()

    assert applied == ["0002_dummy"]
    assert set(versions) == {"0001_dummy", "0002_dummy"}


def test_migration_0017_reassigns_colliding_schema_migration_ids(sqlite_engine):
    with sqlite_engine.begin() as conn:
        database_module.schema_migrations_table.create(bind=conn)
        conn.execute(
            insert(database_module.schema_migrations_table),
            [
                {"id": 3, "version": "0001_initial"},
                {"id": 4, "version": "0002_second"},
                {"id": 1, "version": "0011_add_user_pdf_expires_on"},
                {"id": 2, "version": "0012_add_user_pdf_last_expiry_reminder_month"},
                {"id": 11, "version": "0016_remove_standard_from_company_users"},
            ],
        )

    with sqlite_engine.begin() as conn:
        database_module._migration_0017_fix_schema_migrations_duplicate_ids(conn)

    with sqlite_engine.connect() as conn:
        rows = conn.execute(
            select(
                database_module.schema_migrations_table.c.version,
                database_module.schema_migrations_table.c.id,
            )
        ).all()

    assert {row.version: row.id for row in rows} == {
        "0001_initial": 1,
        "0002_second": 2,
        "0011_add_user_pdf_expires_on": 3,
        "0012_add_user_pdf_last_expiry_reminder_month": 4,
        "0016_remove_standard_from_company_users": 5,
    }


def test_migration_0017_handles_duplicate_version_prefixes_from_older_databases(sqlite_engine):
    with sqlite_engine.begin() as conn:
        database_module.schema_migrations_table.create(bind=conn)
        conn.execute(
            insert(database_module.schema_migrations_table),
            [
                {"id": 1, "version": "0001_companies"},
                {"id": 2, "version": "0002_remove_phone_columns"},
                {"id": 3, "version": "0003_add_invoice_fields"},
                {"id": 4, "version": "0004_make_company_id_nullable"},
                {"id": 5, "version": "0005_add_supervisor_link_requests"},
                {"id": 6, "version": "0006_add_application_personnummer_hash"},
                {"id": 7, "version": "0007_add_supervisor_password_resets"},
                {"id": 8, "version": "0008_company_users_email_role_unique"},
                {"id": 9, "version": "0009_add_user_pdf_note"},
                {"id": 10, "version": "0010_add_orgnr_to_users_and_org_requests"},
                {"id": 11, "version": "0011_drop_unused_uncrypted_email_columns"},
                {"id": 12, "version": "0011_add_user_pdf_expires_on"},
                {"id": 13, "version": "0012_add_user_pdf_last_expiry_reminder_month"},
                {"id": 14, "version": "0013_add_user_pdf_last_expiry_reminder_sent_at"},
            ],
        )

    with sqlite_engine.begin() as conn:
        database_module._migration_0017_fix_schema_migrations_duplicate_ids(conn)

    with sqlite_engine.connect() as conn:
        rows = conn.execute(
            select(
                database_module.schema_migrations_table.c.version,
                database_module.schema_migrations_table.c.id,
            )
        ).all()

    assert {row.version: row.id for row in rows} == {
        "0001_companies": 1,
        "0002_remove_phone_columns": 2,
        "0003_add_invoice_fields": 3,
        "0004_make_company_id_nullable": 4,
        "0005_add_supervisor_link_requests": 5,
        "0006_add_application_personnummer_hash": 6,
        "0007_add_supervisor_password_resets": 7,
        "0008_company_users_email_role_unique": 8,
        "0009_add_user_pdf_note": 9,
        "0010_add_orgnr_to_users_and_org_requests": 10,
        "0011_drop_unused_uncrypted_email_columns": 11,
        "0011_add_user_pdf_expires_on": 12,
        "0012_add_user_pdf_last_expiry_reminder_month": 13,
        "0013_add_user_pdf_last_expiry_reminder_sent_at": 14,
    }


def test_migration_0004_raises_for_unsupported_dialect(monkeypatch):
    class _FakeConn:
        dialect = SimpleNamespace(name="mysql")

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_table_names=lambda: [functions.company_users_table.name],
            get_columns=lambda _table: [{"name": "company_id", "nullable": False}],
        ),
    )

    with pytest.raises(RuntimeError, match="stöder inte dialekten 'mysql'"):
        database_module._migration_0004_make_company_id_nullable(_FakeConn())


def test_create_database_backfills_columns_and_aux_tables(monkeypatch):
    executed_sql = []
    created_tables = []

    class _FakeConn:
        dialect = sqlite.dialect()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute(self, statement, *_args, **_kwargs):
            executed_sql.append(str(statement))
            return None

    class _FakeEngine:
        url = SimpleNamespace(get_backend_name=lambda: "sqlite")

        def begin(self):
            return _FakeConn()

    def _record_create(table_name):
        def _create(**_kwargs):
            created_tables.append(table_name)

        return _create

    monkeypatch.setattr(database_module, "get_engine", lambda: _FakeEngine())
    monkeypatch.setattr(database_module.metadata, "create_all", lambda _engine: None)
    monkeypatch.setattr(database_module, "_apply_migrations", lambda _conn: None)
    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_columns=lambda _table: [{"name": "id"}],
            get_table_names=lambda: [functions.user_pdfs_table.name],
        ),
    )
    monkeypatch.setattr(
        database_module.password_resets_table,
        "create",
        _record_create("password_resets"),
    )
    monkeypatch.setattr(
        database_module.supervisor_password_resets_table,
        "create",
        _record_create("supervisor_password_resets"),
    )
    monkeypatch.setattr(
        database_module.admin_audit_log_table,
        "create",
        _record_create("admin_audit_log"),
    )

    database_module.create_database()

    assert executed_sql[0] == "BEGIN IMMEDIATE"
    assert any("ADD COLUMN categories" in sql for sql in executed_sql)
    assert any("ADD COLUMN note" in sql for sql in executed_sql)
    assert any("ADD COLUMN expires_on" in sql for sql in executed_sql)
    assert any("ADD COLUMN last_expiry_reminder_month" in sql for sql in executed_sql)
    assert (
        "ALTER TABLE user_pdfs ADD COLUMN last_expiry_reminder_sent_at DATETIME"
        in executed_sql
    )
    assert set(created_tables) == {
        "password_resets",
        "supervisor_password_resets",
        "admin_audit_log",
    }


def test_create_database_uses_postgres_timestamp_type_for_missing_sent_at(monkeypatch):
    executed_sql = []

    class _FakeConn:
        dialect = postgresql.dialect()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute(self, statement, *_args, **_kwargs):
            executed_sql.append(str(statement))
            return None

    class _FakeEngine:
        url = SimpleNamespace(get_backend_name=lambda: "postgresql")

        def begin(self):
            return _FakeConn()

    monkeypatch.setattr(database_module, "get_engine", lambda: _FakeEngine())
    monkeypatch.setattr(database_module, "_ensure_postgres_reference_keys", lambda _conn: None)
    monkeypatch.setattr(database_module, "_sync_postgres_primary_key_sequences", lambda _conn: None)
    monkeypatch.setattr(database_module.metadata, "create_all", lambda _engine: None)
    monkeypatch.setattr(database_module, "_apply_migrations", lambda _conn: None)
    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_columns=lambda _table: [
                {"name": "categories"},
                {"name": "note"},
                {"name": "expires_on"},
                {"name": "last_expiry_reminder_month"},
            ],
            get_table_names=lambda: [
                functions.user_pdfs_table.name,
                functions.password_resets_table.name,
                functions.supervisor_password_resets_table.name,
                functions.admin_audit_log_table.name,
            ],
        ),
    )

    database_module.create_database()

    assert (
        "ALTER TABLE user_pdfs ADD COLUMN last_expiry_reminder_sent_at "
        "TIMESTAMP WITH TIME ZONE"
    ) in executed_sql


@pytest.mark.parametrize(
    ("last_value", "called", "expected"), [(1, False, 18), (17, False, 18), (21, True, 22)]
)
def test_sync_postgres_primary_key_sequences_realigns_known_sequences(
    admin_postgres, last_value, called, expected,
):
    pdfs = database_module.user_pdfs_table
    with admin_postgres.begin() as conn:
        conn.execute(
            pdfs.insert().values(id=17, personnummer="person", filename="intyg.pdf", content=b"pdf")
        )
        conn.execute(
            text("SELECT setval('user_pdfs_id_seq', :value, :called)"),
            {"value": last_value, "called": called},
        )
        database_module._sync_postgres_primary_key_sequences(conn)
        result = conn.execute(
            pdfs.insert().values(personnummer="person", filename="nytt.pdf", content=b"pdf")
        )
        assert result.inserted_primary_key == (expected,)


def test_create_database_syncs_postgres_primary_key_sequences(monkeypatch):
    steps = []

    class _FakeConn:
        dialect = postgresql.dialect()

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute(self, statement):
            assert "pg_advisory_xact_lock" in str(statement)
            steps.append(("lock", self))

    class _FakeEngine:
        url = SimpleNamespace(get_backend_name=lambda: "postgresql")

        def begin(self):
            return _FakeConn()

    monkeypatch.setattr(database_module, "get_engine", lambda: _FakeEngine())
    monkeypatch.setattr(
        database_module, "_ensure_postgres_reference_keys", lambda conn: steps.append(("keys", conn))
    )
    monkeypatch.setattr(
        database_module.metadata, "create_all", lambda conn: steps.append(("create", conn))
    )
    monkeypatch.setattr(
        database_module, "_apply_migrations", lambda conn: steps.append(("migrate", conn))
    )
    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_columns=lambda _table: [
                {"name": "categories"},
                {"name": "note"},
                {"name": "expires_on"},
                {"name": "last_expiry_reminder_month"},
                {"name": "last_expiry_reminder_sent_at"},
            ],
            get_table_names=lambda: [
                functions.user_pdfs_table.name,
                functions.password_resets_table.name,
                functions.supervisor_password_resets_table.name,
                functions.admin_audit_log_table.name,
            ],
        ),
    )
    monkeypatch.setattr(
        database_module,
        "_sync_postgres_primary_key_sequences",
        lambda conn: steps.append(("sync", conn)),
    )

    database_module.create_database()

    assert [step for step, _ in steps] == ["lock", "keys", "create", "migrate", "sync"]
    assert len({conn for _, conn in steps}) == 1


def _seed_0025(conn):
    migrations = database_module.schema_migrations_table
    migrations.create(conn)
    conn.execute(
        migrations.insert(),
        [{"version": name} for name, _ in database_module.MIGRATIONS if name[:4] <= "0025"],
    )
    database_module.user_pdfs_table.create(conn)
    conn.exec_driver_sql("ALTER TABLE user_pdfs DROP COLUMN reminder_key")
    conn.execute(
        text(
            "INSERT INTO user_pdfs (id, personnummer, filename, content) "
            "VALUES (81, 'person', 'intyg.pdf', :content)"
        ),
        {"content": b"intyg"},
    )


@pytest.mark.parametrize("upgrade", [False, True], ids=["empty", "0025"])
def test_parallel_postgres_initialization(empty_postgres, upgrade):
    if upgrade:
        with empty_postgres.begin() as conn:
            _seed_0025(conn)

    workers = 4
    ready = Barrier(workers, timeout=20)

    def synchronize(_conn):
        ready.wait()

    event.listen(empty_postgres, "begin", synchronize)
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            starts = [pool.submit(database_module.create_database) for _ in range(workers)]
            for start in starts:
                start.result(timeout=60)
    finally:
        event.remove(empty_postgres, "begin", synchronize)

    with empty_postgres.begin() as conn:
        versions = conn.scalars(select(database_module.schema_migrations_table.c.version))
        assert sorted(versions) == [name for name, _ in database_module.MIGRATIONS]
        assert conn.scalars(select(database_module.admin_write_guard_table.c.id)).all() == [1]
        pdf = database_module.user_pdfs_table
        if upgrade:
            previous = conn.execute(select(pdf).where(pdf.c.id == 81)).one()
            assert previous.content == b"intyg"
            assert previous.reminder_key
        result = conn.execute(
            pdf.insert().values(personnummer="person", filename="nytt.pdf", content=b"nytt")
        )
        assert result.inserted_primary_key[0] == (82 if upgrade else 1)


def test_postgres_upgrade_restores_reference_keys(empty_postgres):
    tables = (
        database_module.companies_table,
        database_module.company_users_table,
        database_module.pending_users_table,
        database_module.supervisor_connections_table,
        database_module.users_table,
        database_module.user_pdfs_table,
    )
    with empty_postgres.begin() as conn:
        _seed_0025(conn)
        for table in tables:
            table.create(conn, checkfirst=True)
            conn.exec_driver_sql(f"ALTER TABLE {table.name} DROP CONSTRAINT {table.name}_pkey")

    database_module.create_database()
    database_module.create_database()

    pdfs = database_module.user_pdfs_table
    receipts = database_module.admin_upload_receipts_table
    with empty_postgres.begin() as conn:
        inspector = sqlalchemy_inspect(conn)
        for table in tables:
            assert inspector.get_pk_constraint(table.name)["constrained_columns"] == ["id"]
        assert conn.execute(select(pdfs.c.id, pdfs.c.content)).one() == (81, b"intyg")
        result = conn.execute(
            pdfs.insert().values(personnummer="person", filename="nytt.pdf", content=b"nytt")
        )
        assert result.inserted_primary_key == (82,)
        conn.execute(receipts.insert().values(upload_id="kvitto", digest="test", pdf_id=81))
        conn.execute(pdfs.delete().where(pdfs.c.id == 81))
        assert conn.execute(select(receipts.c.pdf_id)).scalar_one() is None


def test_postgres_migrations_preserve_existing_composite_key(admin_postgres):
    with admin_postgres.begin() as conn:
        conn.exec_driver_sql("DROP TABLE admin_upload_receipts")
        conn.exec_driver_sql(
            "DELETE FROM schema_migrations WHERE version = '0028_admin_upload_receipts'"
        )
        conn.exec_driver_sql("ALTER TABLE user_pdfs DROP CONSTRAINT user_pdfs_pkey")
        conn.exec_driver_sql("ALTER TABLE user_pdfs ADD PRIMARY KEY (personnummer, id)")
        conn.exec_driver_sql("CREATE UNIQUE INDEX positive_ids ON user_pdfs (id) WHERE id > 0")

    database_module.run_migrations(admin_postgres)
    database_module.run_migrations(admin_postgres)

    inspector = sqlalchemy_inspect(admin_postgres)
    assert inspector.get_pk_constraint("user_pdfs")["constrained_columns"] == ["personnummer", "id"]
    assert inspector.has_table("admin_upload_receipts")
    assert len(inspector.get_unique_constraints("user_pdfs")) == 1


def test_postgres_makes_unique_pdf_ids_non_nullable(empty_postgres):
    with empty_postgres.begin() as conn:
        _seed_0025(conn)
        conn.exec_driver_sql(
            "ALTER TABLE user_pdfs DROP CONSTRAINT user_pdfs_pkey, "
            "ALTER COLUMN id DROP NOT NULL, ADD CONSTRAINT legacy_pdf_id UNIQUE (id)"
        )

    database_module.create_database()

    with empty_postgres.connect() as conn:
        inspector = sqlalchemy_inspect(conn)
        columns = {col["name"]: col for col in inspector.get_columns("user_pdfs")}
        assert not columns["id"]["nullable"]
        assert [key["name"] for key in inspector.get_unique_constraints("user_pdfs")] == [
            "legacy_pdf_id"
        ]
        pdfs = database_module.user_pdfs_table
        assert conn.execute(select(pdfs.c.id, pdfs.c.content)).one() == (81, b"intyg")


@pytest.mark.parametrize("generator", ["missing", "owned", "identity"])
def test_postgres_pdf_ids_survive_restarts(empty_postgres, generator):
    with empty_postgres.begin() as conn:
        _seed_0025(conn)
        conn.exec_driver_sql("ALTER TABLE user_pdfs ALTER COLUMN id DROP DEFAULT")
        if generator == "owned":
            conn.exec_driver_sql('ALTER SEQUENCE user_pdfs_id_seq RENAME TO "Äldre Intyg"')
        else:
            conn.exec_driver_sql("DROP SEQUENCE user_pdfs_id_seq")
        if generator == "identity":
            conn.exec_driver_sql(
                "ALTER TABLE user_pdfs ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY"
            )
        elif generator == "missing":
            conn.exec_driver_sql("ALTER TABLE user_pdfs DROP CONSTRAINT user_pdfs_pkey")

    pdfs = database_module.user_pdfs_table
    for expected in (82, 83):
        database_module.create_database()
        with empty_postgres.begin() as conn:
            result = conn.execute(
                pdfs.insert().values(
                    personnummer="person", filename=f"{expected}.pdf", content=b"ny"
                )
            )
            assert result.inserted_primary_key == (expected,)
            assert conn.scalar(select(pdfs.c.content).where(pdfs.c.id == 81)) == b"intyg"
            if generator == "identity":
                identity = conn.scalar(text(
                    "SELECT identity_generation FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = 'user_pdfs' "
                    "AND column_name = 'id'"
                ))
                assert identity == "ALWAYS"


_LEGACY_CONSTRAINTS = "0039_postgres_legacy_constraints"


def _rerun_legacy_constraints(conn):
    migrations = database_module.schema_migrations_table
    removed = conn.execute(migrations.delete().where(migrations.c.version == _LEGACY_CONSTRAINTS))
    assert removed.rowcount == 1


def test_postgres_restores_legacy_defaults_and_keys_without_rewriting_rows(admin_postgres):
    with admin_postgres.begin() as conn:
        _rerun_legacy_constraints(conn)
        company = conn.exec_driver_sql(
            "INSERT INTO companies (name, orgnr, invoice_reference) "
            "VALUES ('Befintligt', '001', 'Referens') RETURNING *"
        ).one()
        pdf = conn.exec_driver_sql(
            "INSERT INTO user_pdfs (personnummer, filename, content) "
            "VALUES ('person', 'intyg.pdf', 'intyg') RETURNING *"
        ).one()
        conn.exec_driver_sql(
            "ALTER TABLE companies ALTER COLUMN created_at DROP DEFAULT, "
            "ALTER COLUMN updated_at DROP DEFAULT"
        )
        conn.exec_driver_sql("DROP INDEX ix_companies_orgnr")
        conn.exec_driver_sql("CREATE UNIQUE INDEX partial_orgnr ON companies (orgnr) WHERE id < 0")
        conn.exec_driver_sql(
            "ALTER TABLE users ALTER COLUMN orgnr_normalized DROP DEFAULT, "
            "DROP CONSTRAINT users_personnummer_key"
        )
        conn.exec_driver_sql("ALTER TABLE user_pdfs ALTER COLUMN uploaded_at DROP DEFAULT")
        conn.exec_driver_sql(
            "ALTER TABLE admin_audit_log DROP CONSTRAINT admin_audit_log_pkey, "
            "ALTER COLUMN id DROP DEFAULT, ALTER COLUMN created_at DROP DEFAULT"
        )
        conn.exec_driver_sql(
            "ALTER TABLE company_users DROP CONSTRAINT uq_company_users_email_role"
        )

    database_module.create_database()
    database_module.create_database()

    with admin_postgres.begin() as conn:
        assert conn.exec_driver_sql("SELECT * FROM companies").one() == company
        assert conn.exec_driver_sql("SELECT * FROM user_pdfs").one() == pdf
        created_at, updated_at = conn.exec_driver_sql(
            "INSERT INTO companies (name, orgnr) VALUES ('Nytt', '002') "
            "ON CONFLICT (orgnr) DO NOTHING RETURNING created_at, updated_at"
        ).one()
        assert created_at is not None and updated_at is not None
        assert conn.exec_driver_sql(
            "INSERT INTO users (username, email, password, personnummer) "
            "VALUES ('Test', 'test@example.test', 'syntetiskt', 'person') "
            "ON CONFLICT (personnummer) DO NOTHING RETURNING orgnr_normalized"
        ).scalar_one() == ""
        assert conn.exec_driver_sql(
            "INSERT INTO user_pdfs (personnummer, filename, content) "
            "VALUES ('person', 'nytt.pdf', 'nytt') RETURNING uploaded_at"
        ).scalar_one() is not None
        assert conn.exec_driver_sql(
            "INSERT INTO company_users (name, email, role) VALUES "
            "('A', 'a@example.test', 'foretagskonto'), ('B', 'a@example.test', 'foretagskonto') "
            "ON CONFLICT (email, role) DO NOTHING"
        ).rowcount == 1
        key = sqlalchemy_inspect(conn).get_pk_constraint("admin_audit_log")
        assert key["constrained_columns"] == ["id"]
        assert conn.exec_driver_sql(
            "INSERT INTO admin_audit_log (admin, action, details) "
            "VALUES ('Admin', 'Test', 'Kontroll') RETURNING id"
        ).scalar_one() > 0


def test_postgres_preserves_existing_legacy_defaults_and_unique_keys(admin_postgres):
    with admin_postgres.begin() as conn:
        _rerun_legacy_constraints(conn)
        conn.exec_driver_sql(
            "ALTER TABLE companies ALTER COLUMN created_at SET DEFAULT clock_timestamp()"
        )
        conn.exec_driver_sql("ALTER INDEX ix_companies_orgnr RENAME TO legacy_orgnr")

    database_module.create_database()

    inspector = sqlalchemy_inspect(admin_postgres)
    defaults = {col["name"]: col["default"] for col in inspector.get_columns("companies")}
    assert defaults["created_at"] == "clock_timestamp()"
    assert [index["name"] for index in inspector.get_indexes("companies") if index["unique"]] == [
        "legacy_orgnr"
    ]


def test_postgres_duplicate_orgnr_rolls_back_without_exposing_values(admin_postgres):
    with admin_postgres.begin() as conn:
        _rerun_legacy_constraints(conn)
        conn.exec_driver_sql("DROP INDEX ix_companies_orgnr")
        conn.exec_driver_sql(
            "INSERT INTO companies (name, orgnr) VALUES "
            "('Testbolag A', '1234567890'), ('Testbolag B', '1234567890')"
        )
        before = conn.exec_driver_sql("SELECT * FROM companies ORDER BY id").all()
        conn.exec_driver_sql(
            "ALTER TABLE companies ALTER COLUMN created_at DROP DEFAULT, "
            "ALTER COLUMN id DROP DEFAULT"
        )

    with pytest.raises(RuntimeError, match="companies") as error:
        database_module.create_database()

    assert "1234567890" not in str(error.value)
    assert "Testbolag" not in str(error.value)
    with admin_postgres.connect() as conn:
        assert conn.exec_driver_sql("SELECT * FROM companies ORDER BY id").all() == before
        inspector = sqlalchemy_inspect(conn)
        defaults = {col["name"]: col["default"] for col in inspector.get_columns("companies")}
        assert defaults["id"] is None
        assert defaults["created_at"] is None
        versions = conn.scalars(select(database_module.schema_migrations_table.c.version))
        assert _LEGACY_CONSTRAINTS not in versions


@pytest.mark.parametrize(
    ("startup", "last_value"),
    [("create", 1), ("migrate", 1), ("migrate", 101), ("migrate", None)],
)
def test_postgres_migration_sequence_before_first_write(admin_postgres, startup, last_value):
    migrations = database_module.schema_migrations_table
    version = "0038_company_email_lookups"
    with admin_postgres.begin() as conn:
        conn.execute(migrations.delete().where(migrations.c.version == version))
        conn.exec_driver_sql("DROP TABLE company_email_lookups")
        previous = conn.execute(select(migrations).order_by(migrations.c.id)).all()
        assert _LEGACY_CONSTRAINTS in {row.version for row in previous}
        expected = max(previous[-1].id + 1, last_value or 1)
        if last_value is None:
            conn.exec_driver_sql("DROP SEQUENCE schema_migrations_id_seq CASCADE")
        else:
            conn.execute(
                text("SELECT setval('schema_migrations_id_seq', :value, false)"),
                {"value": last_value},
            )

    if startup == "create":
        database_module.create_database()
    else:
        database_module.run_migrations(admin_postgres)

    with admin_postgres.connect() as conn:
        rows = conn.execute(select(migrations).order_by(migrations.c.id)).all()
        assert rows[:-1] == previous
        assert (rows[-1].id, rows[-1].version) == (expected, version)
        assert sqlalchemy_inspect(conn).has_table("company_email_lookups")


def test_postgres_migration_0017_resyncs_after_renumbering(empty_postgres):
    migrations = database_module.schema_migrations_table
    versions = [name for name, _ in database_module.MIGRATIONS]
    with empty_postgres.begin() as conn:
        migrations.create(conn)
        conn.execute(
            migrations.insert(),
            [{"id": i, "version": name} for i, name in enumerate(versions[:16])],
        )
        conn.exec_driver_sql("SELECT setval('schema_migrations_id_seq', 15, true)")

    database_module.create_database()

    with empty_postgres.connect() as conn:
        rows = conn.execute(select(migrations.c.id, migrations.c.version).order_by(migrations.c.id))
        assert rows.all() == list(enumerate(versions, 1))


def _seed_pending_activation(conn):
    conn.exec_driver_sql(
        "INSERT INTO pending_users (id, username, email, personnummer) "
        "VALUES (27, 'Person', 'person@example.test', 'person')"
    )
    conn.exec_driver_sql(
        "INSERT INTO internal_activations "
        "(id, pending_user_id, state, attempts, expires_at, next_attempt_at, history_version) "
        "VALUES ('historik', 27, 'koat', 2, now(), now(), 9)"
    )


_DROP_ACTIVATION_KEY = (
    "ALTER TABLE internal_activations DROP CONSTRAINT internal_activations_pending_user_id_fkey"
)
_ACTIVATION_HISTORY = (
    "SELECT pending_user_id, state, attempts, history_version FROM internal_activations"
)


@pytest.mark.parametrize("damage", ["cascade", "not_valid"])
def test_postgres_repairs_pending_activation_key_on_current_schema(admin_postgres, damage):
    with admin_postgres.begin() as conn:
        _seed_pending_activation(conn)
        if damage == "cascade":
            conn.exec_driver_sql(
                "ALTER TABLE pending_users DROP CONSTRAINT pending_users_pkey CASCADE"
            )
        else:
            conn.exec_driver_sql(_DROP_ACTIVATION_KEY)
            conn.exec_driver_sql(
                "ALTER TABLE internal_activations ADD CONSTRAINT legacy_pending "
                "FOREIGN KEY (pending_user_id) REFERENCES pending_users(id) "
                "ON DELETE SET NULL NOT VALID"
            )

    database_module.create_database()
    database_module.create_database()

    with admin_postgres.begin() as conn:
        validated = conn.exec_driver_sql(
            "SELECT convalidated FROM pg_constraint WHERE contype = 'f' "
            "AND conrelid = 'internal_activations'::regclass "
            "AND confrelid = 'pending_users'::regclass"
        ).scalar_one()
        assert validated
        assert conn.exec_driver_sql(_ACTIVATION_HISTORY).one() == (27, "koat", 2, 9)
        conn.exec_driver_sql("DELETE FROM pending_users WHERE id = 27")
        assert conn.exec_driver_sql(_ACTIVATION_HISTORY).one() == (None, "koat", 2, 9)


@pytest.mark.parametrize("damage", ["orphan", "wrong_action"])
def test_postgres_preserves_invalid_activation_history(admin_postgres, damage):
    with admin_postgres.begin() as conn:
        _seed_pending_activation(conn)
        conn.exec_driver_sql(_DROP_ACTIVATION_KEY)
        if damage == "orphan":
            conn.exec_driver_sql("DELETE FROM pending_users WHERE id = 27")
        else:
            conn.exec_driver_sql(
                "ALTER TABLE internal_activations ADD FOREIGN KEY (pending_user_id) "
                "REFERENCES pending_users(id) ON DELETE CASCADE"
            )
        conn.exec_driver_sql("SELECT setval('schema_migrations_id_seq', 1, false)")
        before = conn.exec_driver_sql("SELECT * FROM internal_activations").one()

    with pytest.raises(RuntimeError, match="internal_activations"):
        database_module.create_database()

    with admin_postgres.connect() as conn:
        assert conn.exec_driver_sql("SELECT * FROM internal_activations").one() == before
        state = conn.exec_driver_sql("SELECT last_value, is_called FROM schema_migrations_id_seq")
        assert state.one() == (1, False)


@pytest.mark.parametrize(
    ("invalid_id", "unique"), [(81, False), (None, False), (None, True)],
    ids=["duplicate", "null", "nullable_unique"],
)
def test_postgres_upgrade_preserves_pdfs_with_invalid_ids(empty_postgres, invalid_id, unique):
    with empty_postgres.begin() as conn:
        _seed_0025(conn)
        database_module.companies_table.create(conn)
        conn.exec_driver_sql("ALTER TABLE companies DROP CONSTRAINT companies_pkey")
        conn.exec_driver_sql("ALTER TABLE user_pdfs DROP CONSTRAINT user_pdfs_pkey")
        conn.exec_driver_sql("ALTER TABLE user_pdfs ALTER COLUMN id DROP NOT NULL")
        if unique:
            conn.exec_driver_sql("ALTER TABLE user_pdfs ADD UNIQUE (id)")
        conn.execute(
            text(
                "INSERT INTO user_pdfs (id, personnummer, filename, content) "
                "VALUES (:id, 'annan', 'annat.pdf', :content)"
            ),
            {"id": invalid_id, "content": b"annat"},
        )

    with pytest.raises(RuntimeError, match=r"user_pdfs\.id"):
        database_module.create_database()

    pdfs = database_module.user_pdfs_table
    with empty_postgres.connect() as conn:
        rows = conn.execute(select(pdfs.c.id, pdfs.c.content).order_by(pdfs.c.filename))
        assert rows.all() == [(invalid_id, b"annat"), (81, b"intyg")]
        inspector = sqlalchemy_inspect(conn)
        assert not inspector.has_table("admin_upload_receipts")
        assert not inspector.get_pk_constraint("companies")["constrained_columns"]


def test_failed_postgres_migration_rolls_back_initialization(empty_postgres, monkeypatch):
    def fail(_conn):
        raise RuntimeError("Avbruten migrering")

    with monkeypatch.context() as patch:
        patch.setattr(database_module, "MIGRATIONS", [("test", fail)])
        with pytest.raises(RuntimeError, match="Avbruten migrering"):
            database_module.create_database()
    assert sqlalchemy_inspect(empty_postgres).get_table_names() == []
    database_module.create_database()
    assert sqlalchemy_inspect(empty_postgres).has_table("user_pdfs")


def test_debug_database_ignores_configured_postgres(monkeypatch, tmp_path):
    database_url = "postgresql://user:pass@postgres:5432/testdb"
    monkeypatch.setattr(database_module, "APP_ROOT", str(tmp_path))
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setenv("DATABASE_URL", database_url)
    functions.reset_engine()
    try:
        engine = functions.get_engine()
        assert database_module.is_debug_database(engine)
        assert engine.url.get_backend_name() == "sqlite"
        assert os.environ["DATABASE_URL"] == database_url
    finally:
        functions.reset_engine()


def test_debug_database_and_cached_engine_are_isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(database_module, "APP_ROOT", str(tmp_path))
    regular = tmp_path / "regular.sqlite3"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{regular}")
    functions.reset_engine()
    try:
        ordinary_engine = functions.get_engine()
        monkeypatch.setenv("DEV_MODE", "true")
        functions.create_database()
        debug_engine = functions.get_engine()
        assert ordinary_engine is not debug_engine
        assert database_module.is_debug_database(debug_engine)
        assert not regular.exists()
        monkeypatch.setenv("DEV_MODE", "false")
        assert functions.get_engine().url == ordinary_engine.url
        assert not database_module.is_debug_database(debug_engine)
        monkeypatch.setenv("DATABASE_URL", str(debug_engine.url))
        with pytest.raises(RuntimeError, match="Debugdatabasen"):
            functions._build_engine()
        monkeypatch.setenv("DEV_MODE", "true")
        with pytest.raises(RuntimeError, match="Debugdatabasen"):
            functions._build_engine()
    finally:
        functions.reset_engine()


def test_create_database_does_not_fallback_to_sqlite_without_dev_mode(monkeypatch):
    monkeypatch.setenv("DATABASE_INIT_MAX_ATTEMPTS", "2")
    monkeypatch.setenv("DEV_MODE", "false")
    database_url = "postgresql://user:pass@postgres:5432/testdb"
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setattr(database_module.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(
        database_module,
        "_switch_postgres_host_after_dns_error",
        lambda _engine, _exc: False,
    )

    attempts = []

    class _FakeEngine:
        url = SimpleNamespace(get_backend_name=lambda: "postgresql")

        def begin(self):
            attempts.append(1)
            raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    reset_calls = []
    monkeypatch.setattr(database_module, "get_engine", lambda: _FakeEngine())
    monkeypatch.setattr(database_module, "reset_engine", lambda: reset_calls.append(True))

    with pytest.raises(OperationalError):
        database_module.create_database()

    assert len(attempts) == 2
    assert reset_calls == []
    assert os.environ["DATABASE_URL"] == database_url


def test_migration_0010_sqlite_adds_indexes_and_duplicate_protection(sqlite_engine):
    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE pending_users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL,
                    email TEXT NOT NULL,
                    personnummer TEXT NOT NULL UNIQUE,
                    orgnr_normalized TEXT DEFAULT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL,
                    personnummer TEXT NOT NULL UNIQUE,
                    orgnr_normalized TEXT DEFAULT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE supervisor_link_requests (
                    id INTEGER PRIMARY KEY,
                    supervisor_email TEXT NOT NULL,
                    user_personnummer TEXT NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE organization_link_requests (
                    id INTEGER PRIMARY KEY,
                    orgnr_normalized TEXT NOT NULL,
                    user_personnummer TEXT NOT NULL,
                    user_name TEXT NOT NULL,
                    user_email TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    handled_by_supervisor_email TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    handled_at DATETIME
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO pending_users (
                    username,
                    email,
                    personnummer,
                    orgnr_normalized
                ) VALUES (
                    'Pending Person',
                    'pending-hash',
                    'pending-pnr',
                    NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO users (
                    username,
                    email,
                    password,
                    personnummer,
                    orgnr_normalized
                ) VALUES (
                    'Active Person',
                    'active-hash',
                    'hashed-password',
                    'active-pnr',
                    NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO supervisor_link_requests (supervisor_email, user_personnummer)
                VALUES
                    ('chef@example.com', 'pnr-hash'),
                    ('chef@example.com', 'pnr-hash')
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO organization_link_requests (
                    orgnr_normalized,
                    user_personnummer,
                    user_name,
                    user_email
                ) VALUES
                    ('5569668337', 'pnr-hash', 'Test Person', 'test@example.com'),
                    ('5569668337', 'pnr-hash', 'Test Person', 'test@example.com')
                """
            )
        )
        database_module._migration_0010_add_orgnr_to_users_and_org_requests(conn)

    inspector = sqlalchemy_inspect(sqlite_engine)
    pending_columns = {
        column["name"]: column for column in inspector.get_columns("pending_users")
    }
    user_columns = {column["name"]: column for column in inspector.get_columns("users")}
    pending_indexes = inspector.get_indexes("pending_users")
    user_indexes = inspector.get_indexes("users")

    assert "orgnr_normalized" in pending_columns
    assert "orgnr_normalized" in user_columns
    assert pending_columns["orgnr_normalized"]["nullable"] is False
    assert user_columns["orgnr_normalized"]["nullable"] is False
    assert any(index["column_names"] == ["orgnr_normalized"] for index in pending_indexes)
    assert any(index["column_names"] == ["orgnr_normalized"] for index in user_indexes)

    with sqlite_engine.begin() as conn:
        pending_row = conn.execute(text("SELECT orgnr_normalized FROM pending_users")).first()
        user_row = conn.execute(text("SELECT orgnr_normalized FROM users")).first()
        supervisor_rows = conn.execute(
            text("SELECT id FROM supervisor_link_requests")
        ).fetchall()
        organization_rows = conn.execute(
            text("SELECT id FROM organization_link_requests")
        ).fetchall()

        assert pending_row.orgnr_normalized == ""
        assert user_row.orgnr_normalized == ""
        assert len(supervisor_rows) == 1
        assert len(organization_rows) == 1

        with pytest.raises(IntegrityError):
            conn.execute(
                text(
                    """
                        INSERT INTO supervisor_link_requests (supervisor_email, user_personnummer)
                        VALUES ('chef@example.com', 'pnr-hash')
                        """
                    )
                )

        with pytest.raises(IntegrityError):
            conn.execute(
                text(
                    """
                        INSERT INTO organization_link_requests (
                            orgnr_normalized,
                            user_personnummer,
                            user_name,
                            user_email
                        ) VALUES (
                            '5569668337',
                            'pnr-hash',
                            'Test Person',
                            'test@example.com'
                        )
                        """
                    )
                )


def test_migration_0010_postgres_adds_missing_constraints_and_indexes(monkeypatch):
    class _FakeResult:
        def __init__(self, value):
            self._value = value

        def scalar_one_or_none(self):
            return self._value

    class _FakeConn:
        dialect = SimpleNamespace(name="postgresql")

        def __init__(self):
            self.executed_sql = []

        def execute(self, statement, parameters=None):
            sql = str(statement)
            self.executed_sql.append((sql, parameters))
            if "FROM pg_constraint" in sql:
                return _FakeResult(None)
            return SimpleNamespace()

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_table_names=lambda: [
                functions.pending_users_table.name,
                functions.users_table.name,
                functions.supervisor_link_requests_table.name,
                functions.organization_link_requests_table.name,
            ],
            get_columns=lambda table_name: [{"name": "id"}]
            if table_name in {functions.pending_users_table.name, functions.users_table.name}
            else [{"name": "id"}, {"name": "user_personnummer"}],
            get_indexes=lambda _table_name: [],
            get_unique_constraints=lambda _table_name: [],
        ),
    )

    conn = _FakeConn()
    database_module._migration_0010_add_orgnr_to_users_and_org_requests(conn)

    executed_sql_texts = [sql for sql, _parameters in conn.executed_sql]
    assert (
        "ALTER TABLE pending_users ADD COLUMN orgnr_normalized TEXT DEFAULT '' NOT NULL"
        in executed_sql_texts
    )
    assert "ALTER TABLE users ADD COLUMN orgnr_normalized TEXT DEFAULT '' NOT NULL" in executed_sql_texts
    assert any(
        "UPDATE pending_users SET orgnr_normalized=" in sql
        and "pending_users.orgnr_normalized IS NULL" in sql
        for sql in executed_sql_texts
    )
    assert any(
        "UPDATE users SET orgnr_normalized=" in sql
        and "users.orgnr_normalized IS NULL" in sql
        for sql in executed_sql_texts
    )
    assert (
        "CREATE INDEX IF NOT EXISTS ix_pending_users_orgnr_normalized "
        "ON pending_users (orgnr_normalized)"
    ) in executed_sql_texts
    assert (
        "CREATE INDEX IF NOT EXISTS ix_users_orgnr_normalized "
        "ON users (orgnr_normalized)"
    ) in executed_sql_texts
    assert any(
        "DELETE FROM supervisor_link_requests" in sql
        and "GROUP BY supervisor_link_requests.supervisor_email" in sql
        and "supervisor_link_requests.user_personnummer" in sql
        for sql in executed_sql_texts
    )
    assert (
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_supervisor_link_requests_pair "
        "ON supervisor_link_requests (supervisor_email, user_personnummer)"
    ) in executed_sql_texts
    assert any(
        "DELETE FROM organization_link_requests" in sql
        and "GROUP BY organization_link_requests.orgnr_normalized" in sql
        and "organization_link_requests.user_personnummer" in sql
        for sql in executed_sql_texts
    )
    assert (
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_organization_link_requests_pair "
        "ON organization_link_requests (orgnr_normalized, user_personnummer)"
    ) in executed_sql_texts


def test_migration_0020_sqlite_restores_orgnr_defaults(sqlite_engine):
    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE pending_users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL,
                    email TEXT NOT NULL,
                    personnummer TEXT NOT NULL UNIQUE,
                    orgnr_normalized TEXT NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    username TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password TEXT NOT NULL,
                    personnummer TEXT NOT NULL UNIQUE,
                    orgnr_normalized TEXT NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO pending_users (
                    username,
                    email,
                    personnummer,
                    orgnr_normalized
                ) VALUES (
                    'Pending Person',
                    'pending@example.com',
                    'pending-pnr',
                    ''
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO users (
                    username,
                    email,
                    password,
                    personnummer,
                    orgnr_normalized
                ) VALUES (
                    'Active Person',
                    'active@example.com',
                    'hashed-password',
                    'active-pnr',
                    ''
                )
                """
            )
        )

        database_module._migration_0020_fix_orgnr_column_defaults(conn)

        conn.execute(
            text(
                """
                INSERT INTO pending_users (username, email, personnummer)
                VALUES ('Ny Pending', 'ny-pending@example.com', 'ny-pending-pnr')
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO users (username, email, password, personnummer)
                VALUES (
                    'Ny Aktiv',
                    'ny-aktiv@example.com',
                    'hashed-password',
                    'ny-aktiv-pnr'
                )
                """
            )
        )

        pending_orgnr = conn.execute(
            text(
                """
                SELECT orgnr_normalized FROM pending_users
                WHERE personnummer = 'ny-pending-pnr'
                """
            )
        ).scalar_one()
        user_orgnr = conn.execute(
            text(
                """
                SELECT orgnr_normalized FROM users
                WHERE personnummer = 'ny-aktiv-pnr'
                """
            )
        ).scalar_one()

    assert pending_orgnr == ""
    assert user_orgnr == ""


def test_migration_0020_postgres_restores_orgnr_defaults(monkeypatch):
    class _FakeConn:
        dialect = postgresql.dialect()

        def __init__(self):
            self.executed_sql = []

        def execute(self, statement, parameters=None):
            self.executed_sql.append((str(statement), parameters))
            return SimpleNamespace()

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_table_names=lambda: [
                functions.pending_users_table.name,
                functions.users_table.name,
            ],
            get_columns=lambda _table_name: [
                {
                    "name": "orgnr_normalized",
                    "nullable": False,
                    "default": None,
                }
            ],
        ),
    )

    conn = _FakeConn()
    database_module._migration_0020_fix_orgnr_column_defaults(conn)

    executed_sql_texts = [sql for sql, _parameters in conn.executed_sql]
    assert (
        "ALTER TABLE pending_users ALTER COLUMN orgnr_normalized SET DEFAULT ''"
        in executed_sql_texts
    )
    assert (
        "ALTER TABLE users ALTER COLUMN orgnr_normalized SET DEFAULT ''"
        in executed_sql_texts
    )


def test_migration_0021_postgres_repairs_company_user_timestamps(monkeypatch):
    class _FakeConn:
        dialect = postgresql.dialect()

        def __init__(self):
            self.executed_sql = []

        def execute(self, statement, parameters=None):
            self.executed_sql.append((str(statement), parameters))
            return SimpleNamespace()

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_table_names=lambda: [functions.company_users_table.name],
            get_columns=lambda _table_name: [
                {"name": "created_at"},
                {"name": "updated_at"},
            ],
        ),
    )

    conn = _FakeConn()
    database_module._migration_0021_fix_company_users_timestamp_defaults(conn)

    executed_sql_texts = [sql for sql, _parameters in conn.executed_sql]
    assert (
        "UPDATE company_users "
        "SET created_at = COALESCE(created_at, updated_at, CURRENT_TIMESTAMP) "
        "WHERE created_at IS NULL"
    ) in executed_sql_texts
    assert (
        "UPDATE company_users "
        "SET updated_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP) "
        "WHERE updated_at IS NULL"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE company_users ALTER COLUMN created_at SET DEFAULT CURRENT_TIMESTAMP"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE company_users ALTER COLUMN updated_at SET DEFAULT CURRENT_TIMESTAMP"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE company_users ALTER COLUMN created_at SET NOT NULL"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE company_users ALTER COLUMN updated_at SET NOT NULL"
    ) in executed_sql_texts


def test_migration_0022_postgres_repairs_supervisor_connection_created_at(
    monkeypatch,
):
    class _FakeConn:
        dialect = postgresql.dialect()

        def __init__(self):
            self.executed_sql = []

        def execute(self, statement, parameters=None):
            self.executed_sql.append((str(statement), parameters))
            return SimpleNamespace()

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_table_names=lambda: [functions.supervisor_connections_table.name],
            get_columns=lambda _table_name: [{"name": "created_at"}],
        ),
    )

    conn = _FakeConn()
    database_module._migration_0022_fix_supervisor_connections_created_at_default(conn)

    executed_sql_texts = [sql for sql, _parameters in conn.executed_sql]
    assert (
        "UPDATE supervisor_connections "
        "SET created_at = CURRENT_TIMESTAMP "
        "WHERE created_at IS NULL"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE supervisor_connections "
        "ALTER COLUMN created_at SET DEFAULT CURRENT_TIMESTAMP"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE supervisor_connections ALTER COLUMN created_at SET NOT NULL"
    ) in executed_sql_texts


def test_migration_0023_consolidates_legacy_course_categories_idempotently(sqlite_engine):

    source_categories = [
        "heta-arbeten",
        "fallskydd-grund,liftutbildning,truckutbildning-a",
        (
            "allman-jarnvagsteknik,apv-steg-1-grundkompetens,gdpr-grund,"
            "pedagogik-retorik,basala-hygienrutiner"
        ),
        "jordbruk-skog-naturbruk",
        "egen-kategori",
        "fallskydd,lift,truck",
        "",
        " HETA-ARBETEN , arbetsmiljo-sakerhet ",
    ]
    expected_categories = [
        "arbetsmiljo-sakerhet",
        "bygg-anlaggning-industri,transport-logistik",
        (
            "jarnvag-vag,transport-logistik,it-teknik-administration,"
            "ledarskap-hr-mjuka-fardigheter,vard-omsorg-samhalle"
        ),
        "jordbruk-skog-naturbruk",
        "egen-kategori",
        "bygg-anlaggning-industri,transport-logistik",
        "",
        "arbetsmiljo-sakerhet",
    ]

    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE user_pdfs ("
                "id INTEGER PRIMARY KEY, categories TEXT DEFAULT '' NOT NULL)"
            )
        )
        for row_id, categories in enumerate(source_categories, start=1):
            conn.execute(
                text(
                    "INSERT INTO user_pdfs (id, categories) "
                    "VALUES (:id, :categories)"
                ),
                {"id": row_id, "categories": categories},
            )

        database_module._migration_0023_migrate_legacy_course_categories(conn)
        first_result = list(
            conn.execute(
                text("SELECT categories FROM user_pdfs ORDER BY id")
            ).scalars()
        )
        database_module._migration_0023_migrate_legacy_course_categories(conn)
        second_result = list(
            conn.execute(
                text("SELECT categories FROM user_pdfs ORDER BY id")
            ).scalars()
        )

    assert first_result == expected_categories
    assert second_result == expected_categories


def test_migration_0023_is_registered_and_handles_missing_storage(sqlite_engine):
    migration_fn = dict(database_module.MIGRATIONS)["0023_migrate_legacy_course_categories"]
    assert migration_fn is database_module._migration_0023_migrate_legacy_course_categories

    with sqlite_engine.begin() as conn:
        database_module._migration_0023_migrate_legacy_course_categories(conn)
        conn.execute(text("CREATE TABLE user_pdfs (id INTEGER PRIMARY KEY)"))
        database_module._migration_0023_migrate_legacy_course_categories(conn)


def test_migration_0024_marks_existing_pdf_filenames_as_legacy(sqlite_engine):
    migration_fn = dict(database_module.MIGRATIONS)["0024_mark_original_pdf_filenames"]
    with sqlite_engine.begin() as conn:
        migration_fn(conn)
        conn.execute(text("CREATE TABLE user_pdfs (id INTEGER PRIMARY KEY, filename TEXT)"))
        conn.execute(text("INSERT INTO user_pdfs (filename) VALUES ('1717171717_intyg.pdf')"))

        migration_fn(conn)
        migration_fn(conn)

        stored = conn.execute(text("SELECT filename, original_filename FROM user_pdfs")).one()

    assert stored == ("1717171717_intyg.pdf", False)


def test_migration_0014_postgres_repairs_org_request_defaults(monkeypatch):
    class _FakeConn:
        dialect = postgresql.dialect()

        def __init__(self):
            self.executed_sql = []

        def execute(self, statement, parameters=None):
            sql = str(statement)
            self.executed_sql.append((sql, parameters))
            return SimpleNamespace()

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_table_names=lambda: [functions.organization_link_requests_table.name],
            get_columns=lambda _table_name: [
                {"name": "status"},
                {"name": "created_at"},
                {"name": "updated_at"},
            ],
        ),
    )

    conn = _FakeConn()
    database_module._migration_0014_fix_organization_link_request_defaults(conn)

    executed_sql_texts = [sql for sql, _parameters in conn.executed_sql]
    assert (
        "UPDATE organization_link_requests SET status = 'pending' "
        "WHERE status IS NULL"
    ) in executed_sql_texts
    assert (
        "UPDATE organization_link_requests "
        "SET created_at = COALESCE(created_at, updated_at, CURRENT_TIMESTAMP) "
        "WHERE created_at IS NULL"
    ) in executed_sql_texts
    assert (
        "UPDATE organization_link_requests "
        "SET updated_at = COALESCE(updated_at, created_at, CURRENT_TIMESTAMP) "
        "WHERE updated_at IS NULL"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE organization_link_requests ALTER COLUMN status SET DEFAULT 'pending'"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE organization_link_requests "
        "ALTER COLUMN created_at SET DEFAULT CURRENT_TIMESTAMP"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE organization_link_requests "
        "ALTER COLUMN updated_at SET DEFAULT CURRENT_TIMESTAMP"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE organization_link_requests ALTER COLUMN status SET NOT NULL"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE organization_link_requests ALTER COLUMN created_at SET NOT NULL"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE organization_link_requests ALTER COLUMN updated_at SET NOT NULL"
    ) in executed_sql_texts


def test_migration_0011_keeps_existing_certificates_non_expiring(sqlite_engine):
    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE user_pdfs (
                    id INTEGER PRIMARY KEY,
                    personnummer TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    content BLOB NOT NULL,
                    categories TEXT DEFAULT '' NOT NULL,
                    note TEXT DEFAULT '' NOT NULL,
                    uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO user_pdfs (personnummer, filename, content, categories, note)
                VALUES ('hash', 'existing.pdf', x'25504446', 'truck', '')
                """
            )
        )
        database_module._migration_0011_add_user_pdf_expires_on(conn)

        row = conn.execute(text("SELECT expires_on FROM user_pdfs")).first()

    assert row is not None
    assert row.expires_on is None


def test_migration_0012_keeps_existing_certificates_without_reminder_marker(sqlite_engine):
    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE user_pdfs (
                    id INTEGER PRIMARY KEY,
                    personnummer TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    content BLOB NOT NULL,
                    categories TEXT DEFAULT '' NOT NULL,
                    note TEXT DEFAULT '' NOT NULL,
                    expires_on DATE,
                    uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO user_pdfs (
                    personnummer,
                    filename,
                    content,
                    categories,
                    note,
                    expires_on
                ) VALUES (
                    'hash',
                    'existing.pdf',
                    x'25504446',
                    'truck',
                    '',
                    '2026-08-10'
                )
                """
            )
        )
        database_module._migration_0012_add_user_pdf_last_expiry_reminder_month(conn)

        row = conn.execute(text("SELECT last_expiry_reminder_month FROM user_pdfs")).first()

    assert row is not None
    assert row.last_expiry_reminder_month is None


def test_migration_0013_keeps_existing_certificates_without_sent_timestamp(sqlite_engine):
    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE user_pdfs (
                    id INTEGER PRIMARY KEY,
                    personnummer TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    content BLOB NOT NULL,
                    categories TEXT DEFAULT '' NOT NULL,
                    note TEXT DEFAULT '' NOT NULL,
                    expires_on DATE,
                    last_expiry_reminder_month TEXT,
                    uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO user_pdfs (
                    personnummer,
                    filename,
                    content,
                    categories,
                    note,
                    expires_on,
                    last_expiry_reminder_month
                ) VALUES (
                    'hash',
                    'existing.pdf',
                    x'25504446',
                    'truck',
                    '',
                    '2026-08-10',
                    '2026-05'
                )
                """
            )
        )
        database_module._migration_0013_add_user_pdf_last_expiry_reminder_sent_at(conn)

        row = conn.execute(
            text("SELECT last_expiry_reminder_sent_at FROM user_pdfs")
        ).first()

    assert row is not None
    assert row.last_expiry_reminder_sent_at is None


def test_migration_0013_uses_postgres_timestamp_with_time_zone(monkeypatch):
    class _FakeConn:
        dialect = postgresql.dialect()

        def __init__(self):
            self.executed_sql = []

        def execute(self, statement, parameters=None):
            self.executed_sql.append((str(statement), parameters))
            return SimpleNamespace()

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_columns=lambda _table: [{"name": "id"}, {"name": "expires_on"}]
        ),
    )

    conn = _FakeConn()
    database_module._migration_0013_add_user_pdf_last_expiry_reminder_sent_at(conn)

    executed_sql_texts = [sql for sql, _parameters in conn.executed_sql]
    assert (
        "ALTER TABLE user_pdfs ADD COLUMN last_expiry_reminder_sent_at "
        "TIMESTAMP WITH TIME ZONE"
    ) in executed_sql_texts


def test_migration_0015_backfills_sqlite_uploaded_at(sqlite_engine):
    with sqlite_engine.begin() as conn:
        conn.execute(
            text(
                """
                CREATE TABLE user_pdfs (
                    id INTEGER PRIMARY KEY,
                    personnummer TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    content BLOB NOT NULL,
                    categories TEXT DEFAULT '' NOT NULL,
                    uploaded_at DATETIME,
                    note TEXT DEFAULT '' NOT NULL,
                    expires_on DATE,
                    last_expiry_reminder_month TEXT,
                    last_expiry_reminder_sent_at DATETIME
                )
                """
            )
        )
        conn.execute(
            text(
                """
                INSERT INTO user_pdfs (
                    personnummer,
                    filename,
                    content,
                    categories,
                    uploaded_at,
                    note
                ) VALUES (
                    'hash',
                    'existing.pdf',
                    x'25504446',
                    'truck',
                    NULL,
                    ''
                )
                """
            )
        )

        database_module._migration_0015_fix_user_pdf_uploaded_at_defaults(conn)

        row = conn.execute(text("SELECT uploaded_at FROM user_pdfs")).first()

    assert row is not None
    assert row.uploaded_at is not None


def test_migration_0015_fixes_postgres_uploaded_at_defaults(monkeypatch):
    class _FakeConn:
        dialect = postgresql.dialect()

        def __init__(self):
            self.executed_sql = []

        def execute(self, statement, parameters=None):
            self.executed_sql.append((str(statement), parameters))
            return SimpleNamespace()

    monkeypatch.setattr(
        database_module,
        "inspect",
        lambda _conn: SimpleNamespace(
            get_table_names=lambda: [functions.user_pdfs_table.name],
            get_columns=lambda _table_name: [{"name": "uploaded_at"}],
        ),
    )

    conn = _FakeConn()
    database_module._migration_0015_fix_user_pdf_uploaded_at_defaults(conn)

    executed_sql_texts = [sql for sql, _parameters in conn.executed_sql]
    assert (
        "UPDATE user_pdfs SET uploaded_at = CURRENT_TIMESTAMP "
        "WHERE uploaded_at IS NULL"
    ) in executed_sql_texts
    assert (
        "ALTER TABLE user_pdfs ALTER COLUMN uploaded_at SET DEFAULT CURRENT_TIMESTAMP"
    ) in executed_sql_texts
    assert "ALTER TABLE user_pdfs ALTER COLUMN uploaded_at SET NOT NULL" in executed_sql_texts


def test_build_runtime_table_rejects_invalid_identifier():
    with pytest.raises(ValueError, match="Ogiltig SQL-identifierare"):
        database_module._build_runtime_table("users;DROP TABLE users", ["orgnr_normalized"])

def test_switch_postgres_host_returns_false_without_fallback_hosts(monkeypatch):
    monkeypatch.delenv("POSTGRES_FALLBACK_HOSTS", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@postgres:5432/testdb")
    monkeypatch.setattr(database_module, "reset_engine", lambda: None)

    switched = database_module._switch_postgres_host_after_dns_error(
        _postgres_engine(),
        _dns_error(),
    )

    assert switched is False
    assert os.environ["DATABASE_URL"] == "postgresql://user:pass@postgres:5432/testdb"


def test_switch_postgres_host_returns_false_for_non_dns_error(monkeypatch):
    monkeypatch.setenv("POSTGRES_FALLBACK_HOSTS", "localhost,127.0.0.1")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@postgres:5432/testdb")
    monkeypatch.setattr(database_module, "reset_engine", lambda: None)

    switched = database_module._switch_postgres_host_after_dns_error(
        _postgres_engine(),
        OperationalError("SELECT 1", {}, Exception("timeout")),
    )

    assert switched is False
    assert os.environ["DATABASE_URL"] == "postgresql://user:pass@postgres:5432/testdb"


@pytest.mark.parametrize(
    "message",
    [
        '[Errno -2] Name or service not known',
        '[Errno -3] Temporary failure in name resolution',
        '[Errno 11001] getaddrinfo failed',
        'nodename nor servname provided, or not known',
    ],
)
def test_switch_postgres_host_handles_platform_specific_dns_errors(monkeypatch, message):
    monkeypatch.setenv("POSTGRES_FALLBACK_HOSTS", "localhost,127.0.0.1")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@postgres:5432/testdb")
    monkeypatch.setattr(database_module, "reset_engine", lambda: None)

    switched = database_module._switch_postgres_host_after_dns_error(
        _postgres_engine(),
        OperationalError("SELECT 1", {}, Exception(message)),
    )

    assert switched is True
    assert os.environ["DATABASE_URL"] == "postgresql://user:pass@localhost:5432/testdb"


def test_switch_postgres_host_returns_false_when_only_current_host_is_listed(monkeypatch):
    monkeypatch.setenv("POSTGRES_FALLBACK_HOSTS", "postgres")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@postgres:5432/testdb")
    monkeypatch.setattr(database_module, "reset_engine", lambda: None)

    switched = database_module._switch_postgres_host_after_dns_error(
        _postgres_engine(host="postgres"),
        _dns_error(),
    )

    assert switched is False
    assert os.environ["DATABASE_URL"] == "postgresql://user:pass@postgres:5432/testdb"


def test_company_users_unique_constraint_blocks_duplicate_email_role(empty_db):
    with empty_db.begin() as conn:
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=None,
                role="standard",
                name="Första Användaren",
                email="duplicat@example.com",
            )
        )
        with pytest.raises(IntegrityError):
            conn.execute(
                functions.company_users_table.insert().values(
                    company_id=None,
                    role="standard",
                    name="Andra Användaren",
                    email="duplicat@example.com",
                )
            )


def test_company_users_allows_same_email_for_different_roles(empty_db):
    with empty_db.begin() as conn:
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=None,
                role="standard",
                name="Standardkonto",
                email="delad@example.com",
            )
        )
        conn.execute(
            functions.company_users_table.insert().values(
                company_id=1,
                role="foretagskonto",
                name="Företagskonto",
                email="delad@example.com",
            )
        )

    with empty_db.connect() as conn:
        rows = conn.execute(
            functions.company_users_table.select().where(
                functions.company_users_table.c.email == "delad@example.com"
            )
        ).fetchall()

    assert len(rows) == 2
    assert {row.role for row in rows} == {"standard", "foretagskonto"}


def test_build_engine_requires_postgres_user_when_host_is_set(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("DEV_MODE", raising=False)
    monkeypatch.setenv("POSTGRES_HOST", "postgres")
    monkeypatch.delenv("POSTGRES_USER", raising=False)
    monkeypatch.setenv("POSTGRES_DB", "jk")

    with pytest.raises(RuntimeError, match="POSTGRES_USER"):
        database_module._build_engine()


def test_build_engine_requires_postgres_db_when_host_is_set(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("DEV_MODE", raising=False)
    monkeypatch.setenv("POSTGRES_HOST", "postgres")
    monkeypatch.setenv("POSTGRES_USER", "jk")
    monkeypatch.delenv("POSTGRES_DB", raising=False)

    with pytest.raises(RuntimeError, match="POSTGRES_DB"):
        database_module._build_engine()


# Copyright (c) Liam Suorsa and Mika Suorsa
