"""Skapa en sammanhängande uppsättning testfall vid första lokala starten."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
from io import BytesIO
from secrets import token_hex
from uuid import uuid4

from PIL import Image, ImageDraw, ImageFont
from sqlalchemy import func, insert, select, text, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection

from config_loader import is_dev_mode
from functions import database as db
from functions.admin import log_admin_action
from functions.applications import (
    approve_application_request,
    create_application_request,
    reject_application_request,
)
from functions.dates import add_months_to_date
from functions.hashing import hash_password, hash_value, normalize_personnummer
from functions.internal_activation import internal_activations_table, queue_activation
from functions.organization_links import insert_pending_standard_account
from functions.outbound_mail import mail_deliveries_table, queue_application_mail
from functions.pdf_storage import PdfBlob, store_new_pdf_blobs
from functions.reminder_tracking import reminder_runs_table
from functions.supervisors import pending_supervisor_activation_token


_ADMIN = "debugadmin"
_ADMIN_NAME = "Alva Lind"


@dataclass(frozen=True)
class _Company:
    name: str
    orgnr: str
    contact: str
    email: str


@dataclass(frozen=True)
class _Person:
    name: str
    number: str
    email: str
    orgnr: str = ""

    @property
    def identity(self) -> str:
        return hash_value(normalize_personnummer(self.number))


_BUILD = _Company("Älvstrand Bygg AB", "5599900015", "Elin Berg", "elin.berg@example.test")
_MOUNT = _Company("Sjövik Montage AB", "5599900023", "Samir Ali", "samir.ali@example.test")
_NORA = _Person("Nora Ek", "199001010017", "nora.ek@example.test", _BUILD.orgnr)
_JOHAN = _Person("Johan Vik", "198503050026", "johan.vik@example.test", _MOUNT.orgnr)
_MAJA = _Person("Maja Holm", "199406190034", "maja.holm@example.test", _BUILD.orgnr)
_ELIAS = _Person("Elias Florin", "199207120040", "elias.florin@example.test")
_LINN = _Person("Linn Sjö", "197810100052", "linn.sjo@example.test")

DEBUG_LOGINS = (
    (
        "Privatperson",
        "login",
        (
            ("Nora Ek · olika giltighetstider", _NORA.number),
            ("Johan Vik · importerat intyg", _JOHAN.number),
            ("Maja Holm · väntar på företagets svar", _MAJA.number),
            ("Elias Florin · inbjuden av företag", _ELIAS.number),
            ("Linn Sjö · utan intyg och koppling", _LINN.number),
        ),
    ),
    (
        "Företag",
        "supervisor_login",
        ((_BUILD.name, _BUILD.orgnr), (_MOUNT.name, _MOUNT.orgnr)),
    ),
    ("Administratör", "login_admin", ((_ADMIN_NAME, _ADMIN),)),
)


def _start_password(seed: str) -> str:
    # Underlaget är slumpat per lokal databas och oberoende av sessionsnyckeln.
    return sha256(seed.encode("ascii")).hexdigest()[:24]


def _create_accounts(conn: Connection, password: str) -> tuple[int, int]:
    admin_id = conn.execute(
        insert(db.admin_accounts_table).values(
            username=_ADMIN, username_key=_ADMIN, display_name=_ADMIN_NAME,
            recovery_email="alva.lind@example.test", password_hash=hash_password(password),
        )
    ).inserted_primary_key[0]
    conn.execute(
        insert(db.admin_accounts_table).values(
            username="vilande", username_key="vilande", display_name="Lou Falk",
            password_hash=hash_password(password), active=False,
        )
    )
    companies = {}
    for company in (_BUILD, _MOUNT):
        company_id = conn.execute(
            insert(db.companies_table).values(
                name=company.name, orgnr=company.orgnr, invoice_contact=company.contact,
                invoice_address="Verkstadsgatan 3, 411 01 Göteborg",
                invoice_reference="Arbetsmiljö 45" if company == _BUILD else None,
            )
        ).inserted_primary_key[0]
        companies[company.orgnr] = company_id
        conn.execute(
            insert(db.company_users_table).values(
                company_id=company_id, role="foretagskonto",
                name=company.contact, email=company.email,
            )
        )
        conn.execute(
            insert(db.supervisors_table).values(
                name=company.contact, email=company.email, password=hash_password(password),
            )
        )
    for person in (_NORA, _JOHAN, _MAJA, _ELIAS, _LINN):
        conn.execute(
            insert(db.users_table).values(
                username=person.name, personnummer=person.identity, email=person.email,
                orgnr_normalized=person.orgnr, password=hash_password(password),
            )
        )
    return admin_id, companies[_MOUNT.orgnr]


def _create_links(conn: Connection) -> None:
    for person, company, status in (
        (_NORA, _BUILD, "approved"),
        (_JOHAN, _MOUNT, "approved"),
        (_MAJA, _BUILD, "pending"),
        (_ELIAS, _MOUNT, "rejected"),
    ):
        conn.execute(
            insert(db.organization_link_requests_table).values(
                orgnr_normalized=company.orgnr, user_personnummer=person.identity,
                user_name=person.name, user_email=person.email, status=status,
                handled_at=func.now() if status != "pending" else None,
                handled_by_supervisor_email=company.email if status != "pending" else None,
            )
        )
        if status == "approved":
            conn.execute(
                insert(db.supervisor_connections_table).values(
                    supervisor_email=company.email, user_personnummer=person.identity,
                )
            )
    conn.execute(
        insert(db.supervisor_link_requests_table).values(
            supervisor_email=_BUILD.email, user_personnummer=_ELIAS.identity,
        )
    )


def _create_applications(conn: Connection) -> None:
    # Använd ordinarie beslut och kopplingar till väntande konton i samma transaktion.
    private = create_application_request(
        "standard", "Iris Ny", "iris.ny@example.test", "", "", "Intyg för nyanställd.",
        personnummer="198908180063", connection=conn,
    )
    approve_application_request(private, _ADMIN_NAME, conn=conn, strict=True)
    create_application_request(
        "standard", "Noel Asp", "noel.asp@example.test", "", "", "Har gått grundkursen.",
        personnummer="199702070070", connection=conn,
    )
    for company, status in (
        (
            _Company("Tallbacken El AB", "5599900031", "Moa Lund", "moa.lund@example.test"),
            "approved",
        ),
        (_Company("Åsby Måleri AB", "5599900049", "Kaj Wall", "kaj.wall@example.test"), "pending"),
        (_Company("Utsjö VVS AB", "5599900056", "Lisa Ås", "lisa.as@example.test"), "rejected"),
    ):
        application_id = create_application_request(
            "foretagskonto", company.contact, company.email, company.orgnr, company.name,
            "Vi vill följa upp personalens intyg.", invoice_address="Box 14, 111 01 Stockholm",
            invoice_contact=company.contact, invoice_reference="Utbildning", connection=conn,
        )
        if status == "approved":
            approve_application_request(application_id, _ADMIN_NAME, conn=conn, strict=True)
            pending_supervisor_activation_token(conn, company.email)
        elif status == "rejected":
            reject_application_request(
                application_id, _ADMIN_NAME, "Företaget har återkallat sin ansökan.", conn=conn,
            )
        else:
            continue
        # Simulera tidigare leveranser. Ingen köpost lämnas för faktisk sändning.
        activation = status == "approved"
        mail_id = queue_application_mail(conn, application_id, activated_account_needed=activation)
        conn.execute(
            update(mail_deliveries_table).where(mail_deliveries_table.c.id == mail_id).values(
                state="failed" if activation else "accepted",
                error_code="smtp_mottagare_avvisad" if activation else None,
                attempts=1, last_attempt_at=func.now(),
            )
        )


def _certificate(
    person: _Person, course: str, categories: tuple[str, ...], expires: date | None, note: str,
) -> PdfBlob:
    validity = f"Giltigt till och med {expires}" if expires else "Utan slutdatum"
    page = Image.new("RGB", (1100, 780), "white")
    draw = ImageDraw.Draw(page)
    draw.rectangle((30, 30, 1070, 750), outline="#236456", width=5)
    for y, size, label in (
        (125, 34, "UTBILDNINGSINTYG"),
        (270, 58, person.name),
        (365, 28, "har genomfört utbildningen"),
        (450, 42, course),
        (555, 28, validity),
        (675, 23, "TESTDATA  /  Fiktivt intyg för lokal utveckling"),
    ):
        draw.text(
            (550, y), label, font=ImageFont.load_default(size=size), anchor="mm", fill="#123d3b",
        )
    buffer = BytesIO()
    page.save(
        buffer, format="PDF", resolution=96, title=course, author="Liam Suorsa and Mika Suorsa",
    )
    return PdfBlob(f"{course}.pdf", buffer.getvalue(), categories, note, expires)


def _import_certificate(
    conn: Connection, person: _Person, blob: PdfBlob, activation_id: str | None = None,
) -> None:
    import_id = str(uuid4())
    [pdf_id] = store_new_pdf_blobs(
        person.identity, [blob], conn=conn, internal_import_id=import_id,
    )
    conn.execute(
        insert(db.certificate_imports_table).values(
            id=import_id, pdf_id=pdf_id, activation_id=activation_id, version=1,
        )
    )
    # En lokal importhändelse ger systemstatusvyn en tidpunkt för senaste import.
    conn.execute(
        insert(db.certificate_import_operations_table).values(
            idempotency_key=str(uuid4()), fingerprint=sha256(blob.content).hexdigest(),
            import_id=import_id, version=1,
        )
    )


def _create_certificates(conn: Connection, today: date) -> None:
    safety = ("arbetsmiljo-sakerhet",)
    industry = ("bygg-anlaggning-industri",)
    store_new_pdf_blobs(
        _NORA.identity,
        [
            _certificate(
                _NORA, "Arbetsmiljö grund", safety, add_months_to_date(today, 6), "Grundkurs",
            ),
            _certificate(
                _NORA, "HLR vuxen", safety, today + timedelta(days=14), "Repetition bokad",
            ),
            _certificate(
                _NORA, "HLR barn", safety, today - timedelta(days=30), "Behöver förnyas",
            ),
            _certificate(_NORA, "Säkra lyft", industry + safety, None, "Praktiskt prov godkänt"),
        ],
        conn=conn,
    )
    _import_certificate(
        conn, _JOHAN, _certificate(_JOHAN, "Fallskydd", industry, today + timedelta(days=60), ""),
    )

    # Import för en ny mottagare med ett aktiveringsbrev som kan skickas om manuellt.
    amin = _Person("Amin Dahl", "198803130080", "amin.dahl@example.test")
    pending = insert_pending_standard_account(
        conn, name=amin.name, email=amin.email, personnummer_hash=amin.identity,
    )
    activation_id = queue_activation(conn, pending.id)
    conn.execute(
        update(internal_activations_table).where(
            internal_activations_table.c.id == activation_id
        ).values(
            state="misslyckat", error_code="smtp_mottagare_avvisad", attempts=1,
            last_attempt_at=func.now(),
        )
    )
    _import_certificate(
        conn, amin, _certificate(amin, "Ergonomi", safety, None, ""), activation_id,
    )


def _populate(conn: Connection, password: str) -> None:
    today = date.today()
    admin_id, company_id = _create_accounts(conn, password)
    _create_links(conn)
    _create_applications(conn)
    _create_certificates(conn, today)
    conn.execute(
        insert(db.admin_case_notes_table).values(
            subject_type="company", subject_key=str(company_id), author_id=admin_id,
            author_name=_ADMIN_NAME, content="Be om fakturareferens före månadsskiftet.",
            follow_up=True,
        )
    )
    log_admin_action(
        _ADMIN_NAME, "Lade till intern anteckning", "Anteckningen behöver följas upp.",
        conn=conn, object_type="company", object_id=company_id, actor_account_id=admin_id,
    )
    # En tidigare avbruten körning lämnar intygen tillgängliga för ett nytt försök.
    started = datetime.now(timezone.utc) - timedelta(days=1)
    conn.execute(
        insert(reminder_runs_table).values(
            source="scheduled", status="failed", started_at=started,
            finished_at=started + timedelta(seconds=10),
            result={"error_codes": ["smtp_anslutningsfel"]},
        )
    )
    # En tidigare start kan ha registrerat besök innan testkontona skapades.
    conn.execute(
        sqlite_insert(db.daily_visitors_table).on_conflict_do_nothing(
            index_elements=[db.daily_visitors_table.c.day],
        ),
        [
            {"day": today - timedelta(days=days), "visitors": count}
            for days, count in enumerate((18, 43, 26, 22, 38, 12, 9))
        ],
    )


def ensure_debug_data() -> bool:
    """Returnera True om en ny, isolerad debugdatabas fylldes med testdata."""
    if not is_dev_mode():
        return False
    engine = db.get_engine()
    if not db.is_debug_database(engine):
        raise RuntimeError("Testdata får bara skapas i debugdatabasen.")

    # Lås den lokala SQLite-filen innan markören läses, även vid samtidiga processer.
    with engine.begin() as conn:
        conn.exec_driver_sql("BEGIN IMMEDIATE")
        # Markören tillhör bara debugdatabasen. Även avsiktliga raderingar ska bestå.
        conn.exec_driver_sql(
            "CREATE TABLE IF NOT EXISTS debug_initialization "
            "(id INTEGER PRIMARY KEY, secret_key TEXT NOT NULL, login_seed TEXT NOT NULL)"
        )
        if conn.exec_driver_sql("SELECT id FROM debug_initialization").first():
            return False
        for table in (
            db.users_table, db.pending_users_table, db.companies_table, db.company_users_table,
            db.supervisors_table, db.pending_supervisors_table, db.admin_accounts_table,
            db.application_requests_table, db.user_pdfs_table,
        ):
            if conn.execute(select(table.c.id).limit(1)).first():
                raise RuntimeError(
                    "Debugdatabasen innehåller redan data. Använd en tom debugdatabas."
                )
        login_seed = token_hex(32)
        _populate(conn, _start_password(login_seed))
        conn.execute(
            text(
                "INSERT INTO debug_initialization (id, secret_key, login_seed) "
                "VALUES (1, :secret_key, :login_seed)"
            ),
            {"secret_key": token_hex(32), "login_seed": login_seed},
        )
        return True


def _debug_settings() -> tuple[str, str | None]:
    if not is_dev_mode():
        raise RuntimeError("Debugläget är avstängt.")
    engine = db.get_engine()
    if not db.is_debug_database(engine):
        raise RuntimeError("Startuppgifterna finns bara i debugdatabasen.")
    with engine.connect() as conn:
        row = conn.exec_driver_sql(
            "SELECT * FROM debug_initialization WHERE id = 1"
        ).mappings().one()
        return row["secret_key"], row.get("login_seed")


def debug_secret_key() -> str:
    """Läs den lokala sessionsnyckeln som delas av debugmiljöns processer."""
    secret, _ = _debug_settings()
    return secret


def debug_start_password() -> str | None:
    # Äldre lokala databaser saknar underlag. Behåll deras ändrade lösenord.
    _, seed = _debug_settings()
    return _start_password(seed) if seed else None


# Copyright (c) Liam Suorsa and Mika Suorsa
