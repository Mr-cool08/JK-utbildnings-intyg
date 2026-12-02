from __future__ import annotations

from datetime import date
from email.errors import HeaderParseError
from email.headerregistry import Address
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from secrets import compare_digest
from traceback import extract_tb
from uuid import UUID, uuid4

from flask import Flask, Request, current_app, g, jsonify, request
from sqlalchemy import insert, or_, select, update
from sqlalchemy.engine import Connection, RowMapping
from sqlalchemy.exc import DisconnectionError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as SQLAlchemyTimeoutError
from werkzeug.datastructures import FileStorage
from werkzeug.exceptions import HTTPException
from werkzeug.formparser import FormDataParser

from course_categories import normalize_category_slugs
from functions.database import (
    certificate_import_operations_table as operations,
    certificate_imports_table as imports,
    pending_users_table,
    user_pdfs_table,
    users_table,
)
from functions.emails.service import normalize_valid_email
from functions.hashing import _hash_personnummer, email_lookup_values
from functions.internal_activation import get_activation_status, queue_activation
from functions.pdf import service as pdf
from functions.pdf_storage import (
    DuplicatePdfFilenameError,
    PdfBlob,
    lock_pdf_writes,
    pdf_read_connection,
    pdf_write_transaction,
    store_new_pdf_blobs,
)
from functions.private_account_lock import lock_import_operation, lock_private_account_writes
from services.pdf_scanner import PdfScannerUnavailable


API_PATH = "/internt/v1"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
IMPORT_FIELDS = {"namn", "epost", "personnummer", "kategori", "giltigt_till", "anteckning"}
CORRECTION_FIELDS = {"forvantad_version"}


class MultipartRequest(Request):
    def make_form_data_parser(self) -> FormDataParser:
        parser = super().make_form_data_parser()
        parser.silent = False
        return parser


class APIError(Exception):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        field: str | None = None,
        component: str = "api",
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.field = field
        self.component = component


def _invalid_field(field: str, message: str) -> APIError:
    return APIError(400, "ogiltigt_falt", message, field=field)


def _field(key: str, *, required: bool = True) -> str:
    value = request.form.get(key, "").strip()
    if required and not value:
        raise APIError(400, "saknat_falt", f"Fältet {key} krävs.", field=key)
    if "\x00" in value:
        raise _invalid_field(key, f"Fältet {key} innehåller ett ogiltigt tecken.")
    return value


def _upload(fields: set[str]) -> FileStorage:
    if request.mimetype != "multipart/form-data":
        raise APIError(415, "fel_innehallstyp", "Använd multipart/form-data.")
    if not request.mimetype_params.get("boundary"):
        raise APIError(400, "ogiltigt_anrop", "Multipart-anropet saknar en giltig avgränsare.")
    try:
        form, files = request.form, request.files
    except ValueError as exc:
        raise APIError(400, "ogiltigt_anrop", "Multipart-anropet kunde inte läsas.") from exc
    if (
        set(form) - fields
        or set(files) - {"intyg"}
        or any(len(values) != 1 for _, values in form.lists())
        or len(files.getlist("intyg")) > 1
    ):
        raise APIError(400, "ogiltigt_anrop", "Anropet innehåller oväntade eller upprepade delar.")
    file = files.get("intyg")
    if not file or not file.filename:
        raise APIError(400, "saknat_falt", "Bifoga en PDF-fil som intyg.", field="intyg")
    try:
        pdf._pdf_upload_name(file.filename, "application/pdf")
    except ValueError as exc:
        raise _invalid_field("intyg", str(exc)) from exc
    if file.mimetype != "application/pdf" or not file.filename.lower().endswith(".pdf"):
        raise APIError(415, "fel_innehallstyp", "Intyget måste vara en PDF-fil.", field="intyg")
    if file.stream.read(5) != b"%PDF-":
        raise APIError(400, "ogiltig_pdf", "Filen verkar inte vara en giltig PDF.", field="intyg")
    file.stream.seek(0)
    return file


def _idempotency_key() -> str:
    raw_key = request.headers.get("Idempotency-Key", "")
    if not raw_key:
        raise APIError(
            400, "saknat_falt", "Ange Idempotency-Key.", field="Idempotency-Key"
        )
    try:
        return str(UUID(raw_key))
    except ValueError as exc:
        raise _invalid_field("Idempotency-Key", "Idempotency-Key måste vara ett UUID.") from exc


def _fingerprint(file: FileStorage, *fields: str) -> str:
    digest = sha256(json.dumps((file.filename, *fields), ensure_ascii=True).encode("utf-8"))
    digest.update(b"\x00")
    for chunk in iter(lambda: file.stream.read(1024 * 1024), b""):
        digest.update(chunk)
    file.stream.seek(0)
    return digest.hexdigest()


def _scan(file: FileStorage) -> bytes:
    return pdf._read_upload_pdf(file, "application/pdf", "intern import", current_app.logger)


def _result(conn: Connection, row: RowMapping, version: int | None = None) -> dict:
    status, mail_error = get_activation_status(conn, row.activation_id)
    response = {
        "import_id": row.id,
        "intyg_id": row.pdf_id,
        "version": row.version if version is None else version,
        "konto_skapat": row.activation_id is not None,
        "epoststatus": status,
    }
    if mail_error is not None:
        response["epostfel"] = mail_error
    return response


def _get_import(conn: Connection, import_id: str) -> RowMapping:
    row = conn.execute(select(imports).where(imports.c.id == import_id)).mappings().one_or_none()
    if row is None:
        raise APIError(404, "import_hittades_inte", "Importen hittades inte.")
    return row


def _get_pdf_owner(conn: Connection, row: RowMapping) -> str:
    owner = conn.execute(
        select(user_pdfs_table.c.personnummer).where(
            user_pdfs_table.c.id == row.pdf_id,
            user_pdfs_table.c.internal_import_id == row.id,
        )
    ).scalar_one_or_none()
    if owner is None:
        raise APIError(404, "intyg_hittades_inte", "Det importerade intyget finns inte kvar.")
    return owner


def _replay(conn: Connection, key: str, fingerprint: str) -> dict | None:
    prior = conn.execute(
        select(operations).where(operations.c.idempotency_key == key)
    ).mappings().one_or_none()
    if prior is None:
        return None
    if prior.fingerprint != fingerprint:
        raise APIError(
            409,
            "ateranvand_nyckel",
            "Nyckeln har redan använts för ett annat anrop.",
            field="Idempotency-Key",
        )
    row = _get_import(conn, prior.import_id)
    _get_pdf_owner(conn, row)
    return _result(conn, row, prior.version)


def _record_operation(
    conn: Connection, key: str, fingerprint: str, import_id: str, version: int
) -> None:
    conn.execute(
        insert(operations).values(
            idempotency_key=key, fingerprint=fingerprint, import_id=import_id, version=version
        )
    )


def _ensure_account(conn: Connection, identity: str, email: str, name: str) -> str | None:
    email_values = email_lookup_values(email)
    matches = [
        row
        for table in (users_table, pending_users_table)
        for row in conn.execute(
            select(table.c.personnummer, table.c.email).where(
                or_(table.c.personnummer == identity, table.c.email.in_(email_values))
            )
        )
    ]
    if len(matches) == 1 and matches[0].personnummer == identity and matches[0].email in email_values:
        return None
    if matches:
        raise APIError(
            409, "kontokonflikt", "Personnummer och e-post matchar inte samma privatkonto."
        )
    pending_id = conn.execute(
        insert(pending_users_table).values(personnummer=identity, email=email, username=name)
    ).inserted_primary_key[0]
    return queue_activation(conn, pending_id)


def _import_certificate():
    key = _idempotency_key()
    file = _upload(IMPORT_FIELDS)
    name = _field("namn")
    try:
        email = normalize_valid_email(_field("epost"))
        Address(addr_spec=email)
    except (ValueError, HeaderParseError) as exc:
        raise _invalid_field("epost", "Ange en giltig e-postadress.") from exc
    identity = _field("personnummer")
    if not re.fullmatch(r"(?:[0-9]{2})?[0-9]{6}[-+]?[0-9]{4}", identity):
        raise _invalid_field("personnummer", "Ange ett svenskt personnummer.")
    identity = _hash_personnummer(identity)
    categories = normalize_category_slugs([_field("kategori")])
    if not categories:
        raise _invalid_field("kategori", "Ange en befintlig kurskategori.")
    note = _field("anteckning", required=False).replace("\r\n", "\n").replace("\r", "\n")
    if len(note) > 300:
        raise _invalid_field("anteckning", "Anteckningen får vara högst 300 tecken.")
    expiry = _field("giltigt_till", required=False)
    try:
        expires_on = date.fromisoformat(expiry) if expiry else None
        if expires_on is not None and expires_on.isoformat() != expiry:
            raise ValueError
    except ValueError as exc:
        raise _invalid_field("giltigt_till", "Ange datum som ÅÅÅÅ-MM-DD.") from exc

    fingerprint = _fingerprint(file, "import", identity, email, name, categories[0], note, expiry)
    with pdf_read_connection() as conn:
        prior = _replay(conn, key, fingerprint)
    if prior is not None:
        return jsonify(prior), 200
    content = _scan(file)

    with pdf_write_transaction() as conn:
        lock_import_operation(conn, key)
        prior = _replay(conn, key, fingerprint)
        if prior is not None:
            return jsonify(prior), 200
        lock_private_account_writes(conn, identity, emails=(email,))
        import_id = str(uuid4())
        activation_id = _ensure_account(conn, identity, email, name)
        pdf_id = store_new_pdf_blobs(
            identity,
            [PdfBlob(file.filename, content, categories, note, expires_on)],
            conn=conn,
            internal_import_id=import_id,
        )[0]
        conn.execute(
            insert(imports).values(id=import_id, pdf_id=pdf_id, activation_id=activation_id, version=1)
        )
        _record_operation(conn, key, fingerprint, import_id, 1)
        result = _result(conn, _get_import(conn, import_id))
    return jsonify(result), 201


def _replace_certificate(import_id: UUID):
    import_id_str = str(import_id)
    key = _idempotency_key()
    file = _upload(CORRECTION_FIELDS)
    raw_version = _field("forvantad_version")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", raw_version):
        raise _invalid_field("forvantad_version", "Ange en positiv heltalsversion.")
    expected_version = int(raw_version)
    fingerprint = _fingerprint(file, "rattelse", import_id_str, raw_version)

    with pdf_read_connection() as conn:
        prior = _replay(conn, key, fingerprint)
        if prior is not None:
            return jsonify(prior), 200
        owner = _get_pdf_owner(conn, _get_import(conn, import_id_str))
    content = _scan(file)

    with pdf_write_transaction() as conn:
        lock_import_operation(conn, key)
        prior = _replay(conn, key, fingerprint)
        if prior is not None:
            return jsonify(prior), 200
        lock_private_account_writes(conn, owner)
        row = _get_import(conn, import_id_str)
        _get_pdf_owner(conn, row)
        if row.version != expected_version:
            raise APIError(
                409,
                "versionskonflikt",
                "Intygets version stämmer inte. Hämta aktuell version.",
                field="forvantad_version",
            )
        lock_pdf_writes(conn, owner)
        replaced = conn.execute(
            update(user_pdfs_table).where(
                user_pdfs_table.c.id == row.pdf_id,
                user_pdfs_table.c.internal_import_id == import_id_str,
                user_pdfs_table.c.personnummer == owner,
            ).values(content=content)
        )
        if replaced.rowcount != 1:
            raise APIError(404, "intyg_hittades_inte", "Det importerade intyget finns inte kvar.")
        version = expected_version + 1
        conn.execute(update(imports).where(imports.c.id == import_id_str).values(version=version))
        _record_operation(conn, key, fingerprint, import_id_str, version)
        result = _result(conn, row, version)
    current_app.logger.info(
        "PDF ersatt | forfragan_id=%s intyg_id=%s version=%s", g.request_id, row.pdf_id, version
    )
    return jsonify(result), 200


def _read_api_key() -> str:
    path = os.getenv("INTERNAL_API_KEY_FILE")
    if not path:
        return ""
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        raise RuntimeError("API-nyckeln kunde inte läsas in.") from None


def create_app(*, api_key: str | None = None) -> Flask:
    api = Flask(__name__, static_folder=None)
    api.request_class = MultipartRequest
    api.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
    configured_key = (_read_api_key() if api_key is None else api_key).encode("utf-8")

    @api.before_request
    def authorize():
        g.request_id = str(uuid4())
        if request.path == API_PATH or request.path.startswith(f"{API_PATH}/"):
            scheme, _, supplied = request.headers.get("Authorization", "").partition(" ")
            if not (
                configured_key and scheme.lower() == "bearer"
                and compare_digest(supplied.encode("utf-8"), configured_key)
            ):
                raise APIError(401, "obehorig", "En giltig API-nyckel krävs.")

    @api.after_request
    def add_response_headers(response):
        response.headers["X-Request-ID"] = g.request_id
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.errorhandler(APIError)
    def report_error(error: APIError):
        details = {"kod": error.code, "meddelande": str(error), "aterforsok": error.status == 503}
        if error.field is not None:
            details["falt"] = error.field
        api.logger.warning(
            "API-fel | forfragan_id=%s kod=%s komponent=%s",
            g.request_id, error.code, error.component,
        )
        response = jsonify(forfragan_id=g.request_id, fel=details)
        headers = {
            401: {"WWW-Authenticate": "Bearer"},
            503: {"Retry-After": "30"},
        }
        return response, error.status, headers.get(error.status, {})

    @api.errorhandler(HTTPException)
    def report_http_error(error: HTTPException):
        status = error.code or 500
        codes = {
            400: ("ogiltigt_anrop", "Anropet kunde inte läsas."),
            404: ("sokvag_hittades_inte", "API-sökvägen hittades inte."),
            405: ("fel_metod", "HTTP-metoden stöds inte för den här sökvägen."),
            413: ("for_stor_uppladdning", "Hela anropet får vara högst 50 MiB."),
            415: ("fel_innehallstyp", "Använd multipart/form-data."),
        }
        code, message = codes.get(status, ("internt_fel", "Ett oväntat fel inträffade."))
        result, status, headers = report_error(APIError(status, code, message))
        allow = error.get_response().headers.get("Allow")
        if allow:
            headers["Allow"] = allow
        return result, status, headers

    @api.errorhandler(DuplicatePdfFilenameError)
    def report_duplicate_file(error: DuplicatePdfFilenameError):
        return report_error(APIError(409, "filnamn_finns", str(error), field="intyg"))

    @api.errorhandler(pdf.PdfRejected)
    def report_blocked_file(error: pdf.PdfRejected):
        return report_error(APIError(422, "pdf_blockerad", str(error), field="intyg"))

    @api.errorhandler(PdfScannerUnavailable)
    def report_scanner_error(error: PdfScannerUnavailable):
        api.logger.warning("PDF-skanning | forfragan_id=%s orsak=%s", g.request_id, error)
        return report_error(APIError(
            503, "skanning_otillganglig", "PDF-skanningen är tillfälligt otillgänglig.",
            component="pdf_skanning",
        ))

    def report_database_error(error: Exception):
        return report_error(APIError(
            503, "databas_otillganglig", "Databasen är tillfälligt otillgänglig.",
            component="databas",
        ))

    for error_type in (DisconnectionError, InterfaceError, OperationalError, SQLAlchemyTimeoutError):
        api.register_error_handler(error_type, report_database_error)

    @api.errorhandler(Exception)
    def report_unexpected_error(error: Exception):
        # Undantagsmeddelanden kan innehålla SQL-parametrar och andra uppgifter.
        frames = [f"{Path(frame.filename).name}:{frame.lineno}" for frame in extract_tb(
            error.__traceback__
        )]
        api.logger.error(
            "Oväntat API-fel | forfragan_id=%s typ=%s plats=%s",
            g.request_id, type(error).__name__, " > ".join(frames),
        )
        return report_error(APIError(500, "internt_fel", "Ett oväntat fel inträffade."))

    @api.get("/health")
    def health():
        if not configured_key:
            return jsonify(status="ej_redo"), 503
        with pdf_read_connection() as conn:
            conn.execute(select(imports.c.id).limit(0))
        return jsonify(status="ok")

    @api.get(f"{API_PATH}/intyg/<uuid:import_id>")
    def get_certificate(import_id: UUID):
        with pdf_read_connection() as conn:
            row = _get_import(conn, str(import_id))
            _get_pdf_owner(conn, row)
            return jsonify(_result(conn, row))

    api.post(f"{API_PATH}/intyg")(_import_certificate)
    api.put(f"{API_PATH}/intyg/<uuid:import_id>/pdf")(_replace_certificate)
    return api


app = create_app()


# Copyright (c) Liam Suorsa and Mika Suorsa
