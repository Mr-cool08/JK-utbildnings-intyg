# Copyright (c) Liam Suorsa and Mika Suorsa
from __future__ import annotations

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import date
import logging
from threading import Lock
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Connection
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import StaticPool

from functions.database import certificate_imports_table, user_pdfs_table, get_engine
from functions.hashing import _hash_personnummer, _is_valid_hash
from functions.logging import configure_module_logger, mask_hash


logger = configure_module_logger(__name__)
_shared_sqlite_pdf_lock = Lock()


class DuplicatePdfFilenameError(ValueError):
    def __init__(self) -> None:
        super().__init__("Det finns redan ett intyg med det här filnamnet.")


class PdfNotFound(LookupError):
    pass


class PdfVersionConflict(ValueError):
    pass


@dataclass(frozen=True)
class PdfBlob:
    filename: str
    content: bytes
    categories: Sequence[str] | None = None
    note: str = ""
    expires_on: date | None = None


@contextmanager
def pdf_read_connection() -> Iterator[Connection]:
    engine = get_engine()
    lock = _shared_sqlite_pdf_lock if isinstance(engine.pool, StaticPool) else nullcontext()
    # En SQLite-minnesdatabas delar anslutning med skrivtransaktionerna.
    with lock, engine.connect() as conn:
        yield conn


@contextmanager
def pdf_write_transaction(personnummer_hash: str | None = None) -> Iterator[Connection]:
    engine = get_engine()
    lock = _shared_sqlite_pdf_lock if isinstance(engine.pool, StaticPool) else nullcontext()
    with lock, engine.begin() as conn:
        # Lås namnkontrollen och skrivningen så att samtidiga uppladdningar serialiseras.
        if conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        if personnummer_hash is not None:
            lock_pdf_writes(conn, personnummer_hash)
        yield conn


def lock_pdf_writes(conn: Connection, personnummer_hash: str) -> None:
    if conn.dialect.name == "postgresql":
        conn.execute(
            select(func.pg_advisory_xact_lock(func.hashtext(f"user_pdfs:{personnummer_hash}")))
        )


def _check_filenames_available(
    conn: Connection,
    personnummer_hash: str,
    filenames: Sequence[str],
) -> None:
    if len(set(filenames)) != len(filenames):
        raise DuplicatePdfFilenameError()
    if not filenames:
        return

    existing = conn.execute(
        select(user_pdfs_table.c.id)
        .where(
            user_pdfs_table.c.personnummer == personnummer_hash,
            user_pdfs_table.c.filename.in_(filenames),
        )
        .limit(1)
    ).first()
    if existing is not None:
        raise DuplicatePdfFilenameError()


def check_pdf_filenames_available(
    personnummer_hash: str, filenames: Sequence[str]
) -> None:
    with pdf_read_connection() as conn:
        _check_filenames_available(conn, personnummer_hash, filenames)


def replace_pdf_content(
    conn: Connection,
    personnummer_hash: str,
    pdf_id: int,
    content: bytes,
    *,
    import_id: str | None,
    expected_version: int | None,
) -> int | None:
    # Lås intyget under kontrollen och spara importversion och PDF i samma transaktion.
    lock_pdf_writes(conn, personnummer_hash)
    version = None
    if import_id is not None:
        version = conn.scalar(
            select(certificate_imports_table.c.version).where(
                certificate_imports_table.c.id == import_id,
                certificate_imports_table.c.pdf_id == pdf_id,
            )
        )
        if version is None or version != expected_version:
            raise PdfVersionConflict("Intygets version stämmer inte. Hämta aktuell version.")

    replaced = conn.execute(
        update(user_pdfs_table)
        .where(
            user_pdfs_table.c.id == pdf_id,
            user_pdfs_table.c.personnummer == personnummer_hash,
            user_pdfs_table.c.internal_import_id == import_id,
        )
        .values(content=content)
    )
    if replaced.rowcount != 1:
        raise PdfNotFound("Intyget finns inte kvar.")

    if version is not None:
        version += 1
        conn.execute(
            update(certificate_imports_table)
            .where(certificate_imports_table.c.id == import_id)
            .values(version=version)
        )
    return version


def _serialize_categories(categories: Sequence[str] | None) -> str:
    if not categories:
        return ""
    cleaned: List[str] = []
    seen: set[str] = set()
    for category in categories:
        value = category.strip()
        if value and value not in seen:
            cleaned.append(value)
            seen.add(value)
    return ",".join(cleaned)


def _deserialize_categories(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    return [part for part in raw.split(",") if part]


def delete_user_pdf(personnummer: str, pdf_id: int) -> bool:
    # Ta bort en PDF kopplad till en användares personnummer.
    personnummer_hash = _hash_personnummer(personnummer)
    with get_engine().begin() as conn:
        result = conn.execute(
            delete(user_pdfs_table).where(
                user_pdfs_table.c.personnummer == personnummer_hash,
                user_pdfs_table.c.id == pdf_id,
            )
        )
    deleted = result.rowcount > 0
    if deleted:
        logger.info("PDF %s raderades för %s", pdf_id, mask_hash(personnummer_hash))
    else:
        logger.warning("PDF %s kunde inte raderas för %s", pdf_id, mask_hash(personnummer_hash))
    return deleted


def update_pdf_categories(personnummer: str, pdf_id: int, categories: Sequence[str]) -> bool:
    # Uppdatera kategorierna för en PDF.
    personnummer_hash = _hash_personnummer(personnummer)
    serialized = _serialize_categories(categories)
    with get_engine().begin() as conn:
        result = conn.execute(
            update(user_pdfs_table)
            .where(
                user_pdfs_table.c.personnummer == personnummer_hash,
                user_pdfs_table.c.id == pdf_id,
            )
            .values(categories=serialized)
        )
    updated = result.rowcount > 0
    if updated:
        logger.info(
            "PDF %s fick nya kategorier %s för %s",
            pdf_id,
            serialized,
            mask_hash(personnummer_hash),
        )
    else:
        logger.warning(
            "PDF %s kunde inte uppdateras för %s",
            pdf_id,
            mask_hash(personnummer_hash),
        )
    return updated


def update_user_pdf_metadata(
    personnummer: str,
    pdf_id: int,
    filename: str,
    note: str,
    expires_on: date | None,
) -> bool:
    # Uppdatera redigerbar metadata för en PDF utan att röra innehållet.
    personnummer_hash = _hash_personnummer(personnummer)
    with pdf_write_transaction(personnummer_hash) as conn:
        criteria = (
            user_pdfs_table.c.personnummer == personnummer_hash,
            user_pdfs_table.c.id == pdf_id,
        )
        current_filename = conn.execute(
            select(user_pdfs_table.c.filename).where(*criteria)
        ).scalar_one_or_none()
        if current_filename is None:
            return False
        values: dict[str, str | date | bool | None] = {
            "note": note,
            "expires_on": expires_on,
        }
        if current_filename != filename:
            _check_filenames_available(conn, personnummer_hash, [filename])
            values.update(filename=filename, original_filename=True)
        result = conn.execute(
            update(user_pdfs_table).where(*criteria).values(**values)
        )
    updated = result.rowcount > 0
    if updated:
        logger.info(
            "PDF %s metadata uppdaterades för %s",
            pdf_id,
            mask_hash(personnummer_hash),
        )
    else:
        logger.warning(
            "PDF %s kunde inte metadatauppdateras för %s",
            pdf_id,
            mask_hash(personnummer_hash),
        )
    return updated


def _insert_pdf_blob(
    conn: Connection,
    personnummer_hash: str,
    blob: PdfBlob,
    *,
    original_filename: bool,
    internal_import_id: str | None = None,
) -> int:
    result = conn.execute(
        insert(user_pdfs_table).values(
            personnummer=personnummer_hash,
            filename=blob.filename,
            original_filename=original_filename,
            content=blob.content,
            categories=_serialize_categories(blob.categories),
            uploaded_at=func.now(),
            note=blob.note,
            expires_on=blob.expires_on,
            internal_import_id=internal_import_id,
        )
    )
    return int(result.inserted_primary_key[0])


def store_new_pdf_blobs(
    personnummer_hash: str,
    blobs: Sequence[PdfBlob],
    *,
    conn: Connection | None = None,
    internal_import_id: str | None = None,
) -> list[int]:
    # Spara hela uppladdningen tillsammans efter en ny namnkontroll under låset.
    with (pdf_write_transaction() if conn is None else nullcontext(conn)) as transaction:
        lock_pdf_writes(transaction, personnummer_hash)
        _check_filenames_available(transaction, personnummer_hash, [blob.filename for blob in blobs])
        return [
            _insert_pdf_blob(
                transaction,
                personnummer_hash,
                blob,
                original_filename=True,
                internal_import_id=internal_import_id,
            )
            for blob in blobs
        ]


def store_pdf_blob(
    personnummer_hash: str,
    filename: str,
    content: bytes,
    categories: Sequence[str] | None = None,
    note: str = "",
    expires_on: date | None = None,
) -> int:
    # Store a PDF for the hashed personnummer and return its database id.
    with get_engine().begin() as conn:
        pdf_id = _insert_pdf_blob(
            conn,
            personnummer_hash,
            PdfBlob(filename, content, categories, note, expires_on),
            original_filename=False,
        )
    logger.info(
        "Sparade PDF för %s med id %s",
        mask_hash(personnummer_hash),
        pdf_id,
    )
    return pdf_id


def get_user_pdfs_for_users(
    personnummer_hashes: Sequence[str],
) -> Dict[str, List[Dict[str, Any]]]:
    # Fetch connected users' PDFs in batches instead of one query per user.
    pdfs_by_user: Dict[str, List[Dict[str, Any]]] = {}
    for personnummer_hash in personnummer_hashes:
        if not _is_valid_hash(personnummer_hash):
            logger.warning("Avvisade ogiltig hash för personnummer")
            continue
        pdfs_by_user.setdefault(personnummer_hash, [])

    if not pdfs_by_user:
        return pdfs_by_user

    personnummer_hashes = list(pdfs_by_user)
    query = (
        select(
            user_pdfs_table.c.personnummer,
            user_pdfs_table.c.id,
            user_pdfs_table.c.filename,
            user_pdfs_table.c.original_filename,
            user_pdfs_table.c.categories,
            user_pdfs_table.c.uploaded_at,
            user_pdfs_table.c.note,
            user_pdfs_table.c.expires_on,
        )
        .order_by(
            user_pdfs_table.c.personnummer.asc(),
            user_pdfs_table.c.uploaded_at.desc(),
            user_pdfs_table.c.id.desc(),
        )
    )

    for attempt in (1, 2):
        for user_pdfs in pdfs_by_user.values():
            user_pdfs.clear()
        try:
            with get_engine().connect() as conn:
                for start in range(0, len(personnummer_hashes), 500):
                    rows = conn.execute(
                        query.where(
                            user_pdfs_table.c.personnummer.in_(
                                personnummer_hashes[start : start + 500]
                            )
                        )
                    )
                    for row in rows:
                        pdfs_by_user[row.personnummer].append(
                            {
                                "id": row.id,
                                "filename": row.filename,
                                "original_filename": bool(row.original_filename),
                                "categories": _deserialize_categories(row.categories),
                                "uploaded_at": row.uploaded_at,
                                "note": getattr(row, "note", "") or "",
                                "expires_on": getattr(row, "expires_on", None),
                            }
                        )
            return pdfs_by_user
        except OperationalError:
            if attempt == 2:
                raise
            logger.warning(
                "Databasanslutningen tappades vid hämtning av PDF-listor. Försöker igen."
            )
            get_engine().dispose()

    return pdfs_by_user


def get_user_pdfs(personnummer_hash: str) -> List[Dict[str, Any]]:
    # Return metadata for all PDFs belonging to ``personnummer_hash``.
    return get_user_pdfs_for_users([personnummer_hash]).get(personnummer_hash, [])


def count_user_pdfs(personnummer_hash: str) -> int:
    # Returnera antal PDF:er som tillhör ``personnummer_hash``.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return 0

    query = (
        select(func.count())
        .select_from(user_pdfs_table)
        .where(user_pdfs_table.c.personnummer == personnummer_hash)
    )

    for attempt in (1, 2):
        try:
            with get_engine().connect() as conn:
                return int(conn.execute(query).scalar_one())
        except OperationalError:
            if attempt == 2:
                raise
            logger.warning(
                "Databasanslutningen tappades vid hämtning av PDF-antal för %s. Försöker igen.",
                mask_hash(personnummer_hash),
            )
            get_engine().dispose()

    return 0


def get_pdf_metadata(personnummer_hash: str, pdf_id: int) -> Optional[Dict[str, Any]]:
    # Return metadata for a single PDF without loading its content.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return None
    with get_engine().connect() as conn:
        row = conn.execute(
            select(
                user_pdfs_table.c.id,
                user_pdfs_table.c.filename,
                user_pdfs_table.c.original_filename,
                user_pdfs_table.c.categories,
                user_pdfs_table.c.uploaded_at,
                user_pdfs_table.c.note,
                user_pdfs_table.c.expires_on,
            ).where(
                user_pdfs_table.c.personnummer == personnummer_hash,
                user_pdfs_table.c.id == pdf_id,
            )
        ).first()
    if not row:
        return None
    return {
        "id": row.id,
        "filename": row.filename,
        "original_filename": bool(row.original_filename),
        "categories": _deserialize_categories(row.categories),
        "uploaded_at": row.uploaded_at,
        "note": getattr(row, "note", "") or "",
        "expires_on": getattr(row, "expires_on", None),
    }


def get_pdf_content(personnummer_hash: str, pdf_id: int) -> Optional[Tuple[str, bytes]]:
    # Return the filename and binary content for ``pdf_id``.
    if not _is_valid_hash(personnummer_hash):
        logger.warning("Avvisade ogiltig hash för personnummer")
        return None
    with get_engine().connect() as conn:
        row = conn.execute(
            select(
                user_pdfs_table.c.filename,
                user_pdfs_table.c.content,
            ).where(
                user_pdfs_table.c.personnummer == personnummer_hash,
                user_pdfs_table.c.id == pdf_id,
            )
        ).first()
    if not row:
        return None
    return row.filename, row.content
