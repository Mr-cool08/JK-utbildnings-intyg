# Copyright (c) Liam Suorsa and Mika Suorsa
"""Tests for PDF storage helpers in :mod:`functions`."""

from __future__ import annotations

from datetime import date, datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select
from sqlalchemy.dialects import sqlite
from sqlalchemy.exc import OperationalError

import functions
from course_categories import COURSE_CATEGORIES
from functions.pdf_storage import DuplicatePdfFilenameError


def _personnummer_hash(personnummer: str) -> str:
    """Return a hashed personnummer suitable for database lookups."""

    normalized = functions.normalize_personnummer(personnummer)
    return functions.hash_value(normalized)


def test_store_pdf_blob_returns_unique_ids(empty_db):
    """Storing multiple PDFs should return unique, increasing identifiers."""

    _ = empty_db  # ensure database is initialized

    pnr_hash = _personnummer_hash("9001011234")
    first_id = functions.store_pdf_blob(
        pnr_hash, "first.pdf", b"%PDF-1.4 first", [COURSE_CATEGORIES[0][0]]
    )
    second_id = functions.store_pdf_blob(
        pnr_hash, "second.pdf", b"%PDF-1.4 second", [COURSE_CATEGORIES[1][0]]
    )

    assert isinstance(first_id, int)
    assert isinstance(second_id, int)
    assert first_id != second_id
    assert second_id > first_id


def test_get_pdf_metadata_returns_expected_information(empty_db):
    """Metadata lookups should include id, filename and timestamp."""

    _ = empty_db

    pnr_hash = _personnummer_hash("9001011234")
    pdf_id = functions.store_pdf_blob(
        pnr_hash, "metadata.pdf", b"%PDF-1.4 metadata", [COURSE_CATEGORIES[0][0]]
    )

    metadata = functions.get_pdf_metadata(pnr_hash, pdf_id)

    assert metadata is not None
    assert metadata["id"] == pdf_id
    assert metadata["filename"] == "metadata.pdf"
    assert isinstance(metadata["uploaded_at"], datetime)
    assert metadata["categories"] == [COURSE_CATEGORIES[0][0]]
    assert metadata["expires_on"] is None


def test_get_pdf_metadata_returns_expiry_date_when_present(empty_db):
    _ = empty_db

    pnr_hash = _personnummer_hash("9001011234")
    expires_on = date(2027, 5, 27)
    pdf_id = functions.store_pdf_blob(
        pnr_hash,
        "expires.pdf",
        b"%PDF-1.4 expires",
        [COURSE_CATEGORIES[0][0]],
        expires_on=expires_on,
    )

    metadata = functions.get_pdf_metadata(pnr_hash, pdf_id)

    assert metadata is not None
    assert metadata["expires_on"] == expires_on


def test_get_pdf_metadata_handles_missing_entries(empty_db):
    """Requests for unknown PDFs should gracefully return ``None``."""

    _ = empty_db

    primary_hash = _personnummer_hash("9001011234")
    other_hash = _personnummer_hash("9002024567")
    pdf_id = functions.store_pdf_blob(
        primary_hash, "missing.pdf", b"%PDF-1.4 missing", [COURSE_CATEGORIES[0][0]]
    )

    assert functions.get_pdf_metadata(other_hash, pdf_id) is None
    assert functions.get_pdf_metadata(primary_hash, pdf_id + 100) is None


def test_pdf_content_is_stored_plainly(empty_db):
    """PDF-data ska lagras och hämtas oförändrat."""

    _ = empty_db

    pnr_hash = _personnummer_hash("9001011234")
    original_content = b"%PDF-1.4 utan kryptering"
    pdf_id = functions.store_pdf_blob(
        pnr_hash, "okrypterad.pdf", original_content, [COURSE_CATEGORIES[0][0]]
    )

    with functions.get_engine().connect() as conn:
        query = select(functions.user_pdfs_table.c.content).where(
            functions.user_pdfs_table.c.id == pdf_id
        )
        stored_blob = conn.execute(query).scalar_one()

    assert stored_blob == original_content

    filename, fetched = functions.get_pdf_content(pnr_hash, pdf_id)
    assert filename == "okrypterad.pdf"
    assert fetched == original_content


def test_get_user_pdfs_retries_once_after_operational_error(monkeypatch):
    """Hämtning av användar-PDF:er ska försöka igen vid tillfälligt anslutningsfel."""

    pnr_hash = _personnummer_hash("9001011234")
    expected_uploaded_at = datetime(2026, 1, 1, 12, 30, 0)
    row = SimpleNamespace(
        personnummer=pnr_hash,
        id=7,
        filename="retry.pdf",
        original_filename=False,
        categories="truck,hlr",
        uploaded_at=expected_uploaded_at,
    )

    state = {"calls": 0}

    class _FailingConnection:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute(self, _query):
            state["calls"] += 1
            if state["calls"] == 1:
                raise OperationalError("SELECT 1", {}, Exception("connection lost"))
            return [row]

    class _FakeEngine:
        def __init__(self):
            self.dispose_calls = 0

        def connect(self):
            return _FailingConnection()

        def dispose(self):
            self.dispose_calls += 1

    engine = _FakeEngine()
    monkeypatch.setattr(functions.pdf_storage, "get_engine", lambda: engine)

    pdfs = functions.get_user_pdfs(pnr_hash)

    assert state["calls"] == 2
    assert engine.dispose_calls == 1
    assert pdfs == [
        {
            "id": 7,
            "filename": "retry.pdf",
            "original_filename": False,
            "categories": ["truck", "hlr"],
            "uploaded_at": expected_uploaded_at,
            "note": "",
            "expires_on": None,
        }
    ]


def test_get_user_pdfs_for_users_uses_one_query_and_groups_results(empty_db):
    first_hash = _personnummer_hash("9001011234")
    second_hash = _personnummer_hash("9001015678")
    functions.store_pdf_blob(first_hash, "first.pdf", b"%PDF-1.4 first", [])
    functions.store_pdf_blob(second_hash, "second.pdf", b"%PDF-1.4 second", [])
    query_count = 0

    def count_pdf_queries(_conn, _cursor, statement, _params, _context, _many):
        nonlocal query_count
        if "FROM user_pdfs" in statement:
            query_count += 1

    event.listen(empty_db, "before_cursor_execute", count_pdf_queries)
    try:
        results = functions.get_user_pdfs_for_users([first_hash, second_hash])
    finally:
        event.remove(empty_db, "before_cursor_execute", count_pdf_queries)

    assert query_count == 1
    assert [pdf["filename"] for pdf in results[first_hash]] == ["first.pdf"]
    assert [pdf["filename"] for pdf in results[second_hash]] == ["second.pdf"]


def test_count_user_pdfs_counts_only_matching_owner(empty_db):
    _ = empty_db

    primary_hash = _personnummer_hash("9001011234")
    other_hash = _personnummer_hash("9002024567")

    functions.store_pdf_blob(primary_hash, "first.pdf", b"%PDF-1.4 first", [])
    functions.store_pdf_blob(primary_hash, "second.pdf", b"%PDF-1.4 second", [])
    functions.store_pdf_blob(other_hash, "other.pdf", b"%PDF-1.4 other", [])

    assert functions.count_user_pdfs(primary_hash) == 2
    assert functions.count_user_pdfs(other_hash) == 1
    assert functions.count_user_pdfs("invalid-hash") == 0


def test_store_pdf_blob_sets_uploaded_at_in_insert(monkeypatch):
    pnr_hash = _personnummer_hash("9001011234")
    captured = {}

    class _FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def execute(self, statement):
            compiled = statement.compile(dialect=sqlite.dialect())
            captured["sql"] = str(compiled)
            return SimpleNamespace(inserted_primary_key=[11])

    class _FakeEngine:
        def begin(self):
            return _FakeConn()

    monkeypatch.setattr(functions.pdf_storage, "get_engine", lambda: _FakeEngine())

    pdf_id = functions.store_pdf_blob(pnr_hash, "timed.pdf", b"%PDF-1.4 timed", [])

    assert pdf_id == 11
    assert "uploaded_at" in captured["sql"]


def test_update_user_pdf_metadata_updates_only_editable_fields(empty_db):
    _ = empty_db

    pnr_hash = _personnummer_hash("9001011234")
    original_content = b"%PDF-1.4 metadata"
    pdf_id = functions.store_pdf_blob(
        pnr_hash,
        "original.pdf",
        original_content,
        [COURSE_CATEGORIES[0][0]],
        note="Gammal anteckning",
        expires_on=date(2027, 5, 27),
    )

    with functions.get_engine().connect() as conn:
        original_row = conn.execute(
            select(functions.user_pdfs_table).where(functions.user_pdfs_table.c.id == pdf_id)
        ).first()

    assert original_row is not None

    updated = functions.update_user_pdf_metadata(
        "9001011234",
        pdf_id,
        "nytt_intyg.pdf",
        "Ny anteckning",
        None,
    )

    assert updated is True

    with functions.get_engine().connect() as conn:
        updated_row = conn.execute(
            select(functions.user_pdfs_table).where(functions.user_pdfs_table.c.id == pdf_id)
        ).first()

    assert updated_row is not None
    assert updated_row.filename == "nytt_intyg.pdf"
    assert updated_row.original_filename is True
    assert updated_row.note == "Ny anteckning"
    assert updated_row.expires_on is None
    assert updated_row.categories == original_row.categories
    assert updated_row.content == original_content
    assert updated_row.uploaded_at == original_row.uploaded_at


def test_metadata_update_rejects_rename_to_existing_filename(empty_db):
    pnr = "9001011234"
    pnr_hash = _personnummer_hash(pnr)
    first_id = functions.store_pdf_blob(pnr_hash, "first.pdf", b"%PDF-1.4 first")
    functions.store_pdf_blob(pnr_hash, "second.pdf", b"%PDF-1.4 second")

    with pytest.raises(DuplicatePdfFilenameError):
        functions.update_user_pdf_metadata(pnr, first_id, "second.pdf", "Ny anteckning", None)

    stored = functions.get_pdf_metadata(pnr_hash, first_id)
    assert stored["filename"] == "first.pdf"
    assert stored["note"] == ""


def test_metadata_update_keeps_existing_duplicate_editable(empty_db):
    pnr = "9001011234"
    pnr_hash = _personnummer_hash(pnr)
    first_id = functions.store_pdf_blob(pnr_hash, "same.pdf", b"%PDF-1.4 first")
    functions.store_pdf_blob(pnr_hash, "same.pdf", b"%PDF-1.4 second")

    assert functions.update_user_pdf_metadata(pnr, first_id, "same.pdf", "Ny anteckning", None)
    stored = functions.get_pdf_metadata(pnr_hash, first_id)
    assert stored["note"] == "Ny anteckning"
    assert stored["original_filename"] is False
