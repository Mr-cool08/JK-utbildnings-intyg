# Copyright (c) Liam Suorsa and Mika Suorsa
import io
import os
import sys
import time

import pytest
import werkzeug

if not hasattr(werkzeug, "__version__"):
    werkzeug.__version__ = "3.0.0"

project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import app  # noqa: E402
import functions  # noqa: E402
from course_categories import COURSE_CATEGORIES  # noqa: E402
from werkzeug.datastructures import FileStorage


def _file_storage(data: bytes, filename: str, mimetype: str = "application/pdf") -> FileStorage:
    """Helper to create an in-memory FileStorage object."""
    return FileStorage(stream=io.BytesIO(data), filename=filename, content_type=mimetype)


def test_save_pdf_stores_in_database(empty_db):
    original_filename = "9001011234 Säkerhetsutbildning.PDF"
    pdf = _file_storage(b"%PDF-1.4 test", original_filename)
    category = COURSE_CATEGORIES[0][0]
    result = app.pdf.save_pdf_for_user("9001011234", pdf, [category])

    assert "id" in result and "filename" in result
    assert result["filename"] == original_filename

    pnr_hash = functions.hash_value("9001011234")

    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.id == result["id"]
            )
        ).first()
    assert row is not None
    assert row.filename == result["filename"]
    assert row.original_filename is True
    assert row.personnummer == pnr_hash

    filename, decrypted = functions.get_pdf_content(pnr_hash, row.id)
    assert filename == result["filename"]
    assert decrypted == b"%PDF-1.4 test"


def test_save_pdf_rejects_invalid_files(empty_db):
    not_pdf = _file_storage(b"not pdf", "doc.pdf")
    category = COURSE_CATEGORIES[0][0]
    with pytest.raises(ValueError):
        app.pdf.save_pdf_for_user("9001011234", not_pdf, [category])
    wrong_mime = _file_storage(b"%PDF-1.4 test", "doc.pdf", mimetype="text/plain")
    with pytest.raises(ValueError):
        app.pdf.save_pdf_for_user("9001011234", wrong_mime, [category])


def test_save_pdf_requires_category(empty_db):
    pdf = _file_storage(b"%PDF-1.4 test", "certificate.pdf")
    with pytest.raises(ValueError):
        app.pdf.save_pdf_for_user("9001011234", pdf, [])


def test_save_pdf_rejects_multiple_categories(empty_db):
    pdf = _file_storage(b"%PDF-1.4 test", "certificate.pdf")
    category_one = COURSE_CATEGORIES[0][0]
    category_two = COURSE_CATEGORIES[1][0]
    with pytest.raises(ValueError):
        app.pdf.save_pdf_for_user("9001011234", pdf, [category_one, category_two])


def test_extract_editable_pdf_name_strips_legacy_timestamp_prefix():
    legacy_timestamp = str(int(time.time()) - 60)

    assert app.pdf.extract_editable_pdf_name(f"{legacy_timestamp}_kursintyg.pdf") == "kursintyg"


def test_extract_editable_pdf_name_keeps_user_numeric_prefixes():
    assert app.pdf.extract_editable_pdf_name("2024010112_kursintyg.pdf") == "2024010112_kursintyg"


def test_extract_editable_pdf_name_keeps_original_timestamp_prefix():
    filename = "1717171717_Kursintyg.PDF"
    assert app.pdf.extract_editable_pdf_name(filename, legacy=False) == "1717171717_Kursintyg"
