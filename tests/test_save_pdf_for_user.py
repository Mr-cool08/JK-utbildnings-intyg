# Copyright (c) Liam Suorsa and Mika Suorsa
from concurrent.futures import ThreadPoolExecutor
from datetime import date
import io
from threading import Barrier

import pytest

from PIL import Image
from werkzeug.datastructures import FileStorage

import app
import functions
from course_categories import COURSE_CATEGORIES
from services.pdf_scanner import ScanVerdict


def test_save_pdf_for_user(empty_db):
    pdf_bytes = b"%PDF-1.4 test"
    file_storage = FileStorage(
        stream=io.BytesIO(pdf_bytes),
        filename="test.pdf",
        content_type="application/pdf",
    )

    category = COURSE_CATEGORIES[0][0]
    result = app.pdf.save_pdf_for_user("19900101-1234", file_storage, [category])
    assert result["id"] > 0
    assert result["categories"] == [category]

    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.id == result["id"]
            )
        ).first()
    assert row is not None
    assert row.filename == result["filename"]
    assert row.categories == category

    personnummer_hash = functions.hash_value(
        functions.normalize_personnummer("19900101-1234")
    )
    filename, decrypted = functions.get_pdf_content(personnummer_hash, row.id)
    assert filename == result["filename"]
    assert decrypted == pdf_bytes


def test_save_pdf_for_user_stores_optional_expiry_date(empty_db):
    pdf_bytes = b"%PDF-1.4 test"
    file_storage = FileStorage(
        stream=io.BytesIO(pdf_bytes),
        filename="expires.pdf",
        content_type="application/pdf",
    )

    category = COURSE_CATEGORIES[0][0]
    expires_on = date(2027, 5, 27)
    result = app.pdf.save_pdf_for_user(
        "19900101-1234",
        file_storage,
        [category],
        expires_on=expires_on,
    )

    with functions.get_engine().connect() as conn:
        row = conn.execute(
            functions.user_pdfs_table.select().where(
                functions.user_pdfs_table.c.id == result["id"]
            )
        ).first()

    assert row is not None
    assert result["expires_on"] == expires_on
    assert row.expires_on == expires_on


@pytest.mark.parametrize("image_format, suffix", [("PNG", "png"), ("JPEG", "jpg")])
def test_supported_images_convert_to_pdf(empty_db, image_format, suffix):
    image_buffer = io.BytesIO()
    with Image.new("RGB", (10, 10), (255, 0, 0)) as image:
        image.save(image_buffer, format=image_format)
    image_bytes = image_buffer.getvalue()
    file_storage = FileStorage(
        stream=io.BytesIO(image_bytes),
        filename=f"Färdigt bevis.{suffix}",
        content_type=f"image/{image_format.lower()}",
    )

    category = COURSE_CATEGORIES[0][0]
    result = app.pdf.save_pdf_for_user("19900101-1234", file_storage, [category])

    assert result["filename"] == "Färdigt bevis.pdf"
    personnummer_hash = functions.hash_value(
        functions.normalize_personnummer("19900101-1234")
    )
    filename, decrypted = functions.get_pdf_content(personnummer_hash, result["id"])
    assert filename == result["filename"]
    assert decrypted.startswith(b"%PDF-")
    assert decrypted != image_bytes


def test_pdf_conversion_rejects_an_unsupported_image_decoder(empty_db):
    image_buffer = io.BytesIO()
    with Image.new("RGB", (10, 10)) as image:
        image.save(image_buffer, format="GIF")
    image_buffer.seek(0)
    renamed_file = FileStorage(
        stream=image_buffer, filename="exempel.png", content_type="image/png",
    )
    with pytest.raises(ValueError, match="Bilden kunde inte konverteras till PDF"):
        app.pdf.save_pdf_for_user("19900101-1234", renamed_file, [COURSE_CATEGORIES[0][0]])


def test_save_pdf_rejects_blocked_scan(monkeypatch, empty_db):
    pdf_bytes = b"%PDF-1.4 block"  # nosec - testdata
    personnummer = "19900101-1234"
    category = COURSE_CATEGORIES[0][0]

    def _reject_scan(_content: bytes, _logger=None):
        return ScanVerdict("REJECT", ["JavaScript"])

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", _reject_scan)

    file_storage = FileStorage(
        stream=io.BytesIO(pdf_bytes),
        filename="malicious.pdf",
        content_type="application/pdf",
    )

    with pytest.raises(ValueError):
        app.pdf.save_pdf_for_user(personnummer, file_storage, [category])


def _pdf_file(filename, content=b"%PDF-1.4 test"):
    return FileStorage(
        stream=io.BytesIO(content),
        filename=filename,
        content_type="application/pdf",
    )


def test_duplicate_is_rejected_before_pdf_scanning(empty_db, monkeypatch):
    pnr = "19900101-1234"
    other_pnr = "19900102-1234"
    filename = "Övningsintyg.pdf"
    categories = [COURSE_CATEGORIES[0][0]]
    first = app.pdf.save_pdf_for_user(pnr, _pdf_file(filename), categories)
    second = app.pdf.save_pdf_for_user(other_pnr, _pdf_file(filename), categories)
    assert first["id"] != second["id"]

    def fail_if_scanned(*_args):
        pytest.fail("En dubblett ska upptäckas före PDF-skanningen.")

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", fail_if_scanned)
    with pytest.raises(app.pdf.DuplicatePdfFilenameError):
        app.pdf.save_pdf_for_user(pnr, _pdf_file(filename), categories)

    pnr_hash = functions.hash_value(functions.normalize_personnummer(pnr))
    assert functions.get_pdf_content(pnr_hash, first["id"]) == (filename, b"%PDF-1.4 test")
    assert functions.count_user_pdfs(pnr_hash) == 1


def test_preflight_checks_converted_filename_when_browser_mime_is_missing(empty_db):
    pnr = "19900101-1234"
    filename = "Övningsintyg"
    categories = [COURSE_CATEGORIES[0][0]]
    app.pdf.save_pdf_for_user(pnr, _pdf_file(f"{filename}.pdf"), categories)

    with pytest.raises(app.pdf.DuplicatePdfFilenameError):
        app.pdf.ensure_pdf_upload_filenames_available(pnr, [(f"{filename}.JPG", "")])


@pytest.mark.parametrize("filename", ["../intyg.pdf", "mapp\\intyg.pdf", "rad\nbrott.pdf"])
def test_pdf_upload_rejects_invalid_filename(empty_db, filename):
    categories = [COURSE_CATEGORIES[0][0]]
    with pytest.raises(ValueError, match=app.pdf.INVALID_UPLOAD_FILENAME_ERROR):
        app.pdf.save_pdf_for_user("19900101-1234", _pdf_file(filename), categories)


def test_batch_upload_does_not_save_other_files_when_one_has_duplicate_name(empty_db):
    pnr = "19900101-1234"
    pnr_hash = functions.hash_value(functions.normalize_personnummer(pnr))
    categories = [COURSE_CATEGORIES[0][0]]
    app.pdf.save_pdf_for_user(pnr, _pdf_file("Befintligt.pdf"), categories)

    with pytest.raises(app.pdf.DuplicatePdfFilenameError):
        app.pdf.save_pdfs_for_user(
            pnr,
            [(_pdf_file("Nytt.pdf"), categories), (_pdf_file("Befintligt.pdf"), categories)],
        )

    assert [entry["filename"] for entry in functions.get_user_pdfs(pnr_hash)] == [
        "Befintligt.pdf"
    ]


def test_save_pdf_rechecks_filename_when_uploads_overlap(empty_db, monkeypatch):
    pnr = "19900101-1234"
    pnr_hash = functions.hash_value(functions.normalize_personnummer(pnr))
    categories = [COURSE_CATEGORIES[0][0]]
    barrier = Barrier(2, timeout=10)

    def synchronized_scan(*_args):
        barrier.wait()
        return ScanVerdict("ALLOW", [])

    def upload():
        try:
            app.pdf.save_pdf_for_user(pnr, _pdf_file("Samma.pdf"), categories)
        except app.pdf.DuplicatePdfFilenameError:
            return False
        return True

    monkeypatch.setattr("functions.pdf.service.scan_pdf_bytes", synchronized_scan)
    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(lambda _index: upload(), range(2)))

    assert sorted(outcomes) == [False, True]
    assert functions.count_user_pdfs(pnr_hash) == 1
