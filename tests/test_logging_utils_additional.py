# Copyright (c) Liam Suorsa and Mika Suorsa
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from functions import logging as logging_utils
from functions.notifications.critical_events import EmailErrorHandler


@pytest.fixture
def isolated_root(monkeypatch, tmp_path):
    root = logging.getLogger()
    original_level = root.level
    monkeypatch.setattr(root, "handlers", [])
    monkeypatch.setenv("DEV_MODE", "false")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "test.log"))
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    try:
        yield root
    finally:
        for handler in root.handlers:
            handler.close()
        root.setLevel(original_level)


def test_configure_module_logger_inits_without_root_handlers(isolated_root):
    isolated_root.handlers = []
    logger = logging_utils.configure_module_logger("jk.test")

    assert len(isolated_root.handlers) == 1
    assert logger.hasHandlers()
    assert logger.getEffectiveLevel() == logging.INFO


def test_configure_module_logger_reuses_existing_handlers(isolated_root):
    handler = logging.StreamHandler()
    isolated_root.handlers = [handler]

    logger = logging_utils.configure_module_logger("jk.reuse")
    second_call_logger = logging_utils.configure_module_logger("jk.reuse")

    assert logger is second_call_logger
    assert isolated_root.handlers == [handler]
    assert not logger.handlers
    assert logger.propagate


def test_app_timezone_formatter_uses_stockholm_by_default(monkeypatch):
    monkeypatch.delenv("APP_TIMEZONE", raising=False)
    formatter = logging_utils.AppTimezoneFormatter("%(asctime)s")
    record = logging.LogRecord(
        name="jk.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Hej",
        args=(),
        exc_info=None,
    )
    record.created = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc).timestamp()

    rendered = formatter.formatTime(record)

    assert rendered.startswith("2026-01-01T13:00:00")


def test_app_timezone_formatter_falls_back_to_stockholm_for_invalid_timezone(monkeypatch):
    monkeypatch.setenv("APP_TIMEZONE", "Mars/Olympus")
    formatter = logging_utils.AppTimezoneFormatter("%(asctime)s")
    record = logging.LogRecord(
        name="jk.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Hej",
        args=(),
        exc_info=None,
    )
    record.created = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc).timestamp()

    rendered = formatter.formatTime(record)

    assert rendered.startswith("2026-06-01T14:00:00")


def test_configure_root_logging_uses_first_available_env_var(monkeypatch):
    monkeypatch.setenv("SERVICE_LOG_LEVEL", "warning")
    monkeypatch.delenv("LOG_LEVEL", raising=False)

    root_logger = logging.getLogger()
    original_handlers = list(root_logger.handlers)
    original_level = root_logger.level
    try:
        root_logger.handlers = []
        root_logger.setLevel(logging.NOTSET)

        logging_utils.configure_root_logging(level_env_vars=("SERVICE_LOG_LEVEL", "LOG_LEVEL"))

        assert root_logger.level == logging.WARNING
    finally:
        for handler in list(root_logger.handlers):
            try:
                handler.close()
            except Exception:
                pass
        root_logger.handlers = original_handlers
        root_logger.setLevel(original_level)


def test_configure_root_logging_handles_directory_log_file(monkeypatch, tmp_path):
    log_dir = tmp_path / "min-loggar"
    log_dir.mkdir()
    monkeypatch.setenv("LOG_FILE", str(log_dir))
    monkeypatch.delenv("LOG_DIR", raising=False)

    root_logger = logging.getLogger()
    original_handlers = list(root_logger.handlers)
    original_level = root_logger.level
    try:
        root_logger.handlers = []
        root_logger.setLevel(logging.NOTSET)

        logging_utils.configure_root_logging()

        file_handlers = [
            handler for handler in root_logger.handlers if isinstance(handler, logging.FileHandler)
        ]
        assert len(file_handlers) == 1
        configured_path = Path(file_handlers[0].baseFilename)
        assert configured_path.parent == log_dir
        assert configured_path.name == "app.log"
    finally:
        for handler in list(root_logger.handlers):
            try:
                handler.close()
            except Exception:
                pass
        root_logger.handlers = original_handlers
        root_logger.setLevel(original_level)


def test_configure_root_logging_adds_console_when_only_file_handler_exists(monkeypatch, tmp_path):
    log_file = tmp_path / "existing.log"
    configured_log_file = tmp_path / "configured.log"
    monkeypatch.setenv("LOG_FILE", str(configured_log_file))

    root_logger = logging.getLogger()
    original_handlers = list(root_logger.handlers)
    original_level = root_logger.level
    try:
        root_logger.handlers = []
        root_logger.setLevel(logging.NOTSET)

        existing_file_handler = logging.FileHandler(log_file)
        root_logger.addHandler(existing_file_handler)

        logging_utils.configure_root_logging()

        console_handlers = [
            handler
            for handler in root_logger.handlers
            if isinstance(handler, logging.StreamHandler)
            and not isinstance(handler, logging.FileHandler)
        ]
        assert len(console_handlers) >= 1
    finally:
        for handler in list(root_logger.handlers):
            try:
                handler.close()
            except Exception:
                pass
        root_logger.handlers = original_handlers
        root_logger.setLevel(original_level)


def test_mask_sensitive_data_keeps_non_email_strings_in_sequences():
    masked = logging_utils.mask_sensitive_data(
        ["user@example.com", "order@home", 42, {"contact": "chef@example.com"}]
    )

    assert masked[0] == "u***@example.com"
    assert masked[1] == "order@home"
    assert masked[2] == 42
    assert masked[3]["contact"] == "c***@example.com"


def test_mask_sensitive_data_skips_overlong_email_candidates():
    overlong_email = f"{'a' * 257}@example.com"

    assert logging_utils.mask_sensitive_data(overlong_email) == overlong_email


def test_mask_sql_parameters_masks_values_and_preserves_structure():
    parameters = (
        "451831aafd89e6305a9adad1c798a0075d190dcfb2f451aaf21e9a26fa0dee56",
        "new.user@example.com",
        b"%PDF-1.4 sensitive",
        42,
    )

    assert logging_utils.mask_sql_parameters(parameters) == [
        "***",
        "***",
        "***",
        "***",
    ]


def test_mask_sql_parameters_masks_mapping_and_batch_values():
    parameters = [
        {"personnummer": "19900101-1234", "email": "new.user@example.com"},
        ("scrypt:secret", 7),
    ]

    assert logging_utils.mask_sql_parameters(parameters) == [
        {"personnummer": "***", "email": "***"},
        ["***", "***"],
    ]
    assert logging_utils.mask_sql_parameters(None) is None


def test_bootstrap_logging_returns_configured_module_logger(monkeypatch, isolated_root):
    monkeypatch.setenv("SERVICE_LOG_LEVEL", "error")

    logger = logging_utils.bootstrap_logging(
        "jk.bootstrap",
        level_env_vars=("SERVICE_LOG_LEVEL", "LOG_LEVEL"),
    )

    assert logger is logging.getLogger("jk.bootstrap")
    assert logger.getEffectiveLevel() == isolated_root.level == logging.ERROR
    assert logger.hasHandlers()


@pytest.mark.parametrize(
    "configured, expected",
    [
        ("", logging.INFO),
        ("felaktig", logging.INFO),
        ("NOTSET", logging.INFO),
        (" warning ", logging.WARNING),
        ("DEBUG", logging.DEBUG),
        ("ERROR", logging.ERROR),
        ("CRITICAL", logging.CRITICAL),
    ],
)
def test_log_level_controls_module_loggers(monkeypatch, isolated_root, configured, expected):
    monkeypatch.setenv("LOG_LEVEL", configured)
    logging_utils.configure_root_logging()

    assert isolated_root.level == expected
    for name in ("functions", "functions.admin", "functions.pdf_storage", "functions.hashing"):
        assert logging_utils.configure_module_logger(name).getEffectiveLevel() == expected


def test_debug_logging_overrides_and_restores_level(monkeypatch, isolated_root):
    monkeypatch.setenv("LOG_LEVEL", "ERROR")
    early_logger = logging_utils.configure_module_logger("functions.test")
    logging_utils.configure_root_logging()
    assert early_logger.getEffectiveLevel() == logging.ERROR
    assert any(isinstance(handler, EmailErrorHandler) for handler in isolated_root.handlers)

    monkeypatch.setenv("DEV_MODE", "true")
    logging_utils.configure_root_logging()
    logging_utils.configure_root_logging()
    assert early_logger.getEffectiveLevel() == isolated_root.level == logging.DEBUG
    assert not any(isinstance(handler, EmailErrorHandler) for handler in isolated_root.handlers)
    assert os.environ["LOG_LEVEL"] == "ERROR"
    early_logger.debug("Felsökning")

    monkeypatch.setenv("DEV_MODE", "false")
    logging_utils.configure_root_logging()
    assert early_logger.getEffectiveLevel() == logging.ERROR
    early_logger.debug("Ska inte synas")

    output = Path(os.environ["LOG_FILE"]).read_text(encoding="utf-8")
    assert output.count("Felsökning") == 1
    assert "Ska inte synas" not in output


def test_admin_only_keeps_error_notifications_in_debug(monkeypatch, isolated_root):
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setenv("EMAILS_ADMIN_ONLY", "true")
    monkeypatch.setenv("DISABLE_EMAILS", "false")
    logging_utils.configure_root_logging()
    assert isolated_root.level == logging.DEBUG
    assert any(isinstance(handler, EmailErrorHandler) for handler in isolated_root.handlers)


def test_default_debug_log_is_separate(monkeypatch, isolated_root, tmp_path):
    monkeypatch.delenv("LOG_FILE")
    monkeypatch.setenv("LOG_DIR", str(tmp_path))
    logging_utils.configure_root_logging()
    isolated_root.info("Ordinarie drift")

    monkeypatch.setenv("DEV_MODE", "true")
    logging_utils.configure_root_logging()
    isolated_root.debug("Lokal testdata")

    monkeypatch.setenv("DEV_MODE", "false")
    logging_utils.configure_root_logging()
    isolated_root.info("Tillbaka i drift")

    ordinary = (tmp_path / "app.log").read_text(encoding="utf-8")
    debug = (tmp_path / "debug.log").read_text(encoding="utf-8")
    assert "Ordinarie drift" in ordinary and "Tillbaka i drift" in ordinary
    assert "Lokal testdata" not in ordinary
    assert "Lokal testdata" in debug and "Tillbaka i drift" not in debug


@pytest.mark.parametrize(
    "name",
    ["functions.notifications.critical_events", "functions.emails.service"],
)
def test_email_log_does_not_trigger_new_email(monkeypatch, isolated_root, name):
    monkeypatch.setattr(
        "functions.notifications.critical_events.send_unified_notification",
        lambda **kwargs: pytest.fail("E-postloggning får inte utlösa fler utskick"),
    )
    logging_utils.configure_root_logging()
    logging_utils.configure_module_logger(name).error("Fel vid avisering")


def test_app_uses_module_logger_instead_of_direct_logging_calls():
    app_path = Path(__file__).resolve().parent.parent / "app.py"
    app_source = app_path.read_text(encoding="utf-8")
    direct_logging_pattern = r"\blogging\.([A-Za-z_][A-Za-z0-9_]*)"
    matches = re.findall(direct_logging_pattern, app_source)
    allowed_logging_attributes = {
        "DEBUG",
        "ERROR",
        "INFO",
        "WARNING",
        "NOTSET",
        "StreamHandler",
        "getLogger",
        "getLevelName",
    }
    assert set(matches).issubset(allowed_logging_attributes)
