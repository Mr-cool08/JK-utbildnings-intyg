# Copyright (c) Liam Suorsa and Mika Suorsa
# Helpers for consistent logging configuration across the project.

from __future__ import annotations

import logging
import os
import re
import threading
from functools import lru_cache
from datetime import datetime, timedelta, timezone, tzinfo
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Iterable, Mapping, Sequence, Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from werkzeug.serving import WSGIRequestHandler

from config_loader import emails_admin_only, is_dev_mode

MASK_PLACEHOLDER = "***"
_APP_FILE_HANDLER = "utbildningsintyg.log"
_MAX_EMAIL_MATCH_LENGTH = 256
_EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

_TZ_WARNING_STATE = threading.local()


class AccessLogRequestHandler(WSGIRequestHandler):
    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        # Länkar med hemliga värden hör inte hemma i den lokala åtkomstloggen.
        self.log("info", '"%s %s" %s %s', self.command or "-", self.request_version, code, size)


class AppTimezoneFormatter(logging.Formatter):
    # Formattera loggtider i applikationens tidszon (standard: Europe/Stockholm).

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        timezone_name = os.getenv("APP_TIMEZONE", "Europe/Stockholm").strip() or "Europe/Stockholm"
        zone = _resolve_timezone(timezone_name)

        dt = datetime.fromtimestamp(record.created, zone)
        if datefmt:
            return dt.strftime(datefmt)
        return dt.isoformat(timespec="seconds")


@lru_cache(maxsize=None)
def _resolve_timezone(timezone_name: str) -> tzinfo:
    # Resolve timezone and gracefully handle environments without tzdata.
    try:
        return ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError:
        if timezone_name != "Europe/Stockholm":
            logger = logging.getLogger(__name__)
            if not getattr(_TZ_WARNING_STATE, "active", False):
                _TZ_WARNING_STATE.active = True
                try:
                    logger.warning(
                        "Tidszonen %s kunde inte laddas eftersom tzdata saknas; använder Europe/Stockholm som fallback.",
                        timezone_name,
                    )
                finally:
                    _TZ_WARNING_STATE.active = False
            return _resolve_timezone("Europe/Stockholm")
        return _StockholmFallbackTimezone()


class _StockholmFallbackTimezone(tzinfo):
    # A timezone fallback for Europe/Stockholm when IANA timezone data is unavailable.

    def utcoffset(self, dt):
        return timedelta(hours=1) + self.dst(dt)

    def tzname(self, dt):
        dst_offset = self.dst(dt)
        if dst_offset != timedelta(0):
            return "CEST"
        return "CET"

    def dst(self, dt):
        if dt is None:
            return timedelta(0)

        utc_candidate = (dt.replace(tzinfo=None) - timedelta(hours=1)).replace(tzinfo=timezone.utc)
        if _is_stockholm_summer_time(utc_candidate):
            return timedelta(hours=1)
        return timedelta(0)


def _is_stockholm_summer_time(dt_utc: datetime) -> bool:
    # Stockholm follows CET/CEST and changes at 01:00 UTC.
    year = dt_utc.year
    dst_start_day = _last_sunday_of_month(year, 3)
    dst_end_day = _last_sunday_of_month(year, 10)

    dst_start = datetime(year, 3, dst_start_day, 1, 0, tzinfo=timezone.utc)
    dst_end = datetime(year, 10, dst_end_day, 1, 0, tzinfo=timezone.utc)
    return dst_start <= dt_utc < dst_end


def _last_sunday_of_month(year: int, month: int) -> int:
    # Return the day number of the last Sunday in a month.
    next_year = year + 1 if month == 12 else year
    next_month_value = 1 if month == 12 else month + 1
    next_month = datetime(next_year, next_month_value, 1)
    last_day = next_month - timedelta(days=1)
    return last_day.day - ((last_day.weekday() + 1) % 7)


def configure_module_logger(name: str) -> logging.Logger:
    # Moduler som importeras före appstart ska också följa aktuell nivå och
    # använda konsol- och filhanterarna som installeras vid start.
    root_logger = logging.getLogger()
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(AppTimezoneFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root_logger.addHandler(handler)
        root_logger.setLevel(_resolve_log_level())
    return logging.getLogger(name)


_SENSITIVE_KEYS = {
    "password",
    "pass",
    "passwd",
    "token",
    "secret",
    "authorization",
    "cookie",
    "set-cookie",
    "database_url",
    "postgres_password",
    "secret_key",
    "smtp_password",
    "api_key",
    "apikey",
    "key",
}
_SENSITIVE_HEADERS = _SENSITIVE_KEYS | {"referer", "referrer", "location", "x-csrf-token"}


def _looks_like_email(value: str) -> bool:
    # Match simple plaintext e-mail addresses before masking them in logs.
    candidate = value.strip()
    if len(candidate) > _MAX_EMAIL_MATCH_LENGTH:
        return False
    return bool(_EMAIL_PATTERN.fullmatch(candidate))


def mask_sensitive_data(data: Any) -> Any:
    # Mask sensitive fields in dicts/lists to avoid leaking secrets to logs.
    if isinstance(data, Mapping):
        masked: dict[Any, Any] = {}
        for key, value in data.items():
            key_str = str(key).lower()
            if key_str in _SENSITIVE_KEYS:
                masked[key] = "***"
            else:
                masked[key] = mask_sensitive_data(value)
        return masked
    if isinstance(data, Sequence) and not isinstance(data, (str, bytes, bytearray)):
        masked_items: list[Any] = []
        for item in data:
            if isinstance(item, str):
                masked_items.append(mask_email(item) if _looks_like_email(item) else item)
            else:
                masked_items.append(mask_sensitive_data(item))
        return masked_items
    if isinstance(data, str) and _looks_like_email(data):
        return mask_email(data)
    return data


def mask_sql_parameters(parameters: Any) -> Any:
    # Mask all SQL parameter values while preserving their structure for diagnostics.
    if parameters is None:
        return None
    if isinstance(parameters, Mapping):
        return {key: MASK_PLACEHOLDER for key in parameters}
    if isinstance(parameters, Sequence) and not isinstance(
        parameters,
        (str, bytes, bytearray, memoryview),
    ):
        masked_items: list[Any] = []
        for item in parameters:
            if isinstance(item, Mapping) or (
                isinstance(item, Sequence)
                and not isinstance(item, (str, bytes, bytearray, memoryview))
            ):
                masked_items.append(mask_sql_parameters(item))
            else:
                masked_items.append(MASK_PLACEHOLDER)
        return masked_items
    return MASK_PLACEHOLDER


def mask_headers(headers: Mapping[str, str]) -> dict[str, str]:
    # Mask sensitive headers for logging.
    masked: dict[str, str] = {}
    for key, value in headers.items():
        if key.lower() in _SENSITIVE_HEADERS:
            masked[key] = "***"
        else:
            masked[key] = value
    return masked


def _resolve_log_level(level_env_vars: Sequence[str] = ("LOG_LEVEL",)) -> str:
    # Ändra inte miljövariabeln. Dess värde ska gälla igen när debugläget stängs av.
    if is_dev_mode():
        return "DEBUG"
    for env_var in level_env_vars:
        value = os.getenv(env_var, "").strip().upper()
        if value in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            return value
    return "INFO"


def _resolve_log_file_path(log_file_value: str, fallback_file: str) -> str:
    # Resolve log file path and guard against directory-only values.
    candidate = (log_file_value or "").strip() or fallback_file
    path = Path(candidate)

    if path.exists() and path.is_dir():
        return str(path / Path(fallback_file).name)

    return str(path)


def configure_root_logging(level_env_vars: Sequence[str] = ("LOG_LEVEL",)) -> None:
    # Configure root logging with console + rotating file handler.
    log_level = _resolve_log_level(level_env_vars)
    log_dir = os.getenv("LOG_DIR", "logs")
    default_log_file = os.path.join(log_dir, "debug.log" if is_dev_mode() else "app.log")
    log_file = _resolve_log_file_path(os.getenv("LOG_FILE", default_log_file), default_log_file)
    max_bytes = int(os.getenv("LOG_MAX_BYTES", str(5 * 1024 * 1024)))
    backup_count = int(os.getenv("LOG_BACKUP_COUNT", "5"))

    root = logging.getLogger()
    os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
    # Koppla bort den gamla loggfilen när läget växlar i samma process.
    for existing in list(root.handlers):
        if (
            isinstance(existing, RotatingFileHandler)
            and existing.name == _APP_FILE_HANDLER
            and existing.baseFilename != os.path.abspath(log_file)
        ):
            root.removeHandler(existing)
            existing.close()
    formatter = AppTimezoneFormatter("%(asctime)s %(levelname)s %(module)s %(funcName)s: %(message)s")
    has_console_handler = any(
        isinstance(handler, logging.StreamHandler)
        and not isinstance(handler, logging.FileHandler)
        for handler in root.handlers
    )
    has_file_handler = any(
        isinstance(handler, RotatingFileHandler)
        and getattr(handler, "baseFilename", None) == os.path.abspath(log_file)
        for handler in root.handlers
    )

    if not has_console_handler:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        root.addHandler(console_handler)

    if not has_file_handler:
        file_handler = RotatingFileHandler(
            log_file,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        file_handler.name = _APP_FILE_HANDLER
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)

    root.setLevel(log_level)

    # Attach email handler for ERROR and CRITICAL level logs
    try:
        from functions.notifications.critical_events import EmailErrorHandler
        email_handlers = [
            handler for handler in root.handlers if isinstance(handler, EmailErrorHandler)
        ]
        if is_dev_mode() and not emails_admin_only():
            for handler in email_handlers:
                root.removeHandler(handler)
                handler.close()
        elif not email_handlers:
            email_handler = EmailErrorHandler()
            email_handler.setFormatter(formatter)
            root.addHandler(email_handler)
    except Exception:
        # Silently fail if email handler can't be attached (e.g., during early initialization)
        pass


def bootstrap_logging(
    module_name: str,
    level_env_vars: Sequence[str] = ("LOG_LEVEL",),
) -> logging.Logger:
    # Configure root logging and return a configured module logger.
    configure_root_logging(level_env_vars=level_env_vars)
    return configure_module_logger(module_name)


def _iter_configured_loggers() -> Iterable[logging.Logger]:
    root = logging.getLogger()
    yield root
    manager = logging.Logger.manager
    for logger in manager.loggerDict.values():
        if isinstance(logger, logging.PlaceHolder):
            continue
        if isinstance(logger, logging.Logger):
            yield logger


def collect_log_attachments() -> list[tuple[str, bytes]]:
    # Collect log files from all configured loggers.
    paths: set[str] = set()
    for logger in _iter_configured_loggers():
        for handler in logger.handlers:
            path = getattr(handler, "baseFilename", None)
            if path:
                paths.add(path)

    attachments: list[tuple[str, bytes]] = []
    for path in sorted(paths):
        try:
            with open(path, "rb") as fh:
                content = fh.read()
            attachments.append((Path(path).name, content))
        except Exception:
            continue
    return attachments


def mask_hash(value: str, prefix: int = 10) -> str:
    # Return a shortened representation of a hash value for logging.
    if not value:
        return MASK_PLACEHOLDER

    trimmed = value[:prefix]
    return f"{trimmed}…" if len(value) > prefix else trimmed


def mask_personnummer(value: str) -> str:
    # Mask all but the last four digits of a personnummer for logging.
    digits = "".join(ch for ch in value if ch.isdigit())
    if not digits:
        return MASK_PLACEHOLDER

    tail = digits[-4:]
    return f"{MASK_PLACEHOLDER}{tail}"


def mask_email(value: str) -> str:
    # Mask the local part of an email address for logging purposes.
    if not value or "@" not in value:
        return MASK_PLACEHOLDER

    local, domain = value.split("@", 1)
    if not local:
        return f"{MASK_PLACEHOLDER}@{domain}"

    return f"{local[0]}***@{domain}"


def mask_email_reference(value: str) -> str:
    # Mask values that may be either plaintext e-mail addresses or legacy hashes.
    if not value:
        return MASK_PLACEHOLDER
    if "@" in value:
        return mask_email(value)
    return mask_hash(value)
