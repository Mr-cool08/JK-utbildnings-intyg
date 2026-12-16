from __future__ import annotations

from collections.abc import Iterable
import unicodedata


def _spreadsheet_text(value: str) -> str:
    probe = unicodedata.normalize("NFKC", value)
    if value.startswith(("\t", "\r", "\n")):
        return "'" + value
    for character in probe:
        if character.isspace() or unicodedata.category(character) in {"Cf", "Cc"}:
            continue
        if character in "=+-@":
            return "'" + value
        break
    return value


def csv_line(values: Iterable[object | None]) -> str:
    # Exporten använder semikolon för svenska kalkylprogram.
    rendered = []
    for value in values:
        field = "" if value is None else str(value)
        if isinstance(value, str):
            field = _spreadsheet_text(field)
        if any(character in field for character in ';"\r\n'):
            field = '"' + field.replace('"', '""') + '"'
        rendered.append(field)
    return ";".join(rendered) + "\r\n"


# Copyright (c) Liam Suorsa and Mika Suorsa
