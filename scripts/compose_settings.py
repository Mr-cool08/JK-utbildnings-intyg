"""Inställningar som behöver samma värde i Python och Docker Compose."""


def admin_only_value(value: str | None) -> str:
    mode = (value or "").strip().lower() or "false"
    if mode not in {"true", "false"}:
        raise ValueError("Ange true eller false för EMAILS_ADMIN_ONLY.")
    return mode


# Copyright (c) Liam Suorsa and Mika Suorsa
