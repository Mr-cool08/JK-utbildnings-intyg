from calendar import monthrange
from datetime import date


def add_months_to_date(base_date: date, months: int) -> date:
    absolute_month = (base_date.year * 12) + (base_date.month - 1) + months
    target_year, target_month_index = divmod(absolute_month, 12)
    target_month = target_month_index + 1
    target_day = min(base_date.day, monthrange(target_year, target_month)[1])
    return date(target_year, target_month, target_day)


def _duration_value(raw_value: str, field_label: str, maximum: int) -> int:
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return 0
    try:
        parsed = int(cleaned)
    except ValueError as exc:
        raise ValueError(f"Ange ett giltigt antal {field_label}.") from exc
    if parsed < 0:
        raise ValueError(f"Antal {field_label} kan inte vara mindre än 0.")
    if parsed > maximum:
        raise ValueError(f"Antal {field_label} får vara högst {maximum}.")
    return parsed


def certificate_duration_months(months: str, years: str, mode: str = "duration") -> int:
    month_count = _duration_value(months, "månader", 1200)
    year_count = _duration_value(years, "år", 100)
    if mode == "months" and month_count == 0:
        raise ValueError("Ange hur många månader intyget gäller.")
    if mode == "years" and year_count == 0:
        raise ValueError("Ange hur många år intyget gäller.")
    if month_count == 0 and year_count == 0:
        raise ValueError("Ange antal år, månader eller båda.")
    return month_count + year_count * 12


# Copyright (c) Liam Suorsa and Mika Suorsa
