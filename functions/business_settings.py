from flask import g, has_app_context
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from functions.database import business_settings_table, get_engine


DEFAULT_SUPPORT_EMAIL = "support@utbildningsintyg.se"


def get_support_email() -> str:
    if has_app_context() and "business_support_email" in g:
        return g.business_support_email
    setting = business_settings_table.c
    try:
        with get_engine().connect() as conn:
            email = conn.scalar(select(setting.value).where(setting.name == "support_email"))
    except SQLAlchemyError:
        email = None
    contact = email or DEFAULT_SUPPORT_EMAIL
    if has_app_context():
        g.business_support_email = contact
    return contact


# Copyright (c) Liam Suorsa and Mika Suorsa
