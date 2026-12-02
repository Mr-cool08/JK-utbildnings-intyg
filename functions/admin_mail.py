from collections.abc import Callable
import logging
import re

from sqlalchemy import func, insert, update
from sqlalchemy.exc import SQLAlchemyError

from functions.database import admin_mail_attempts_table, get_engine
from functions.emails import service as email_service


logger = logging.getLogger(__name__)

MAIL_STATES = {
    "paborjat": "Påbörjat · utfall saknas",
    "accepterat_av_smtp": "Accepterat av e-postservern",
    "misslyckat": "Misslyckat",
    "avstangt": "Utskick avstängt",
    "koat": "Köat",
    "ej_aktuellt": "Ej aktuellt",
}
MAIL_ERRORS = {
    "smtp_konfigurationsfel": "E-postkonfigurationen behöver kontrolleras.",
    "smtp_mottagare_avvisad": "E-postservern avvisade mottagaren.",
    "smtp_anslutningsfel": "Kunde inte ansluta till e-postservern.",
    "smtp_autentiseringsfel": "E-postservern nekade autentiseringen.",
    "smtp_utskicksfel": "E-postservern kunde inte ta emot utskicket.",
}


def send_tracked_admin_mail(kind: str, target: str, sender: Callable, *args, **kwargs) -> str:
    if not re.fullmatch(r"[a-z-]{1,40}", kind) or not re.fullmatch(
        r"[a-z-]{1,35}:\d{1,20}", target
    ):
        raise ValueError("Ogiltig referens för e-postuppföljning.")
    table = admin_mail_attempts_table
    try:
        with get_engine().begin() as conn:
            attempt_id = conn.execute(
                insert(table).values(
                    kind=kind,
                    target=target,
                    state="paborjat",
                )
            ).inserted_primary_key[0]
    except SQLAlchemyError:
        logger.error("Kunde inte registrera ett administrativt utskicksförsök.")
        return "misslyckat"

    state = "avstangt" if email_service.should_disable_email_sending() else "accepterat_av_smtp"
    code = None
    if state != "avstangt":
        try:
            sender(*args, **kwargs)
        except email_service.EmailDeliveryError as exc:
            state = "misslyckat"
            code = exc.code if exc.code in MAIL_ERRORS else "smtp_utskicksfel"
        except Exception:
            state, code = "misslyckat", "smtp_utskicksfel"

    try:
        with get_engine().begin() as conn:
            conn.execute(
                update(table)
                .where(table.c.id == attempt_id)
                .values(state=state, error_code=code, finished_at=func.now())
            )
    except SQLAlchemyError:
        logger.error("Kunde inte spara utfallet för utskicksförsök %s.", attempt_id)
    return state


# Copyright (c) Liam Suorsa and Mika Suorsa
