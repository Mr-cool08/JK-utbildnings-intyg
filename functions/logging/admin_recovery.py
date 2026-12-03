import logging
import re


_RECOVERY_PATH = re.compile(
    r"(/login_admin/aterstallning/)(?!valj-losenord(?=$|[?\s/#\"']))[^?\s/#\"']+"
)
_LIST_REFERENCE = re.compile(r"([?&]lista=)[^&\s#\"']+")


class _RedactRecoveryLinks(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # Formatera först så både Werkzeug-argument och Gunicorns accessloggatomer täcks.
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            return True
        redacted = _RECOVERY_PATH.sub(r"\1[skyddat]", message)
        redacted = _LIST_REFERENCE.sub(r"\1[skyddat]", redacted)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


_filter = _RedactRecoveryLinks()


def install_admin_recovery_access_filter() -> None:
    for name in ("werkzeug", "gunicorn.access"):
        logging.getLogger(name).addFilter(_filter)


# Copyright (c) Liam Suorsa and Mika Suorsa
