# Copyright (c) Liam Suorsa and Mika Suorsa
import os

from app import app as application
from functions.database import get_engine
from functions.logging import AccessLogRequestHandler
from functions.requests import as_bool

# Expose ``app`` for servers expecting this name (e.g., gunicorn's ``wsgi:app``).
# HTTPS/TLS termination is handled by Cloudflare at the edge; cloudflared forwards HTTP internally.
app = application


def _replace_inherited_postgres_pool() -> None:
    engine = get_engine()
    if engine.dialect.name == "postgresql":
        # Behåll huvudprocessens anslutningar och använd en ny pool i workern.
        engine.dispose(close=False)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_replace_inherited_postgres_pool)


debug = as_bool(os.getenv("DEV_MODE"))

if __name__ == "__main__":
    # Local and direct WSGI runs speak HTTP; public HTTPS terminates at Cloudflare.
    application.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", 80)),
        debug=debug,
        request_handler=AccessLogRequestHandler,
    )
