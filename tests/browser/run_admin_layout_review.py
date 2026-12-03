"""Starta en isolerad HTTPS-instans och kör adminpanelens layoutkontroll."""

import argparse
import io
import os
import secrets
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread


def _seed():
    from PIL import Image

    from functions.database import (
        application_requests_table,
        companies_table,
        get_engine,
        organization_link_requests_table,
        user_pdfs_table,
        users_table,
    )
    from functions.hashing import hash_value

    pdf = io.BytesIO()
    with Image.new("RGB", (40, 40), "white") as image:
        image.save(pdf, "PDF")
    identity = hash_value("199001010017")
    with get_engine().begin() as connection:
        connection.execute(companies_table.insert().values(
            name="Exempelbolaget AB", orgnr="0000000018",
        ))
        connection.execute(users_table.insert(), [
            {"username": f"Testdeltagare {index:03}", "email": f"test{index}@example.test",
             "personnummer": identity if index == 1 else hash_value(f"layoutkonto-{index}"),
             "password": "syntetisk layouttestuppgift"}
            for index in range(1, 142)
        ])
        connection.execute(organization_link_requests_table.insert().values(
            orgnr_normalized="0000000018", user_personnummer=identity,
            user_name="Testdeltagare 001", user_email="test1@example.test", status="pending",
        ))
        connection.execute(application_requests_table.insert().values(
            account_type="foretagskonto", orgnr_normalized="0000000026", name="Exempel Namn",
            email="ansokan@example.test", company_name="Nya Exempelbolaget AB",
            invoice_address="Exempelgatan 1", invoice_contact="Exempel Namn",
            invoice_reference="Syntetisk referens", comment="Syntetisk ansökan för bildgranskning.",
        ))
        connection.execute(user_pdfs_table.insert().values(
            personnummer=identity, filename="Syntetiskt utbildningsintyg.pdf", content=pdf.getvalue(),
            expires_on=date.today() + timedelta(days=14),
        ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--playwright-python", default=sys.executable)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    with TemporaryDirectory(prefix="admin-layout-", dir=args.output) as directory:
        root = Path(directory).resolve()
        os.environ.update({
            "DATABASE_URL": f"sqlite:///{(root / 'browser.db').as_posix()}",
            "DEV_MODE": "false",
            "DISABLE_EMAILS": "true",
            "ENABLE_DEMO_MODE": "false",
            "CERTIFICATE_EXPIRY_REMINDERS_ENABLED": "false",
            "admin_username": "webbtest",
            "admin_password": secrets.token_urlsafe(24),
            "secret_key": secrets.token_urlsafe(32),
            "LOG_FILE": str(args.output.resolve() / "serverlogg.txt"),
        })
        from werkzeug.serving import make_server

        from app import app
        from functions.database import get_engine

        _seed()
        server = make_server("127.0.0.1", 0, app, threaded=True, ssl_context="adhoc")
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            return subprocess.run([
                args.playwright_python, str(Path(__file__).with_name("admin_layout_scenarios.py")),
                f"https://127.0.0.1:{server.server_port}", str(args.output.resolve()),
            ], check=False).returncode
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)
            get_engine().dispose()


if __name__ == "__main__":
    raise SystemExit(main())


# Copyright (c) Liam Suorsa and Mika Suorsa
