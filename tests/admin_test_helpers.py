from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from functions.database import admin_accounts_table, get_engine
from functions.hashing import hash_password


def register_test_admin(username="testadmin", password="endast för test"):
    table = admin_accounts_table
    with get_engine().begin() as conn:
        identity = conn.execute(select(table.c.id, table.c.version).where(
            table.c.username_key == username.casefold(),
        )).first()
        if identity:
            return identity.id, identity.version
        pk = conn.execute(table.insert().values(
            username=username, username_key=username.casefold(),
            display_name=username, password_hash=hash_password(password),
        ).returning(table.c.id)).scalar_one()
    return pk, 1


def sign_in_admin(client, username="testadmin", csrf_token="test-token"):
    account_id, version = register_test_admin(username)
    with client.session_transaction() as session:
        session.update(
            admin_id=account_id,
            admin_version=version,
            admin_expires_at=int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp()),
            admin_logged_in=True,
            admin_username=username,
        )
        if csrf_token is not None:
            session["csrf_token"] = csrf_token
    return account_id


# Copyright (c) Liam Suorsa and Mika Suorsa
