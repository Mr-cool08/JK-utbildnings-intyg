from collections.abc import Iterable
from hashlib import sha256

from sqlalchemy import Connection, func, select

from functions.hashing import _is_valid_hash, hash_value


_PERSONNUMMER_LOCK = 891_124_001
_EMAIL_LOCK = 891_124_002
_IMPORT_OPERATION_LOCK = 891_124_003


def _lock_values(conn: Connection, namespace: int, values: Iterable[str]) -> None:
    keys = {
        int.from_bytes(sha256(value.encode()).digest()[:4], "big", signed=True)
        for value in values
    }
    for key in sorted(keys):
        conn.execute(select(func.pg_advisory_xact_lock(namespace, key)))


def lock_private_account_writes(
    conn: Connection, *personnummer_hashes: str, emails: Iterable[str] = ()
) -> None:
    # Lås alltid personnummer före e-post och lås flera värden i samma ordning.
    if conn.dialect.name != "postgresql":
        return
    _lock_values(conn, _PERSONNUMMER_LOCK, personnummer_hashes)
    references = (email.strip().lower() for email in emails)
    _lock_values(
        conn, _EMAIL_LOCK,
        (value if _is_valid_hash(value) else hash_value(value) for value in references),
    )


def lock_import_operation(conn: Connection, key: str) -> None:
    if conn.dialect.name == "postgresql":
        _lock_values(conn, _IMPORT_OPERATION_LOCK, (key,))


# Copyright (c) Liam Suorsa and Mika Suorsa
