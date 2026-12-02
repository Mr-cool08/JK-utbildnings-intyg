from sqlalchemy import Connection, func, select


def lock_private_account_writes(conn: Connection) -> None:
    # Kontouppslag och skrivning i de två kontotabellerna ska vara odelbara.
    if conn.dialect.name == "postgresql":
        conn.execute(
            select(func.pg_advisory_xact_lock(func.hashtext("private_account_writes"), 0))
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
