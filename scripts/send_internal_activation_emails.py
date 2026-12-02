from __future__ import annotations

import signal
from threading import Event

from sqlalchemy.exc import SQLAlchemyError

from functions.internal_activation import (
    ActivationConfigurationError,
    dispatch_next_activation,
    load_activation_key,
)
from functions.logging import bootstrap_logging


POLL_INTERVAL_SECONDS = 5


def main() -> int:
    logger = bootstrap_logging(__name__)
    try:
        key = load_activation_key()
    except ActivationConfigurationError as exc:
        logger.error("Mejlprocessen kan inte starta. %s", exc)
        return 1

    stopped = Event()

    def stop(_signal, _frame) -> None:
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    logger.info("Mejlprocessen för kontoaktivering är startad.")
    while not stopped.is_set():
        try:
            if dispatch_next_activation(key):
                continue
        except SQLAlchemyError as exc:
            logger.warning("Databasfel i mejlkön: %s", type(exc).__name__)
        stopped.wait(POLL_INTERVAL_SECONDS)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


# Copyright (c) Liam Suorsa and Mika Suorsa
