"""Förbered webbläsartesterna i utvecklingsserverns virtuella miljö."""

import os
import shutil
import sys
from typing import Callable


_IMPORT_PLAYWRIGHT = "from playwright.sync_api import sync_playwright"
_START_CHROMIUM = f"""{_IMPORT_PLAYWRIGHT}
with sync_playwright() as driver:
    driver.chromium.launch(headless=True).close()
"""


Probe = Callable[[list[str]], bytes | None]
Install = Callable[..., None]


def _install_linux_libraries(
    python: str, apt: str, probe: Probe, install: Install, *, atomic: bool,
) -> None:
    instruction = (
        "sudo apt-get update && sudo apt-get install -y libatomic1"
        if atomic else f'"{python}" -m playwright install-deps chromium'
    )
    prefix = []
    if os.geteuid() != 0:
        sudo = shutil.which("sudo", path=os.defpath)
        if not sudo or probe([sudo, "-n", "-v"]) is not None:
            raise RuntimeError(
                "Kan inte installera systembibliotek utan lösenord. "
                f"Kör {instruction} och försök igen."
            )
        prefix = [sudo, "-n"]

    message = f"Kunde inte installera systembiblioteken. Kör {instruction}."
    if atomic:
        print("Installerar libatomic1 för Playwrights Node-körmiljö.")
        install([*prefix, apt, "update"], message)
        install(
            [*prefix, apt, "install", "-y", "--no-install-recommends", "libatomic1"],
            message, system=True,
        )
    else:
        # Playwright hanterar själv sudo för sina systempaket.
        print("Installerar saknade systembibliotek för Chromium.")
        install(
            [python, "-m", "playwright", "install-deps", "chromium"],
            message, system=True, start_new_session=True,
        )


def prepare_browser(python: str, probe: Probe, install: Install) -> None:
    """Provstarta samma Chromium som pytest och installera bara det som saknas."""
    if probe([python, "-c", _IMPORT_PLAYWRIGHT]) is not None:
        print("Installerar Playwright i projektets virtuella miljö.")
        install(
            [python, "-m", "pip", "install", "playwright==1.65.2"],
            "Kunde inte installera Playwright. Kontrollera pip-felet ovan.",
        )

    start = [python, "-c", _START_CHROMIUM]
    apt = shutil.which("apt-get", path=os.defpath) if sys.platform.startswith("linux") else None
    error = probe(start)
    if apt and error and b"libatomic.so.1" in error:
        _install_linux_libraries(python, apt, probe, install, atomic=True)
        error = probe(start)
    if error is None:
        return

    print("Installerar Chromium för webbläsartesterna.")
    install(
        [python, "-m", "playwright", "install", "--only-shell", "chromium"],
        "Kunde inte installera Chromium. Kontrollera Playwright-felet ovan.",
    )
    error = probe(start)
    if apt and error and (
        b"error while loading shared libraries" in error
        or b"Host system is missing dependencies" in error
    ):
        _install_linux_libraries(python, apt, probe, install, atomic=False)
        error = probe(start)
    if error is not None:
        print(error.decode(errors="replace"), file=sys.stderr)
        raise RuntimeError(
            "Chromium kunde inte starta. Om systembibliotek saknas på Linux, "
            f'kör "{python}" -m playwright install-deps chromium och försök igen.'
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
