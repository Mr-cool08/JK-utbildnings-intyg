"""Förbered webbläsartesterna i utvecklingsserverns virtuella miljö."""

import os
import shutil
import subprocess
import sys
from pathlib import Path


_IMPORT_PLAYWRIGHT = "from playwright.sync_api import sync_playwright"
_START_CHROMIUM = f"""{_IMPORT_PLAYWRIGHT}
with sync_playwright() as driver:
    driver.chromium.launch(headless=True).close()
"""


def _install_linux_libraries(python: str, root: Path, *, atomic: bool) -> None:
    # Playwrights egen installation av systempaket kräver en fungerande Node.
    instruction = (
        "sudo apt-get update && sudo apt-get install -y libatomic1"
        if atomic else f'"{python}" -m playwright install-deps chromium'
    )
    prefix = []
    if os.geteuid() != 0:
        if not shutil.which("sudo") or subprocess.run(
            ["sudo", "-n", "-v"], capture_output=True
        ).returncode:
            raise RuntimeError(
                "Kan inte installera systembibliotek utan lösenord. "
                f"Kör {instruction} och försök igen."
            )
        prefix = ["sudo", "-n"]

    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    try:
        if atomic:
            print("Installerar libatomic1 för Playwrights Node-körmiljö.")
            subprocess.run([*prefix, "apt-get", "update"], cwd=root, check=True)
            subprocess.run(
                [*prefix, "apt-get", "install", "-y", "--no-install-recommends", "libatomic1"],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                check=True,
            )
        else:
            # Playwright hanterar själv sudo för sina systempaket.
            print("Installerar saknade systembibliotek för Chromium.")
            subprocess.run(
                [python, "-m", "playwright", "install-deps", "chromium"],
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                check=True,
            )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            f"Kunde inte installera systembiblioteken. Kör {instruction}."
        ) from exc


def ensure_browser(python: str, root: Path) -> None:
    """Återanvänd fungerande installationer och provstarta samma Chromium som pytest."""
    imported = subprocess.run(
        [python, "-c", _IMPORT_PLAYWRIGHT], cwd=root, capture_output=True
    )
    if imported.returncode:
        print("Installerar Playwright i projektets virtuella miljö.")
        try:
            subprocess.run(
                [python, "-m", "pip", "install", "playwright==1.65.2"],
                cwd=root,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(
                "Kunde inte installera Playwright. Kontrollera pip-felet ovan."
            ) from exc

    def probe() -> subprocess.CompletedProcess:
        return subprocess.run(
            [python, "-c", _START_CHROMIUM], cwd=root, capture_output=True
        )

    linux = sys.platform.startswith("linux") and shutil.which("apt-get")
    result = probe()
    if linux and result.returncode and b"libatomic.so.1" in result.stderr:
        _install_linux_libraries(python, root, atomic=True)
        result = probe()
    if result.returncode == 0:
        return

    print("Installerar Chromium för webbläsartesterna.")
    try:
        subprocess.run(
            [python, "-m", "playwright", "install", "--only-shell", "chromium"],
            cwd=root,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            "Kunde inte installera Chromium. Kontrollera Playwright-felet ovan."
        ) from exc

    result = probe()
    if linux and result.returncode and (
        b"error while loading shared libraries" in result.stderr
        or b"Host system is missing dependencies" in result.stderr
    ):
        _install_linux_libraries(python, root, atomic=False)
        result = probe()
    if result.returncode:
        print(result.stderr.decode(errors="replace"), file=sys.stderr)
        raise RuntimeError(
            "Chromium kunde inte starta. Om systembibliotek saknas på Linux, "
            f'kör "{python}" -m playwright install-deps chromium och försök igen.'
        )


# Copyright (c) Liam Suorsa and Mika Suorsa
