from __future__ import annotations

from datetime import date
import importlib
import logging
from pathlib import Path
from xml.etree.ElementTree import Element

from flask import current_app, jsonify, render_template, request

from functions.admin_overview import load_admin_overview

from .http import _require_admin, blueprint


logger = logging.getLogger(__name__)


def _guide_sections(text: str) -> tuple[str, list[tuple[str, list[Element]]]]:
    # Tolka guidefilen till textelement. Jinja sköter kodning och tillåtna taggar.
    lines = [line for line in text.splitlines() if not line.startswith("<!-- Copyright")]
    markdown = importlib.import_module("markdown").Markdown()
    markdown.inlinePatterns.deregister("html")
    root = markdown.parser.parseDocument(lines).getroot()
    markdown.treeprocessors["inline"].run(root)
    title = "Guide för adminpanelen"
    sections: list[tuple[str, list[Element]]] = [("", [])]
    for node in root:
        if node.tag == "h1":
            title = "".join(node.itertext())
        elif node.tag == "h2":
            sections.append(("".join(node.itertext()), []))
        else:
            sections[-1][1].append(node)
    return title, sections


@blueprint.get("/admin")
def admin():
    counts, audit = load_admin_overview(date.today())
    return render_template("admin.html", counts=counts, audit=audit)


@blueprint.get("/admin/guide")
def admin_guide():  # pragma: no cover
    guide_path = Path(current_app.root_path) / "admin.md"
    try:
        guide_content = guide_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        logger.error("Admin guide-fil saknas")
        guide_content = "Guiden kunde inte hittas."
    title, sections = _guide_sections(guide_content)
    return render_template("admin_guide.html", guide_title=title, sections=sections)


@blueprint.post("/admin/api/klientlogg")
def admin_client_log():
    _require_admin()
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"status": "error", "message": "Ogiltigt loggformat."}), 400
    status = payload.get("status")
    logger.warning(
        "Klientfel i adminpanelen, HTTP-status=%s",
        status if type(status) is int and 100 <= status <= 599 else "okänd",
    )
    return jsonify({"status": "success"})


# Copyright (c) Liam Suorsa and Mika Suorsa
