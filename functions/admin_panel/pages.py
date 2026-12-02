from __future__ import annotations

from datetime import date
import importlib
import logging
from pathlib import Path

from flask import current_app, jsonify, render_template, request
from markupsafe import Markup, escape

from functions.admin_overview import load_admin_overview

from .http import _require_admin, blueprint


logger = logging.getLogger(__name__)


def _render_basic_markdown(text: str) -> str:
    rendered_lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            rendered_lines.append(f"<h2>{escape(stripped[3:].strip())}</h2>")
            continue
        if stripped.startswith("# "):
            rendered_lines.append(f"<h1>{escape(stripped[2:].strip())}</h1>")
            continue
        if stripped:
            rendered_lines.append(f"<p>{escape(stripped)}</p>")
    return "\n".join(rendered_lines)


def render_markdown_content(text: str) -> Markup:
    markdown_spec = importlib.util.find_spec("markdown")
    if markdown_spec is None:
        logger.warning("Markdown-biblioteket saknas, använder enkel renderare.")
        return Markup(_render_basic_markdown(text))
    markdown_module = importlib.import_module("markdown")
    rendered = markdown_module.markdown(text, extensions=["extra"])
    return Markup(rendered)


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
    rendered_guide = render_markdown_content(guide_content)
    logger.debug("Renderar admin guide-sida")
    return render_template("admin_guide.html", guide_content=rendered_guide)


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
