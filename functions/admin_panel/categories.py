from collections import Counter
import re

from flask import abort, flash, redirect, render_template, request, url_for
from sqlalchemy import func, insert, select, update
from sqlalchemy.exc import IntegrityError

from functions.admin import log_admin_action
from functions.database import course_categories_table, get_engine, user_pdfs_table

from .http import _require_admin, blueprint


@blueprint.route("/admin/kategorier", methods=["GET", "POST"])
def admin_categories():
    table = course_categories_table
    error = None
    status = 200
    if request.method == "POST":
        slug = request.form.get("slug", "").strip().lower()
        label = request.form.get("label", "").strip()
        sort_order = request.form.get("sort_order", type=int)
        create = request.form.get("operation") == "create"
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", slug) or len(slug) > 80:
            error = "Ange en kategoriidentifierare med a–z, siffror och bindestreck."
        elif not label or len(label) > 120 or sort_order is None or not 1 <= sort_order <= 9999:
            error = "Ange ett visningsnamn och en sorteringsordning från 1 till 9999."
        else:
            try:
                with get_engine().begin() as conn:
                    values = {
                        "label": label,
                        "sort_order": sort_order,
                        "active": request.form.get("active") == "yes",
                    }
                    if create:
                        conn.execute(insert(table).values(slug=slug, **values))
                    else:
                        changed = conn.execute(
                            update(table).where(table.c.slug == slug).values(**values)
                        )
                        if changed.rowcount != 1:
                            abort(404)
                    log_admin_action(
                        _require_admin(),
                        "skapade kategori" if create else "uppdaterade kategori",
                        f"kategori={slug}",
                        conn=conn,
                    )
            except IntegrityError:
                error = "Kategoriidentifieraren används redan."
                status = 409
            else:
                flash("Kategorin sparades.", "success")
                return redirect(url_for("admin.admin_categories"), code=303)
        status = 400 if status == 200 else status

    with get_engine().connect() as conn:
        categories = (
            conn.execute(select(table).order_by(table.c.sort_order, table.c.slug)).mappings().all()
        )
        category_counts = conn.execute(
            select(user_pdfs_table.c.categories, func.count()).group_by(
                user_pdfs_table.c.categories
            )
        ).all()
    counts: Counter[str] = Counter()
    for slugs, amount in category_counts:
        for slug in set(slugs.split(",")) - {""}:
            counts[slug] += amount
    return render_template(
        "admin_categories.html", categories=categories, counts=counts, error=error
    ), status


# Copyright (c) Liam Suorsa and Mika Suorsa
