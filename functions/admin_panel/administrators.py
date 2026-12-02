from __future__ import annotations

from flask import abort, flash, redirect, render_template, request, url_for

from functions.admin_accounts import (
    MAX_ADMIN_PASSWORD_LENGTH,
    MIN_ADMIN_PASSWORD_LENGTH,
    AdminAccountAccessError,
    AdminAccountNotFoundError,
    StaleAdminAccountError,
    create_administrator,
    get_administrator,
    list_administrators,
    set_administrator_active,
    update_administrator,
)

from .http import blueprint, require_admin_actor


@blueprint.get("/admin/administratorer")
def admin_administrators():
    require_admin_actor()
    search = request.args.get("q", "").strip()[:160]
    status = request.args.get("status", "")
    sort = request.args.get("sort", "username")
    page = max(1, min(100000, request.args.get("page", 1, type=int)))
    accounts, has_next = list_administrators(search, status, page, sort=sort)
    return render_template(
        "admin_administrators.html", accounts=accounts, search=search, status=status,
        sort=sort, page=page, has_next=has_next,
    )


@blueprint.route("/admin/administratorer/ny", methods=["GET", "POST"])
def admin_create_administrator():
    actor = require_admin_actor()
    profile = {}
    error = None
    if request.method == "POST":
        profile = _submitted_profile()
        password = request.form.get("losenord", "")
        if password != request.form.get("bekrafta_losenord", ""):
            error = "Lösenorden måste matcha."
        else:
            try:
                account_id = create_administrator(**profile, password=password, actor=actor)
            except AdminAccountAccessError:
                abort(403)
            except ValueError as exc:
                error = str(exc)
            else:
                flash("Administratörskontot skapades.", "success")
                return redirect(url_for("admin.admin_administrator_detail", account_id=account_id), code=303)
    return render_template(
        "admin_administrator_create.html", profile=profile, error=error,
        password_min=MIN_ADMIN_PASSWORD_LENGTH, password_max=MAX_ADMIN_PASSWORD_LENGTH,
    ), (400 if error else 200)


def _submitted_profile() -> dict[str, str]:
    return {
        "username": request.form.get("anvandarnamn", ""),
        "display_name": request.form.get("visningsnamn", ""),
        "email": request.form.get("epost", ""),
    }


@blueprint.route("/admin/administratorer/<int:account_id>", methods=["GET", "POST"])
def admin_administrator_detail(account_id: int):
    actor = require_admin_actor()
    error = None
    status = 200
    if request.method == "POST":
        action = request.form.get("action")
        revision = request.form.get("revision", "")
        try:
            if action == "spara":
                changed = update_administrator(
                    account_id, expected_revision=revision, actor=actor, **_submitted_profile(),
                )
                flash("Ändringarna sparades." if changed else "Kontouppgifterna är aktuella.", "success")
            elif action in {"avaktivera", "ateraktivera"}:
                if request.form.get("bekrafta") != "ja":
                    raise ValueError("Bekräfta ändringen av kontots åtkomst.")
                active = action == "ateraktivera"
                set_administrator_active(account_id, active, expected_revision=revision, actor=actor)
                flash("Kontot återaktiverades." if active else "Kontot avaktiverades.", "success")
            else:
                raise ValueError("Välj en giltig åtgärd för kontot.")
        except AdminAccountAccessError:
            abort(403)
        except AdminAccountNotFoundError:
            abort(404)
        except StaleAdminAccountError as exc:
            error, status = str(exc), 409
        except ValueError as exc:
            error, status = str(exc), 400
        else:
            return redirect(url_for("admin.admin_administrator_detail", account_id=account_id), code=303)

    account = get_administrator(account_id)
    if account is None:
        abort(404)
    return render_template(
        "admin_administrator_detail.html", account=account, error=error, own_account=account.id == actor.id,
    ), status


# Copyright (c) Liam Suorsa and Mika Suorsa
