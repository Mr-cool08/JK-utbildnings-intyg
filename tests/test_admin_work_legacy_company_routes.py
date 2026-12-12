import re
from secrets import token_urlsafe

import pytest
from sqlalchemy import select

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import companies_table, company_users_table, supervisors_table
from functions.hashing import hash_password, hash_value
from functions.supervisors import get_supervisor_login_details_for_orgnr, verify_supervisor_credentials
from services import account_email_changes


_LIST = "/admin/foretag/aldre-inloggningar"
_ADDRESS = "aldre@example.test"
_ORGNR = "5569668337"
_PASSWORD = token_urlsafe(24)
_CSRF = {"csrf_token": "test-token"}


def _hidden(response, name):
    match = re.search(
        rf'name="{name}"\s+value="([^"]+)"', response.get_data(as_text=True),
    )
    assert match
    return match.group(1)


@pytest.mark.parametrize("stale_target", [False, True])
@pytest.mark.parametrize("format_hash", [str, lambda value: f" \t{value.upper()} "], ids=[
    "canonical", "legacy-spelling",
])
def test_admin_legacy_login_requires_verified_address_and_confirmed_company(
    empty_db, stale_target, format_hash, monkeypatch,
):
    links = {}

    def send(address, token, *, owner):
        assert address == _ADDRESS
        links[owner] = token
        return True

    monkeypatch.setattr(account_email_changes, "_send", send)
    with empty_db.begin() as conn:
        company_id = conn.execute(companies_table.insert().values(
            name="Exempelföretaget", orgnr=_ORGNR,
        )).inserted_primary_key[0]
        login_id = conn.execute(supervisors_table.insert().values(
            name="Äldre kontaktperson", email=format_hash(hash_value(_ADDRESS)),
            password=hash_password(_PASSWORD),
        )).inserted_primary_key[0]
    client = app.test_client()
    url = f"{_LIST}/active/{login_id}"
    assert client.get(url).status_code == 302
    sign_in_admin(client)
    assert f'href="{_LIST}"' in client.get("/admin/foretag").get_data(as_text=True)
    assert f'href="{url}"' in client.get(_LIST).get_data(as_text=True)
    initial = client.get(url)
    assert initial.status_code == 200
    assert "Komplettera e-postadress" in initial.get_data(as_text=True)
    assert hash_value(_ADDRESS) not in initial.get_data(as_text=True)
    contact = {
        **_CSRF, "action": "email", "version": _hidden(initial, "version"),
        "email": _ADDRESS,
    }
    assert client.post(url, data={**contact, "email": "annan@example.test"}).status_code == 409
    assert client.post(url, data=contact).status_code == 303
    assert get_supervisor_login_details_for_orgnr(_ORGNR) is None
    with app.app_context():
        assert not account_email_changes.confirm_link(links[True])
        assert account_email_changes.confirm_link(links[False])

    version = _hidden(client.get(url), "version")
    assert client.post(url, data={
        **_CSRF, "action": "attach", "confirm": "yes", "reason": "Verifikation i prov.",
    }).status_code == 400
    preview = client.post(url, data={
        **_CSRF, "action": "preview_attach", "version": version, "orgnr": "556966-8337",
    })
    assert preview.status_code == 200
    body = preview.get_data(as_text=True)
    assert "Exempelföretaget" in body
    assert "5569668337" in body
    assert _ADDRESS in body
    assert get_supervisor_login_details_for_orgnr(_ORGNR) is None

    if stale_target:
        with empty_db.begin() as conn:
            conn.execute(companies_table.update().where(
                companies_table.c.id == company_id,
            ).values(name="Korrigerat företagsnamn"))
    response = client.post(url, data={
        **_CSRF, "action": "attach", "confirm": "yes", "reason": "Verifikation i prov.",
        "attachment_confirmation": _hidden(preview, "attachment_confirmation"),
    })
    if stale_target:
        assert response.status_code == 409
        assert get_supervisor_login_details_for_orgnr(_ORGNR) is None
        return

    assert response.status_code == 303
    assert response.location == f"/admin/foretag/{company_id}#inloggningar"
    assert client.get(url).status_code == 404
    assert f'href="{url}"' not in client.get(_LIST).get_data(as_text=True)
    details = get_supervisor_login_details_for_orgnr(_ORGNR)
    assert details and details["email"] == _ADDRESS
    assert verify_supervisor_credentials(details["email_hash"], _PASSWORD)


@pytest.mark.parametrize("db_fixture", ["empty_db", "admin_postgres"], ids=["sqlite", "postgres"])
def test_admin_legacy_attachment_previews_and_reuses_tabbed_membership(request, db_fixture):
    engine = request.getfixturevalue(db_fixture)
    address = "mål@example.test"
    legacy_email = "\t MÅL@EXAMPLE.TEST \t"
    with engine.begin() as conn:
        company_id = conn.execute(
            companies_table.insert().values(name="Exempelföretaget", orgnr=_ORGNR)
        ).inserted_primary_key[0]
        login_id = conn.execute(
            supervisors_table.insert().values(
                name="Äldre kontakt", email=address, password=hash_password(_PASSWORD),
            )
        ).inserted_primary_key[0]
        membership_id = conn.execute(
            company_users_table.insert().values(
                role="foretagskonto", name="Historisk kontakt", email=legacy_email,
                created_via_application_id=42,
            )
        ).inserted_primary_key[0]

    client = app.test_client()
    sign_in_admin(client)
    url = f"{_LIST}/active/{login_id}"

    def preview():
        detail = client.get(url)
        assert detail.status_code == 200
        assert (
            f"Befintlig företagsmedlemsrad</dt><dd>Internt ID {membership_id}"
            in detail.get_data(as_text=True)
        )
        result = client.post(url, data={
            **_CSRF, "action": "preview_attach", "version": _hidden(detail, "version"),
            "orgnr": _ORGNR,
        })
        assert result.status_code == 200
        assert "Exempelföretaget" in result.get_data(as_text=True)
        return {
            **_CSRF, "action": "attach", "confirm": "yes", "reason": "Verifierad återanslutning.",
            "attachment_confirmation": _hidden(result, "attachment_confirmation"),
        }

    stale = preview()
    with engine.begin() as conn:
        conn.execute(
            company_users_table.update().where(company_users_table.c.id == membership_id)
            .values(name="Granskad kontakt")
        )
    assert client.post(url, data=stale).status_code == 409
    with engine.connect() as conn:
        original = conn.execute(select(company_users_table)).one()
        assert original.id == membership_id and original.company_id is None
        assert original.email == legacy_email

    result = client.post(url, data=preview())
    assert result.status_code == 303
    assert result.location == f"/admin/foretag/{company_id}#inloggningar"
    assert client.get(url).status_code == 404
    with engine.connect() as conn:
        membership = conn.execute(select(company_users_table)).one()
        assert membership.id == membership_id and membership.company_id == company_id
        assert membership.email == address and membership.name == "Granskad kontakt"
        assert membership.created_via_application_id == 42


def test_admin_legacy_login_only_deletes_after_confirmation(empty_db):
    with empty_db.begin() as conn:
        login_id = conn.execute(supervisors_table.insert().values(
            name="Fristående kontakt", email=_ADDRESS, password=token_urlsafe(24),
        )).inserted_primary_key[0]
    client = app.test_client()
    sign_in_admin(client)
    url = f"{_LIST}/active/{login_id}"
    page = client.get(url)
    assert "Radera fristående inloggning" in page.get_data(as_text=True)
    form = {**_CSRF, "action": "delete", "version": _hidden(page, "version")}
    assert client.post(url, data=form).status_code == 400
    assert client.post(url, data={**form, "confirm": "yes"}).status_code == 303
    assert client.get(url).status_code == 404
    with empty_db.connect() as conn:
        assert conn.scalar(select(supervisors_table.c.id).where(
            supervisors_table.c.id == login_id,
        )) is None
        assert conn.scalar(select(company_users_table.c.id)) is None


@pytest.mark.parametrize(
    ("action", "invalid_fields", "fixed_fields", "error_status"),
    (
        ("contact", {"name": ""}, {"name": "Äldre formulär"}, 400),
        ("preview_attach", {"orgnr": "ogiltigt"}, {"orgnr": _ORGNR}, 409),
        ("delete", {}, {"confirm": "yes"}, 400),
    ),
    ids=("contact", "preview", "delete"),
)
def test_legacy_form_error_preserves_submitted_version(
    empty_db, action, invalid_fields, fixed_fields, error_status,
):
    with empty_db.begin() as conn:
        conn.execute(companies_table.insert().values(name="Exempelföretaget", orgnr=_ORGNR))
        login_id = conn.execute(supervisors_table.insert().values(
            name="Ursprunglig kontakt", email=_ADDRESS, password=token_urlsafe(24),
        )).inserted_primary_key[0]
    client = app.test_client()
    sign_in_admin(client)
    url = f"{_LIST}/active/{login_id}"
    old_version = _hidden(client.get(url), "version")
    with empty_db.begin() as conn:
        conn.execute(supervisors_table.update().where(
            supervisors_table.c.id == login_id,
        ).values(name="Nyare kontaktuppgift"))
    current_version = _hidden(client.get(url), "version")
    assert old_version != current_version

    response = client.post(url, data={
        **_CSRF, "action": action, "version": old_version, **invalid_fields,
    })

    assert response.status_code == error_status
    forms = dict(re.findall(
        r'name="action"\s+value="([^"]+)"\s*>\s*<input type="hidden" '
        r'name="version"\s+value="([^"]*)"',
        response.get_data(as_text=True),
    ))
    assert forms[action] == old_version
    assert {version for key, version in forms.items() if key != action} == {current_version}
    retries = {**_CSRF, "action": action, "version": forms[action], **fixed_fields}
    assert client.post(url, data=retries).status_code == 409
    with empty_db.connect() as conn:
        assert conn.scalar(select(supervisors_table.c.name)) == "Nyare kontaktuppgift"
        assert conn.scalar(select(company_users_table.c.id)) is None


def test_legacy_attachment_already_confirmed_elsewhere_reports_conflict(empty_db):
    with empty_db.begin() as conn:
        first_company_id = conn.execute(companies_table.insert().values(
            name="Första företaget", orgnr=_ORGNR,
        )).inserted_primary_key[0]
        conn.execute(companies_table.insert().values(
            name="Andra företaget", orgnr="5566778899",
        ))
        login_id = conn.execute(supervisors_table.insert().values(
            name="Fristående kontakt", email=_ADDRESS, password=token_urlsafe(24),
        )).inserted_primary_key[0]
    client = app.test_client()
    sign_in_admin(client)
    url = f"{_LIST}/active/{login_id}"
    version = _hidden(client.get(url), "version")
    confirmations = []
    for orgnr in (_ORGNR, "5566778899"):
        preview = client.post(url, data={
            **_CSRF, "action": "preview_attach", "version": version, "orgnr": orgnr,
        })
        assert preview.status_code == 200
        confirmations.append({
            "action": "attach", "confirm": "yes", "reason": "Verifierad anslutning.",
            "attachment_confirmation": _hidden(preview, "attachment_confirmation"),
        })

    other_admin = app.test_client()
    sign_in_admin(other_admin, "annan-admin")
    assert other_admin.post(url, data={**_CSRF, **confirmations[1]}).status_code == 400
    assert client.post(url, data=confirmations[0]).status_code == 400
    winner = client.post(url, data={**_CSRF, **confirmations[0]})
    assert winner.status_code == 303
    assert winner.location == f"/admin/foretag/{first_company_id}#inloggningar"

    conflict = client.post(url, data={**_CSRF, **confirmations[1]})

    assert conflict.status_code == 409
    body = conflict.get_data(as_text=True)
    assert "Inloggningen är inte längre fristående" in body
    assert f'href="{_LIST}"' in body
    assert 'name="attachment_confirmation"' not in body
    assert client.get(url).status_code == 404
    unknown_url = f"{_LIST}/active/{login_id + 100}"
    assert client.get(unknown_url).status_code == 404
    assert client.post(unknown_url, data={**_CSRF, **confirmations[1]}).status_code == 404
    with empty_db.connect() as conn:
        assert conn.scalars(select(company_users_table.c.company_id)).all() == [first_company_id]


# Copyright (c) Liam Suorsa and Mika Suorsa
