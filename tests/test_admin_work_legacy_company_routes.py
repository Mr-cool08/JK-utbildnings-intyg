import re
from secrets import token_urlsafe

import pytest
from sqlalchemy import select

from admin_test_helpers import sign_in_admin
from app import app
from functions.database import companies_table, company_users_table, supervisors_table
from functions.hashing import hash_password, hash_value
from functions.supervisors import get_supervisor_login_details_for_orgnr, verify_supervisor_credentials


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
def test_admin_legacy_login_requires_verified_address_and_confirmed_company(empty_db, stale_target):
    with empty_db.begin() as conn:
        company_id = conn.execute(companies_table.insert().values(
            name="Exempelföretaget", orgnr=_ORGNR,
        )).inserted_primary_key[0]
        login_id = conn.execute(supervisors_table.insert().values(
            name="Äldre kontaktperson", email=hash_value(_ADDRESS), password=hash_password(_PASSWORD),
        )).inserted_primary_key[0]
    client = app.test_client()
    url = f"{_LIST}/active/{login_id}"
    assert client.get(url).status_code == 302
    sign_in_admin(client)
    assert f'href="{_LIST}"' in client.get("/admin/foretag").get_data(as_text=True)
    assert f'href="{url}"' in client.get(_LIST).get_data(as_text=True)
    initial = client.get(url)
    assert initial.status_code == 200
    assert "Komplettera verifierad e-postadress" in initial.get_data(as_text=True)
    assert hash_value(_ADDRESS) not in initial.get_data(as_text=True)
    contact = {
        **_CSRF, "action": "contact", "version": _hidden(initial, "version"),
        "name": "Äldre kontaktperson", "email": _ADDRESS,
    }
    assert client.post(url, data={**contact, "email": "annan@example.test"}).status_code == 409
    assert client.post(url, data=contact).status_code == 303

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


# Copyright (c) Liam Suorsa and Mika Suorsa
