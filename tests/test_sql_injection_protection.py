# Copyright (c) Liam Suorsa and Mika Suorsa
import app
import functions


from admin_test_helpers import sign_in_admin


def _admin_client():
    client = app.app.test_client()
    sign_in_admin(client, "säkerhetstest", csrf_token="test-token")
    return client


def test_wildcard_search_is_escaped(empty_db):
    engine = empty_db
    with engine.begin() as conn:
        conn.execute(
            functions.companies_table.insert(),
            [
                {
                    "name": "Anna AB",
                    "orgnr": "5560000012",
                },
                {
                    "name": "Bo AB",
                    "orgnr": "5560000020",
                },
            ],
        )

    with _admin_client() as client:
        all_rows = client.get("/admin/advanced/api/rows/companies")
        assert all_rows.status_code == 200
        total = len(all_rows.get_json()["rows"])
        assert total == 2

        response = client.get(
            "/admin/advanced/api/rows/companies",
            query_string={"sok": "%"},
        )
        assert response.status_code == 200
        data = response.get_json()
        assert data["status"] == "success"
        assert data["rows"] == []

        # Kontrollera att en vanlig sökning fortfarande fungerar.
        normal_response = client.get(
            "/admin/advanced/api/rows/companies",
            query_string={"sok": "anna"},
        )
        assert normal_response.status_code == 200
        rows = normal_response.get_json()["rows"]
        assert len(rows) == 1
        assert rows[0]["name"] == "Anna AB"
