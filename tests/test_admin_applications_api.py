# Copyright (c) Liam Suorsa and Mika Suorsa
from conftest import bind_test_admin_session
import app
import functions


def _admin_session(client):
    with client.session_transaction() as sess:
        bind_test_admin_session(sess, 'admin')
        sess['csrf_token'] = 'test-csrf'


def _enable_mocked_mail(monkeypatch):
    monkeypatch.setattr(app.email_service, 'send_email', lambda *_args, **_kwargs: None)
    monkeypatch.setenv('DISABLE_EMAILS', 'false')


def test_admin_list_applications(empty_db):
    client = app.app.test_client()
    _admin_session(client)

    first = functions.create_application_request(
        'foretagskonto',
        'Test',
        'api@example.com',
        '5569668337',
        'API Bolaget',
        'Hej',
        'Adress 1',
        'Kontakt 1',
        'Ref 1',
    )

    response = client.get('/admin/api/ansokningar')
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['status'] == 'success'
    assert any(entry['id'] == first for entry in payload['data'])


def test_admin_get_application_by_id(empty_db, monkeypatch):
    client = app.app.test_client()
    _admin_session(client)

    application_id = functions.create_application_request(
        'foretagskonto',
        'Hämtning Test',
        'get@example.com',
        '5569668337',
        'Hämtning AB',
        'Kommentar',
        'Adress 1',
        'Kontaktperson',
        'Ref-GET',
    )
    row = functions.get_application_request(application_id)
    monkeypatch.setattr(
        functions, 'get_application_request',
        lambda _application_id: dict(row, private_reference='syntetiskt-skyddat-varde'),
    )

    response = client.get(f'/admin/api/ansokningar/{application_id}')
    assert response.status_code == 200

    payload = response.get_json()
    assert payload['status'] == 'success'
    assert payload['data']['id'] == application_id
    assert payload['data']['email'] == 'get@example.com'
    assert payload['data']['account_type'] == 'foretagskonto'
    assert payload['data']['company_name'] == 'Hämtning AB'
    assert 'personnummer_hash' not in payload['data'] and 'private_reference' not in payload['data']


def test_admin_approve_application_api(empty_db, monkeypatch):
    _enable_mocked_mail(monkeypatch)
    client = app.app.test_client()
    _admin_session(client)

    creation_sent = {}

    monkeypatch.setattr(
        app.email_service,
        'send_creation_email',
        lambda email, link: creation_sent.update({'email': email, 'link': link}),
    )

    application_id = functions.create_application_request(
        'foretagskonto',
        'Företagskonto',
        'foretagskonto@example.com',
        '5569668337',
        'Handledarbolaget',
        'Test',
        'Fakturavägen 1',
        'Kontaktperson',
        'Ref-ABC',
    )

    response = client.post(
        f'/admin/api/ansokningar/{application_id}/godkann',
        json={'csrf_token': 'test-csrf'},
        headers={'X-CSRF-Token': 'test-csrf'},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['status'] == 'success'
    assert payload['data']['account_type'] == 'foretagskonto'
    assert payload['data']['supervisor_email'] == 'foretagskonto@example.com'
    assert creation_sent['email'] == 'foretagskonto@example.com'
    assert payload['email_status'] == 'accepted'
    assert 'creation_link' not in payload and 'access_link' not in payload
    assert creation_sent['link'] not in response.get_data(as_text=True)
    assert "/foretagskonto/skapa/" in creation_sent['link']
    assert "foretagskonto@example.com" not in creation_sent['link']
    activation_token = creation_sent['link'].rstrip('/').split('/')[-1]
    assert (
        functions.get_pending_supervisor_email_by_token(activation_token)
        == 'foretagskonto@example.com'
    )

    with empty_db.connect() as conn:
        application = conn.execute(
            functions.application_requests_table.select().where(
                functions.application_requests_table.c.id == application_id
            )
        ).first()
        assert application.status == 'approved'
        pending_supervisor = conn.execute(
            functions.pending_supervisors_table.select()
        ).first()
        assert pending_supervisor is not None


def test_admin_approve_standard_application_creates_activation_link(
    empty_db, monkeypatch
):
    _enable_mocked_mail(monkeypatch)
    client = app.app.test_client()
    _admin_session(client)

    creation_sent: dict[str, str] = {}

    monkeypatch.setattr(
        app.email_service,
        'send_creation_email',
        lambda email, link: creation_sent.update({'email': email, 'link': link}),
    )

    application_id = functions.create_application_request(
        'standard',
        'Standard Användare',
        'standard@example.com',
        '',
        '',
        'Hej',
        personnummer='9001011234',
    )

    response = client.post(
        f'/admin/api/ansokningar/{application_id}/godkann',
        json={'csrf_token': 'test-csrf'},
        headers={'X-CSRF-Token': 'test-csrf'},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['status'] == 'success'
    assert payload['data']['account_type'] == 'standard'
    assert creation_sent['email'] == 'standard@example.com'
    assert payload['email_status'] == 'accepted'
    assert 'creation_link' not in payload and 'access_link' not in payload
    assert 'user_personnummer_hash' not in payload['data']
    assert creation_sent['link'] not in response.get_data(as_text=True)

    with empty_db.connect() as conn:
        application = conn.execute(
            functions.application_requests_table.select().where(
                functions.application_requests_table.c.id == application_id
            )
        ).first()
        assert application.status == 'approved'
        pending_user = conn.execute(
            functions.pending_users_table.select()
        ).first()
        assert pending_user is not None
        assert pending_user.email == functions.normalize_email('standard@example.com')
        pending_supervisor = conn.execute(
            functions.pending_supervisors_table.select()
        ).fetchall()
        assert pending_supervisor == []




def test_admin_approve_application_form_post_sends_activation_email(
    empty_db, monkeypatch
):
    _enable_mocked_mail(monkeypatch)
    client = app.app.test_client()
    _admin_session(client)

    creation_sent: dict[str, str] = {}

    monkeypatch.setattr(
        app.email_service,
        'send_creation_email',
        lambda email, link: creation_sent.update({'email': email, 'link': link}),
    )

    application_id = functions.create_application_request(
        'foretagskonto',
        'Formulär Företagskonto',
        'formular@example.com',
        '5569668337',
        'Formulärbolaget',
        'Kommentar',
        'Adress 1',
        'Kontaktperson',
        'Ref-FORM',
    )

    response = client.post(
        '/admin/ansokningar',
        data={
            'application_id': str(application_id),
            'application_status': 'approved',
            'csrf_token': 'test-csrf',
        },
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload['status'] == 'success'
    assert payload['message'] == (
        'Ansökan godkänd. E-postservern tog emot meddelandet.'
    )
    assert creation_sent['email'] == 'formular@example.com'
    assert payload['email_status'] == 'accepted'
    assert payload['email_type'] == 'activation'
    assert creation_sent['link'] not in response.get_data(as_text=True)


def test_admin_approve_application_api_sends_access_email_for_active_supervisor(
    empty_db, monkeypatch
):
    _enable_mocked_mail(monkeypatch)
    client = app.app.test_client()
    _admin_session(client)

    normalized_email = functions.normalize_email('foretagskonto@example.com')
    assert functions.admin_create_supervisor(normalized_email, 'Aktivt Företagskonto')
    assert functions.supervisor_activate_account(normalized_email, 'StarktLosen123')

    creation_sent = {'called': False}
    reset_sent: dict[str, str] = {}

    monkeypatch.setattr(
        app.email_service,
        'send_creation_email',
        lambda _email, _link: creation_sent.update({'called': True}),
    )
    monkeypatch.setattr(
        app.email_service,
        'send_password_reset_email',
        lambda email, link: reset_sent.update({'email': email, 'link': link}),
    )

    application_id = functions.create_application_request(
        'foretagskonto',
        'Redan Aktivt Företagskonto',
        normalized_email,
        '5569668337',
        'Handledarbolaget',
        'Behöver åtkomst',
        'Adress 2',
        'Kontaktperson 2',
        'Ref-AKTIV',
    )

    response = client.post(
        f'/admin/api/ansokningar/{application_id}/godkann',
        json={'csrf_token': 'test-csrf'},
        headers={'X-CSRF-Token': 'test-csrf'},
    )

    assert response.status_code == 200
    payload = response.get_json()
    assert payload['status'] == 'success'
    assert payload['message'] == (
        'Ansökan godkänd. E-postservern tog emot meddelandet.'
    )
    assert payload['data']['account_type'] == 'foretagskonto'
    assert payload['data']['supervisor_activation_required'] is False
    assert creation_sent['called'] is False
    assert reset_sent['email'] == normalized_email
    assert payload['email_status'] == 'accepted'
    assert payload['email_type'] == 'password_reset'
    assert reset_sent['link'] not in response.get_data(as_text=True)
    assert 'creation_link' not in payload

    reset_token = reset_sent['link'].rstrip('/').split('/')[-1]
    reset_info = functions.get_supervisor_password_reset(reset_token)
    assert reset_info is not None
    assert reset_info['email'] == normalized_email


def test_admin_approve_application_validation_error_returns_400(empty_db, monkeypatch):
    client = app.app.test_client()
    _admin_session(client)

    monkeypatch.setattr(
        functions,
        'approve_application_request',
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ValueError('invalid state')),
    )

    response = client.post(
        '/admin/api/ansokningar/1/godkann',
        json={'csrf_token': 'test-csrf'},
        headers={'X-CSRF-Token': 'test-csrf'},
    )
    assert response.status_code == 400
    payload = response.get_json()
    assert payload['status'] == 'error'


def test_admin_reject_application_system_error_returns_500(empty_db, monkeypatch):
    client = app.app.test_client()
    _admin_session(client)

    def _raise_runtime(*_args, **_kwargs):
        raise RuntimeError('boom')

    monkeypatch.setattr(functions, 'reject_application_request', _raise_runtime)

    response = client.post(
        '/admin/api/ansokningar/1/avslag',
        json={'csrf_token': 'test-csrf', 'reason': 'Test'},
        headers={'X-CSRF-Token': 'test-csrf'},
    )
    assert response.status_code == 500
    payload = response.get_json()
    assert payload['status'] == 'error'

def test_admin_reject_application_api(empty_db, monkeypatch):
    """
    Verifies that the admin reject-application API records a rejection, sends a rejection email, and persists the decision reason.
    
    Sends a POST to the admin rejection endpoint for a created application, asserts a 200 response with a success payload containing the supplied reason, checks that a rejection email was sent to the applicant, and verifies the application row in the database has status 'rejected' and the decision_reason set to the provided reason.
    """
    _enable_mocked_mail(monkeypatch)
    client = app.app.test_client()
    _admin_session(client)

    sent = {}

    def fake_send(email, company_name, reason):
        sent['email'] = email
        sent['company'] = company_name
        sent['reason'] = reason

    monkeypatch.setattr(app.email_service, 'send_application_rejection_email', fake_send)

    application_id = functions.create_application_request(
        'foretagskonto',
        'Avslag Test',
        'reject@example.com',
        '5569668337',
        'Avslag AB',
        None,
        'Avslagsgatan 5',
        'Avslag Kontakt',
        'Avslag Ref',
    )

    response = client.post(
        f'/admin/api/ansokningar/{application_id}/avslag',
        json={'csrf_token': 'test-csrf', 'reason': 'Ofullständig ansökan'},
        headers={'X-CSRF-Token': 'test-csrf'},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload['status'] == 'success'
    assert sent['email'] == 'reject@example.com'
    assert sent['reason'] == 'Ofullständig ansökan'
    assert payload['data']['decision_reason'] == 'Ofullständig ansökan'

    with empty_db.connect() as conn:
        application = conn.execute(
            functions.application_requests_table.select().where(
                functions.application_requests_table.c.id == application_id
            )
        ).first()
        assert application.status == 'rejected'
        assert application.decision_reason == 'Ofullständig ansökan'
