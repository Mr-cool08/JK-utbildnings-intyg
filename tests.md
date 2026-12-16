<!-- # Copyright (c) Liam Suorsa and Mika Suorsa -->
# Tester

Det här dokumentet sammanfattar den testsvit som projektet samlar med `pytest`.

Inventeringen nedan bygger på `python -m pytest --collect-only -q tests` den **16 december 2026**.

## Snabbkörning

- Kör hela testsviten parallellt: `pytest -n auto`
- Fallback utan xdist: `pytest`
- Samla testlista: `python -m pytest --collect-only -q tests`

## Nuvarande omfattning

- Totalt antal tester: **1901**
- Antal testfiler: **101**
- Testerna täcker publika flöden, adminpanel, användardashboard, företagskonton, PDF-hantering, PDF-skanning, loggning, säkerhet, Docker, statussida, prestanda och drift.

## Praktiska noter

- Testsviten startar med `DEV_MODE=false`, egen databas och loggfil per process. Tester av debugläget använder en tillfällig katalog.
- Kör `pytest -n auto tests/test_debug_data.py tests/test_debug_environment.py tests/test_app_additional.py tests/test_logging_utils_additional.py` för att kontrollera testkonton, behörigheter, omstart, lokal e-post, loggnivåer och inloggningssidor.
- Kör `pytest tests/test_debug_copy_ui.py` med Playwright och Chromium för att kontrollera kopieringsknapparna på dator och mobil. Testerna använder ett simulerat urklipp.
- `pytest.ini` och `tests/conftest.py` placerar temporära testfiler under `.pytest_tmp/`.
- Pytest delar en tillfällig PostgreSQL 16-container mellan testprocesserna om `TEST_ADMIN_POSTGRES_URL` saknas eller är tom. Det kräver en fungerande Docker-miljö. Med en egen lokal testserver kan PostgreSQL-testerna köras även utan Docker. Då hoppas Docker-bygget över.
- Flera tester är stora regressionspaket för admin- och dashboardflöden. Räkna med att hela sviten kan ta tid att köra.
- Kör också `bash tests/test_postgres_backup.sh` för att kontrollera att en avbruten dump inte publiceras. Detta prov ingår i Docker-arbetsflödet och räknas separat från pytest.

## Testfiler och antal tester

- `tests/test_account_email_changes.py` - 9 tester
- `tests/test_additional.py` - 50 tester
- `tests/test_admin_account_privacy.py` - 9 tester
- `tests/test_admin_active_company_contact_access.py` - 14 tester
- `tests/test_admin_applications_api.py` - 13 tester
- `tests/test_admin_certificate_forms_ui.py` - 9 tester
- `tests/test_admin_client_log.py` - 2 tester
- `tests/test_admin_csv.py` - 1 test
- `tests/test_admin_legacy_company_dormant_access_api.py` - 26 tester
- `tests/test_admin_legacy_company_dormant_reset_api.py` - 4 tester
- `tests/test_admin_legacy_company_email_api.py` - 5 tester
- `tests/test_admin_legacy_private_email_api.py` - 7 tester
- `tests/test_admin_panel_features.py` - 92 tester
- `tests/test_admin_standard_account.py` - 35 tester
- `tests/test_admin_upload.py` - 9 tester
- `tests/test_admin_work_activation_history.py` - 13 tester
- `tests/test_admin_work_application_service.py` - 44 tester
- `tests/test_admin_work_certificates.py` - 13 tester
- `tests/test_admin_work_company_login_email_change.py` - 32 tester
- `tests/test_admin_work_company_service.py` - 144 tester
- `tests/test_admin_work_deletion_notice.py` - 17 tester
- `tests/test_admin_work_legacy_company_history.py` - 2 tester
- `tests/test_admin_work_legacy_company_logins.py` - 35 tester
- `tests/test_admin_work_legacy_company_routes.py` - 11 tester
- `tests/test_admin_work_link_form_identity.py` - 17 tester
- `tests/test_admin_work_outbound_mail.py` - 47 tester
- `tests/test_admin_work_people.py` - 49 tester
- `tests/test_admin_work_records.py` - 11 tester
- `tests/test_admin_work_reminder_run.py` - 59 tester
- `tests/test_admin_workspace_company_session.py` - 2 tester
- `tests/test_admin_workspace_identity.py` - 14 tester
- `tests/test_admin_workspace_operations.py` - 15 tester
- `tests/test_app_additional.py` - 24 tester
- `tests/test_app_coverage_boost.py` - 7 tester
- `tests/test_application_flow.py` - 20 tester
- `tests/test_backend_logic_additional.py` - 12 tester
- `tests/test_certificate_verification.py` - 1 test
- `tests/test_config_loader_additional.py` - 13 tester
- `tests/test_course_categories_bulk.py` - 22 tester
- `tests/test_create_user_route.py` - 1 test
- `tests/test_critical_events.py` - 19 tester
- `tests/test_custom_404.py` - 7 tester
- `tests/test_dashboard.py` - 6 tester
- `tests/test_database_logic.py` - 66 tester
- `tests/test_debug_copy_ui.py` - 2 tester
- `tests/test_debug_data.py` - 8 tester
- `tests/test_debug_environment.py` - 17 tester
- `tests/test_dev_browser.py` - 15 tester
- `tests/test_docker_files.py` - 35 tester
- `tests/test_e2e_flows.py` - 11 tester
- `tests/test_email_env.py` - 17 tester
- `tests/test_email_templates.py` - 10 tester
- `tests/test_error_notifications.py` - 1 test
- `tests/test_expiry_reminders.py` - 29 tester
- `tests/test_functions_additional.py` - 17 tester
- `tests/test_functions_extra.py` - 14 tester
- `tests/test_functions_more.py` - 7 tester
- `tests/test_functions_text_utils.py` - 2 tester
- `tests/test_hash_value_deterministic.py` - 200 tester
- `tests/test_health.py` - 5 tester
- `tests/test_internal_activation.py` - 36 tester
- `tests/test_internal_api.py` - 35 tester
- `tests/test_legacy_company_email_compatibility.py` - 3 tester
- `tests/test_legacy_login_deletion_history.py` - 2 tester
- `tests/test_load_stress.py` - 2 tester
- `tests/test_logging_masking.py` - 14 tester
- `tests/test_logging_utils_additional.py` - 25 tester
- `tests/test_login.py` - 6 tester
- `tests/test_logout.py` - 2 tester
- `tests/test_manage_compose.py` - 34 tester
- `tests/test_normalize_personnummer.py` - 2 tester
- `tests/test_organization_link_decision_locking.py` - 23 tester
- `tests/test_orgnr_validator.py` - 4 tester
- `tests/test_pdf_scanner.py` - 9 tester
- `tests/test_pdf_storage.py` - 12 tester
- `tests/test_performance.py` - 3 tester
- `tests/test_person_certificate_activation.py` - 7 tester
- `tests/test_postgres_server.py` - 14 tester
- `tests/test_pricing_page.py` - 6 tester
- `tests/test_private_account_lock.py` - 5 tester
- `tests/test_proxy_fix.py` - 1 test
- `tests/test_public_apply_routes.py` - 11 tester
- `tests/test_reminder_info_page.py` - 5 tester
- `tests/test_request_utils.py` - 6 tester
- `tests/test_save_pdf.py` - 7 tester
- `tests/test_save_pdf_for_user.py` - 12 tester
- `tests/test_seo_pages.py` - 13 tester
- `tests/test_share_pdf.py` - 7 tester
- `tests/test_sitemap.py` - 4 tester
- `tests/test_sql_injection_protection.py` - 1 test
- `tests/test_supervisor_connection_revocation.py` - 15 tester
- `tests/test_supervisor_features.py` - 47 tester
- `tests/test_supervisor_link_request_serialization.py` - 5 tester
- `tests/test_supervisor_password_reset_atomic.py` - 8 tester
- `tests/test_ui_rendering.py` - 27 tester
- `tests/test_update_app.py` - 56 tester
- `tests/test_user_create.py` - 1 test
- `tests/test_user_management.py` - 2 tester
- `tests/test_user_queries.py` - 2 tester
- `tests/test_user_upload_pdf.py` - 27 tester
- `tests/test_wsgi_http_only.py` - 2 tester

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
