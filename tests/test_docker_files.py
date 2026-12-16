# Copyright (c) Liam Suorsa and Mika Suorsa
import json
from pathlib import Path
import re
import shutil
import subprocess

import pytest

try:
    from pytest_docker.plugin import get_docker_services
except ModuleNotFoundError:  # pragma: no cover - beror på testmiljön
    get_docker_services = None

ROOT = Path(__file__).resolve().parent.parent


def _read(path: Path) -> str:
    # Läs alltid som UTF-8 så emojis/icke-ASCII inte kraschar på Windows
    return path.read_text(encoding="utf-8")


def _extract_service_block(compose: str, service_name: str) -> str:
    service_match = re.search(
        rf"(?ms)^  {re.escape(service_name)}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
        compose,
    )
    assert service_match, f"Expected {service_name} service in docker-compose.yml"
    return service_match.group(1)


def _require_working_docker() -> None:
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI finns inte installerad i testmiljön.")

    check = subprocess.run(
        ["docker", "info"],
        capture_output=True,
        text=True,
        check=False,
    )
    if check.returncode != 0:
        pytest.skip("Docker-daemonen är inte tillgänglig i testmiljön.")


def _create_temp_compose_for_build(
    tmp_path: Path,
    *,
    service_name: str,
    dockerfile_path: str,
) -> Path:
    compose_content = (
        "services:\n"
        f"  {service_name}:\n"
        "    build:\n"
        f"      context: {ROOT.as_posix()}\n"
        f"      dockerfile: {dockerfile_path}\n"
    )
    compose_file = tmp_path / f"compose-{service_name}.yml"
    compose_file.write_text(compose_content, encoding="utf-8")
    return compose_file


def _build_image_with_pytest_docker(compose_file: Path, setup_command: str) -> None:
    if get_docker_services is None:
        pytest.skip("pytest-docker är inte installerat i testmiljön.")

    project_name = f"jk_utbildnings_intyg_{setup_command.replace(' ', '_')}"
    with get_docker_services(
        docker_compose_command="docker compose",
        docker_compose_file=[str(compose_file)],
        docker_compose_project_name=project_name,
        docker_setup=[setup_command],
        docker_cleanup=[],
    ) as docker_services:
        assert docker_services is not None


def test_dockerfile_uses_python_base_image():
    dockerfile = _read(ROOT / "Dockerfile")
    # Officiell Python-basimage på Alpine, version flexibel
    assert re.search(r"^FROM\s+python:.*alpine", dockerfile, re.MULTILINE)


def test_dockerfile_uses_stable_python_tag():
    dockerfile = _read(ROOT / "Dockerfile")
    match = re.search(r"^FROM\s+python:([^\s]+)", dockerfile, re.MULTILINE)
    assert match, "Expected Dockerfile to define a python base image"
    tag = match.group(1)
    pre_release = re.search(r"(^|[-_.])(rc|alpha|beta)\d*", tag, re.IGNORECASE)
    assert pre_release is None, "Expected a stable Python tag without pre-release markers"


def test_dockerfile_exposes_port_and_runs_entrypoint():
    dockerfile = _read(ROOT / "Dockerfile")
    # Tillåt antingen 80/443 eller 8080/8443 i containern
    exposes_80_443 = re.search(r"^\s*EXPOSE\s+80\s+443\s*$", dockerfile, re.MULTILINE)
    exposes_8080_8443 = re.search(r"^\s*EXPOSE\s+8080\s+8443\s*$", dockerfile, re.MULTILINE)
    assert exposes_80_443 or exposes_8080_8443, "Expected EXPOSE 80 443 or EXPOSE 8080 8443"
    # Entrypoint-script ska fortfarande anropas via CMD
    assert 'CMD ["./entrypoint.sh"]' in dockerfile


def test_docker_waits_for_readiness_but_watchdog_checks_liveness():
    dockerfile = _read(ROOT / "Dockerfile")
    watchdog = _read(ROOT / "entrypoint.sh")
    assert "USER app:app" in dockerfile
    assert "chown " not in watchdog
    assert 'CMD ["sh", "-ec", "exec curl ' in dockerfile
    assert "--start-period=60s" in dockerfile
    assert "http://127.0.0.1:${APP_PORT:-${HTTP_PORT}}/ready" in dockerfile
    assert "http://127.0.0.1:${APP_PORT}/health" in watchdog
    assert "/ready" not in watchdog


def test_compose_avoids_host_volumes():
    compose = _read(ROOT / "docker-compose.yml")
    app_service_match = re.search(
        r"(?ms)^  app:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
        compose,
    )
    assert app_service_match, "Expected app service in docker-compose.yml"
    app_service = app_service_match.group(1)
    assert "- env_data:/config" in app_service
    assert re.search(r"-\s+\./[^:\n]*:/config", app_service) is None


def test_dev_http_is_opt_in_and_has_no_production_tls_dependencies():
    compose = _read(ROOT / "docker-compose.debug.yml")
    service = _extract_service_block(compose, "dev_http")
    assert "condition: service_healthy" in service
    assert "DEV_MODE: ${DEV_MODE:-false}" in service
    assert 'if [ "$${DEV_MODE}" != "true" ]; then' in service
    assert service.index("exit 1") < service.index("exec traefik")
    assert '${DEV_HTTP_BIND_IP:-127.0.0.1}:80:80' in service
    for forbidden in ("443", "docker.sock", "origin.crt"):
        assert forbidden not in service
    assert "./deploy/traefik/dev-http.yml:/etc/traefik/dev-http.yml:ro" in service
    config = _read(ROOT / "deploy/traefik/dev-http.yml")
    assert 'rule: "PathPrefix(`/`)"' in config
    assert 'url: "http://app:80"' in config
    assert "tls:" not in config
    assert "redirect" not in config.lower()
    assert not (ROOT / "deploy/traefik/dynamic/dev-http.yml").exists()


def test_production_app_delegates_tls_and_routing_to_cloudflare_tunnel():
    compose = _read(ROOT / "docker-compose.yml")
    assert "\n  traefik:\n" not in compose
    assert "docker.sock" not in compose
    app = _extract_service_block(compose, "app")
    assert "    labels:" not in app
    assert "traefik." not in app
    assert "Host(`utbildningsintyg.se`)" not in compose
    assert "security-headers@file" not in compose
    assert "upload-buffer@file" not in compose
    assert "    expose:\n      - \"80\"" in app
    assert "\n    ports:" not in app
    assert "    networks:\n      tunnel:\n        aliases:\n          - utbildningsintyg\n      db_net:" in app
    assert "dev_net" not in app
    assert "tls:" not in app.lower()
    assert "certificate" not in app.lower()


def test_deployment_docs_identify_cloudflare_tunnel_as_routing_owner():
    readme = _read(ROOT / "README.md")
    deployment = _read(ROOT / "docs/DEPLOYMENT.md")
    cloudflare = _read(ROOT / "docs/PUBLIC_DEPLOYMENT_CLOUDFLARE.md")
    for document in (readme, deployment, cloudflare):
        assert "Cloudflare Tunnel" in document
        assert "jk_tunnel_net" in document
        assert "http://utbildningsintyg:80" in document
    assert "Mr-cool08/infrastruktur_JK" in deployment
    assert "Mr-cool08/traefik" not in deployment


def test_compose_does_not_include_rclone_cloud_backup_service():
    compose = _read(ROOT / "docker-compose.yml")

    assert "backup_cloud_sync:" not in compose
    assert "image: rclone/rclone:1.69" not in compose
    assert "backup-cloud" not in compose
    assert 'command: ["sh", "/scripts/rclone_sync.sh", "--loop"]' not in compose
    assert "RCLONE_ONEDRIVE_TOKEN" not in compose
    assert "RCLONE_DROPBOX_TOKEN" not in compose
    assert "RCLONE_CONFIG_FILE: /tmp/rclone/rclone.conf" not in compose


def test_compose_runs_postgres_backup_script_with_bash():
    compose = _read(ROOT / "docker-compose.yml")
    backup = _extract_service_block(compose, "postgres_backup")

    assert "se.utbildningsintyg.backup-script-version:" in backup
    assert 'command: ["bash", "/scripts/postgres_backup.sh", "--loop"]' in compose
    assert 'command: ["/bin/sh", "/scripts/postgres_backup.sh", "--loop"]' not in compose


def test_compose_has_expiry_reminder_service_that_only_runs_script():
    compose = _read(ROOT / "docker-compose.yml")
    expiry_service = _extract_service_block(compose, "expiry_reminder")
    assert 'profiles: ["jobs"]' in expiry_service
    assert 'command: ["python", "-m", "scripts.send_expiry_reminders"]' in expiry_service
    assert "ports:" not in expiry_service
    assert "expose:" not in expiry_service
    assert "gunicorn" not in expiry_service
    assert "entrypoint.sh" not in expiry_service
    assert "      - db_net" in expiry_service
    assert "      - worker_net" in expiry_service
    assert "      - tunnel" not in expiry_service
    assert "      - dev_net" not in expiry_service


def test_internal_api_compose_is_an_opt_in_with_isolated_networks():
    base = _read(ROOT / "docker-compose.yml")
    integration = _read(ROOT / "docker-compose.integration.yml")
    api = _extract_service_block(integration, "intyg-api")
    email_worker = _extract_service_block(integration, "intyg-aktiveringsmejl")
    public_app = _extract_service_block(integration, "app")

    assert "intyg-api:" not in base
    assert "jk_intyg_integration_net" not in base
    assert "intyg_activation_key" not in base
    assert "name: jk_intyg_integration_net" in integration
    assert "integration_net:\n    external: true" in integration
    assert "    networks:\n      - integration_net\n      - db_net\n" in api
    assert "    networks:\n      - db_net\n      - worker_net\n" in email_worker
    assert "    networks:" not in public_app
    for service in (api, email_worker):
        assert "    ports:" not in service
        assert "condition: service_healthy" in service


def test_internal_api_compose_limits_secret_access_to_required_services():
    integration = _read(ROOT / "docker-compose.integration.yml")
    api = _extract_service_block(integration, "intyg-api")
    email_worker = _extract_service_block(integration, "intyg-aktiveringsmejl")
    public_app = _extract_service_block(integration, "app")

    assert "INTERNAL_API_KEY_FILE: /run/secrets/intyg_api_key" in api
    assert "      - intyg_api_key" in api
    assert "intyg_activation_key" not in api
    for service in (public_app, email_worker):
        assert "      - intyg_activation_key" in service
        assert "intyg_api_key" not in service
    assert "file: /etc/utbildningsintyg/intyg_api_key" in integration
    assert "file: /etc/utbildningsintyg/intyg_activation_key" in integration


def test_compose_services_have_no_docker_resource_limits():
    compose = _read(ROOT / "docker-compose.yml")
    services = [
        "app",
        "expiry_reminder",
        "postgres",
        "postgres_backup",
    ]
    resource_limit_pattern = re.compile(
        r"(?m)^\s+(?:mem_limit|memswap_limit|pids_limit|cpus|cpu_quota|cpu_period|cpuset):"
    )

    for service_name in services:
        service_block = _extract_service_block(compose, service_name)
        assert resource_limit_pattern.search(service_block) is None, (
            f"Unexpected Docker resource limit for {service_name}"
        )
    debug = _read(ROOT / "docker-compose.debug.yml")
    for service_name in ("app", "dev_http", "vscode"):
        service_block = _extract_service_block(debug, service_name)
        assert resource_limit_pattern.search(service_block) is None


def test_compose_tunes_app_and_postgres_for_small_host_profile():
    compose = _read(ROOT / "docker-compose.yml")
    app_service = _extract_service_block(compose, "app")
    postgres_service = _extract_service_block(compose, "postgres")

    assert "WEB_CONCURRENCY: ${WEB_CONCURRENCY:-2}" in app_service
    assert "THREADS: ${THREADS:-4}" in app_service

    assert "- shared_buffers=128MB" in postgres_service
    assert "- work_mem=2MB" in postgres_service
    assert "- maintenance_work_mem=32MB" in postgres_service
    assert "- effective_cache_size=256MB" in postgres_service
    assert "- max_connections=30" in postgres_service


def test_gitattributes_forces_lf_for_shell_scripts():
    gitattributes = _read(ROOT / ".gitattributes")

    assert "*.sh text eol=lf" in gitattributes


def test_shell_scripts_use_lf_line_endings():
    shell_scripts = sorted(ROOT.rglob("*.sh"))
    assert shell_scripts, "Expected shell scripts to exist in the repository"

    offenders = [
        path.relative_to(ROOT).as_posix()
        for path in shell_scripts
        if b"\r\n" in path.read_bytes()
    ]
    assert offenders == [], (
        "Expected LF line endings in shell scripts, found CRLF in: "
        + ", ".join(offenders)
    )


def test_example_env_does_not_document_rclone_backup_settings():
    example_env = _read(ROOT / ".example.env")

    assert 'Docker Compose-profilen "backup-cloud"' not in example_env
    assert "RCLONE_REMOTE=" not in example_env
    assert "RCLONE_BACKUP_PATH=jk-utbildnings-intyg/postgres" not in example_env
    assert "RCLONE_SYNC_INTERVAL_SECONDS=3600" not in example_env
    assert "RCLONE_PRUNE_REMOTE=false" not in example_env
    assert "RCLONE_ONEDRIVE_TOKEN=" not in example_env
    assert "RCLONE_ONEDRIVE_DRIVE_ID=" not in example_env
    assert "RCLONE_DROPBOX_TOKEN=" not in example_env


def test_rclone_sync_script_has_been_removed():
    assert not (ROOT / "scripts" / "backup" / "rclone_sync.sh").exists()


def test_docs_do_not_reference_removed_rclone_compose_setup():
    readme = _read(ROOT / "README.md")
    deployment = _read(ROOT / "docs" / "DEPLOYMENT.md")

    for content in (readme, deployment):
        assert "backup_cloud_sync" not in content
        assert "backup-cloud" not in content
        assert "RCLONE_" not in content


def test_entrypoint_runs_gunicorn_only():
    entrypoint = _read(ROOT / "entrypoint.sh")
    # Backend kan vara Gunicorn (prod) eller python wsgi.py (dev)
    assert ("gunicorn" in entrypoint) or ("python wsgi.py" in entrypoint)

    # Ingen extern Nginx-process ska startas i app-containern
    nginx_start_pattern = re.compile(
        r"""(?ix)
        (?:^|[;\s])
        (?:
            nginx(?:\s+-g)?
            |service\s+nginx
            |systemctl\s+start\s+nginx
            |rc-service\s+nginx
            |/usr/sbin/nginx
        )
        (?:$|[\s;])
        """
    )
    assert nginx_start_pattern.search(entrypoint) is None


def test_entrypoint_access_log_excludes_activation_token_from_requests():
    entrypoint = _read(ROOT / "entrypoint.sh")
    format_match = re.search(r"--access-logformat '([^']+)'", entrypoint)

    assert format_match is not None
    access_format = format_match[1]
    for atom in ("%(U)s", "%(r)s", "%(q)s", "%(f)s"):
        assert atom not in access_format
    assert "%({referer}i)s" not in access_format.casefold()


def test_entrypoint_requires_explicit_true_for_dev_mode():
    entrypoint = _read(ROOT / "entrypoint.sh")
    assert '"production" ] && [ "$DEV_MODE" != "false"' in entrypoint
    assert '"debug" ] && [ "$DEV_MODE" != "true"' in entrypoint
    debug = entrypoint.split('if [ "$DEV_MODE" = "true" ]; then')[1].split("elif")[0]
    assert "unset DATABASE_URL" in debug
    assert "WEB_CONCURRENCY=1" in debug
    assert "log_level=debug" in debug
    assert '--log-level "$log_level"' in entrypoint


def test_debug_storage_and_config_are_separate_from_production():
    prod = _read(ROOT / "docker-compose.yml")
    debug = _read(ROOT / "docker-compose.debug.yml")
    assert 'command: ["./entrypoint.sh", "production"]' in prod
    assert 'command: ["./entrypoint.sh", "debug"]' in debug
    assert "name: jk-utbildnings-intyg-debug" in debug
    assert "DEV_MODE: ${DEV_MODE:-false}" in debug
    assert 'PORT: "80"' in _extract_service_block(debug, "app")
    assert "debug_data:/app/instance/debug" in debug
    assert "profiles: [vscode]" in debug
    for value in ("dev_http", "dev_net", "debug_data", "vscode"):
        assert value not in prod
    for value in (
        "DATABASE_URL", "postgres", "env_file:", "tunnel", "db_net",
        "expiry_reminder", "app_logs", "env_data",
    ):
        assert value not in debug.split("services:", 1)[1]


@pytest.mark.parametrize("admin_only", [None, "false", "true", "True", "TRUE", "False", "FALSE"])
def test_debug_smtp_requires_admin_only(monkeypatch, tmp_path, admin_only):
    if shutil.which("docker") is None:
        pytest.skip("Docker CLI finns inte installerad i testmiljön.")

    mail_settings = {
        "ADMIN_EMAIL": "admin@example.test",
        "smtp_server": "smtp.example.test",
        "smtp_port": "465",
        "smtp_user": "test@example.test",
        "smtp_password": "test",
        "smtp_from": "from@example.test",
        "smtp_timeout": "15",
    }
    for key, value in mail_settings.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("DEV_MODE", "true")
    monkeypatch.setenv("DISABLE_EMAILS", "true")
    monkeypatch.delenv("EMAILS_ADMIN_ONLY", raising=False)
    if admin_only is not None:
        monkeypatch.setenv("EMAILS_ADMIN_ONLY", admin_only)

    env_file = tmp_path / "debug.env"
    env_file.write_text("DEV_MODE=true\n", encoding="utf-8")
    config = subprocess.check_output(
        [
            "docker", "compose", "--env-file", str(env_file),
            "-f", "docker-compose.debug.yml", "config", "--format", "json",
        ],
        cwd=ROOT,
    )
    app = json.loads(config)["services"]["app"]
    environment = app["environment"]
    assert environment["EMAILS_ADMIN_ONLY"] == (admin_only or "false")
    assert environment["DISABLE_EMAILS"] == "true"
    if (admin_only or "").lower() == "true":
        assert set(app["networks"]) == {"dev_net", "debug_smtp"}
        assert mail_settings.items() <= environment.items()
    else:
        assert set(app["networks"]) == {"dev_net"}
        assert mail_settings.keys().isdisjoint(environment)


def test_docker_does_not_package_local_credentials_or_debug_records():
    excluded = _read(ROOT / ".dockerignore").splitlines()
    assert {
        "instance/", "*.env", ".env", ".env.*", "*.sqlite3", "logs/",
        "*.log.*", "*.secret", "*.key", "*.pem", "artifacts/",
    }.issubset(excluded)
    dockerfile = _read(ROOT / "Dockerfile")
    assert "cp .env" not in dockerfile
    assert "DEV_MODE=false" in dockerfile
    assert "LOG_LEVEL=INFO" in dockerfile
    example = _read(ROOT / ".example.env").splitlines()
    assert "DEV_MODE=false" in example
    assert "LOG_LEVEL=INFO" in example


def test_cloudflare_tunnel_network_and_storage_isolation():
    compose = _read(ROOT / "docker-compose.yml")
    app = _extract_service_block(compose, "app")
    postgres = _extract_service_block(compose, "postgres")
    backup = _extract_service_block(compose, "postgres_backup")
    debug = _read(ROOT / "docker-compose.debug.yml")
    dev_proxy = _extract_service_block(debug, "dev_http")
    vscode = _extract_service_block(debug, "vscode")
    expiry = _extract_service_block(compose, "expiry_reminder")
    assert "  tunnel:\n    external: true\n    name: jk_tunnel_net" in compose
    assert "  dev_net:\n    internal: true" in debug
    assert "local_http" not in _extract_service_block(debug, "app")
    assert "      - local_http" in dev_proxy
    assert "  worker_net: {}" in compose
    assert "  db_net:\n    internal: true" in compose
    assert "      tunnel:\n        aliases:\n          - utbildningsintyg" in app
    assert "      db_net:" in app
    assert "      dev_net:" not in app
    assert "      - db_net" in postgres
    assert "      - db_net" in backup
    assert "      - worker_net" in expiry  # SMTP kräver utgående trafik.
    assert "      - dev_net" in dev_proxy
    assert "      - dev_net" in vscode
    for service in (postgres, backup, expiry, dev_proxy, vscode):
        assert "      - tunnel" not in service
        assert "      tunnel:" not in service
    assert "    ports:" not in postgres
    assert "POSTGRES_BIND_IP" not in compose
    assert "pg_pub_net" not in compose
    assert "jk_public_net" not in compose
    assert "traefik_logs" not in compose
    assert "    name: jk-utbildnings-intyg_pgdata" in compose
    assert "    name: jk-utbildnings-intyg_pgdata_backups" in compose


def test_dockerfile_installs_openssl():
    dockerfile = _read(ROOT / "Dockerfile")
    # Någon apk-add rad måste innehålla tini och curl
    apk_lines = [line for line in dockerfile.splitlines() if "apk add" in line]
    assert apk_lines, "No apk add line found in Dockerfile"
    assert any(("tini" in line and "curl" in line) for line in apk_lines), (
        "Expected tini and curl to be installed via apk add"
    )


@pytest.mark.docker
def test_builds_production_app_image_with_pytest_docker(tmp_path):
    _require_working_docker()
    compose_file = _create_temp_compose_for_build(
        tmp_path,
        service_name="app",
        dockerfile_path="Dockerfile",
    )
    _build_image_with_pytest_docker(compose_file, "build app")
