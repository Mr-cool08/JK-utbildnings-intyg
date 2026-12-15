#!/bin/sh
# Copyright (c) Liam Suorsa and Mika Suorsa
set -euo pipefail

STOPPING=0
GUNICORN_PID=""

shutdown() {
  if [ "${STOPPING}" -eq 1 ]; then
    return
  fi
  STOPPING=1

  if [ -n "${GUNICORN_PID}" ]; then
    kill "${GUNICORN_PID}" 2>/dev/null || true
  fi
}

trap 'shutdown' INT TERM EXIT

# Standardportar i containern (mappa utanför)
HTTP_PORT="${HTTP_PORT:-80}"
APP_PORT="${APP_PORT:-${HTTP_PORT}}"
LOG_DIR="${LOG_DIR:-/app/logs}"

# Compose-filen bestämmer vilket nät som är tillgängligt. Stoppa en
# felkonfigurerad start innan appen kan skapa konton eller ta emot trafik.
DEV_MODE="$(printf '%s' "${DEV_MODE:-false}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
export DEV_MODE
if [ "${1:-}" = "production" ] && [ "$DEV_MODE" != "false" ]; then
  echo "Produktion kräver DEV_MODE=false. Använd docker-compose.debug.yml för debugläge." >&2
  exit 1
fi
if [ "${1:-}" = "debug" ] && [ "$DEV_MODE" != "true" ]; then
  echo "Den isolerade debugmiljön kräver DEV_MODE=true." >&2
  exit 1
fi

WEB_CONCURRENCY="${WEB_CONCURRENCY:-2}"
THREADS="${THREADS:-8}"
preload="--preload"
log_level="$(printf '%s' "${LOG_LEVEL:-INFO}" | tr '[:upper:]' '[:lower:]')"
case "$log_level" in
  debug|info|warning|error|critical) ;;
  *) log_level=info ;;
esac
if [ "$DEV_MODE" = "true" ]; then
  # Python väljer den isolerade SQLite-databasen. Skapa den som app-användaren.
  unset DATABASE_URL
  WEB_CONCURRENCY=1
  preload=""
  log_level=debug
  mkdir -p /app/instance/debug
elif [ -z "${DATABASE_URL:-}" ] && [ -z "${POSTGRES_HOST:-}" ]; then
  echo "Konfigurera DATABASE_URL eller POSTGRES_HOST i produktionsmiljön." >&2
  exit 1
fi

# Starta Gunicorn som app:app.
mkdir -p "${LOG_DIR}"
for target in "$LOG_DIR" "$LOG_DIR/app.log" "$LOG_DIR/gunicorn-access.log" "$LOG_DIR/gunicorn-error.log"; do
  if [ -e "$target" ] && [ ! -w "$target" ]; then
    echo "Användaren app behöver skrivrättighet till $target. Kontrollera loggvolymens ägare." >&2
    exit 1
  fi
done
gunicorn --bind "0.0.0.0:${APP_PORT}" \
    --workers "${WEB_CONCURRENCY}" --threads "${THREADS}" \
    --log-level "$log_level" \
    --access-logfile "${LOG_DIR}/gunicorn-access.log" \
    --access-logformat '%(h)s %(t)s %(m)s %(H)s %(s)s %(b)s' \
    --error-logfile "${LOG_DIR}/gunicorn-error.log" \
    --timeout 60 \
    --user app --group app \
    $preload \
    wsgi:app &
GUNICORN_PID=$!

# Självläkning: avsluta Gunicorn om hela webbappen slutar svara.
# Docker restart: unless-stopped startar då automatiskt containern igen.
(
  sleep 30
  failures=0
  while kill -0 "${GUNICORN_PID}" 2>/dev/null; do
    if curl --max-time 3 -fsS "http://127.0.0.1:${APP_PORT}/health" >/dev/null 2>&1; then
      failures=0
    else
      failures=$((failures + 1))
      echo "Health watchdog: failure ${failures}/5" >&2
      if [ "${failures}" -ge 5 ]; then
        echo "Health watchdog: Gunicorn is unresponsive, terminating for automatic restart." >&2
        kill -TERM "${GUNICORN_PID}" 2>/dev/null || true
        sleep 10
        kill -KILL "${GUNICORN_PID}" 2>/dev/null || true
        break
      fi
    fi
    sleep 15
  done
) &
WATCHDOG_PID=$!

set +e
if [ -n "${GUNICORN_PID}" ]; then
  wait "${GUNICORN_PID}" 2>/dev/null
  GUNICORN_STATUS=$?
else
  GUNICORN_STATUS=0
fi
set -e
exit "${GUNICORN_STATUS}"
