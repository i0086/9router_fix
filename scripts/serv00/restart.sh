#!/usr/bin/env bash
# Restart 9router standalone (non-Docker). For Docker use ../../start.sh.
set -euo pipefail

APP_ROOT="${NINEROUTER_APP_ROOT:-$HOME/apps/9router}"
STANDALONE="$APP_ROOT/.next/standalone"
PID_FILE="${NINEROUTER_PID_FILE:-$APP_ROOT/9router.pid}"
LOG_DIR="${NINEROUTER_LOG_DIR:-$HOME/domains/ppc.serv00.net/logs}"
LOG_FILE="${NINEROUTER_LOG_FILE:-$LOG_DIR/9router.log}"
PORT="${PORT:-20128}"
# Login shells often export HOSTNAME=s11.serv00.com — override for nginx → localhost proxy.
BIND_HOST="${NINEROUTER_BIND_HOST:-127.0.0.1}"
NEXT_PUBLIC_BASE_URL="${NEXT_PUBLIC_BASE_URL:-https://api.ppc.serv00.net}"

export PATH="${HOME}/.npm-global/bin:/usr/local/bin:${PATH:-/usr/bin:/bin}"

if [ ! -f "$STANDALONE/custom-server.js" ]; then
  echo "Missing $STANDALONE/custom-server.js — run: NINEROUTER_BUILD_CPUS=2 npm run build" >&2
  exit 1
fi

mkdir -p "$LOG_DIR"

# lsof often fails in non-interactive SSH on FreeBSD/serv00; sockstat is reliable.
port_listener_pids() {
  local port_suffix=":$PORT"
  if command -v sockstat >/dev/null 2>&1; then
    sockstat -l -4 2>/dev/null | awk -v p="$port_suffix" '$6 ~ p {print $3}' | sort -u | tr '\n' ' '
    return
  fi
  lsof -ti :"$PORT" 2>/dev/null | tr '\n' ' ' | xargs echo 2>/dev/null || true
}

port_in_use() {
  local p
  p="$(port_listener_pids)"
  [ -n "${p// /}" ]
}

stop_existing() {
  if [ -f "$PID_FILE" ]; then
    old_pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "${old_pid:-}" ] && kill -0 "$old_pid" 2>/dev/null; then
      echo "Stopping PID $old_pid (pid file)"
      kill "$old_pid" 2>/dev/null || true
      sleep 2
      kill -9 "$old_pid" 2>/dev/null || true
    fi
    rm -f "$PID_FILE"
  fi

  if command -v pkill >/dev/null 2>&1; then
    pkill -f "custom-server.js --port $PORT" 2>/dev/null || true
  fi

  pids="$(port_listener_pids)"
  if [ -n "${pids// /}" ]; then
    echo "Stopping listener(s) on port $PORT: $pids"
    # shellcheck disable=SC2086
    kill $pids 2>/dev/null || true
    sleep 2
    pids="$(port_listener_pids)"
    if [ -n "${pids// /}" ]; then
      # shellcheck disable=SC2086
      kill -9 $pids 2>/dev/null || true
    fi
  fi

  for _ in 1 2 3 4 5 6 7 8 9 10; do
    port_in_use || break
    sleep 1
  done
  if port_in_use; then
    echo "Port $PORT still in use after stop" >&2
    sockstat -l -4 2>/dev/null | grep ":$PORT" >&2 || true
    exit 1
  fi
}

start_server() {
  cd "$STANDALONE"
  if [ -f "$APP_ROOT/.env" ]; then
    set -a
    # shellcheck disable=SC1091
    . "$APP_ROOT/.env"
    set +a
  fi
  export PORT HOSTNAME="$BIND_HOST" NEXT_PUBLIC_BASE_URL
  nohup node custom-server.js --port "$PORT" >>"$LOG_FILE" 2>&1 &
  new_pid=$!
  echo "$new_pid" >"$PID_FILE"
  sleep 2
  if ! kill -0 "$new_pid" 2>/dev/null; then
    echo "Process exited immediately. Last log lines:" >&2
    tail -20 "$LOG_FILE" >&2 || true
    exit 1
  fi
  echo "Started 9router PID $new_pid — $NEXT_PUBLIC_BASE_URL (bind $BIND_HOST:$PORT)"
  echo "Log: $LOG_FILE"
}

stop_existing
start_server