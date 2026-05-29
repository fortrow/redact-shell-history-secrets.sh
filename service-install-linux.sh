#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

LABEL="redact-shell-history-secrets"
INSTALL_PATH="/usr/local/sbin/redact-shell-history-secrets.sh"
SERVICE_PATH="/etc/systemd/system/${LABEL}.service"
TIMER_PATH="/etc/systemd/system/${LABEL}.timer"
REDACTOR_ARGS_TEXT="--apply --no-backup --quiet"

usage() {
  cat <<USAGE
Usage: sudo ./service-install-linux.sh [options]

Installs a systemd service and timer that redacts sensitive values from bash,
zsh, fish, and session history every second.

Options:
  --uninstall       Stop and remove the service/timer and installed redactor.
  --keep-script     With --uninstall, keep ${INSTALL_PATH}.
  -h, --help        Show this help.

The installed timer runs:
  ${INSTALL_PATH} ${REDACTOR_ARGS_TEXT}
USAGE
}

log() {
  printf '%s\n' "$*"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

UNINSTALL=0
KEEP_SCRIPT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall)
      UNINSTALL=1
      ;;
    --keep-script)
      KEEP_SCRIPT=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
  shift
done

[[ ${EUID:-$(id -u)} -eq 0 ]] || die "run this installer with sudo/root"
command -v systemctl >/dev/null 2>&1 || die "systemctl is required"

SCRIPT_DIR=$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
SOURCE_SCRIPT="${SCRIPT_DIR}/redact-shell-history-secrets.sh"

if (( UNINSTALL == 1 )); then
  systemctl disable --now "${LABEL}.timer" >/dev/null 2>&1 || true
  systemctl stop "${LABEL}.service" >/dev/null 2>&1 || true
  rm -f "$SERVICE_PATH" "$TIMER_PATH"

  if (( KEEP_SCRIPT == 0 )); then
    rm -f "$INSTALL_PATH"
  fi

  systemctl daemon-reload
  systemctl reset-failed "${LABEL}.service" "${LABEL}.timer" >/dev/null 2>&1 || true
  log "uninstalled ${LABEL}"
  exit 0
fi

[[ -f "$SOURCE_SCRIPT" ]] || die "redactor script not found next to installer: $SOURCE_SCRIPT"

install -d -m 0755 "$(dirname "$INSTALL_PATH")"
install -m 0755 "$SOURCE_SCRIPT" "$INSTALL_PATH"

cat > "$SERVICE_PATH" <<SERVICE
[Unit]
Description=Redact sensitive values from shell history
Documentation=man:systemd.service(5)

[Service]
Type=oneshot
ExecStart=${INSTALL_PATH} ${REDACTOR_ARGS_TEXT}
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
SERVICE

cat > "$TIMER_PATH" <<TIMER
[Unit]
Description=Run shell-history secret redaction every second
Documentation=man:systemd.timer(5)

[Timer]
OnBootSec=1s
OnUnitActiveSec=1s
AccuracySec=100ms
Unit=${LABEL}.service
Persistent=false

[Install]
WantedBy=timers.target
TIMER

chmod 0644 "$SERVICE_PATH" "$TIMER_PATH"

systemctl daemon-reload
systemctl enable --now "${LABEL}.timer"

log "installed ${LABEL}"
log "timer:   ${TIMER_PATH}"
log "service: ${SERVICE_PATH}"
log "script:  ${INSTALL_PATH}"
log "status:  systemctl status ${LABEL}.timer"
