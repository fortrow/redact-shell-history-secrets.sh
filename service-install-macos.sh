#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

LABEL="com.local.redact-shell-history-secrets"
INSTALL_PATH="/usr/local/sbin/redact-shell-history-secrets.sh"
PLIST_PATH="/Library/LaunchDaemons/${LABEL}.plist"
STDOUT_LOG="/var/log/redact-shell-history-secrets.log"
STDERR_LOG="/var/log/redact-shell-history-secrets.err"
REDACTOR_ARGS_TEXT="--apply --no-backup --quiet"

usage() {
  cat <<USAGE
Usage: sudo ./service-install-macos.sh [options]

Installs a launchd daemon that redacts sensitive values from bash, zsh, fish,
and session history every second.

Options:
  --uninstall       Stop and remove the launchd daemon and installed redactor.
  --keep-script     With --uninstall, keep ${INSTALL_PATH}.
  -h, --help        Show this help.

The installed daemon runs:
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
[[ "$(uname -s)" == "Darwin" ]] || die "this installer is for macOS"
command -v launchctl >/dev/null 2>&1 || die "launchctl is required"

SCRIPT_DIR=$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
SOURCE_SCRIPT="${SCRIPT_DIR}/redact-shell-history-secrets.sh"

bootout_daemon() {
  launchctl bootout system "$PLIST_PATH" >/dev/null 2>&1 || true
  launchctl remove "$LABEL" >/dev/null 2>&1 || true
}

if (( UNINSTALL == 1 )); then
  bootout_daemon
  rm -f "$PLIST_PATH"

  if (( KEEP_SCRIPT == 0 )); then
    rm -f "$INSTALL_PATH"
  fi

  log "uninstalled ${LABEL}"
  exit 0
fi

[[ -f "$SOURCE_SCRIPT" ]] || die "redactor script not found next to installer: $SOURCE_SCRIPT"

install -d -m 0755 "$(dirname "$INSTALL_PATH")"
install -m 0755 "$SOURCE_SCRIPT" "$INSTALL_PATH"

touch "$STDOUT_LOG" "$STDERR_LOG"
chown root:wheel "$INSTALL_PATH" "$STDOUT_LOG" "$STDERR_LOG"
chmod 0755 "$INSTALL_PATH"
chmod 0644 "$STDOUT_LOG" "$STDERR_LOG"

cat > "$PLIST_PATH" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>

  <key>ProgramArguments</key>
  <array>
    <string>${INSTALL_PATH}</string>
    <string>--apply</string>
    <string>--no-backup</string>
    <string>--quiet</string>
  </array>

  <key>RunAtLoad</key>
  <true/>

  <key>StartInterval</key>
  <integer>1</integer>

  <key>StandardOutPath</key>
  <string>${STDOUT_LOG}</string>

  <key>StandardErrorPath</key>
  <string>${STDERR_LOG}</string>

  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
PLIST

chown root:wheel "$PLIST_PATH"
chmod 0644 "$PLIST_PATH"

bootout_daemon
launchctl bootstrap system "$PLIST_PATH"
launchctl enable "system/${LABEL}" >/dev/null 2>&1 || true
launchctl kickstart -k "system/${LABEL}" >/dev/null 2>&1 || true

log "installed ${LABEL}"
log "plist:  ${PLIST_PATH}"
log "script: ${INSTALL_PATH}"
log "logs:   ${STDOUT_LOG} and ${STDERR_LOG}"
log "status: launchctl print system/${LABEL}"
