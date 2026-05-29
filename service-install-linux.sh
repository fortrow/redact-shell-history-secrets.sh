#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

LABEL="redact-shell-history-secrets"
INSTALL_PATH="/usr/local/sbin/redact-shell-history-secrets.sh"
SERVICE_PATH="/etc/systemd/system/${LABEL}.service"
TIMER_PATH="/etc/systemd/system/${LABEL}.timer"
REDACTOR_ARGS_TEXT="--apply --no-backup --quiet"
HOOK_DIR="/usr/local/share/redact-shell-history-secrets"
BASH_HOOK_PATH="${HOOK_DIR}/bash-hook.sh"
PROFILED_PATH="/etc/profile.d/${LABEL}.sh"
BASHBASHRC_PATH="/etc/bash.bashrc"
BASHRC_PATH="/etc/bashrc"
RUN_ID=$(date +%Y%m%d-%H%M%S)

usage() {
  cat <<USAGE
Usage: sudo ./service-install-linux.sh [options]

Installs a systemd service and timer that redacts sensitive values from bash,
zsh, fish, and session history every second. It also installs a bash hook that
keeps live interactive history redacted for "history" and up-arrow recall.

Options:
  --uninstall       Stop and remove the service/timer and installed redactor.
  --keep-script     With --uninstall, keep ${INSTALL_PATH}.
  --no-shell-hooks  Install only the systemd service/timer.
  --hook-only       Install only the live bash hook, not the service/timer.
  -h, --help        Show this help.

Every install mode runs one initial global redaction pass.

The installed timer runs:
  ${INSTALL_PATH} ${REDACTOR_ARGS_TEXT}
USAGE
}

log() {
  printf '%s\n' "$*"
}

warn() {
  printf 'warning: %s\n' "$*" >&2
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

UNINSTALL=0
KEEP_SCRIPT=0
INSTALL_SHELL_HOOKS=1
HOOK_ONLY=0
NO_SHELL_HOOKS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall)
      UNINSTALL=1
      ;;
    --keep-script)
      KEEP_SCRIPT=1
      ;;
    --no-shell-hooks)
      NO_SHELL_HOOKS=1
      INSTALL_SHELL_HOOKS=0
      ;;
    --hook-only)
      HOOK_ONLY=1
      INSTALL_SHELL_HOOKS=1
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

if (( HOOK_ONLY == 1 && NO_SHELL_HOOKS == 1 )); then
  die "--hook-only and --no-shell-hooks cannot be used together"
fi

if (( HOOK_ONLY == 0 )); then
  command -v systemctl >/dev/null 2>&1 || die "systemctl is required"
fi

SCRIPT_DIR=$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
SOURCE_SCRIPT="${SCRIPT_DIR}/redact-shell-history-secrets.sh"

remove_managed_block() {
  local file=$1
  local begin=$2
  local end=$3
  local tmp

  [[ -f "$file" ]] || return 0

  tmp=$(mktemp "${TMPDIR:-/tmp}/redact-shell-hook.XXXXXX")
  awk -v begin="$begin" -v end="$end" '
    $0 == begin { skip = 1; next }
    $0 == end { skip = 0; next }
    skip != 1 { print }
  ' "$file" > "$tmp"

  if ! cmp -s "$file" "$tmp"; then
    cp -p "$file" "${file}.bak.${RUN_ID}"
    cat "$tmp" > "$file"
  fi

  rm -f "$tmp"
}

install_rc_source_block() {
  local file=$1
  local hook=$2
  local begin=$3
  local end=$4

  touch "$file"
  remove_managed_block "$file" "$begin" "$end"

  {
    printf '\n%s\n' "$begin"
    printf '[ -r "%s" ] && . "%s"\n' "$hook" "$hook"
    printf '%s\n' "$end"
  } >> "$file"

  chown root:root "$file" 2>/dev/null || chown root:wheel "$file" 2>/dev/null || true
  chmod 0644 "$file"
}

install_shell_hooks() {
  install -d -m 0755 "$HOOK_DIR"

  cat > "$BASH_HOOK_PATH" <<'BASHHOOK'
# Sourced by service-install-linux.sh for interactive bash shells.
# Appends history, redacts the history file, then reloads in-memory history so
# "history" and up-arrow recall see the redacted version after the next prompt.
if [[ $- == *i* ]]; then
  : "${HISTFILE:=${HOME}/.bash_history}"
  shopt -s histappend 2>/dev/null || true
  shopt -s cmdhist 2>/dev/null || true

  _rsh_redact_bash_history_file() {
    local file="$1"
    [[ -n "$file" && -f "$file" && -w "$file" ]] || return 0
    [[ -x "/usr/local/sbin/redact-shell-history-secrets.sh" ]] || return 0

    "/usr/local/sbin/redact-shell-history-secrets.sh" --apply --no-backup --quiet --file "$file" 2>/dev/null || true
  }

  _rsh_history_line_needs_redaction() {
    local line="$1"
    local had_nocasematch ret

    shopt -q nocasematch
    had_nocasematch=$?
    shopt -s nocasematch 2>/dev/null || true

    ret=1
    case "$line" in
      *api*key*|*apikey*|*access*key*|*secret*access*key*|*client*secret*|*consumer*secret*|\
      *token*|*secret*|*password*|*passwd*|*passphrase*|*authorization*|*bearer*|*cookie*|\
      *credential*|*credentials*|*private*key*|*encryption*key*|*signing*secret*|*webhook*secret*|\
      *akia*|*asia*|*ghp_*|*github_pat_*|*glpat-*|*whsec_*|*sk-*|*xox*|*eyj*.*.*|\
      *id_rsa*|*id_dsa*|*id_ecdsa*|*id_ed25519*|*authorized_keys*|*known_hosts*|\
      *.pub*|*.key*|*.token*|*.secret*|*.cred*|*.creds*|*.pem*|*.crt*|*.cer*|*.csr*|\
      *.p12*|*.pfx*|*.jks*|*.keystore*|*.env*|*.envrc*|*.npmrc*|*.netrc*|*.dockercfg*|\
      *.aws/credentials*|*.kube/config*|*.docker/config.json*|*credentials.json*|\
      *service_account*|*service-account*|*kubeconfig*|*vault*|*gpg*|*pgp*|*age*key*|\
      *openssl*rand*|*ssh-keygen*|*ssh-add*|*docker*login*|*podman*login*|\
      *aws*configure*|*gcloud*auth*|*kubectl*config*|*helm*registry*login*|\
      *npm*token*|*npmrc*|*pip*config*|*twine*upload*|*security*find-generic-password*|\
      *op*read*|*op*item*|*bw*get*|*pass*show*)
        ret=0
        ;;
    esac

    if (( had_nocasematch != 0 )); then
      shopt -u nocasematch 2>/dev/null || true
    fi

    return "$ret"
  }

  _rsh_redact_bash_history_prompt() {
    [[ -n "${HISTFILE:-}" ]] || return 0

    builtin history -a 2>/dev/null || true

    local last_line
    last_line=$(tail -n 1 "$HISTFILE" 2>/dev/null || true)

    if [[ -n "$last_line" ]] && _rsh_history_line_needs_redaction "$last_line"; then
      _rsh_redact_bash_history_file "$HISTFILE"
      builtin history -c 2>/dev/null || true
      builtin history -r "$HISTFILE" 2>/dev/null || true
    fi
  }

  _rsh_install_bash_prompt_hook() {
    local decl item
    decl=$(declare -p PROMPT_COMMAND 2>/dev/null || true)

    case "$decl" in
      declare\ -a*|declare\ -ax*)
        for item in "${PROMPT_COMMAND[@]}"; do
          [[ "$item" == "_rsh_redact_bash_history_prompt" ]] && return 0
        done
        PROMPT_COMMAND=(_rsh_redact_bash_history_prompt "${PROMPT_COMMAND[@]}")
        ;;
      *)
        if [[ "${PROMPT_COMMAND:-}" != *"_rsh_redact_bash_history_prompt"* ]]; then
          if [[ -n "${PROMPT_COMMAND:-}" ]]; then
            PROMPT_COMMAND="_rsh_redact_bash_history_prompt; ${PROMPT_COMMAND}"
          else
            PROMPT_COMMAND="_rsh_redact_bash_history_prompt"
          fi
        fi
        ;;
    esac
  }

  _rsh_install_bash_prompt_hook
fi
BASHHOOK

  chown -R root:root "$HOOK_DIR" 2>/dev/null || chown -R root:wheel "$HOOK_DIR" 2>/dev/null || true
  chmod 0755 "$HOOK_DIR"
  chmod 0644 "$BASH_HOOK_PATH"

  install -d -m 0755 "$(dirname "$PROFILED_PATH")"
  cat > "$PROFILED_PATH" <<PROFILED
# Sourced by login shells to enable live shell-history redaction.
[ -r "${BASH_HOOK_PATH}" ] && . "${BASH_HOOK_PATH}"
PROFILED
  chown root:root "$PROFILED_PATH" 2>/dev/null || chown root:wheel "$PROFILED_PATH" 2>/dev/null || true
  chmod 0644 "$PROFILED_PATH"

  install_rc_source_block "$BASHBASHRC_PATH" "$BASH_HOOK_PATH" \
    "# >>> redact-shell-history-secrets bash hook >>>" \
    "# <<< redact-shell-history-secrets bash hook <<<"
  install_rc_source_block "$BASHRC_PATH" "$BASH_HOOK_PATH" \
    "# >>> redact-shell-history-secrets bash hook >>>" \
    "# <<< redact-shell-history-secrets bash hook <<<"
}

uninstall_shell_hooks() {
  remove_managed_block "$BASHBASHRC_PATH" \
    "# >>> redact-shell-history-secrets bash hook >>>" \
    "# <<< redact-shell-history-secrets bash hook <<<"
  remove_managed_block "$BASHRC_PATH" \
    "# >>> redact-shell-history-secrets bash hook >>>" \
    "# <<< redact-shell-history-secrets bash hook <<<"
  rm -f "$PROFILED_PATH" "$BASH_HOOK_PATH"
  rmdir "$HOOK_DIR" >/dev/null 2>&1 || true
}

remove_service_timer() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "${LABEL}.timer" >/dev/null 2>&1 || true
    systemctl stop "${LABEL}.service" >/dev/null 2>&1 || true
  fi

  rm -f "$SERVICE_PATH" "$TIMER_PATH"

  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl reset-failed "${LABEL}.service" "${LABEL}.timer" >/dev/null 2>&1 || true
  fi
}

run_initial_scan() {
  if "$INSTALL_PATH" --apply --no-backup --quiet; then
    log "initial scan: complete"
  else
    warn "initial global history scan failed"
  fi
}

if (( UNINSTALL == 1 )); then
  if (( HOOK_ONLY == 0 )); then
    remove_service_timer
  fi
  uninstall_shell_hooks

  if (( KEEP_SCRIPT == 0 )); then
    rm -f "$INSTALL_PATH"
  fi

  log "uninstalled ${LABEL}"
  exit 0
fi

[[ -f "$SOURCE_SCRIPT" ]] || die "redactor script not found next to installer: $SOURCE_SCRIPT"

install -d -m 0755 "$(dirname "$INSTALL_PATH")"
install -m 0755 "$SOURCE_SCRIPT" "$INSTALL_PATH"

if (( INSTALL_SHELL_HOOKS == 1 )); then
  install_shell_hooks
fi

run_initial_scan

if (( HOOK_ONLY == 1 )); then
  remove_service_timer
fi

if (( HOOK_ONLY == 0 )); then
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
fi

log "installed ${LABEL}"
if (( HOOK_ONLY == 0 )); then
  log "timer:   ${TIMER_PATH}"
  log "service: ${SERVICE_PATH}"
fi
log "script:  ${INSTALL_PATH}"
if (( INSTALL_SHELL_HOOKS == 1 )); then
  log "hook:    ${BASH_HOOK_PATH}"
  log "note:    open a new bash session so the live-history hook is loaded"
fi
if (( HOOK_ONLY == 0 )); then
  log "status:  systemctl status ${LABEL}.timer"
fi
