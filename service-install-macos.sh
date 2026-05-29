#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

LABEL="com.local.redact-shell-history-secrets"
INSTALL_PATH="/usr/local/sbin/redact-shell-history-secrets.sh"
PLIST_PATH="/Library/LaunchDaemons/${LABEL}.plist"
STDOUT_LOG="/var/log/redact-shell-history-secrets.log"
STDERR_LOG="/var/log/redact-shell-history-secrets.err"
REDACTOR_ARGS_TEXT="--apply --no-backup --quiet"
HOOK_DIR="/usr/local/share/redact-shell-history-secrets"
ZSH_HOOK_PATH="${HOOK_DIR}/zsh-hook.zsh"
BASH_HOOK_PATH="${HOOK_DIR}/bash-hook.sh"
ZSHRC_PATH="/etc/zshrc"
BASHRC_PATH="/etc/bashrc"
RUN_ID=$(date +%Y%m%d-%H%M%S)

usage() {
  cat <<USAGE
Usage: sudo ./service-install-macos.sh [options]

Installs a launchd daemon that redacts sensitive values from bash, zsh, fish,
and session history every second. It also installs zsh/bash hooks so interactive
shells flush history to disk at each prompt.

Options:
  --uninstall       Stop and remove the launchd daemon and installed redactor.
  --keep-script     With --uninstall, keep ${INSTALL_PATH}.
  --no-shell-hooks  Install only the launchd daemon.
  --hook-only       Install only the live shell hooks, not the launchd daemon.
  -h, --help        Show this help.

Every install mode runs one initial global redaction pass.

The installed daemon runs:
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
[[ "$(uname -s)" == "Darwin" ]] || die "this installer is for macOS"

if (( HOOK_ONLY == 1 && NO_SHELL_HOOKS == 1 )); then
  die "--hook-only and --no-shell-hooks cannot be used together"
fi

if (( HOOK_ONLY == 0 )); then
  command -v launchctl >/dev/null 2>&1 || die "launchctl is required"
fi

SCRIPT_DIR=$(CDPATH= cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
SOURCE_SCRIPT="${SCRIPT_DIR}/redact-shell-history-secrets.sh"

bootout_daemon() {
  launchctl bootout system "$PLIST_PATH" >/dev/null 2>&1 || true
  launchctl remove "$LABEL" >/dev/null 2>&1 || true
}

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

  chown root:wheel "$file"
  chmod 0644 "$file"
}

install_shell_hooks() {
  install -d -m 0755 "$HOOK_DIR"

  cat > "$ZSH_HOOK_PATH" <<'ZSHHOOK'
# Sourced from /etc/zshrc by service-install-macos.sh.
# Redacts suspicious interactive zsh commands before they enter live history.
if [[ -o interactive ]]; then
  [[ -n "${HISTFILE:-}" ]] || HISTFILE="${HOME}/.zsh_history"
  SAVEHIST=${SAVEHIST:-10000}
  HISTSIZE=${HISTSIZE:-10000}

  setopt APPEND_HISTORY 2>/dev/null
  setopt INC_APPEND_HISTORY 2>/dev/null
  setopt HIST_SAVE_NO_DUPS 2>/dev/null

  autoload -Uz add-zsh-hook 2>/dev/null || return 0

  _rsh_redact_history_file() {
    emulate -L zsh
    setopt no_unset

    local file="$1"
    [[ -n "$file" && -f "$file" && -w "$file" ]] || return 0
    [[ -x "/usr/local/sbin/redact-shell-history-secrets.sh" ]] || return 0

    "/usr/local/sbin/redact-shell-history-secrets.sh" --apply --no-backup --quiet --file "$file" 2>/dev/null || true
  }

  _rsh_redact_history_line() {
    emulate -L zsh
    setopt no_unset

    [[ -x "/usr/local/sbin/redact-shell-history-secrets.sh" ]] || return 1
    printf '%s' "$1" | "/usr/local/sbin/redact-shell-history-secrets.sh" --filter 2>/dev/null
  }

  _rsh_history_line_needs_redaction() {
    emulate -L zsh
    setopt no_unset

    local line="${(L)1}"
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
        return 0
        ;;
      *)
        return 1
        ;;
    esac
  }

  _rsh_redact_shell_history_add() {
    emulate -L zsh
    setopt no_unset

    local original="${1%$'\n'}"
    [[ -n "$original" ]] || return 0
    _rsh_history_line_needs_redaction "$original" || return 0

    local redacted
    redacted=$(_rsh_redact_history_line "$original") || return 0

    if [[ "$redacted" != "$original" ]]; then
      print -sr -- "$redacted"
      return 1
    fi

    return 0
  }

  _rsh_redact_shell_history_precmd() {
    emulate -L zsh
    setopt no_unset

    [[ -n "${HISTFILE:-}" ]] || return 0
    [[ -e "$HISTFILE" ]] || : >| "$HISTFILE" 2>/dev/null || true
    builtin fc -AI "$HISTFILE" 2>/dev/null || true
  }

  add-zsh-hook zshaddhistory _rsh_redact_shell_history_add
  add-zsh-hook precmd _rsh_redact_shell_history_precmd
fi
ZSHHOOK

  cat > "$BASH_HOOK_PATH" <<'BASHHOOK'
# Sourced from /etc/bashrc by service-install-macos.sh.
# Redacts suspicious interactive bash commands from HISTFILE and live recall.
if [[ $- == *i* ]]; then
  : "${HISTFILE:=${HOME}/.bash_history}"
  shopt -s histappend 2>/dev/null || true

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

  if [[ "${PROMPT_COMMAND:-}" != *"_rsh_redact_bash_history_prompt"* ]]; then
    if [[ -n "${PROMPT_COMMAND:-}" ]]; then
      PROMPT_COMMAND="_rsh_redact_bash_history_prompt; ${PROMPT_COMMAND}"
    else
      PROMPT_COMMAND="_rsh_redact_bash_history_prompt"
    fi
  fi
fi
BASHHOOK

  chown -R root:wheel "$HOOK_DIR"
  chmod 0755 "$HOOK_DIR"
  chmod 0644 "$ZSH_HOOK_PATH" "$BASH_HOOK_PATH"

  install_rc_source_block "$ZSHRC_PATH" "$ZSH_HOOK_PATH" \
    "# >>> redact-shell-history-secrets zsh hook >>>" \
    "# <<< redact-shell-history-secrets zsh hook <<<"
  install_rc_source_block "$BASHRC_PATH" "$BASH_HOOK_PATH" \
    "# >>> redact-shell-history-secrets bash hook >>>" \
    "# <<< redact-shell-history-secrets bash hook <<<"
}

uninstall_shell_hooks() {
  remove_managed_block "$ZSHRC_PATH" \
    "# >>> redact-shell-history-secrets zsh hook >>>" \
    "# <<< redact-shell-history-secrets zsh hook <<<"
  remove_managed_block "$BASHRC_PATH" \
    "# >>> redact-shell-history-secrets bash hook >>>" \
    "# <<< redact-shell-history-secrets bash hook <<<"
  rm -f "$ZSH_HOOK_PATH" "$BASH_HOOK_PATH"
  rmdir "$HOOK_DIR" >/dev/null 2>&1 || true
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
    bootout_daemon
    rm -f "$PLIST_PATH"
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

touch "$STDOUT_LOG" "$STDERR_LOG"
chown root:wheel "$INSTALL_PATH" "$STDOUT_LOG" "$STDERR_LOG"
chmod 0755 "$INSTALL_PATH"
chmod 0644 "$STDOUT_LOG" "$STDERR_LOG"

if (( INSTALL_SHELL_HOOKS == 1 )); then
  install_shell_hooks
fi

run_initial_scan

if (( HOOK_ONLY == 1 )); then
  if command -v launchctl >/dev/null 2>&1; then
    bootout_daemon
  fi
  rm -f "$PLIST_PATH"
fi

if (( HOOK_ONLY == 0 )); then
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
fi

log "installed ${LABEL}"
if (( HOOK_ONLY == 0 )); then
  log "plist:  ${PLIST_PATH}"
fi
log "script: ${INSTALL_PATH}"
if (( INSTALL_SHELL_HOOKS == 1 )); then
  log "hooks:  ${ZSH_HOOK_PATH} and ${BASH_HOOK_PATH}"
  log "note:   open a new terminal session so zsh/bash loads the history flush hook"
fi
log "logs:   ${STDOUT_LOG} and ${STDERR_LOG}"
if (( HOOK_ONLY == 0 )); then
  log "status: launchctl print system/${LABEL}"
fi
