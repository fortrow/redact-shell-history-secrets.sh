#!/usr/bin/env bash
set -eo pipefail
IFS=$'\n\t'

PROGRAM_NAME=${0##*/}
PLACEHOLDER="<SENSITIVE>"
DRY_RUN=1
BACKUP=1
BACKUP_DIR=""
VERBOSE=0
QUIET=0
SELF_TEST=0
FILTER=0
RUN_ID=$(date +%Y%m%d-%H%M%S)

declare -a EXTRA_HOMES=()
declare -a ONLY_FILES=()
declare -a HOMES=()
declare -a FILES=()

TOTAL=0
WOULD_CHANGE=0
CHANGED=0
UNCHANGED=0
SKIPPED=0

usage() {
  cat <<USAGE
Usage: sudo $PROGRAM_NAME [options]

Scans bash, zsh, and fish history files under all local user home directories,
including /root and /var/root when present, and redacts likely secrets as
${PLACEHOLDER}.

Options:
  --apply                 Rewrite matching history files. Default is dry-run.
  --dry-run               Report files that would change without writing.
  --no-backup             Do not create backups when using --apply.
  --backup-dir DIR        Write backups under DIR, preserving absolute paths.
                          Default: create FILE.bak.${RUN_ID} next to each file.
  --placeholder TEXT      Replacement text. Default: ${PLACEHOLDER}
  --home DIR              Also scan this home directory. May be repeated.
  --file FILE             Process only this file. May be repeated.
  --verbose               Print unchanged files too.
  --quiet                 Suppress normal output. Warnings still go to stderr.
  --filter                Redact stdin to stdout and exit.
  --self-test             Run built-in redaction tests and exit.
  -h, --help              Show this help.

Run without --apply first. Close interactive shells before applying, because
active shells can append old history entries after this script finishes.
USAGE
}

log() {
  (( QUIET == 0 )) || return 0
  printf '%s\n' "$*"
}

warn() {
  printf 'warning: %s\n' "$*" >&2
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

array_contains() {
  local needle=$1
  shift

  local item
  for item in "$@"; do
    [[ "$item" == "$needle" ]] && return 0
  done

  return 1
}

need_arg() {
  local opt=$1
  local val=${2-}
  [[ -n "$val" ]] || die "$opt requires an argument"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply)
      DRY_RUN=0
      ;;
    --dry-run)
      DRY_RUN=1
      ;;
    --no-backup)
      BACKUP=0
      ;;
    --backup-dir)
      shift
      need_arg --backup-dir "${1-}"
      BACKUP_DIR=$1
      ;;
    --placeholder)
      shift
      need_arg --placeholder "${1-}"
      PLACEHOLDER=$1
      ;;
    --home)
      shift
      need_arg --home "${1-}"
      EXTRA_HOMES+=("$1")
      ;;
    --file)
      shift
      need_arg --file "${1-}"
      ONLY_FILES+=("$1")
      ;;
    --verbose)
      VERBOSE=1
      ;;
    --quiet)
      QUIET=1
      VERBOSE=0
      ;;
    --filter)
      FILTER=1
      QUIET=1
      ;;
    --self-test)
      SELF_TEST=1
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

command -v perl >/dev/null 2>&1 || die "perl is required"
command -v cmp >/dev/null 2>&1 || die "cmp is required"
command -v mktemp >/dev/null 2>&1 || die "mktemp is required"

if [[ $SELF_TEST -eq 0 && $FILTER -eq 0 && ${#ONLY_FILES[@]} -eq 0 && ${EUID:-$(id -u)} -ne 0 ]]; then
  warn "run as root to read and rewrite every user's history, including /root"
fi

PERL_REDACTOR=$(mktemp "${TMPDIR:-/tmp}/history-redactor.XXXXXX.pl")
trap 'rm -f "$PERL_REDACTOR"' EXIT

cat > "$PERL_REDACTOR" <<'PERL'
use strict;
use warnings;

my $P = defined $ENV{PLACEHOLDER_VALUE} && length $ENV{PLACEHOLDER_VALUE}
  ? $ENV{PLACEHOLDER_VALUE}
  : '<SENSITIVE>';

undef $/;
my $s = <STDIN>;
$s = '' unless defined $s;

# PEM-style private or secret key blocks, including OpenSSH and PGP private keys.
$s =~ s{-----BEGIN [A-Z0-9 ]*(?:PRIVATE|SECRET|ENCRYPTED)[A-Z0-9 ]*KEY[A-Z0-9 ]*-----.*?-----END [A-Z0-9 ]*(?:PRIVATE|SECRET|ENCRYPTED)[A-Z0-9 ]*KEY[A-Z0-9 ]*-----}{$P}gis;

# High-confidence token formats from common services.
$s =~ s{\b(?:AKIA|ASIA|AIDA|AGPA|AIPA|ANPA|AROA)[A-Z0-9]{16}\b}{$P}g;
$s =~ s{\b(?:gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b}{$P}g;
$s =~ s{\bglpat-[A-Za-z0-9_-]{20,}\b}{$P}g;
$s =~ s{\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b}{$P}g;
$s =~ s{\bwhsec_[A-Za-z0-9]{16,}\b}{$P}g;
$s =~ s{\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b}{$P}g;
$s =~ s{\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}\b}{$P}g;
$s =~ s{\bAIza[0-9A-Za-z_-]{35}\b}{$P}g;
$s =~ s{\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b}{$P}g;
$s =~ s{\bxox[baprs]-[A-Za-z0-9-]{10,}\b}{$P}g;
$s =~ s{\bSK[0-9a-fA-F]{32}\b}{$P}g;
$s =~ s{\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b}{$P}g;

sub redact_possible_raw_keys {
  my ($line) = @_;

  # Catch raw key material in commands like:
  #   echo 0123...abcd > secret.key
  #   printf %s 'base64...' > token
  # The length checks cover common 128/160/192/256/384/512-bit hex keys and
  # 16/24/32/48/64-byte base64 or base64url encodings.
  my $writer_context =
    $line =~ /(?:^|[ \t;|&])(?:echo|printf|tee|cat|base64)\b/i ||
    $line =~ /(?:^|[ \t;|&])(?:openssl[ \t]+rand|age-keygen|wg[ \t]+genkey)\b/i;
  my $sensitive_target = qr/(?:\b(?:key|secret|token|cred|creds|credential|credentials|passwd|password|passphrase|pem|p12|pfx|jks|keystore|kubeconfig|id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts|client_secret|service_account)\b|\.(?:pub|key|token|secret|cred|creds|pem|crt|cer|csr|p12|pfx|jks|keystore|env|envrc|npmrc|netrc|dockercfg|kubeconfig)\b|(?:^|[\/ \t])(?:\.aws\/credentials|\.kube\/config|\.docker\/config\.json|credentials\.json|service-account\.json)\b)/i;
  my $keyish_redirect =
    $line =~ /(?:^|[ \t])(?:>|>>|tee(?:[ \t]+-a)?[ \t]+)[^;&|\r\n]*$sensitive_target/i;

  return $line unless $writer_context || $keyish_redirect;

  $line =~ s{(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{48}|[A-Fa-f0-9]{64}|[A-Fa-f0-9]{96}|[A-Fa-f0-9]{128})(?![A-Fa-f0-9])}{$P}gex;
  $line =~ s{(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/_-]{22}(?:==)?|[A-Za-z0-9+/_-]{32}|[A-Za-z0-9+/_-]{43}=?|[A-Za-z0-9+/_-]{64}|[A-Za-z0-9+/_-]{86}(?:==)?)(?![A-Za-z0-9+/_=-])}{$P}gex;

  return $line;
}

$s = join('', map { redact_possible_raw_keys($_) } split(/(?<=\n)/, $s, -1));

my $name = qr/(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|password|passwd|pwd|passphrase|secret|client[_-]?secret|consumer[_-]?secret|private[_-]?key|encryption[_-]?key|signing[_-]?secret|webhook[_-]?secret|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|csrf[_-]?token|bearer|jwt|cookie|sessionid|db[_-]?(?:url|uri)|database[_-]?(?:url|uri)|dsn|connection[_-]?string)/i;
my $opt = qr/(?:password|passwd|pwd|passphrase|secret|client[-_]?secret|consumer[-_]?secret|api[-_]?key|access[-_]?key|token|auth[-_]?token|access[-_]?token|refresh[-_]?token|id[-_]?token|private[-_]?key|encryption[-_]?key|signing[-_]?secret|webhook[-_]?secret|cookie|dsn|db[-_]?(?:url|uri)|database[-_]?(?:url|uri)|connection[-_]?string)/i;

# JSON/YAML-ish keys such as {"password":"..."} or 'token': '...'.
$s =~ s{((?:["'`])\b$name\b(?:["'`])[ \t]*:[ \t]*)(["'`])(?:(?:(?!\2).)|\\.){1,}\2}{$1 . $2 . $P . $2}gex;

# Key/value forms such as API_KEY=value, password: value, token='value'.
$s =~ s{(\b$name\b[ \t]*(?:=|:)[ \t]*)(["'`])(?:(?:(?!\2).)|\\.){1,}\2}{$1 . $2 . $P . $2}gex;
$s =~ s{(\b$name\b[ \t]*(?:=|:)[ \t]*)(?!["'`<])([^ \t\r\n,;&|)]+)}{$1 . $P}gex;

# Long options such as --token VALUE, --password=value, --client-secret 'value'.
$s =~ s{(^|[ \t])(--$opt\b(?:[ \t]*=[ \t]*|[ \t]+))(["'`])(?:(?:(?!\3).)|\\.){1,}\3}{$1 . $2 . $3 . $P . $3}gexm;
$s =~ s{(^|[ \t])(--$opt\b(?:[ \t]*=[ \t]*|[ \t]+))(?!["'`<-])([^ \t\r\n,;&|)]+)}{$1 . $2 . $P}gexm;

# Authorization headers, bearer tokens, curl basic-auth userinfo, and URL passwords.
$s =~ s{(\bauthorization\b[ \t]*[:=][ \t]*(?:bearer|basic|token)[ \t]+)(["'`]?)[^"'`\s;&|]+}{$1 . $2 . $P}gie;
$s =~ s{\b(Bearer[ \t]+)(["'`]?)[A-Za-z0-9._~+/\-]+=*}{$1 . $2 . $P}ge;
$s =~ s{([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+(@)}{$1 . $P . $2}gie;
$s =~ s{(^|[ \t])(-u|--user)[ \t]+(["'`])([^:"'`\r\n]+:)(?:(?:(?!\3).)|\\.){1,}\3}{$1 . $2 . ' ' . $3 . $4 . $P . $3}gexm;
$s =~ s{(^|[ \t])(-u|--user)[ \t]+([^:"'`\s]+:)[^"'`\s;&|]+}{$1 . $2 . ' ' . $3 . $P}gexm;

# Common command-specific short password flags.
$s =~ s{(\b(?:sshpass|mysql|mysqldump|mariadb)\b[^\r\n;&|]*?[ \t]-p[ \t]*)(?![ \t-])[^ \t\r\n;&|]+}{$1 . $P}gei;
$s =~ s{(\b(?:docker|podman)[ \t]+login\b[^\r\n;&|]*?[ \t]-p[ \t]+)(["'`])(?:(?:(?!\2).)|\\.){1,}\2}{$1 . $2 . $P . $2}gexi;
$s =~ s{(\b(?:docker|podman)[ \t]+login\b[^\r\n;&|]*?[ \t]-p[ \t]+)(?!["'`<-])[^ \t\r\n;&|]+}{$1 . $P}gexi;

print $s;
PERL

add_home() {
  local home=$1

  [[ -n "$home" ]] || return 0
  [[ "$home" != "/" ]] || return 0
  [[ "$home" != "/dev/null" ]] || return 0
  [[ "$home" != "/nonexistent" ]] || return 0
  [[ -d "$home" ]] || return 0

  if ! array_contains "$home" "${HOMES[@]}"; then
    HOMES+=("$home")
  fi
}

add_file() {
  local file=$1

  [[ -n "$file" ]] || return 0
  [[ -f "$file" ]] || return 0

  if ! array_contains "$file" "${FILES[@]}"; then
    FILES+=("$file")
  fi
}

add_glob_files() {
  local old_nullglob
  old_nullglob=$(shopt -p nullglob || true)
  shopt -s nullglob

  local file
  for file in "$@"; do
    add_file "$file"
  done

  if [[ -n "$old_nullglob" ]]; then
    eval "$old_nullglob"
  else
    shopt -u nullglob
  fi
}

discover_homes() {
  add_home /root
  add_home /var/root

  if command -v getent >/dev/null 2>&1; then
    while IFS=: read -r _ _ _ _ _ home _; do
      add_home "$home"
    done < <(getent passwd)
  fi

  if command -v dscl >/dev/null 2>&1; then
    while read -r _ home; do
      add_home "$home"
    done < <(dscl . -list /Users NFSHomeDirectory 2>/dev/null || true)
  fi

  if [[ -r /etc/passwd ]]; then
    while IFS=: read -r _ _ _ _ _ home _; do
      add_home "$home"
    done < /etc/passwd
  fi

  local extra
  for extra in "${EXTRA_HOMES[@]}"; do
    add_home "$extra"
  done
}

add_history_candidates_for_home() {
  local home=$1

  add_file "$home/.bash_history"
  add_file "$home/.zsh_history"
  add_file "$home/.zhistory"
  add_file "$home/.local/share/fish/fish_history"
  add_file "$home/.config/fish/fish_history"
  add_file "$home/Library/Application Support/fish/fish_history"

  add_glob_files "$home/.bash_sessions/"*history*
  add_glob_files "$home/.bash_sessions/"*.session
  add_glob_files "$home/.zsh_sessions/"*history*
  add_glob_files "$home/.zsh_sessions/"*.session
}

discover_history_files() {
  if [[ ${#ONLY_FILES[@]} -gt 0 ]]; then
    local only
    for only in "${ONLY_FILES[@]}"; do
      add_file "$only"
    done
    return 0
  fi

  local home
  for home in "${HOMES[@]}"; do
    add_history_candidates_for_home "$home"
  done
}

make_backup() {
  local file=$1
  local dest dir

  (( BACKUP == 1 )) || return 0

  if [[ -n "$BACKUP_DIR" ]]; then
    dest="${BACKUP_DIR%/}/${file#/}.bak.${RUN_ID}"
    dir=$(dirname "$dest")
    mkdir -p "$dir"
  else
    dest="${file}.bak.${RUN_ID}"
  fi

  cp -p "$file" "$dest"
  log "backup: $dest"
}

redact_stream() {
  PLACEHOLDER_VALUE=$PLACEHOLDER perl "$PERL_REDACTOR"
}

run_self_test() {
  local failures=0
  local got

  check_case() {
    local name=$1
    local input=$2
    local expected=$3

    got=$(printf '%s' "$input" | redact_stream)
    if [[ "$got" == "$expected" ]]; then
      log "ok: $name"
    else
      failures=$((failures + 1))
      printf 'not ok: %s\nexpected: %s\nactual:   %s\n' "$name" "$expected" "$got" >&2
    fi
  }

  check_case \
    "zsh extended history echo 16-byte hex key" \
    ': 1717000000:0;echo "dc61894f784be73191d036c3582ce680" > test.key' \
    ': 1717000000:0;echo "<SENSITIVE>" > test.key'

  check_case \
    "plain echo 32-byte hex key" \
    'echo 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef > secret.key' \
    'echo <SENSITIVE> > secret.key'

  check_case \
    "echo 16-byte hex key to ssh public key file" \
    'echo "dc61894f784be73191d036c3582ce680" > id_ed25519.pub' \
    'echo "<SENSITIVE>" > id_ed25519.pub'

  check_case \
    "echo 16-byte hex key to pem file" \
    'echo dc61894f784be73191d036c3582ce680 > cert.pem' \
    'echo <SENSITIVE> > cert.pem'

  check_case \
    "echo 16-byte hex key to token file" \
    'echo dc61894f784be73191d036c3582ce680 > .token' \
    'echo <SENSITIVE> > .token'

  check_case \
    "quoted base64 key" \
    "printf %s 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' > token" \
    "printf %s '<SENSITIVE>' > token"

  check_case \
    "named token assignment" \
    'export API_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz1234567890' \
    'export API_TOKEN=<SENSITIVE>'

  if (( failures > 0 )); then
    printf 'self-test failed: %d\n' "$failures" >&2
    return 1
  fi

  log "self-test passed"
}

stat_mode() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null || true
}

stat_owner_group() {
  stat -c '%u:%g' "$1" 2>/dev/null || stat -f '%u:%g' "$1" 2>/dev/null || true
}

preserve_metadata() {
  local src=$1
  local dst=$2
  local mode owner_group

  mode=$(stat_mode "$src")
  [[ -n "$mode" ]] && chmod "$mode" "$dst" 2>/dev/null || true

  owner_group=$(stat_owner_group "$src")
  [[ -n "$owner_group" ]] && chown "$owner_group" "$dst" 2>/dev/null || true

  touch -r "$src" "$dst" 2>/dev/null || true
}

process_file() {
  local file=$1
  local dir base tmp

  (( TOTAL += 1 ))

  if [[ ! -r "$file" ]]; then
    (( SKIPPED += 1 ))
    warn "skipping unreadable file: $file"
    return 0
  fi

  dir=$(dirname "$file")
  base=$(basename "$file")

  if (( DRY_RUN == 1 )); then
    tmp=$(mktemp "${TMPDIR:-/tmp}/history-redacted.XXXXXX")
  else
    tmp=$(mktemp "${dir}/.${base}.redacted.XXXXXX") || {
      (( SKIPPED += 1 ))
      warn "skipping file because a temp file cannot be created in $dir: $file"
      return 0
    }
  fi

  if ! redact_stream < "$file" > "$tmp"; then
    rm -f "$tmp"
    (( SKIPPED += 1 ))
    warn "redaction failed for: $file"
    return 0
  fi

  if cmp -s "$file" "$tmp"; then
    rm -f "$tmp"
    (( UNCHANGED += 1 ))
    if (( VERBOSE == 1 )); then
      log "unchanged: $file"
    fi
    return 0
  fi

  if (( DRY_RUN == 1 )); then
    rm -f "$tmp"
    (( WOULD_CHANGE += 1 ))
    log "would redact: $file"
    return 0
  fi

  if ! make_backup "$file"; then
    rm -f "$tmp"
    (( SKIPPED += 1 ))
    warn "backup failed; leaving original unchanged: $file"
    return 0
  fi

  preserve_metadata "$file" "$tmp"

  if mv -f "$tmp" "$file"; then
    (( CHANGED += 1 ))
    log "redacted: $file"
  else
    rm -f "$tmp"
    (( SKIPPED += 1 ))
    warn "failed to replace original file: $file"
  fi
}

if (( SELF_TEST == 1 )); then
  run_self_test
  exit $?
fi

if (( FILTER == 1 )); then
  redact_stream
  exit $?
fi

if (( DRY_RUN == 1 )); then
  log "mode: dry-run"
else
  log "mode: apply"
fi

if [[ ${#ONLY_FILES[@]} -eq 0 ]]; then
  discover_homes
fi
discover_history_files

if [[ ${#FILES[@]} -eq 0 ]]; then
  log "no bash, zsh, or fish history files found"
  exit 0
fi

for file in "${FILES[@]}"; do
  process_file "$file"
done

if (( DRY_RUN == 1 )); then
  log "done: scanned=${TOTAL} would_redact=${WOULD_CHANGE} unchanged=${UNCHANGED} skipped=${SKIPPED}"
  log "run with --apply to rewrite files"
else
  log "done: scanned=${TOTAL} redacted=${CHANGED} unchanged=${UNCHANGED} skipped=${SKIPPED}"
fi
