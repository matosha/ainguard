#!/usr/bin/env bash
#
# AInguard node backup — CA material (encrypted) + a pg_dump of the database.
#
#   backup.sh                 take a backup (default)
#   backup.sh run             take a backup
#   backup.sh verify DIR      verify an existing backup archive (restore drill)
#   backup.sh list            list archives, newest first
#   backup.sh status          last archive + whether it verified
#   backup.sh help
#
# The point of this script is that a backup which has not been verified is not
# a backup: every run decrypts the CA archive it just wrote and re-reads the
# dump it just wrote, and exits non-zero (removing the archive) if either
# fails. An unverified backup must never report success.
#
# Configuration is entirely environment-driven; every value below has a
# default. See RUNBOOK.md §1 "Automated backup" for the operating procedure.
#
#   BACKUP_DIR               destination directory        [/var/backups/ainguard]
#   BACKUP_CA_DIR            CA material to archive       [/var/lib/ainguard-node/ca]
#   BACKUP_RETENTION_DAYS    prune archives older than    [30]
#   BACKUP_RETENTION_MIN     ...but always keep at least  [3]
#   BACKUP_PASSPHRASE_FILE   root-only file with the gpg  [/etc/ainguard-node/backup.passphrase]
#                            symmetric passphrase
#   AINGUARD_BACKUP_PASSPHRASE inline passphrase (convenience for containers/CI;
#                            the file above is preferred — the environment of a
#                            process is readable by anything that can ptrace it)
#   BACKUP_GPG_RECIPIENT     if set, encrypt to this gpg key id instead of
#                            using a symmetric passphrase
#   AINGUARD_BACKUP_DSN        Postgres DSN (highest precedence)
#   AINGUARD_DATABASE_URL      Postgres DSN (same variable the node itself reads)
#   BACKUP_NODE_CONFIG       node.toml to read `database_url` from as a
#                            last resort [/etc/ainguard-node/node.toml]
#
# Exit codes: 0 success/verified; 1 any failure (including failed verification).

set -euo pipefail

umask 077

BACKUP_DIR="${BACKUP_DIR:-/var/backups/ainguard}"
CA_DIR="${BACKUP_CA_DIR:-/var/lib/ainguard-node/ca}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-30}"
RETENTION_MIN="${BACKUP_RETENTION_MIN:-3}"
PASSPHRASE_FILE="${BACKUP_PASSPHRASE_FILE:-/etc/ainguard-node/backup.passphrase}"
GPG_RECIPIENT="${BACKUP_GPG_RECIPIENT:-}"
NODE_CONFIG="${BACKUP_NODE_CONFIG:-/etc/ainguard-node/node.toml}"

# Tables the dump must contain for it to be a usable AInguard database.
REQUIRED_TABLES=(agents sessions instructions instruction_results binding_keys)

STAGE=""
PASS_TMP=""
cleanup() {
    local rc=$?
    if [[ -n "$PASS_TMP" ]]; then rm -f -- "$PASS_TMP"; fi
    if [[ -n "$STAGE" && -d "$STAGE" ]]; then rm -rf -- "$STAGE"; fi
    return $rc
}
trap cleanup EXIT

die()  { printf 'backup: FATAL: %s\n' "$*" >&2; exit 1; }
warn() { printf 'backup: WARN: %s\n' "$*" >&2; }
note() { printf 'backup: %s\n' "$*" >&2; }

need() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

usage() {
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
}

# --------------------------------------------------------------- config checks

# The archive holds the CA private key and a full database dump. Any local user
# who can list the destination can exfiltrate both, so refuse outright rather
# than warn: a backup that quietly lands somewhere world-readable is worse than
# no backup, because it is assumed to be safe.
check_dest_perms() {
    local dir=$1 mode
    mode=$(stat -c '%a' "$dir") || die "cannot stat $dir"
    # Last octal digit = "other" bits. 0 means not world-accessible at all.
    if (( (8#$mode & 8#007) != 0 )); then
        die "destination $dir is world-accessible (mode $mode); \
run: chmod 0750 $dir   (or install the unit with a destination under /var/backups)"
    fi
    if (( (8#$mode & 8#020) != 0 )); then
        warn "destination $dir is group-writable (mode $mode)"
    fi
}

check_ca_perms() {
    local key="$CA_DIR/ca.key" mode
    [[ -f "$key" ]] || die "no CA private key at $key (set BACKUP_CA_DIR)"
    mode=$(stat -c '%a' "$key") || die "cannot stat $key"
    if (( (8#$mode & 8#077) != 0 )); then
        die "$key is accessible beyond its owner (mode $mode); chmod 0600 $key"
    fi
}

gpg_common() {
    if [[ -n "$GPG_RECIPIENT" ]]; then
        printf -- '--batch --yes --quiet --trust-model always --recipient %s' "$GPG_RECIPIENT"
    else
        printf -- '--batch --yes --quiet --pinentry-mode loopback --passphrase-file %s' "$PASSPHRASE_FILE"
    fi
}

check_gpg_credentials() {
    if [[ -n "$GPG_RECIPIENT" ]]; then
        return 0
    fi
    if [[ -n "${AINGUARD_BACKUP_PASSPHRASE:-}" ]]; then
        # Materialise the inline passphrase into a root-only file so gpg can
        # read it without the passphrase appearing in argv.
        PASS_TMP=$(mktemp "${TMPDIR:-/tmp}/ainguard-backup-pass.XXXXXX")
        printf '%s' "$AINGUARD_BACKUP_PASSPHRASE" > "$PASS_TMP"
        chmod 0600 "$PASS_TMP"
        PASSPHRASE_FILE="$PASS_TMP"
        return 0
    fi
    [[ -f "$PASSPHRASE_FILE" ]] || die "no encryption credential: set BACKUP_GPG_RECIPIENT, \
AINGUARD_BACKUP_PASSPHRASE, or create $PASSPHRASE_FILE (mode 0600, e.g. \
'openssl rand -base64 32 > $PASSPHRASE_FILE && chmod 600 $PASSPHRASE_FILE')"
    local mode
    mode=$(stat -c '%a' "$PASSPHRASE_FILE")
    if (( (8#$mode & 8#077) != 0 )); then
        die "$PASSPHRASE_FILE is accessible beyond its owner (mode $mode); chmod 0600 it"
    fi
}

# DSN resolution order is explicit and logged, so an operator can always tell
# which database was dumped.
resolve_dsn() {
    if [[ -n "${AINGUARD_BACKUP_DSN:-}" ]]; then
        printf '%s' "$AINGUARD_BACKUP_DSN"
        return 0
    fi
    if [[ -n "${AINGUARD_DATABASE_URL:-}" ]]; then
        printf '%s' "$AINGUARD_DATABASE_URL"
        return 0
    fi
    if [[ -r "$NODE_CONFIG" ]]; then
        local url
        url=$(sed -n 's/^[[:space:]]*database_url[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' "$NODE_CONFIG" | head -1)
        if [[ -n "$url" ]]; then
            printf '%s' "$url"
            return 0
        fi
    fi
    return 1
}

# ---------------------------------------------------------------- verification

# Decrypt the CA archive and prove it round-trips back to the live ca.crt.
# This is the check that turns "we wrote a file" into "we can restore a CA".
verify_ca() {
    local dir=$1 archive="$1/ca.tar.gz.gpg" scratch rc=0
    [[ -s "$archive" ]] || { warn "CA archive missing or empty: $archive"; return 1; }

    # 1. The container must be a well-formed OpenPGP message.
    if ! gpg $(gpg_common) --list-packets "$archive" >/dev/null 2>&1; then
        warn "gpg cannot read $archive (not a valid encrypted archive?)"
        return 1
    fi

    # 2. Full decrypt round-trip.
    scratch=$(mktemp -d)
    if ! gpg $(gpg_common) --decrypt --output "$scratch/ca.tar.gz" "$archive" >/dev/null 2>&1; then
        warn "CA archive failed to decrypt with the configured credential"
        rm -rf -- "$scratch"
        return 1
    fi
    if ! tar tzf "$scratch/ca.tar.gz" > "$scratch/list" 2>/dev/null; then
        warn "decrypted CA archive is not a readable tar.gz"
        rm -rf -- "$scratch"
        return 1
    fi
    local f
    for f in ca.key ca.crt; do
        if ! grep -qE "(^|/)${f}$" "$scratch/list"; then
            warn "decrypted CA archive does not contain $f"
            rc=1
        fi
    done
    if [[ $rc -eq 0 ]]; then
        if ! tar xzf "$scratch/ca.tar.gz" -C "$scratch" 2>/dev/null; then
            warn "cannot extract the decrypted CA archive"
            rc=1
        fi
    fi
    # 3. The extracted key must actually be a private key, not a truncated file.
    if [[ $rc -eq 0 ]] && ! grep -q 'PRIVATE KEY' "$scratch/ca.key" 2>/dev/null; then
        warn "decrypted ca.key does not look like a PEM private key"
        rc=1
    fi
    # 4. The restored certificate must be byte-identical to the digest recorded
    #    when the archive was written (falling back to the live CA if the
    #    archive predates the MANIFEST). An old archive taken before a
    #    documented CA rotation is still a valid archive, so the recorded
    #    digest wins over the live file.
    if [[ $rc -eq 0 ]]; then
        local expected restored
        expected=$(sed -n 's/^ca_crt_sha256=//p' "$dir/MANIFEST" 2>/dev/null | head -1)
        if [[ -z "$expected" && -f "$CA_DIR/ca.crt" ]]; then
            expected=$(sha256sum "$CA_DIR/ca.crt" | awk '{print $1}')
        fi
        restored=$(sha256sum "$scratch/ca.crt" 2>/dev/null | awk '{print $1}')
        if [[ -z "$restored" ]]; then
            warn "restored ca.crt is missing"
            rc=1
        elif [[ -z "$expected" ]]; then
            warn "no recorded ca.crt digest to compare against; cannot prove the CA round-trips"
            rc=1
        elif [[ "$restored" != "$expected" ]]; then
            warn "restored ca.crt ($restored) does not match the recorded digest ($expected)"
            rc=1
        fi
    fi
    rm -rf -- "$scratch"
    return $rc
}

# pg_restore --list parses the dump's table of contents: the cheapest real
# proof that PostgreSQL can read what we wrote.
verify_db() {
    local dir=$1 dump="$1/db.dump"
    [[ -s "$dump" ]] || { warn "database dump missing or empty: $dump"; return 1; }
    local toc
    if ! toc=$(pg_restore --list "$dump" 2>&1); then
        warn "pg_restore cannot read $dump:"
        printf '%s\n' "$toc" >&2
        return 1
    fi
    local t
    for t in "${REQUIRED_TABLES[@]}"; do
        if ! grep -q "TABLE DATA public $t " <<<"$toc" && ! grep -q "TABLE public $t " <<<"$toc"; then
            warn "dump $dump has no table '$t' — is this the AInguard database?"
            return 1
        fi
    done
    return 0
}

# Re-check an archive on disk (also the entry point for the restore drill).
verify_archive() {
    local dir=$1
    [[ -d "$dir" ]] || die "no such backup archive: $dir"
    need gpg; need tar; need pg_restore; need sha256sum
    # Verification needs the same credential the archive was written with.
    check_gpg_credentials
    local ok=0
    note "verifying $dir"
    verify_ca "$dir" || ok=1
    verify_db "$dir" || ok=1
    if [[ -f "$dir/SHA256SUMS" ]]; then
        if ! (cd "$dir" && sha256sum --check --status SHA256SUMS); then
            warn "SHA256SUMS mismatch in $dir (archive corrupt or tampered with)"
            ok=1
        fi
    fi
    if [[ $ok -ne 0 ]]; then
        printf 'backup: VERIFY FAILED: %s\n' "$dir" >&2
        return 1
    fi
    printf 'backup: VERIFY OK: %s (CA decrypt round-trip + dump readable)\n' "$dir"
    return 0
}

# ------------------------------------------------------------------ retention

prune() {
    local -a archives=()
    while IFS= read -r d; do archives+=("$d"); done < <(
        find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name '2*T*Z' -printf '%f\n' 2>/dev/null | sort
    )
    local count=${#archives[@]}
    (( count <= RETENTION_MIN )) && return 0

    local cutoff
    cutoff=$(date -u -d "-${RETENTION_DAYS} days" +%Y%m%dT%H%M%SZ)

    local i name
    for (( i=0; i < count - RETENTION_MIN; i++ )); do
        name=${archives[$i]}
        if [[ "$name" < "$cutoff" ]]; then
            note "pruning $name (older than ${RETENTION_DAYS}d)"
            rm -rf -- "$BACKUP_DIR/$name"
        fi
    done
}

# ------------------------------------------------------------------------ run

do_backup() {
    need gpg; need tar; need pg_dump; need pg_restore; need sha256sum; need stat; need mktemp

    local dsn
    dsn=$(resolve_dsn) || die "no database DSN: set AINGUARD_DATABASE_URL (or AINGUARD_BACKUP_DSN), \
or make $NODE_CONFIG readable"
    [[ -n "$dsn" ]] || die "resolved an empty database DSN"

    check_ca_perms
    check_gpg_credentials

    # Create the destination private if we are the ones creating it, but never
    # silently "fix" a destination the operator already owns: if it is
    # world-accessible, that is a finding, not a typo.
    if [[ ! -d "$BACKUP_DIR" ]]; then
        mkdir -p "$BACKUP_DIR" || die "cannot create $BACKUP_DIR"
        chmod 0750 "$BACKUP_DIR"
    fi
    check_dest_perms "$BACKUP_DIR"

    # Serialise runs: two concurrent dumps into one destination race on the
    # staging directory and on the `latest` symlink.
    if command -v flock >/dev/null 2>&1; then
        exec 9>"$BACKUP_DIR/.lock"
        flock -n 9 || die "another backup is already running (lock: $BACKUP_DIR/.lock)"
    fi

    local ts
    ts=$(date -u +%Y%m%dT%H%M%SZ)
    local final="$BACKUP_DIR/$ts"
    [[ -e "$final" ]] && die "archive $final already exists"

    STAGE=$(mktemp -d "$BACKUP_DIR/.staging.XXXXXX") || die "cannot create staging dir in $BACKUP_DIR"
    chmod 0700 "$STAGE"

    # --- CA half: tar -> encrypt -> destroy the plaintext ------------------
    note "archiving CA material from $CA_DIR"
    tar czf "$STAGE/ca.tar.gz" -C "$CA_DIR" .
    # shellcheck disable=SC2046
    gpg $(gpg_common) --symmetric --cipher-algo AES256 \
        --output "$STAGE/ca.tar.gz.gpg" "$STAGE/ca.tar.gz" \
        || die "gpg encryption of the CA archive failed"
    rm -f -- "$STAGE/ca.tar.gz"
    [[ -s "$STAGE/ca.tar.gz.gpg" ]] || die "encrypted CA archive was not written"

    # --- database half: the part that was missing before -------------------
    note "dumping database (source: $(dsn_source)) with pg_dump --format=custom"
    if ! pg_dump --format=custom --no-owner --no-privileges \
            --file="$STAGE/db.dump" "$dsn"; then
        die "pg_dump failed — backup aborted (nothing was published)"
    fi
    chmod 0600 "$STAGE/db.dump"

    # --- manifest ----------------------------------------------------------
    {
        printf 'AInguard node backup\n'
        printf 'created_utc=%s\n' "$ts"
        printf 'host=%s\n' "$(hostname)"
        printf 'ca_dir=%s\n' "$CA_DIR"
        printf 'dsn_source=%s\n' "$(dsn_source)"
        printf 'ca_crt_sha256=%s\n' "$(sha256sum "$CA_DIR/ca.crt" | awk '{print $1}')"
        printf 'encryption=%s\n' "$([[ -n "$GPG_RECIPIENT" ]] && printf 'gpg-recipient:%s' "$GPG_RECIPIENT" || printf 'gpg-symmetric-aes256')"
    } > "$STAGE/MANIFEST"
    ( cd "$STAGE" && sha256sum ca.tar.gz.gpg db.dump MANIFEST > SHA256SUMS )
    chmod 0600 "$STAGE/MANIFEST" "$STAGE/SHA256SUMS"

    # --- verify before publishing -----------------------------------------
    # Everything above is still inside the staging directory: if verification
    # fails we delete it wholesale and no half-good archive is ever visible.
    if ! verify_ca "$STAGE" || ! verify_db "$STAGE"; then
        die "verification of the freshly written backup failed — archive discarded, nothing published"
    fi

    mv -- "$STAGE" "$final"
    STAGE=""
    ln -sfn "$final" "$BACKUP_DIR/latest"

    prune

    printf 'backup: OK %s (CA decrypt round-trip verified, dump readable by pg_restore)\n' "$final"
    printf 'backup: size %s\n' "$(du -sh "$final" | awk '{print $1}')"
    return 0
}

dsn_source() {
    if [[ -n "${AINGUARD_BACKUP_DSN:-}" ]]; then printf 'AINGUARD_BACKUP_DSN'
    elif [[ -n "${AINGUARD_DATABASE_URL:-}" ]]; then printf 'AINGUARD_DATABASE_URL'
    elif [[ -r "$NODE_CONFIG" ]] && grep -q '^[[:space:]]*database_url' "$NODE_CONFIG"; then printf '%s' "$NODE_CONFIG"
    else printf 'unknown'
    fi
}

do_list() {
    [[ -d "$BACKUP_DIR" ]] || die "no such directory: $BACKUP_DIR"
    find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name '2*T*Z' -printf '%f\n' 2>/dev/null | sort -r
}

do_status() {
    [[ -d "$BACKUP_DIR" ]] || die "no such directory: $BACKUP_DIR"
    local latest="$BACKUP_DIR/latest"
    if [[ ! -d "$latest" ]]; then
        printf 'backup: NO ARCHIVES in %s\n' "$BACKUP_DIR"
        return 1
    fi
    printf 'latest: %s\n' "$(readlink -f "$latest")"
    if verify_archive "$latest" >/dev/null 2>&1; then
        printf 'state:  verified\n'
        return 0
    fi
    printf 'state:  PRESENT BUT FAILING VERIFICATION — investigate now\n'
    return 1
}

main() {
    case "${1:-run}" in
        run|"")    STAGE="" ; do_backup ;;
        verify)    [[ $# -eq 2 ]] || die "usage: backup.sh verify <archive-dir>"; verify_archive "$2" ;;
        list)      do_list ;;
        status)    do_status ;;
        help|-h|--help) usage ;;
        *)         die "unknown command: $1 (try: backup.sh help)" ;;
    esac
}

main "$@"
