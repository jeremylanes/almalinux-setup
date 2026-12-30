#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-idempotency.sh: Isolated tests for UUID, backup/rollback, lock, OS
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PASS_COUNT=0
FAIL_COUNT=0

assert_ok() {
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        printf '[PASS] %s\n' "$label"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        printf '[FAIL] %s\n' "$label" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

assert_fail() {
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        printf '[FAIL] %s (expected failure, got success)\n' "$label" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    else
        printf '[PASS] %s\n' "$label"
        PASS_COUNT=$((PASS_COUNT + 1))
    fi
}

assert_eq() {
    local label="$1"
    local expected="$2"
    local actual="$3"
    if [[ "$expected" == "$actual" ]]; then
        printf '[PASS] %s\n' "$label"
        PASS_COUNT=$((PASS_COUNT + 1))
    else
        printf '[FAIL] %s (expected=%q actual=%q)\n' "$label" "$expected" "$actual" >&2
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

export NO_COLOR=1
export DRY_RUN=0
export NON_INTERACTIVE=1
export BACKUP_BASE_DIR="${TMP_DIR}/backups"
export LOCK_FILE="${TMP_DIR}/test.lock"

# shellcheck source=../lib/logging.sh
source "${SCRIPT_DIR}/lib/logging.sh"
# shellcheck source=../lib/validation.sh
source "${SCRIPT_DIR}/lib/validation.sh"
# shellcheck source=../lib/backup.sh
source "${SCRIPT_DIR}/lib/backup.sh"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

# Override chown inside isolated non-root test run if current user is not root
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    chown() { return 0; }
fi

printf '=== 1. OS Version Gate ===\n'
cat >"${TMP_DIR}/os-alma10" <<'EOF'
NAME="AlmaLinux"
ID="almalinux"
VERSION_ID="10.0"
EOF
cat >"${TMP_DIR}/os-alma101" <<'EOF'
NAME="AlmaLinux"
ID="almalinux"
VERSION_ID="10.1"
EOF
cat >"${TMP_DIR}/os-alma9" <<'EOF'
NAME="AlmaLinux"
ID="almalinux"
VERSION_ID="9.5"
EOF
cat >"${TMP_DIR}/os-fedora" <<'EOF'
NAME="Fedora Linux"
ID="fedora"
VERSION_ID="44"
EOF
assert_ok "accept AlmaLinux 10.0" validate_os_almalinux10 "${TMP_DIR}/os-alma10"
assert_ok "accept AlmaLinux 10.1" validate_os_almalinux10 "${TMP_DIR}/os-alma101"
assert_fail "reject AlmaLinux 9.5" validate_os_almalinux10 "${TMP_DIR}/os-alma9"
assert_fail "reject Fedora 44" validate_os_almalinux10 "${TMP_DIR}/os-fedora"

printf '\n=== 2. Server Identity UUID Idempotency ===\n'
# shellcheck source=../modules/02-identity.sh
source "${SCRIPT_DIR}/modules/02-identity.sh"
init_backup_session
ID_FILE="${TMP_DIR}/server-identity"
assert_ok "create initial server identity" ensure_server_identity "$ID_FILE" "stark" "false"
UUID_FIRST="$(awk -F= '$1=="UUID"{print $2}' "$ID_FILE")"
HOST_ID_FIRST="$(awk -F= '$1=="HOST_ID"{print $2}' "$ID_FILE")"
NAME_FIRST="$(awk -F= '$1=="NAME"{print $2}' "$ID_FILE")"
HOSTNAME_FIRST="$(awk -F= '$1=="HOSTNAME"{print $2}' "$ID_FILE")"
assert_eq "initial NAME matches requested" "stark" "$NAME_FIRST"
assert_ok "initial UUID is valid format" bash -c "[[ '$UUID_FIRST' =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]"
assert_ok "initial HOST_ID is 7 random digits" bash -c "[[ '$HOST_ID_FIRST' =~ ^[0-9]{7}$ ]]"
assert_eq "initial HOSTNAME combines NAME and numeric HOST_ID" "stark-${HOST_ID_FIRST}" "$HOSTNAME_FIRST"

assert_ok "re-run server identity with different name" ensure_server_identity "$ID_FILE" "vision" "false"
UUID_SECOND="$(awk -F= '$1=="UUID"{print $2}' "$ID_FILE")"
HOST_ID_SECOND="$(awk -F= '$1=="HOST_ID"{print $2}' "$ID_FILE")"
NAME_SECOND="$(awk -F= '$1=="NAME"{print $2}' "$ID_FILE")"
HOSTNAME_SECOND="$(awk -F= '$1=="HOSTNAME"{print $2}' "$ID_FILE")"
assert_eq "UUID preserved across re-run" "$UUID_FIRST" "$UUID_SECOND"
assert_eq "HOST_ID preserved across re-run" "$HOST_ID_FIRST" "$HOST_ID_SECOND"
assert_eq "NAME preserved across re-run" "stark" "$NAME_SECOND"
assert_eq "HOSTNAME preserved across re-run" "$HOSTNAME_FIRST" "$HOSTNAME_SECOND"

printf '\n=== 3. Backup, Double-Write, and Full Rollback ===\n'
BACKUP_SESSION_DIR=""
init_backup_session
EXISTING_FILE="${TMP_DIR}/existing.conf"
NEW_FILE="${TMP_DIR}/newly-created.conf"
printf 'ORIGINAL_CONTENT\n' >"$EXISTING_FILE"

SRC_V1="${TMP_DIR}/src-v1"
SRC_V2="${TMP_DIR}/src-v2"
printf 'MODIFIED_V1\n' >"$SRC_V1"
printf 'MODIFIED_V2\n' >"$SRC_V2"

assert_ok "write v1 over existing file" write_file_atomic "$SRC_V1" "$EXISTING_FILE" 0644 root:root
assert_ok "write v2 over existing file" write_file_atomic "$SRC_V2" "$EXISTING_FILE" 0644 root:root
assert_ok "create new file atomically" write_file_atomic "$SRC_V1" "$NEW_FILE" 0644 root:root
assert_eq "existing file holds v2 before rollback" "MODIFIED_V2" "$(cat "$EXISTING_FILE")"
assert_ok "new file exists before rollback" test -f "$NEW_FILE"

assert_ok "rollback_session succeeds" rollback_session "$BACKUP_SESSION_DIR"
assert_eq "existing file restored byte-for-byte to original" "ORIGINAL_CONTENT" "$(cat "$EXISTING_FILE")"
assert_fail "newly created file removed by rollback" test -e "$NEW_FILE"

printf '\n=== 4. Validator-Gated Atomic Write Failure Safety ===\n'
GUARDED_FILE="${TMP_DIR}/guarded.conf"
printf 'GOOD_CONFIG\n' >"$GUARDED_FILE"
BAD_SRC="${TMP_DIR}/bad-src"
printf 'BROKEN_CONFIG\n' >"$BAD_SRC"
always_fail_validator() { return 1; }
assert_fail "write_file_atomic rejects file failing validator" \
    write_file_atomic "$BAD_SRC" "$GUARDED_FILE" 0644 root:root always_fail_validator
assert_eq "guarded file untouched after validator failure" "GOOD_CONFIG" "$(cat "$GUARDED_FILE")"

printf '\n=== 5. flock Concurrency Protection ===\n'
if command -v flock >/dev/null 2>&1; then
    (
        flock -n 9 || exit 1
        bash -c "
            source '${SCRIPT_DIR}/lib/logging.sh'
            source '${SCRIPT_DIR}/lib/validation.sh'
            source '${SCRIPT_DIR}/lib/backup.sh'
            source '${SCRIPT_DIR}/lib/common.sh'
            acquire_lock '${LOCK_FILE}'
        " >/dev/null 2>&1 && exit 1 || exit 0
    ) 9>"$LOCK_FILE"
    assert_ok "acquire_lock fails when lock already held" true
fi

printf '\n=== 6. Full Dry-Run Simulation on Mocked AlmaLinux 10 ===\n'
assert_ok "setup.sh --dry-run exits cleanly with mocked AlmaLinux 10" \
    env OS_RELEASE_FILE="${TMP_DIR}/os-alma10" \
    "${SCRIPT_DIR}/setup.sh" --dry-run --non-interactive --server-name stark

printf '\nResults: passed=%d failed=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
