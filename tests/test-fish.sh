#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-fish.sh: Fish shell config, PATH deduplication, completions & Bash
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
export DRY_RUN=1

# shellcheck source=../lib/logging.sh
source "${SCRIPT_DIR}/lib/logging.sh"
# shellcheck source=../lib/validation.sh
source "${SCRIPT_DIR}/lib/validation.sh"
# shellcheck source=../lib/backup.sh
source "${SCRIPT_DIR}/lib/backup.sh"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

printf '=== 1. Fish Template Rendering & Static Safety ===\n'
RENDERED_FISH="${TMP_DIR}/config.fish"
assert_ok "render templates/fish-config.fish cleanly" \
    render_template "${SCRIPT_DIR}/templates/fish-config.fish" "$RENDERED_FISH" "ADMIN_USER=lane"
assert_fail "config.fish non-comment code contains no sudo or privileged commands" bash -c "grep -v '^[[:space:]]*#' '${RENDERED_FISH}' | grep -Eiq '\\b(sudo|dnf|yum|rpm|curl|wget|chmod|chown)\\b'"
assert_fail "config.fish non-comment code contains no secrets or tokens" bash -c "grep -v '^[[:space:]]*#' '${RENDERED_FISH}' | grep -Eiq '(PRIVATE KEY|password|secret|token|api_key)'"

printf '\n=== 2. Fish Live Syntax, PATH Deduplication & Completions ===\n'
if command -v fish >/dev/null 2>&1; then
    FISH_BIN="$(command -v fish)"
    assert_ok "fish binary detected (${FISH_BIN})" test -x "$FISH_BIN"
    assert_ok "fish -n validates rendered config.fish" fish -n "$RENDERED_FISH"

    # Source config.fish TWICE inside an isolated HOME and confirm zero PATH duplicates
    ISO_HOME="${TMP_DIR}/fish-home"
    mkdir -p "${ISO_HOME}/.config/fish" "${ISO_HOME}/.local/bin"
    cp "$RENDERED_FISH" "${ISO_HOME}/.config/fish/config.fish"

    DUP_COUNT="$(env HOME="$ISO_HOME" XDG_CONFIG_HOME="${ISO_HOME}/.config" fish --no-config -c "
        source '${ISO_HOME}/.config/fish/config.fish'
        source '${ISO_HOME}/.config/fish/config.fish'
        printf '%s\n' \$PATH | sort | uniq -d | wc -l
    ")"
    assert_eq "sourcing config.fish twice produces 0 duplicate PATH entries" "0" "${DUP_COUNT// /}"

    HAS_LOCAL_BIN="$(env HOME="$ISO_HOME" XDG_CONFIG_HOME="${ISO_HOME}/.config" fish --no-config -c "
        source '${ISO_HOME}/.config/fish/config.fish'
        contains /usr/local/bin \$PATH; and echo yes; or echo no
    ")"
    assert_eq "config.fish ensures /usr/local/bin is in PATH" "yes" "$HAS_LOCAL_BIN"

    # Verify native Fish completions (supports Fish 3.x files and Fish 4.x embedded)
    assert_ok "Fish completes 'git st' natively" fish --no-config -c "complete -C'git st' | grep -q status"
    assert_ok "Fish completes 'systemctl res' natively" fish --no-config -c "complete -C'systemctl res' | grep -q restart"
    assert_ok "Fish completes 'journalctl --' natively" fish --no-config -c "complete -C'journalctl --' | grep -q ."

    # Verify Docker + Compose V2 Fish completions generation if docker CLI is present
    if command -v docker >/dev/null 2>&1; then
        DOCKER_COMP="${TMP_DIR}/docker.fish"
        if docker completion fish >"$DOCKER_COMP" 2>/dev/null && [[ -s "$DOCKER_COMP" ]]; then
            assert_ok "generated docker.fish passes fish -n syntax check" fish -n "$DOCKER_COMP"
        else
            printf '[SKIP] docker completion fish not supported by local docker binary\n'
        fi
    fi

    # Verify Bash project scripts run cleanly even when user login SHELL is Fish
    assert_ok "setup.sh --version works with SHELL=${FISH_BIN}" env SHELL="$FISH_BIN" "${SCRIPT_DIR}/setup.sh" --version
    assert_ok "setup.sh --list-modules works with SHELL=${FISH_BIN}" env SHELL="$FISH_BIN" "${SCRIPT_DIR}/setup.sh" --list-modules
else
    printf '[SKIP] fish binary not installed on this test host; skipped live fish runtime checks\n'
fi

printf '\nResults: passed=%d failed=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
