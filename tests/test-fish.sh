#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-fish.sh: Modular Fish conf.d, fish_add_path, user config
#                     preservation, completions, and Bash compatibility tests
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
export BACKUP_BASE_DIR="${TMP_DIR}/backups"

# shellcheck source=../lib/logging.sh
source "${SCRIPT_DIR}/lib/logging.sh"
# shellcheck source=../lib/validation.sh
source "${SCRIPT_DIR}/lib/validation.sh"
# shellcheck source=../lib/backup.sh
source "${SCRIPT_DIR}/lib/backup.sh"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=../modules/12-tools.sh
source "${SCRIPT_DIR}/modules/12-tools.sh"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    chown() { return 0; }
fi

printf '=== 1. Modular Fish Templates Rendering & Static Safety ===\n'
for tmpl in fish-config.fish fish-conf.d-10-env.fish fish-conf.d-20-interactive.fish; do
    rendered="${TMP_DIR}/${tmpl}"
    assert_ok "render templates/${tmpl} cleanly" \
        render_template "${SCRIPT_DIR}/templates/${tmpl}" "$rendered" "ADMIN_USER=lane"
    assert_fail "${tmpl} non-comment code has no sudo/privileged commands" \
        bash -c "grep -v '^[[:space:]]*#' '${rendered}' | grep -Eiq '\\b(sudo|dnf|yum|rpm|curl|wget|chmod|chown)\\b'"
    assert_fail "${tmpl} non-comment code has no secrets or tokens" \
        bash -c "grep -v '^[[:space:]]*#' '${rendered}' | grep -Eiq '(PRIVATE KEY|password|secret|token|api_key)'"
done

assert_ok "10-env snippet uses native fish_add_path --path" \
    grep -Fq "fish_add_path --path" "${TMP_DIR}/fish-conf.d-10-env.fish"

printf '\n=== 2. Modular Deployment, Permissions & User Config Preservation ===\n'
init_backup_session
ISO_HOME="${TMP_DIR}/fish-home"
mkdir -p "${ISO_HOME}/.local/bin"

assert_ok "deploy_fish_user_config succeeds on clean home" \
    deploy_fish_user_config "lane" "$ISO_HOME"
assert_eq "fish dir mode is 700" "700" "$(stat -c '%a' "${ISO_HOME}/.config/fish")"
assert_eq "conf.d dir mode is 700" "700" "$(stat -c '%a' "${ISO_HOME}/.config/fish/conf.d")"
assert_eq "functions dir mode is 700" "700" "$(stat -c '%a' "${ISO_HOME}/.config/fish/functions")"
assert_eq "completions dir mode is 700" "700" "$(stat -c '%a' "${ISO_HOME}/.config/fish/completions")"
assert_eq "10-almalinux-setup-env.fish mode is 600" "600" "$(stat -c '%a' "${ISO_HOME}/.config/fish/conf.d/10-almalinux-setup-env.fish")"
assert_eq "20-almalinux-setup-interactive.fish mode is 600" "600" "$(stat -c '%a' "${ISO_HOME}/.config/fish/conf.d/20-almalinux-setup-interactive.fish")"

# Pre-existing custom user config.fish must be backed up and NEVER silently overwritten
CUSTOM_HOME="${TMP_DIR}/custom-fish-home"
mkdir -p "${CUSTOM_HOME}/.config/fish"
printf 'set -g my_custom_var "keep-me"\n' >"${CUSTOM_HOME}/.config/fish/config.fish"
chmod 0600 "${CUSTOM_HOME}/.config/fish/config.fish"
assert_ok "deploy_fish_user_config preserves pre-existing custom config.fish" \
    deploy_fish_user_config "lane" "$CUSTOM_HOME"
assert_ok "pre-existing custom config.fish content kept intact" \
    grep -Fq 'my_custom_var "keep-me"' "${CUSTOM_HOME}/.config/fish/config.fish"
assert_ok "pre-existing custom config.fish backed up in session manifest" \
    grep -Fq "${CUSTOM_HOME}/.config/fish/config.fish" "${BACKUP_SESSION_DIR}/manifest.tsv"

printf '\n=== 3. Fish Live Syntax, PATH Deduplication, No fish_variables & Completions ===\n'
if command -v fish >/dev/null 2>&1; then
    FISH_BIN="$(command -v fish)"
    assert_ok "fish binary detected (${FISH_BIN})" test -x "$FISH_BIN"
    assert_ok "fish -n validates config.fish" fish -n "${ISO_HOME}/.config/fish/config.fish"
    assert_ok "fish -n validates 10-almalinux-setup-env.fish" fish -n "${ISO_HOME}/.config/fish/conf.d/10-almalinux-setup-env.fish"
    assert_ok "fish -n validates 20-almalinux-setup-interactive.fish" fish -n "${ISO_HOME}/.config/fish/conf.d/20-almalinux-setup-interactive.fish"

    # Source conf.d + config.fish TWICE with intentionally duplicated parent PATH
    DUP_COUNT="$(env HOME="$ISO_HOME" XDG_CONFIG_HOME="${ISO_HOME}/.config" PATH="/usr/bin:/usr/bin:/bin" fish --no-config -c "
        source '${ISO_HOME}/.config/fish/conf.d/10-almalinux-setup-env.fish'
        source '${ISO_HOME}/.config/fish/conf.d/20-almalinux-setup-interactive.fish'
        source '${ISO_HOME}/.config/fish/config.fish'
        source '${ISO_HOME}/.config/fish/conf.d/10-almalinux-setup-env.fish'
        source '${ISO_HOME}/.config/fish/config.fish'
        printf '%s\n' \$PATH | sort | uniq -d | wc -l
    ")"
    assert_eq "sourcing modular Fish config twice produces 0 duplicate PATH entries" "0" "${DUP_COUNT// /}"

    HAS_LOCAL_BIN="$(env HOME="$ISO_HOME" XDG_CONFIG_HOME="${ISO_HOME}/.config" fish --no-config -c "
        source '${ISO_HOME}/.config/fish/conf.d/10-almalinux-setup-env.fish'
        contains /usr/local/bin \$PATH; and echo yes; or echo no
    ")"
    assert_eq "10-almalinux-setup-env.fish ensures /usr/local/bin is in PATH" "yes" "$HAS_LOCAL_BIN"

    assert_fail "fish_add_path --path does not create or mutate fish_variables" \
        test -e "${ISO_HOME}/.config/fish/fish_variables"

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
