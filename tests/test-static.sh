#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-static.sh: Static codebase integrity, permissions, unused config
#                       vars, dead internal functions, and CLI wiring checks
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

printf '=== 1. File Permissions & No World-Writable Files ===\n'
for f in "${SCRIPT_DIR}/setup.sh" "${SCRIPT_DIR}/install.sh" "${SCRIPT_DIR}/modules/"*.sh "${SCRIPT_DIR}/tests/"*.sh; do
    assert_ok "executable bit set on ${f#"$SCRIPT_DIR"/}" test -x "$f"
done

BAD_777="$(find "${SCRIPT_DIR}" -path "${SCRIPT_DIR}/.git" -prune -o -perm -0002 -type f -print)"
assert_ok "no world-writable (o+w / 777) files in repository" test -z "$BAD_777"

printf '\n=== 2. Module Registry <-> Module Files & Entry Functions Parity ===\n'
mapfile -t REG_MODS < <("${SCRIPT_DIR}/setup.sh" --list-modules)
for m in "${REG_MODS[@]}"; do
    mod_file="${SCRIPT_DIR}/modules/${m}.sh"
    fn_name="module_${m//-/_}"
    assert_ok "module file exists: modules/${m}.sh" test -f "$mod_file"
    assert_ok "entry function ${fn_name}() defined in modules/${m}.sh" grep -Eq "^${fn_name}\(\)[[:space:]]*\{" "$mod_file"
done

printf '\n=== 3. Zero Unused Config Variables & Zero Dead Internal Functions ===\n'
if command -v python3 >/dev/null 2>&1; then
    assert_ok "every config/*.conf variable is referenced in production code" python3 - "$SCRIPT_DIR" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
prod = "\n".join(
    p.read_text()
    for p in ([root / "setup.sh", root / "install.sh"]
              + sorted((root / "lib").glob("*.sh"))
              + sorted((root / "modules").glob("*.sh")))
)
unused = []
for cf in sorted((root / "config").glob("*.conf")):
    for m in re.finditer(r"^([A-Z_][A-Z0-9_]*)=", cf.read_text(), re.M):
        var = m.group(1)
        if not re.search(rf"\b{re.escape(var)}\b", prod):
            unused.append(f"{cf.name}:{var}")
if unused:
    print("Unused config vars:", unused, file=sys.stderr)
    sys.exit(1)
PY

    assert_ok "every internal helper (_*) function is called in production code" python3 - "$SCRIPT_DIR" <<'PY'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
prod_files = [root / "setup.sh", root / "install.sh"] + sorted((root / "lib").glob("*.sh")) + sorted((root / "modules").glob("*.sh"))
prod_text = "\n".join(p.read_text() for p in prod_files)
dead = []
for p in prod_files:
    for m in re.finditer(r"^(_[a-zA-Z0-9_]+)\(\)\s*\{", p.read_text(), re.M):
        fn = m.group(1)
        if len(re.findall(rf"\b{re.escape(fn)}\b", prod_text)) <= 1:
            dead.append(f"{p.name}:{fn}")
if dead:
    print("Dead internal functions:", dead, file=sys.stderr)
    sys.exit(1)
PY
else
    printf '[SKIP] python3 not available for AST-style config/function scan\n'
fi

printf '\n=== 4. CLI Modes (--list-backups, --module fish, honest --report exit) ===\n'
TMP_BK="$(mktemp -d)"
trap 'rm -rf "$TMP_BK"' EXIT
assert_ok "setup.sh --list-backups succeeds cleanly" env BACKUP_BASE_DIR="$TMP_BK" "${SCRIPT_DIR}/setup.sh" --list-backups
assert_ok "setup.sh --module fish --dry-run resolves fish -> 12-tools" \
    env OS_RELEASE_FILE="/dev/null" "${SCRIPT_DIR}/setup.sh" --module fish --dry-run --non-interactive

# Verify --report returns non-zero (never masks failures as exit 0) on a non-AlmaLinux host
if [[ ! -f /etc/server-identity ]]; then
    assert_fail "setup.sh --report returns non-zero when compliance checks fail" \
        env OS_RELEASE_FILE="/dev/null" "${SCRIPT_DIR}/setup.sh" --report
fi

printf '\nResults: passed=%d failed=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
