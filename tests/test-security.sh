#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-security.sh: Security control unit tests (firewall, SSH, audit,
#                         Herdr, Docker, rollback trap, RBAC, confirm_action)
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

# shellcheck source=../lib/logging.sh
source "${SCRIPT_DIR}/lib/logging.sh"
# shellcheck source=../lib/validation.sh
source "${SCRIPT_DIR}/lib/validation.sh"
# shellcheck source=../lib/backup.sh
source "${SCRIPT_DIR}/lib/backup.sh"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"

# Override chown inside isolated non-root test run
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    chown() { return 0; }
fi

printf '=== 1. Non-Interactive Destructive Confirmation Refusal ===\n'
assert_ok "confirm_action allows default_yes=true in non-interactive mode" confirm_action "Safe default?" "true"
assert_fail "confirm_action refuses default_yes=false in non-interactive mode" confirm_action "Delete user home?" "false"

printf '\n=== 2. Strict Firewall Allowlist Reconciliation (Mocked firewall-cmd) ===\n'
FW_STATE="${TMP_DIR}/fw-state"
mkdir -p "${FW_STATE}" "${TMP_DIR}/bin"
printf 'ACCEPT\n' >"${FW_STATE}/perm_target"
printf 'ssh\ncockpit\nmdns\npostgresql\n' >"${FW_STATE}/perm_services"
printf '5432/tcp\n2375/tcp\n' >"${FW_STATE}/perm_ports"
printf 'ssh\ncockpit\nmdns\npostgresql\n' >"${FW_STATE}/rt_services"
printf '5432/tcp\n2375/tcp\n9999/tcp\n' >"${FW_STATE}/rt_ports"

cat >"${TMP_DIR}/bin/firewall-cmd" <<'MOCKFW'
#!/usr/bin/env bash
set -euo pipefail
state="${FW_STATE_DIR:?}"
perm=0
action=""
arg=""
for a in "$@"; do
    case "$a" in
        --permanent) perm=1 ;;
        --reload) action="reload" ;;
        --get-target) action="get-target" ;;
        --set-target=*) action="set-target"; arg="${a#*=}" ;;
        --list-services) action="list-services" ;;
        --list-ports) action="list-ports" ;;
        --list-forward-ports) action="list-forward-ports" ;;
        --list-protocols) action="list-protocols" ;;
        --query-service=*) action="query-service"; arg="${a#*=}" ;;
        --add-service=*) action="add-service"; arg="${a#*=}" ;;
        --remove-service=*) action="remove-service"; arg="${a#*=}" ;;
        --query-port=*) action="query-port"; arg="${a#*=}" ;;
        --add-port=*) action="add-port"; arg="${a#*=}" ;;
        --remove-port=*) action="remove-port"; arg="${a#*=}" ;;
    esac
done
sf="${state}/rt_services"; pf="${state}/rt_ports"
if [[ "$perm" -eq 1 ]]; then sf="${state}/perm_services"; pf="${state}/perm_ports"; fi
case "$action" in
    reload)
        cp "${state}/perm_services" "${state}/rt_services"
        cp "${state}/perm_ports" "${state}/rt_ports"
        ;;
    get-target) cat "${state}/perm_target" ;;
    set-target) printf '%s\n' "$arg" >"${state}/perm_target" ;;
    list-services) tr '\n' ' ' <"$sf" | sed 's/ $//'; echo ;;
    list-ports) tr '\n' ' ' <"$pf" | sed 's/ $//'; echo ;;
    list-forward-ports|list-protocols) ;;
    query-service) grep -Fxq "$arg" "$sf" ;;
    add-service) grep -Fxq "$arg" "$sf" || printf '%s\n' "$arg" >>"$sf" ;;
    remove-service) grep -Fxv "$arg" "$sf" >"${sf}.tmp" || true; mv "${sf}.tmp" "$sf" ;;
    query-port) grep -Fxq "$arg" "$pf" ;;
    add-port) grep -Fxq "$arg" "$pf" || printf '%s\n' "$arg" >>"$pf" ;;
    remove-port) grep -Fxv "$arg" "$pf" >"${pf}.tmp" || true; mv "${pf}.tmp" "$pf" ;;
esac
MOCKFW
chmod +x "${TMP_DIR}/bin/firewall-cmd"

# shellcheck source=../modules/06-firewall.sh
source "${SCRIPT_DIR}/modules/06-firewall.sh"

ORIG_PATH="$PATH"
export PATH="${TMP_DIR}/bin:${ORIG_PATH}"
export FW_STATE_DIR="${FW_STATE}"

assert_ok "firewall_reconcile_zone succeeds" firewall_reconcile_zone "public" "default" "ssh http https" "2222/tcp"
assert_eq "zone target tightened from ACCEPT to default" "default" "$(cat "${FW_STATE}/perm_target")"
assert_fail "unauthorized service 'cockpit' removed" grep -Fxq "cockpit" "${FW_STATE}/rt_services"
assert_fail "unauthorized service 'postgresql' removed" grep -Fxq "postgresql" "${FW_STATE}/rt_services"
assert_fail "unauthorized port '5432/tcp' removed" grep -Fxq "5432/tcp" "${FW_STATE}/rt_ports"
assert_fail "unauthorized port '2375/tcp' removed" grep -Fxq "2375/tcp" "${FW_STATE}/rt_ports"
assert_fail "stale runtime-only port '9999/tcp' eliminated by reload" grep -Fxq "9999/tcp" "${FW_STATE}/rt_ports"
assert_ok "allowed service 'ssh' preserved" grep -Fxq "ssh" "${FW_STATE}/rt_services"
assert_ok "allowed service 'https' added" grep -Fxq "https" "${FW_STATE}/rt_services"
assert_ok "allowed SSH port '2222/tcp' added" grep -Fxq "2222/tcp" "${FW_STATE}/rt_ports"

export PATH="${ORIG_PATH}"

# Test live SSH port detection from $SSH_CONNECTION
DETECTED_PORTS="$(SSH_CONNECTION="203.0.113.5 54321 198.51.100.10 2222" SSH_PORT="22" detect_active_ssh_ports)"
assert_ok "detect_active_ssh_ports captures live SSH_CONNECTION port 2222" grep -Fxq "2222" <<<"$DETECTED_PORTS"
assert_ok "detect_active_ssh_ports captures configured SSH_PORT 22" grep -Fxq "22" <<<"$DETECTED_PORTS"

printf '\n=== 3. SSH StrictModes Permission Gate & sshd -T Verification ===\n'
# shellcheck source=../modules/04-ssh.sh
source "${SCRIPT_DIR}/modules/04-ssh.sh"

FAKE_HOME="${TMP_DIR}/fake-lane"
mkdir -p "${FAKE_HOME}/.ssh"
if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -q -t ed25519 -N "" -C "lane@test" -f "${TMP_DIR}/lane_key"
    cp "${TMP_DIR}/lane_key.pub" "${FAKE_HOME}/.ssh/authorized_keys"
else
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lane@test\n' >"${FAKE_HOME}/.ssh/authorized_keys"
fi

chmod 0750 "${FAKE_HOME}"
chmod 0700 "${FAKE_HOME}/.ssh"
chmod 0600 "${FAKE_HOME}/.ssh/authorized_keys"
assert_ok "accept StrictModes-compliant home/0700/0600 permissions" verify_ssh_key_permissions "lane" "${FAKE_HOME}"

chmod 0775 "${FAKE_HOME}"
assert_fail "reject group-writable home directory (0775)" verify_ssh_key_permissions "lane" "${FAKE_HOME}"
chmod 0750 "${FAKE_HOME}"

chmod 0755 "${FAKE_HOME}/.ssh"
assert_fail "reject overly permissive .ssh directory (0755)" verify_ssh_key_permissions "lane" "${FAKE_HOME}"
chmod 0700 "${FAKE_HOME}/.ssh"

chmod 0644 "${FAKE_HOME}/.ssh/authorized_keys"
assert_fail "reject overly permissive authorized_keys (0644)" verify_ssh_key_permissions "lane" "${FAKE_HOME}"
chmod 0600 "${FAKE_HOME}/.ssh/authorized_keys"

GOOD_SSHD_T="$(cat <<'EOF'
port 22
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
permitemptypasswords no
pubkeyauthentication yes
authenticationmethods publickey
x11forwarding no
permituserenvironment no
maxauthtries 3
logingracetime 30
allowgroups ssh-users
EOF
)"
assert_ok "verify_sshd_effective_config accepts complete hardened sshd -T" verify_sshd_effective_config "$GOOD_SSHD_T" 22 3 30 "ssh-users"
BAD_SSHD_T="${GOOD_SSHD_T/authenticationmethods publickey/authenticationmethods any}"
assert_fail "verify_sshd_effective_config rejects authenticationmethods any" verify_sshd_effective_config "$BAD_SSHD_T" 22 3 30 "ssh-users"

printf '\n=== 4. Automatic Rollback on Simulated Module Failure ===\n'
RB_TARGET="${TMP_DIR}/rb-existing.conf"
RB_NEW="${TMP_DIR}/rb-created.conf"
printf 'PRE_FAILURE_STATE\n' >"$RB_TARGET"

assert_fail "simulated module failure exits non-zero and triggers ERR-trap rollback" bash -c "
    set -Eeuo pipefail
    export NO_COLOR=1
    export BACKUP_BASE_DIR='${TMP_DIR}/rb-backups'
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    if [[ \${EUID:-\$(id -u)} -ne 0 ]]; then chown() { return 0; }; fi
    setup_traps
    init_backup_session
    _ROLLBACK_ON_ERROR=1
    f1=\$(mktemp); printf 'CORRUPTED\n' >\"\$f1\"
    write_file_atomic \"\$f1\" '${RB_TARGET}' 0644 root:root
    write_file_atomic \"\$f1\" '${RB_NEW}' 0644 root:root
    rm -f \"\$f1\"
    simulated_failing_module() { return 5; }
    simulated_failing_module
"
assert_eq "ERR-trap rollback restored modified file" "PRE_FAILURE_STATE" "$(cat "$RB_TARGET")"
assert_fail "ERR-trap rollback deleted newly created file" test -e "$RB_NEW"

printf '\n=== 5. Conditional Auditd Watch Path Filtering ===\n'
# shellcheck source=../modules/09-audit.sh
source "${SCRIPT_DIR}/modules/09-audit.sh"
AUDIT_ROOT="${TMP_DIR}/fake-root"
mkdir -p "${AUDIT_ROOT}/etc"
touch "${AUDIT_ROOT}/etc/passwd"
AUDIT_RULES="${TMP_DIR}/test.rules"
cat >"$AUDIT_RULES" <<'EOF'
-w /etc/passwd -p wa -k identity
-w /usr/bin/docker -p x -k docker_exec
EOF
filter_existing_audit_watch_rules "$AUDIT_RULES" "$AUDIT_ROOT"
assert_ok "existing watch path /etc/passwd kept active" grep -Fxq -- "-w /etc/passwd -p wa -k identity" "$AUDIT_RULES"
assert_ok "absent watch path /usr/bin/docker safely commented out" grep -Fxq -- "# [path absent] -w /usr/bin/docker -p x -k docker_exec" "$AUDIT_RULES"

printf '\n=== 6. Herdr Origin & SHA-256 Integrity Guards ===\n'
# shellcheck source=../modules/12-tools.sh
source "${SCRIPT_DIR}/modules/12-tools.sh"
GOOD_BIN="${TMP_DIR}/herdr-fake"
printf 'herdr-binary-payload\n' >"$GOOD_BIN"
GOOD_SHA="$(sha256sum "$GOOD_BIN" | awk '{print $1}')"
BAD_SHA="0000000000000000000000000000000000000000000000000000000000000000"
assert_ok "accept official GitHub Herdr URL + valid 64-hex SHA" validate_herdr_release_metadata "https://github.com/herdrdev/herdr/releases/download/v0.9.5/herdr-linux-x86_64" "$GOOD_SHA"
assert_fail "reject untrusted Herdr download domain" validate_herdr_release_metadata "https://evil.example/herdr-linux-x86_64" "$GOOD_SHA"
assert_fail "reject malformed SHA-256 digest" validate_herdr_release_metadata "https://github.com/herdrdev/herdr/releases/download/v0.9.5/herdr-linux-x86_64" "not-a-sha"
assert_ok "verify_binary_sha256 passes on matching payload" verify_binary_sha256 "$GOOD_BIN" "$GOOD_SHA"
assert_fail "verify_binary_sha256 rejects tampered payload" verify_binary_sha256 "$GOOD_BIN" "$BAD_SHA"

printf '\n=== 7. Docker TCP Exposure Check ===\n'
# shellcheck source=../modules/13-containers.sh
source "${SCRIPT_DIR}/modules/13-containers.sh"
SAFE_DJ="${TMP_DIR}/safe-daemon.json"
BAD_DJ="${TMP_DIR}/bad-daemon.json"
printf '{"icc": false, "no-new-privileges": true}\n' >"$SAFE_DJ"
printf '{"hosts": ["tcp://0.0.0.0:2375"]}\n' >"$BAD_DJ"
assert_ok "accept hardened daemon.json without TCP listener" verify_docker_no_tcp_exposure "$SAFE_DJ"
assert_fail "reject daemon.json exposing TCP 2375" verify_docker_no_tcp_exposure "$BAD_DJ"

printf '\n=== 8. Identity SERVER_DOMAIN FQDN & Users RBAC Safety ===\n'
# shellcheck source=../modules/02-identity.sh
source "${SCRIPT_DIR}/modules/02-identity.sh"
# shellcheck source=../modules/03-users.sh
source "${SCRIPT_DIR}/modules/03-users.sh"

FQDN_FILE="${TMP_DIR}/server-identity-fqdn"
SERVER_DOMAIN="prod.internal" ensure_server_identity "$FQDN_FILE" "shuri" "false" >/dev/null
assert_eq "FQDN hostname constructed from NAME + SERVER_DOMAIN" "shuri.prod.internal" "$(awk -F= '$1=="HOSTNAME"{print $2}' "$FQDN_FILE")"
SERVER_DOMAIN="other.internal" ensure_server_identity "$FQDN_FILE" "vision" "false" >/dev/null
assert_eq "existing FQDN hostname preserved on re-run" "shuri.prod.internal" "$(awk -F= '$1=="HOSTNAME"{print $2}' "$FQDN_FILE")"

assert_fail "create_user rejects privileged group 'wheel'" create_user "app-bot" "" "wheel" "false"
assert_fail "create_user rejects root-equivalent group 'docker'" create_user "app-bot" "" "docker" "false"

# Exact-match revoke test using awk logic directly against sample sudoers file
SAMPLE_SUDO="${TMP_DIR}/sample-sudoers"
cat >"$SAMPLE_SUDO" <<'EOF'
# Managed
Defaults:app use_pty
app ALL=(root) NOEXEC: /usr/local/bin/app
app ALL=(root) NOEXEC: /usr/local/bin/app-reload
EOF
awk -v cmd="/usr/local/bin/app" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ || /^[[:space:]]*Defaults/ { print; next }
    $NF == cmd { next }
    { print }
' "$SAMPLE_SUDO" >"${SAMPLE_SUDO}.out"
assert_fail "exact revoke removes /usr/local/bin/app" grep -Fqx "app ALL=(root) NOEXEC: /usr/local/bin/app" "${SAMPLE_SUDO}.out"
assert_ok "exact revoke preserves /usr/local/bin/app-reload" grep -Fqx "app ALL=(root) NOEXEC: /usr/local/bin/app-reload" "${SAMPLE_SUDO}.out"

printf '\n=== 9. Interactive SSH Public Key Prompt (Retry, Default & Rejection) ===\n'
PROMPT_KEY_LINE="$(cat "${FAKE_HOME}/.ssh/authorized_keys")"
PROMPT_RESULT="$(printf 'ssh-ed25519 AAAA...\n%s\n' "$PROMPT_KEY_LINE" | prompt_for_ssh_pubkey "lane" 3 2>/dev/null)"
assert_eq "prompt_for_ssh_pubkey retries after malformed key and accepts valid key" "$PROMPT_KEY_LINE" "$PROMPT_RESULT"
PROMPT_DEFAULT_RESULT="$(printf '\n' | prompt_for_ssh_pubkey "lane" 2 "$PROMPT_KEY_LINE" "/root/.ssh/authorized_keys" 2>/dev/null)"
assert_eq "prompt_for_ssh_pubkey accepts Enter to reuse detected default key" "$PROMPT_KEY_LINE" "$PROMPT_DEFAULT_RESULT"
assert_fail "prompt_for_ssh_pubkey rejects private key and fails on exhaustion" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    source '${SCRIPT_DIR}/modules/03-users.sh'
    printf '-----BEGIN OPENSSH PRIVATE KEY-----\n' | prompt_for_ssh_pubkey lane 2
"

printf '\n=== 10. Regression: sudo secure_path & Interactive Admin User Prompt ===\n'
STRIPPED_PATH_RESULT="$(env PATH=/sbin:/bin:/usr/sbin:/usr/bin bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    printf '%s' \"\$PATH\"
")"
assert_ok "lib/common.sh restores /usr/local/bin when stripped by sudo secure_path" grep -Fq "/usr/local/bin" <<<"$STRIPPED_PATH_RESULT"

ADMIN_DEFAULT="$(printf '\n' | prompt_for_admin_user "lane" 2 2>/dev/null)"
assert_eq "prompt_for_admin_user keeps default 'lane' on Enter" "lane" "$ADMIN_DEFAULT"
ADMIN_CUSTOM="$(printf 'root\njeremy\n' | prompt_for_admin_user "lane" 3 2>/dev/null)"
assert_eq "prompt_for_admin_user rejects 'root' and accepts custom username" "jeremy" "$ADMIN_CUSTOM"

printf '\nResults: passed=%d failed=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
