#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-config.sh: Automated syntax, config, validator, and template tests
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

# Load libraries in clean environment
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

TMP_TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_TEST_DIR"' EXIT

printf '=== 1. Bash Syntax Checks ===\n'
for f in "${SCRIPT_DIR}/setup.sh" "${SCRIPT_DIR}/install.sh" "${SCRIPT_DIR}/lib/"*.sh "${SCRIPT_DIR}/modules/"*.sh "${SCRIPT_DIR}/tests/"*.sh "${SCRIPT_DIR}/templates/profile-aliases.sh"; do
    assert_ok "bash -n ${f#"$SCRIPT_DIR"/}" bash -n "$f"
done

printf '\n=== 2. Configuration Static Validation & Invariants ===\n'
assert_ok "load_configs on default config/" load_configs "${SCRIPT_DIR}/config"
assert_eq "ADMIN_SUDO_NOPASSWD defaults to true (passwordless key-only admin workflow)" "true" "${ADMIN_SUDO_NOPASSWD:-}"
assert_eq "NEOVIM_INSTALL_OFFICIAL defaults to true" "true" "${NEOVIM_INSTALL_OFFICIAL:-}"
assert_eq "NEOVIM_VERSION targets v0.13.0" "v0.13.0" "${NEOVIM_VERSION:-}"
assert_eq "ENABLE_LAZYVIM defaults to true" "true" "${ENABLE_LAZYVIM:-}"
assert_eq "DOCKER_ADD_ADMIN_USER defaults to true" "true" "${DOCKER_ADD_ADMIN_USER:-}"
assert_eq "DOCKER_AUTO_ADD_USERS stays false (non-admin invariant)" "false" "${DOCKER_AUTO_ADD_USERS:-}"
assert_ok "SSH_PREFERRED_PUBKEY_ALGS includes ssh-ed25519, ecdsa, and sk-ssh-ed25519" \
    bash -c "[[ '${SSH_PREFERRED_PUBKEY_ALGS:-}' == *'ssh-ed25519'* && '${SSH_PREFERRED_PUBKEY_ALGS:-}' == *'ecdsa-sha2-nistp256'* && '${SSH_PREFERRED_PUBKEY_ALGS:-}' == *'sk-ssh-ed25519@openssh.com'* ]]"
assert_ok "modules/01-system.sh explicitly installs sudo in core_pkgs" \
    grep -Eq '^[[:space:]]+sudo$' "${SCRIPT_DIR}/modules/01-system.sh"
assert_ok "install.sh header quick-start is plug-and-play without placeholders" \
    bash -c "head -n 20 '${SCRIPT_DIR}/install.sh' | grep -Fq 'main/install.sh' && ! head -n 20 '${SCRIPT_DIR}/install.sh' | grep -Fq '<tag-or-sha>'"

# Negative test: reject command substitution in config file
BAD_CONF="${TMP_TEST_DIR}/bad-exec.conf"
printf 'SERVER_NAME="$(id)"\n' >"$BAD_CONF"
assert_fail "reject command substitution in config file" validate_config_file "$BAD_CONF"

# Negative test: reject backticks in config file
BAD_CONF_BT="${TMP_TEST_DIR}/bad-bt.conf"
printf 'SERVER_NAME="`whoami`"\n' >"$BAD_CONF_BT"
assert_fail "reject backticks in config file" validate_config_file "$BAD_CONF_BT"

# Negative test: reject SELINUX_MODE != enforcing
assert_fail "reject SELINUX_MODE=permissive" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    SELINUX_MODE=permissive
    validate_all_configs
"

# Negative test: reject CRYPTO_POLICY=LEGACY
assert_fail "reject CRYPTO_POLICY=LEGACY" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    CRYPTO_POLICY=LEGACY
    validate_all_configs
"

# Negative test: reject ADMIN_USER=root
assert_fail "reject ADMIN_USER=root" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    ADMIN_USER=root
    validate_all_configs
"

# Negative test: reject DOCKER_AUTO_ADD_USERS=true
assert_fail "reject DOCKER_AUTO_ADD_USERS=true" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    DOCKER_AUTO_ADD_USERS=true
    validate_all_configs
"

# Negative test: reject invalid DOCKER_ADD_ADMIN_USER
assert_fail "reject invalid DOCKER_ADD_ADMIN_USER=maybe" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    DOCKER_ADD_ADMIN_USER=maybe
    validate_all_configs
"

# Negative test: reject invalid SSH_PORT
assert_fail "reject SSH_PORT=99999" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    SSH_PORT=99999
    validate_all_configs
"

# Negative test: reject FIREWALL_ZONE_TARGET=ACCEPT
assert_fail "reject FIREWALL_ZONE_TARGET=ACCEPT" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    FIREWALL_ZONE_TARGET=ACCEPT
    validate_all_configs
"

# Negative test: reject invalid SERVER_DOMAIN
assert_fail "reject invalid SERVER_DOMAIN" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    SERVER_DOMAIN='BAD_DOMAIN!'
    validate_all_configs
"

# Negative test: reject invalid NEOVIM_VERSION
assert_fail "reject invalid NEOVIM_VERSION" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    NEOVIM_VERSION='not-a-semver'
    validate_all_configs
"

# Negative test: reject malformed NEOVIM_SHA256_X86_64
assert_fail "reject malformed NEOVIM_SHA256_X86_64" bash -c "
    source '${SCRIPT_DIR}/lib/logging.sh'
    source '${SCRIPT_DIR}/lib/validation.sh'
    source '${SCRIPT_DIR}/lib/backup.sh'
    source '${SCRIPT_DIR}/lib/common.sh'
    load_configs '${SCRIPT_DIR}/config'
    NEOVIM_SHA256_X86_64='short-hash'
    validate_all_configs
"

printf '\n=== 3. Hostname, Username, SSH Key, and Sudo Validators ===\n'
assert_ok "valid hostname 'stark'" validate_hostname "stark"
assert_ok "valid hostname 'iron-man-01'" validate_hostname "iron-man-01"
assert_fail "reject uppercase hostname" validate_hostname "Stark"
assert_fail "reject hostname with trailing hyphen" validate_hostname "stark-"
assert_ok "valid username 'api-deploy'" validate_username "api-deploy"
assert_fail "reject invalid username 'Bad User'" validate_username "Bad User"

FAKE_PRIV="-----BEGIN OPENSSH PRIVATE KEY-----"
assert_fail "reject private key passed as pubkey" validate_ssh_pubkey "$FAKE_PRIV"
assert_fail "reject malformed pubkey" validate_ssh_pubkey "not-a-valid-key"

if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -q -t ed25519 -N "" -C "test@almalinux-setup" -f "${TMP_TEST_DIR}/id_test"
    VALID_PUBKEY="$(cat "${TMP_TEST_DIR}/id_test.pub")"
    assert_ok "accept valid generated ed25519 public key" validate_ssh_pubkey "$VALID_PUBKEY"
fi

assert_ok "accept safe sudo command /usr/local/bin/app-healthcheck" validate_sudo_command "/usr/local/bin/app-healthcheck"
assert_fail "reject relative sudo command" validate_sudo_command "app-healthcheck"
assert_fail "reject wildcard sudo command" validate_sudo_command "/usr/bin/app-*"
assert_fail "reject shell sudo command /bin/bash" validate_sudo_command "/bin/bash"
assert_fail "reject docker sudo command /usr/bin/docker" validate_sudo_command "/usr/bin/docker"
assert_fail "reject python interpreter /usr/bin/python3.12" validate_sudo_command "/usr/bin/python3.12"
assert_fail "reject editor /usr/bin/nvim" validate_sudo_command "/usr/bin/nvim"
assert_fail "reject tar /usr/bin/tar" validate_sudo_command "/usr/bin/tar"

printf '\n=== 4. Secret Redaction ===\n'
REDACTED_PW="$(redact_secrets 'user=lane password=SuperSecretValue123 ok')"
assert_eq "redact password key=value" "user=lane password=[REDACTED] ok" "$REDACTED_PW"
REDACTED_PK="$(redact_secrets '-----BEGIN OPENSSH PRIVATE KEY----- abc')"
assert_eq "redact private key marker" "[REDACTED_PRIVATE_KEY]" "$REDACTED_PK"

printf '\n=== 5. Template Rendering Completeness ===\n'
render_template "${SCRIPT_DIR}/templates/ssh-hardening.conf" "${TMP_TEST_DIR}/ssh.conf" \
    "SSH_PORT=22" \
    "SSH_ALLOW_GROUPS=ssh-users" \
    "SSH_ALLOW_USERS_DIRECTIVE=# none" \
    "SSH_MAX_AUTH_TRIES=3" \
    "SSH_LOGIN_GRACE_TIME=30" \
    "SSH_MAX_SESSIONS=4" \
    "SSH_MAX_STARTUPS=10:30:60" \
    "SSH_CLIENT_ALIVE_INTERVAL=300" \
    "SSH_CLIENT_ALIVE_COUNT_MAX=2" \
    "SSH_ALLOW_TCP_FORWARDING=no" \
    "SSH_ALLOW_AGENT_FORWARDING=no" \
    "SSH_KEX_ALGORITHMS=mlkem768x25519-sha256,curve25519-sha256" \
    "SSH_CIPHERS=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com" \
    "SSH_MACS=hmac-sha2-512-etm@openssh.com" \
    "SSH_HOSTKEY_ALGORITHMS=ssh-ed25519" \
    "SSH_PUBKEY_ALGORITHMS=ssh-ed25519"
assert_ok "render ssh-hardening.conf cleanly" test -s "${TMP_TEST_DIR}/ssh.conf"
assert_fail "ssh-hardening.conf omits deprecated Protocol 2" grep -Eq '^[[:space:]]*Protocol[[:space:]]+2' "${TMP_TEST_DIR}/ssh.conf"

render_template "${SCRIPT_DIR}/templates/auditd-hardening.rules" "${TMP_TEST_DIR}/audit.rules" \
    "AUDIT_PRIVILEGED_RULES=# none" \
    "AUDIT_SYSCALL_RULES=# none" \
    "AUDIT_FINAL_MODE=# mutable"
assert_ok "render auditd-hardening.rules cleanly" test -s "${TMP_TEST_DIR}/audit.rules"
assert_fail "auditd-hardening.rules does not watch noisy /var/lib/docker/" grep -Fq '/var/lib/docker/' "${TMP_TEST_DIR}/audit.rules"

render_template "${SCRIPT_DIR}/templates/journald-hardening.conf" "${TMP_TEST_DIR}/journald.conf" \
    "JOURNALD_STORAGE=persistent" \
    "JOURNALD_COMPRESS=yes" \
    "JOURNALD_SEAL=yes" \
    "JOURNALD_SYSTEM_MAX_USE=1G" \
    "JOURNALD_SYSTEM_KEEP_FREE=2G" \
    "JOURNALD_SYSTEM_MAX_FILE_SIZE=100M" \
    "JOURNALD_MAX_RETENTION_SEC=30day" \
    "JOURNALD_RATE_LIMIT_INTERVAL=30s" \
    "JOURNALD_RATE_LIMIT_BURST=10000"
assert_ok "render journald-hardening.conf cleanly" test -s "${TMP_TEST_DIR}/journald.conf"

render_template "${SCRIPT_DIR}/templates/rsyslog-remote-tls.conf.example" "${TMP_TEST_DIR}/rsyslog-tls.conf" \
    "RSYSLOG_REMOTE_HOST=logs.example.internal" \
    "RSYSLOG_REMOTE_PORT=6514" \
    "RSYSLOG_REMOTE_CA_CERT=/etc/pki/tls/certs/ca.pem" \
    "RSYSLOG_REMOTE_MTLS_LINES=# server-auth" \
    "RSYSLOG_REMOTE_PERMITTED_PEER=logs.example.internal"
assert_ok "render rsyslog-remote-tls.conf.example cleanly" test -s "${TMP_TEST_DIR}/rsyslog-tls.conf"

render_template "${SCRIPT_DIR}/templates/dnf-automatic.conf" "${TMP_TEST_DIR}/dnf-auto.conf" \
    "DNF_AUTOMATIC_UPGRADE_TYPE=security" \
    "DNF_AUTOMATIC_DOWNLOAD=yes" \
    "DNF_AUTOMATIC_APPLY=yes" \
    "DNF_AUTOMATIC_REBOOT=never" \
    "DNF_AUTOMATIC_REBOOT_COMMAND=shutdown -r +5" \
    "DNF_AUTOMATIC_EMIT_VIA=stdio" \
    "SERVER_NAME=stark"
assert_ok "render dnf-automatic.conf cleanly" test -s "${TMP_TEST_DIR}/dnf-auto.conf"

render_template "${SCRIPT_DIR}/templates/sysctl-hardening.conf" "${TMP_TEST_DIR}/sysctl.conf" \
    "SYSCTL_IP_FORWARD_INT=1" \
    "SYSCTL_RP_FILTER=1"
assert_ok "render sysctl-hardening.conf cleanly" test -s "${TMP_TEST_DIR}/sysctl.conf"

render_template "${SCRIPT_DIR}/templates/fail2ban-sshd.local" "${TMP_TEST_DIR}/f2b.local" \
    "FAIL2BAN_BANTIME=1h" \
    "FAIL2BAN_FINDTIME=10m" \
    "FAIL2BAN_MAXRETRY=5" \
    "FAIL2BAN_IGNOREIP=127.0.0.1/8 ::1" \
    "FAIL2BAN_BANACTION=firewallcmd-rich-rules" \
    "SSH_PORT=22"
assert_ok "render fail2ban-sshd.local cleanly" test -s "${TMP_TEST_DIR}/f2b.local"

render_template "${SCRIPT_DIR}/templates/sudoers-admin" "${TMP_TEST_DIR}/sudoers" \
    "ADMIN_USER=lane" \
    "ADMIN_SUDO_SPEC=ALL"
assert_ok "render sudoers-admin cleanly" test -s "${TMP_TEST_DIR}/sudoers"

render_template "${SCRIPT_DIR}/templates/docker-daemon.json" "${TMP_TEST_DIR}/daemon.json" \
    "DOCKER_ICC=false" \
    "DOCKER_NO_NEW_PRIVILEGES=true" \
    "DOCKER_LIVE_RESTORE=true" \
    "DOCKER_USERLAND_PROXY=false" \
    "DOCKER_SELINUX_ENABLED=true" \
    "DOCKER_LOG_MAX_SIZE=20m" \
    "DOCKER_LOG_MAX_FILE=5"
if command -v jq >/dev/null 2>&1; then
    assert_ok "rendered docker-daemon.json is valid JSON" jq empty "${TMP_TEST_DIR}/daemon.json"
else
    assert_ok "render docker-daemon.json cleanly" test -s "${TMP_TEST_DIR}/daemon.json"
fi

# Negative template test: unreplaced placeholder must fail
assert_fail "render_template fails on unreplaced placeholder" \
    render_template "${SCRIPT_DIR}/templates/sudoers-admin" "${TMP_TEST_DIR}/sudoers-bad" "ADMIN_USER=lane"

printf '\n=== 6. CLI Interface Checks ===\n'
assert_ok "setup.sh --help" "${SCRIPT_DIR}/setup.sh" --help
assert_ok "setup.sh --version" "${SCRIPT_DIR}/setup.sh" --version
assert_ok "setup.sh --list-modules" "${SCRIPT_DIR}/setup.sh" --list-modules
assert_fail "setup.sh rejects unknown option" "${SCRIPT_DIR}/setup.sh" --does-not-exist
assert_fail "setup.sh rejects unknown module" "${SCRIPT_DIR}/setup.sh" --module nonexistent

printf '\n=== 7. One-Shot Runner (install.sh) Checks ===\n'
assert_ok "install.sh --installer-help" "${SCRIPT_DIR}/install.sh" --installer-help
assert_ok "install.sh --installer-version" "${SCRIPT_DIR}/install.sh" --installer-version
assert_fail "install.sh rejects invalid repo" "${SCRIPT_DIR}/install.sh" --repo "bad repo;rm" --version
assert_fail "install.sh rejects path-traversal ref" "${SCRIPT_DIR}/install.sh" --ref "../etc" --version
assert_fail "install.sh rejects malformed sha256" "${SCRIPT_DIR}/install.sh" --sha256 "not-a-hash" --version

# Build a clean local tarball of this repo and test SHA-256 verification + ephemeral & --keep modes
TEST_TARBALL="${TMP_TEST_DIR}/almalinux-setup-test.tar.gz"
tar --exclude='.git' -czf "$TEST_TARBALL" -C "$(dirname "$SCRIPT_DIR")" "$(basename "$SCRIPT_DIR")"
TEST_SHA="$(sha256sum "$TEST_TARBALL" | awk '{print $1}')"
BAD_TEST_SHA="0000000000000000000000000000000000000000000000000000000000000000"

assert_fail "install.sh aborts on SHA-256 mismatch" \
    "${SCRIPT_DIR}/install.sh" --archive "$TEST_TARBALL" --sha256 "$BAD_TEST_SHA" --version
assert_ok "install.sh works plug-and-play without --sha256 by default" \
    "${SCRIPT_DIR}/install.sh" --archive "$TEST_TARBALL" --version
assert_fail "install.sh --strict fails closed when --sha256 omitted" \
    "${SCRIPT_DIR}/install.sh" --strict --archive "$TEST_TARBALL" --version
assert_fail "install.sh --strict fails closed on mutable --ref main" \
    "${SCRIPT_DIR}/install.sh" --strict --ref main --sha256 "$TEST_SHA" --version
assert_ok "install.sh keeps --allow-unverified compatibility flag" \
    "${SCRIPT_DIR}/install.sh" --archive "$TEST_TARBALL" --allow-unverified --version
assert_ok "install.sh runs setup.sh ephemerally (default mode leaves nothing behind)" \
    "${SCRIPT_DIR}/install.sh" --archive "$TEST_TARBALL" --sha256 "$TEST_SHA" --install-dir "${TMP_TEST_DIR}/should-not-exist" --version
assert_fail "ephemeral mode did not create install-dir" test -e "${TMP_TEST_DIR}/should-not-exist"
assert_ok "install.sh --keep installs cleanly from verified tarball" \
    "${SCRIPT_DIR}/install.sh" --keep --archive "$TEST_TARBALL" --sha256 "$TEST_SHA" --no-symlink --install-dir "${TMP_TEST_DIR}/inst-ok"
assert_ok "installed setup.sh works after --keep extraction" "${TMP_TEST_DIR}/inst-ok/setup.sh" --version

printf '\nResults: passed=%d failed=%d\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
