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
printf '4444/tcp\n' >"${FW_STATE}/perm_source_ports"
printf 'yes\n' >"${FW_STATE}/perm_masquerade"
printf 'yes\n' >"${FW_STATE}/perm_icmp_inv"
printf 'ssh\ncockpit\nmdns\npostgresql\n' >"${FW_STATE}/rt_services"
printf '5432/tcp\n2375/tcp\n9999/tcp\n' >"${FW_STATE}/rt_ports"
printf '4444/tcp\n' >"${FW_STATE}/rt_source_ports"
printf 'yes\n' >"${FW_STATE}/rt_masquerade"
printf 'yes\n' >"${FW_STATE}/rt_icmp_inv"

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
        --list-source-ports) action="list-source-ports" ;;
        --remove-source-port=*) action="remove-source-port"; arg="${a#*=}" ;;
        --list-forward-ports) action="list-forward-ports" ;;
        --list-protocols) action="list-protocols" ;;
        --list-icmp-blocks) action="list-icmp-blocks" ;;
        --query-icmp-block-inversion) action="query-icmp-inv" ;;
        --remove-icmp-block-inversion) action="remove-icmp-inv" ;;
        --list-rich-rules) action="list-rich-rules" ;;
        --list-sources) action="list-sources" ;;
        --zone=*) zname="${a#*=}" ;;
        --get-zones) action="get-zones" ;;
        --get-active-zones) action="get-active-zones" ;;
        --get-policies) action="get-policies" ;;
        --get-active-policies) action="get-active-policies" ;;
        --info-policy=*) action="info-policy"; arg="${a#*=}" ;;
        --get-all-rules) action="direct-rules" ;;
        --query-masquerade) action="query-masquerade" ;;
        --remove-masquerade) action="remove-masquerade" ;;
        --query-service=*) action="query-service"; arg="${a#*=}" ;;
        --add-service=*) action="add-service"; arg="${a#*=}" ;;
        --remove-service=*) action="remove-service"; arg="${a#*=}" ;;
        --query-port=*) action="query-port"; arg="${a#*=}" ;;
        --add-port=*) action="add-port"; arg="${a#*=}" ;;
        --remove-port=*) action="remove-port"; arg="${a#*=}" ;;
    esac
done
sf="${state}/rt_services"; pf="${state}/rt_ports"; spf="${state}/rt_source_ports"; mf="${state}/rt_masquerade"; ivf="${state}/rt_icmp_inv"
if [[ "$perm" -eq 1 ]]; then sf="${state}/perm_services"; pf="${state}/perm_ports"; spf="${state}/perm_source_ports"; mf="${state}/perm_masquerade"; ivf="${state}/perm_icmp_inv"; fi
case "$action" in
    reload)
        cp "${state}/perm_services" "${state}/rt_services"
        cp "${state}/perm_ports" "${state}/rt_ports"
        cp "${state}/perm_source_ports" "${state}/rt_source_ports"
        cp "${state}/perm_masquerade" "${state}/rt_masquerade"
        cp "${state}/perm_icmp_inv" "${state}/rt_icmp_inv"
        ;;
    get-target) cat "${state}/perm_target" ;;
    set-target) printf '%s\n' "$arg" >"${state}/perm_target" ;;
    list-services) tr '\n' ' ' <"$sf" | sed 's/ $//'; echo ;;
    list-ports) tr '\n' ' ' <"$pf" | sed 's/ $//'; echo ;;
    list-source-ports) tr '\n' ' ' <"$spf" | sed 's/ $//'; echo ;;
    remove-source-port) grep -Fxv "$arg" "$spf" >"${spf}.tmp" || true; mv "${spf}.tmp" "$spf" ;;
    query-masquerade) grep -Fxq "yes" "$mf" ;;
    remove-masquerade) printf 'no\n' >"$mf" ;;
    query-icmp-inv) grep -Fxq "yes" "$ivf" ;;
    remove-icmp-inv) printf 'no\n' >"$ivf" ;;
    get-zones) printf 'public trusted docker\n' ;;
    list-forward-ports|list-protocols|list-icmp-blocks|direct-rules) ;;
    list-rich-rules)
        if [[ "$perm" -eq 1 ]]; then
            printf 'rule family="ipv4" source address="198.51.100.2/32" accept\n'
        fi
        ;;
    list-sources)
        if [[ "${zname:-}" == "trusted" ]]; then
            printf '198.51.100.0/24\n'
        fi
        ;;
    get-active-zones)
        printf 'public\n  interfaces: eth0\ntrusted\n  sources: 198.51.100.0/24\ndocker\n  interfaces: docker0\n'
        ;;
    get-policies)
        printf 'allow-host-ipv6 docker-forwarding gateway-dmz-to-HOST gateway-lan-to-HOST gateway-lan-to-work gateway-lan-to-world gateway-world-to-HOST custom-allow\n'
        ;;
    get-active-policies)
        printf 'allow-host-ipv6\n  ingress-zones: ANY\n  egress-zones: HOST\ncustom-allow\n  ingress-zones: ANY\n  egress-zones: HOST\n'
        ;;
    info-policy)
        if [[ "$arg" == gateway-* ]]; then
            printf '%s\n  target: CONTINUE\n  ingress-zones: external public\n  egress-zones: HOST\n  services: dhcpv6-client\n' "$arg"
        else
            printf '%s (active)\n  target: ACCEPT\n  ingress-zones: ANY\n  egress-zones: HOST\n  services: http\n' "$arg"
        fi
        ;;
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

_fw_reset_report_buffers
assert_ok "firewall_reconcile_zone succeeds" firewall_reconcile_zone "public" "default" "ssh http https" "2222/tcp"
assert_eq "zone target tightened from ACCEPT to default" "default" "$(cat "${FW_STATE}/perm_target")"
assert_fail "unauthorized service 'cockpit' removed" grep -Fxq "cockpit" "${FW_STATE}/rt_services"
assert_fail "unauthorized service 'postgresql' removed" grep -Fxq "postgresql" "${FW_STATE}/rt_services"
assert_fail "unauthorized port '5432/tcp' removed" grep -Fxq "5432/tcp" "${FW_STATE}/rt_ports"
assert_fail "unauthorized port '2375/tcp' removed" grep -Fxq "2375/tcp" "${FW_STATE}/rt_ports"
assert_fail "unauthorized source-port '4444/tcp' removed" grep -Fxq "4444/tcp" "${FW_STATE}/rt_source_ports"
assert_eq "unauthorized masquerade disabled on public zone" "no" "$(cat "${FW_STATE}/rt_masquerade")"
assert_eq "unexpected icmp-block-inversion disabled on public zone" "no" "$(cat "${FW_STATE}/rt_icmp_inv")"
assert_fail "stale runtime-only port '9999/tcp' eliminated by reload" grep -Fxq "9999/tcp" "${FW_STATE}/rt_ports"
assert_ok "allowed service 'ssh' preserved" grep -Fxq "ssh" "${FW_STATE}/rt_services"
assert_ok "allowed service 'https' added" grep -Fxq "https" "${FW_STATE}/rt_services"
assert_ok "allowed SSH port '2222/tcp' added" grep -Fxq "2222/tcp" "${FW_STATE}/rt_ports"
assert_ok "firewall_add_port adds valid port 8443/tcp" firewall_add_port "8443/tcp" "public"
assert_ok "firewall_add_port persisted 8443/tcp" grep -Fxq "8443/tcp" "${FW_STATE}/rt_ports"
assert_ok "firewall_remove_port removes 8443/tcp" firewall_remove_port "8443/tcp" "public"
assert_fail "firewall_remove_port removed 8443/tcp" grep -Fxq "8443/tcp" "${FW_STATE}/rt_ports"
assert_ok "firewall_audit_extended_state audits active zones, sources, rich rules, policies" firewall_audit_extended_state "public"
assert_ok "firewall audit recorded permanent rich-rule limitation" grep -Fq "Permanent rich-rule not auto-pruned" <<<"${_FW_LIMITATIONS_LOG[*]}"
assert_ok "firewall audit recorded source-based zone precedence limitation" grep -Fq "Source bindings in zone 'trusted'" <<<"${_FW_LIMITATIONS_LOG[*]}"
assert_ok "firewall audit recorded permanent non-default zone source binding" grep -Fq "Permanent zone 'trusted' source bindings" <<<"${_FW_LIMITATIONS_LOG[*]}"
assert_ok "firewall audit recorded blocking finding for non-default active zone 'trusted'" grep -Fq "Active non-default zone 'trusted'" <<<"${_FW_AUDIT_BLOCKERS[*]}"
assert_ok "firewall audit inspected active custom policy 'custom-allow' and flagged blocker" grep -Fq "Custom active firewalld policy 'custom-allow'" <<<"${_FW_AUDIT_BLOCKERS[*]}"
assert_fail "firewall audit ignores disabled firewalld 2.4 gateway-* policies as blockers" grep -Fq "gateway-world-to-HOST" <<<"${_FW_AUDIT_BLOCKERS[*]}"
assert_fail "firewall audit ignores disabled firewalld 2.4 gateway-dmz-to-HOST as blocker" grep -Fq "gateway-dmz-to-HOST" <<<"${_FW_AUDIT_BLOCKERS[*]}"
assert_ok "firewall audit records inactive gateway policy transparently in kept log" grep -Fq "inactive/disabled: gateway-world-to-HOST" <<<"${_FW_KEPT_LOG[*]}"
assert_ok "firewall audit recorded blocker for unpruned permanent permissive rich-rule" grep -Fq "Permanent permissive rich-rule in zone 'public'" <<<"${_FW_AUDIT_BLOCKERS[*]}"

# Test nftables audit: Docker 28+ raw tables allowed under Docker/compat, rogue tables fail closed
cat >"${TMP_DIR}/bin/nft" <<'MOCKNFT'
#!/usr/bin/env bash
if [[ "${1:-}" == "list" && "${2:-}" == "tables" ]]; then
    printf 'table inet firewalld\ntable ip filter\ntable ip nat\ntable ip raw\ntable ip6 filter\ntable ip6 nat\ntable ip6 raw\n'
    if [[ "${NFT_INCLUDE_ROGUE:-0}" -eq 1 ]]; then
        printf 'table inet rogue_bypass\n'
    fi
elif [[ "${1:-}" == "list" && "${2:-}" == "table" ]]; then
    printf 'table inet rogue_bypass {\n  chain input {\n    accept\n  }\n}\n'
fi
MOCKNFT
chmod +x "${TMP_DIR}/bin/nft"

_fw_reset_report_buffers
NFT_INCLUDE_ROGUE=0 firewall_audit_extended_state "public" >/dev/null 2>&1 || true
assert_fail "firewall audit allows Docker 28+ table ip raw / ip6 raw without nftables blocker" \
    grep -Fq "Unmanaged external nftables table" <<<"${_FW_AUDIT_BLOCKERS[*]}"
assert_ok "firewall audit records Docker raw table under controlled Docker/compat" \
    grep -Fq "nftables (Docker/compat): table ip raw" <<<"${_FW_CONTROLLED_LOG[*]}"

_fw_reset_report_buffers
NFT_INCLUDE_ROGUE=1 firewall_audit_extended_state "public" >/dev/null 2>&1 || true
assert_ok "firewall audit flags unmanaged external nftables table as blocker" \
    grep -Fq "Unmanaged external nftables table 'table inet rogue_bypass'" <<<"${_FW_AUDIT_BLOCKERS[*]}"

# Test firewall rollback tracks absent <zone>.xml so newly created zone XML is removed on rollback
FW_RB_ROOT="${TMP_DIR}/fake-etc-firewalld"
mkdir -p "${FW_RB_ROOT}/zones"
printf 'FirewallBackend=nftables\n' >"${FW_RB_ROOT}/firewalld.conf"
BACKUP_SESSION_DIR=""
init_backup_session
assert_ok "backup_firewall_zone_files records absent public.xml for rollback" \
    backup_firewall_zone_files "public" "${FW_RB_ROOT}"
printf '<zone><service name="ssh"/></zone>\n' >"${FW_RB_ROOT}/zones/public.xml"
assert_ok "newly created public.xml exists before rollback" test -f "${FW_RB_ROOT}/zones/public.xml"
assert_ok "rollback_session succeeds for firewall zone XML" rollback_session "$BACKUP_SESSION_DIR"
assert_fail "rollback removes newly created public.xml that did not exist pre-run" test -e "${FW_RB_ROOT}/zones/public.xml"

# Test primary network interface detection via mocked ip command
cat >"${TMP_DIR}/bin/ip" <<'MOCKIP'
#!/usr/bin/env bash
printf 'default via 198.51.100.1 dev ens3 proto static\n'
MOCKIP
chmod +x "${TMP_DIR}/bin/ip"
assert_eq "detect_primary_network_interface extracts primary dev" "ens3" "$(detect_primary_network_interface)"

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
usepam yes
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
BAD_PAM_T="${GOOD_SSHD_T/usepam yes/usepam no}"
assert_fail "verify_sshd_effective_config rejects usepam no" verify_sshd_effective_config "$BAD_PAM_T" 22 3 30 "ssh-users"

# Test PAM /etc/pam.d/sshd verification
GOOD_PAM="${TMP_DIR}/pam-sshd-good"
cat >"$GOOD_PAM" <<'EOF'
auth       substack     password-auth
account    required     pam_nologin.so
account    include      password-auth
session    include      password-auth
EOF
BAD_PAM="${TMP_DIR}/pam-sshd-bad"
printf 'auth required pam_deny.so\n' >"$BAD_PAM"
assert_ok "verify_sshd_pam_config accepts valid PAM stack" verify_sshd_pam_config "$GOOD_PAM"
assert_fail "verify_sshd_pam_config rejects stack missing account/session" verify_sshd_pam_config "$BAD_PAM"
assert_fail "verify_sshd_pam_config rejects missing PAM file" verify_sshd_pam_config "${TMP_DIR}/nonexistent-pam"

# Test PubkeyAcceptedAlgorithms anti-lockout gate for Ed25519, ECDSA, FIDO2 (sk-*), and RSA
AK_ED="${TMP_DIR}/ak-ed25519"
AK_ECDSA="${TMP_DIR}/ak-ecdsa"
AK_SK="${TMP_DIR}/ak-sk"
AK_RSA="${TMP_DIR}/ak-rsa"
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@ed\n' >"$AK_ED"
printf 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDummyKeyData test@ecdsa\n' >"$AK_ECDSA"
printf 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIDummyKeyData test@sk\n' >"$AK_SK"
printf 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyKeyData test@rsa\n' >"$AK_RSA"
FULL_PUBKEY_ALGS="ssh-ed25519,sk-ssh-ed25519@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"
NARROW_PUBKEY_ALGS="ssh-ed25519,rsa-sha2-512,rsa-sha2-256"

assert_ok "verify_admin_key_alg_permitted accepts ed25519 with full list" verify_admin_key_alg_permitted "$AK_ED" "$FULL_PUBKEY_ALGS"
assert_ok "verify_admin_key_alg_permitted accepts ecdsa-sha2-nistp256 with full list" verify_admin_key_alg_permitted "$AK_ECDSA" "$FULL_PUBKEY_ALGS"
assert_ok "verify_admin_key_alg_permitted accepts sk-ssh-ed25519@openssh.com with full list" verify_admin_key_alg_permitted "$AK_SK" "$FULL_PUBKEY_ALGS"
assert_ok "verify_admin_key_alg_permitted accepts ssh-rsa via rsa-sha2-512" verify_admin_key_alg_permitted "$AK_RSA" "$NARROW_PUBKEY_ALGS"
assert_fail "verify_admin_key_alg_permitted blocks ecdsa lockout when missing from PubkeyAcceptedAlgorithms" verify_admin_key_alg_permitted "$AK_ECDSA" "$NARROW_PUBKEY_ALGS"
assert_fail "verify_admin_key_alg_permitted blocks FIDO2 sk-* lockout when missing from PubkeyAcceptedAlgorithms" verify_admin_key_alg_permitted "$AK_SK" "$NARROW_PUBKEY_ALGS"
assert_fail "modules/04-ssh.sh does not block setup mid-run with an interactive SSH confirmation prompt" grep -Fq "confirm_action" "${SCRIPT_DIR}/modules/04-ssh.sh"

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
    record_shell_backup 'lane' '/bin/bash'
    record_operation 'package' 'non-reversible' 'Installed RPM packages: sample-pkg'
    rm -f \"\$f1\"
    simulated_failing_module() { return 5; }
    simulated_failing_module
"
assert_eq "ERR-trap rollback restored modified file" "PRE_FAILURE_STATE" "$(cat "$RB_TARGET")"
assert_fail "ERR-trap rollback deleted newly created file" test -e "$RB_NEW"
RB_REPORT="$(find "${TMP_DIR}/rb-backups" -name 'rollback-report.txt' | head -n 1)"
assert_ok "rollback generated structured rollback-report.txt" test -s "$RB_REPORT"
assert_ok "rollback report lists non-reversible package operation" grep -Fq "Installed RPM packages: sample-pkg" "$RB_REPORT"
assert_ok "rollback report evaluates login shell backup" grep -Fq "lane" "$RB_REPORT"

printf '\n=== 5. Conditional Auditd Watch Path Filtering ===\n'
# shellcheck source=../modules/09-audit.sh
source "${SCRIPT_DIR}/modules/09-audit.sh"
AUDIT_ROOT="${TMP_DIR}/fake-root"
mkdir -p "${AUDIT_ROOT}/etc" "${AUDIT_ROOT}/var/lib/wtmpdb" "${AUDIT_ROOT}/var/lib/lastlog"
touch "${AUDIT_ROOT}/etc/passwd"
AUDIT_RULES="${TMP_DIR}/test.rules"
cat >"$AUDIT_RULES" <<'EOF'
-w /etc/passwd -p wa -k identity
-w /usr/bin/docker -p x -k docker_exec
-w /var/lib/wtmpdb/ -p wa -k session
-w /var/lib/lastlog/ -p wa -k logins
EOF
filter_existing_audit_watch_rules "$AUDIT_RULES" "$AUDIT_ROOT"
assert_ok "existing watch path /etc/passwd kept active" grep -Fxq -- "-w /etc/passwd -p wa -k identity" "$AUDIT_RULES"
assert_ok "absent watch path /usr/bin/docker safely commented out" grep -Fxq -- "# [path absent] -w /usr/bin/docker -p x -k docker_exec" "$AUDIT_RULES"
assert_ok "existing AlmaLinux 10 wtmpdb watch kept active" grep -Fxq -- "-w /var/lib/wtmpdb/ -p wa -k session" "$AUDIT_RULES"
assert_ok "existing AlmaLinux 10 lastlog2 watch kept active" grep -Fxq -- "-w /var/lib/lastlog/ -p wa -k logins" "$AUDIT_RULES"
assert_ok "auditd-hardening.rules template watches /var/lib/wtmpdb/" grep -Fq -- "-w /var/lib/wtmpdb/ -p wa -k session" "${SCRIPT_DIR}/templates/auditd-hardening.rules"
assert_ok "auditd-hardening.rules template watches /var/lib/lastlog/" grep -Fq -- "-w /var/lib/lastlog/ -p wa -k logins" "${SCRIPT_DIR}/templates/auditd-hardening.rules"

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

# Official Neovim release origin/SHA-256 & LazyVim modular deployment guards
assert_ok "validate_neovim_release_metadata accepts official Neovim v0.13.0 x86_64 tarball" \
    validate_neovim_release_metadata "https://github.com/neovim/neovim/releases/download/v0.13.0/nvim-linux-x86_64.tar.gz" "$GOOD_SHA"
assert_ok "validate_neovim_release_metadata accepts official Neovim v0.13.0 arm64 tarball" \
    validate_neovim_release_metadata "https://github.com/neovim/neovim/releases/download/v0.13.0/nvim-linux-arm64.tar.gz" "$GOOD_SHA"
assert_fail "validate_neovim_release_metadata rejects untrusted download domain" \
    validate_neovim_release_metadata "https://evil.example/nvim-linux-x86_64.tar.gz" "$GOOD_SHA"
assert_fail "validate_neovim_release_metadata rejects invalid SHA-256" \
    validate_neovim_release_metadata "https://github.com/neovim/neovim/releases/download/v0.13.0/nvim-linux-x86_64.tar.gz" "bad-sha"

NVIM_HOME="${TMP_DIR}/nvim-home"
mkdir -p "$NVIM_HOME"
BACKUP_SESSION_DIR=""
init_backup_session
assert_ok "deploy_lazyvim_user_config deploys LazyVim files cleanly" deploy_lazyvim_user_config "lane" "$NVIM_HOME"
assert_eq "nvim config dir mode is 700" "700" "$(stat -c '%a' "${NVIM_HOME}/.config/nvim")"
assert_eq "nvim init.lua mode is 600" "600" "$(stat -c '%a' "${NVIM_HOME}/.config/nvim/init.lua")"
assert_ok "nvim init.lua loads config.lazy" grep -Fq 'require("config.lazy")' "${NVIM_HOME}/.config/nvim/init.lua"
assert_ok "nvim lazy.lua configures LazyVim and tokyonight" grep -Fq 'LazyVim/LazyVim' "${NVIM_HOME}/.config/nvim/lua/config/lazy.lua"
assert_ok "nvim snacks.lua configures hidden/ignored picker" grep -Fq 'folke/snacks.nvim' "${NVIM_HOME}/.config/nvim/lua/plugins/snacks.lua"

CUSTOM_NVIM_HOME="${TMP_DIR}/custom-nvim-home"
mkdir -p "${CUSTOM_NVIM_HOME}/.config/nvim"
printf -- '-- user custom init\nvim.opt.number = true\n' >"${CUSTOM_NVIM_HOME}/.config/nvim/init.lua"
chmod 0600 "${CUSTOM_NVIM_HOME}/.config/nvim/init.lua"
assert_ok "deploy_lazyvim_user_config preserves pre-existing custom init.lua" deploy_lazyvim_user_config "lane" "$CUSTOM_NVIM_HOME"
assert_ok "pre-existing custom init.lua content kept intact" grep -Fq 'user custom init' "${CUSTOM_NVIM_HOME}/.config/nvim/init.lua"

printf '\n=== 7. Docker TCP Exposure & Default Firewall Backend Checks ===\n'
# shellcheck source=../modules/13-containers.sh
source "${SCRIPT_DIR}/modules/13-containers.sh"
SAFE_DJ="${TMP_DIR}/safe-daemon.json"
BAD_DJ="${TMP_DIR}/bad-daemon.json"
NFT_DJ="${TMP_DIR}/nft-daemon.json"
NOIPT_DJ="${TMP_DIR}/noipt-daemon.json"
printf '{"icc": false, "no-new-privileges": true}\n' >"$SAFE_DJ"
printf '{"hosts": ["tcp://0.0.0.0:2375"]}\n' >"$BAD_DJ"
printf '{"firewall-backend": "nftables"}\n' >"$NFT_DJ"
printf '{"iptables": false}\n' >"$NOIPT_DJ"
assert_ok "accept hardened daemon.json without TCP listener" verify_docker_no_tcp_exposure "$SAFE_DJ"
assert_fail "reject daemon.json exposing TCP 2375" verify_docker_no_tcp_exposure "$BAD_DJ"
assert_ok "verify_docker_firewall_config accepts default production backend" verify_docker_firewall_config "$SAFE_DJ"
assert_fail "verify_docker_firewall_config rejects experimental firewall-backend: nftables" verify_docker_firewall_config "$NFT_DJ"
assert_fail "verify_docker_firewall_config rejects iptables: false" verify_docker_firewall_config "$NOIPT_DJ"

FAKE_SOCK="${TMP_DIR}/fake-docker.sock"
touch "$FAKE_SOCK"
chmod 0660 "$FAKE_SOCK"
assert_ok "verify_docker_socket_permissions accepts mode 0660" verify_docker_socket_permissions "$FAKE_SOCK"
chmod 0666 "$FAKE_SOCK"
assert_fail "verify_docker_socket_permissions rejects world-accessible 0666" verify_docker_socket_permissions "$FAKE_SOCK"

# Strict Docker published-port policy: only Traefik may bind non-loopback 80/443
GOOD_DOCKER_PORTS="$(printf 'traefik\ttraefik:v3.2\t0.0.0.0:80->80/tcp, [::]:443->443/tcp, :::443->443/tcp\napi\tmyapp:1.0\t127.0.0.1:8000->8000/tcp, [::1]:8001->8001/tcp\n')"
BAD_NON_TRAEFIK_80="$(printf 'web\tnginx:latest\t0.0.0.0:80->80/tcp\n')"
BAD_INTERNAL_PORT="$(printf 'redis\tredis:7\t0.0.0.0:6379->6379/tcp\n')"
BAD_TRAEFIK_DASH="$(printf 'traefik\ttraefik:v3.2\t0.0.0.0:8080->8080/tcp\n')"
BAD_PUBLIC_IPV4="$(printf 'db\tpostgres:17\t203.0.113.10:5432->5432/tcp\n')"
BAD_PUBLIC_IPV6="$(printf 'cache\tredis:7\t[2a02:c207:2388:5950::1]:6379->6379/tcp\n')"
BAD_PORT_RANGE="$(printf 'traefik\ttraefik:v3.2\t0.0.0.0:80-81->80-81/tcp\n')"
assert_ok "validate_docker_published_ports_lines allows Traefik 80/443 + loopback internal port" validate_docker_published_ports_lines "$GOOD_DOCKER_PORTS"
assert_fail "validate_docker_published_ports_lines rejects non-Traefik container binding 80" validate_docker_published_ports_lines "$BAD_NON_TRAEFIK_80"
assert_fail "validate_docker_published_ports_lines rejects internal port 6379 on 0.0.0.0" validate_docker_published_ports_lines "$BAD_INTERNAL_PORT"
assert_fail "validate_docker_published_ports_lines rejects Traefik dashboard 8080 on 0.0.0.0" validate_docker_published_ports_lines "$BAD_TRAEFIK_DASH"
assert_fail "validate_docker_published_ports_lines rejects explicit public IPv4 bind 203.0.113.10:5432" validate_docker_published_ports_lines "$BAD_PUBLIC_IPV4"
assert_fail "validate_docker_published_ports_lines rejects explicit public IPv6 bind [2a02:...]:6379" validate_docker_published_ports_lines "$BAD_PUBLIC_IPV6"
assert_fail "validate_docker_published_ports_lines rejects port range 80-81 even on Traefik" validate_docker_published_ports_lines "$BAD_PORT_RANGE"

# Docker group policy: admin allowed when DOCKER_ADD_ADMIN_USER=true, non-admin users ALWAYS blocked
assert_ok "verify_docker_group_policy allows admin-only membership when DOCKER_ADD_ADMIN_USER=true" \
    env DOCKER_ADD_ADMIN_USER=true bash -c "source '${SCRIPT_DIR}/lib/logging.sh'; source '${SCRIPT_DIR}/modules/13-containers.sh'; verify_docker_group_policy lane 'docker:x:990:lane'"
assert_fail "verify_docker_group_policy rejects non-admin member even when DOCKER_ADD_ADMIN_USER=true" \
    env DOCKER_ADD_ADMIN_USER=true bash -c "source '${SCRIPT_DIR}/lib/logging.sh'; source '${SCRIPT_DIR}/modules/13-containers.sh'; verify_docker_group_policy lane 'docker:x:990:lane,api-deploy'"
assert_fail "verify_docker_group_policy rejects admin member when DOCKER_ADD_ADMIN_USER=false" \
    env DOCKER_ADD_ADMIN_USER=false bash -c "source '${SCRIPT_DIR}/lib/logging.sh'; source '${SCRIPT_DIR}/modules/13-containers.sh'; verify_docker_group_policy lane 'docker:x:990:lane'"
assert_ok "verify_docker_group_policy accepts empty docker group when DOCKER_ADD_ADMIN_USER=false" \
    env DOCKER_ADD_ADMIN_USER=false bash -c "source '${SCRIPT_DIR}/lib/logging.sh'; source '${SCRIPT_DIR}/modules/13-containers.sh'; verify_docker_group_policy lane 'docker:x:990:'"

printf '\n=== 8. Identity SERVER_DOMAIN FQDN & Users RBAC Safety ===\n'
# shellcheck source=../modules/02-identity.sh
source "${SCRIPT_DIR}/modules/02-identity.sh"
# shellcheck source=../modules/03-users.sh
source "${SCRIPT_DIR}/modules/03-users.sh"

FQDN_FILE="${TMP_DIR}/server-identity-fqdn"
SERVER_DOMAIN="prod.internal" ensure_server_identity "$FQDN_FILE" "shuri" "false" >/dev/null
FQDN_FIRST="$(awk -F= '$1=="HOSTNAME"{print $2}' "$FQDN_FILE")"
assert_ok "FQDN hostname constructed from NAME + 7-digit ID + SERVER_DOMAIN" \
    bash -c "[[ '$FQDN_FIRST' =~ ^shuri-[0-9]{7}\.prod\.internal$ ]]"
SERVER_DOMAIN="other.internal" ensure_server_identity "$FQDN_FILE" "vision" "false" >/dev/null
assert_eq "existing FQDN hostname preserved on re-run" "$FQDN_FIRST" "$(awk -F= '$1=="HOSTNAME"{print $2}' "$FQDN_FILE")"

# Test detection of other regular users for end-of-setup cleanup prompt
MOCK_PASSWD="${TMP_DIR}/mock-passwd"
cat >"$MOCK_PASSWD" <<'EOF'
root:x:0:0:root:/root:/bin/bash
sshd:x:74:74:Privilege-separated SSH:/usr/share/empty.sshd:/usr/sbin/nologin
systemd-network:x:192:192:systemd Network Management:/:/usr/sbin/nologin
almalinux:x:1000:1000:Cloud User:/home/almalinux:/bin/bash
lane:x:1001:1001::/home/lane:/bin/fish
deploy:x:1002:1002::/home/deploy:/bin/bash
nobody:x:65534:65534:Kernel Overflow User:/:/sbin/nologin
EOF
OTHER_USERS="$(SUDO_USER="" list_other_regular_users "lane" "$MOCK_PASSWD")"
assert_ok "list_other_regular_users detects pre-existing 'almalinux' account" grep -Fxq "almalinux" <<<"$OTHER_USERS"
assert_ok "list_other_regular_users detects extra regular user 'deploy'" grep -Fxq "deploy" <<<"$OTHER_USERS"
assert_fail "list_other_regular_users excludes admin user 'lane'" grep -Fxq "lane" <<<"$OTHER_USERS"
assert_fail "list_other_regular_users excludes root" grep -Fxq "root" <<<"$OTHER_USERS"
assert_fail "list_other_regular_users excludes nobody (65534)" grep -Fxq "nobody" <<<"$OTHER_USERS"
assert_fail "list_other_regular_users excludes system users (<1000)" grep -Fxq "sshd" <<<"$OTHER_USERS"
OTHER_WITH_SUDO="$(SUDO_USER="deploy" list_other_regular_users "lane" "$MOCK_PASSWD")"
assert_fail "list_other_regular_users excludes active SUDO_USER 'deploy'" grep -Fxq "deploy" <<<"$OTHER_WITH_SUDO"
assert_ok "setup.sh invokes prompt_cleanup_other_users at the end of --all" \
    grep -Fq "prompt_cleanup_other_users" "${SCRIPT_DIR}/setup.sh"

# Test cloud-init preserve_hostname drop-in behavior
CLOUD_DIR="${TMP_DIR}/fake-etc-cloud"
mkdir -p "${CLOUD_DIR}"
BACKUP_SESSION_DIR=""
init_backup_session
assert_ok "ensure_cloud_init_preserve_hostname writes drop-in when /etc/cloud exists" \
    ensure_cloud_init_preserve_hostname "${CLOUD_DIR}"
assert_ok "cloud-init drop-in sets preserve_hostname: true" \
    grep -Fxq "preserve_hostname: true" "${CLOUD_DIR}/cloud.cfg.d/99-almalinux-setup-preserve-hostname.cfg"
NO_CLOUD_DIR="${TMP_DIR}/no-such-cloud-dir"
assert_ok "ensure_cloud_init_preserve_hostname skips cleanly when /etc/cloud absent" \
    ensure_cloud_init_preserve_hostname "${NO_CLOUD_DIR}"
assert_fail "ensure_cloud_init_preserve_hostname does not create absent /etc/cloud" test -e "${NO_CLOUD_DIR}"

# Test sudo command target ownership/writability safety check
SAFE_CMD="${TMP_DIR}/safe-cmd.sh"
WRITABLE_CMD="${TMP_DIR}/writable-cmd.sh"
printf '#!/usr/bin/env bash\necho ok\n' >"$SAFE_CMD"
printf '#!/usr/bin/env bash\necho bad\n' >"$WRITABLE_CMD"
chmod 0755 "$SAFE_CMD"
chmod 0775 "$WRITABLE_CMD"
assert_ok "verify_sudo_command_ownership accepts non-group/world-writable 0755 target" verify_sudo_command_ownership "$SAFE_CMD"
assert_fail "verify_sudo_command_ownership rejects group-writable 0775 target" verify_sudo_command_ownership "$WRITABLE_CMD"

assert_fail "create_user rejects privileged group 'wheel'" create_user "app-bot" "" "wheel" "false"
assert_fail "create_user rejects root-equivalent group 'docker'" create_user "app-bot" "" "docker" "false"
assert_fail "remove_user refuses protected account 'root'" remove_user "root" "false"
assert_fail "remove_user refuses protected admin 'lane'" ADMIN_USER="lane" remove_user "lane" "false"
assert_fail "grant_sudo_command rejects unsafe binary /bin/bash" grant_sudo_command "app-bot" "/bin/bash"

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
