#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-almalinux10-vm.sh: Reproducible live test runner for a fresh
#                               AlmaLinux 10 VM / VPS (8-scenario matrix)
# =============================================================================
# Run ONLY on a disposable AlmaLinux 10 test VM (NEVER on a workstation!).
#
# Usage:
#   Phase A (before reboot):
#     sudo ./tests/test-almalinux10-vm.sh --ssh-pubkey-file /path/to/lane.pub --server-name stark
#   Reboot VM:
#     sudo reboot
#   Phase B (after reboot):
#     sudo ./tests/test-almalinux10-vm.sh --post-reboot
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../lib/logging.sh
source "${SCRIPT_DIR}/lib/logging.sh"
# shellcheck source=../lib/validation.sh
source "${SCRIPT_DIR}/lib/validation.sh"

POST_REBOOT=0
PUBKEY_FILE=""
SERVER_NAME_ARG="stark"

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --post-reboot) POST_REBOOT=1; shift ;;
        --ssh-pubkey-file) PUBKEY_FILE="$2"; shift 2 ;;
        --server-name) SERVER_NAME_ARG="$2"; shift 2 ;;
        --help|-h)
            printf 'Usage:\n'
            printf '  sudo %s --ssh-pubkey-file <path> [--server-name stark]\n' "$0"
            printf '  sudo %s --post-reboot\n' "$0"
            exit 0
            ;;
        *)
            log_error "Unknown argument: $1"
            exit 2
            ;;
    esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    log_error "This VM validation suite must be run as root on an AlmaLinux 10 VM."
    exit 3
fi

if ! validate_os_almalinux10 /etc/os-release; then
    log_error "Refusing to run VM integration suite on non-AlmaLinux 10 host."
    exit 3
fi

verify_live_services_and_network() {
    log_section "Live Services, Security, and Network Verification"

    # Core services
    local svcs=(sshd chronyd firewalld fail2ban auditd rsyslog systemd-journald docker containerd)
    local s
    for s in "${svcs[@]}"; do
        systemctl is-active --quiet "$s" || { log_error "Service inactive: ${s}"; return 1; }
        log_ok "Service active: ${s}"
    done

    # SELinux enforcing
    [[ "$(getenforce)" == "Enforcing" ]] || { log_error "SELinux is not Enforcing"; return 1; }
    log_ok "SELinux Enforcing verified."

    # DNF Automatic timer
    systemctl is-enabled --quiet dnf-automatic.timer || { log_error "dnf-automatic.timer not enabled"; return 1; }
    log_ok "dnf-automatic.timer enabled."

    # Firewalld + nftables
    local target
    target="$(firewall-cmd --permanent --zone=public --get-target)"
    [[ "$target" != "ACCEPT" ]] || { log_error "firewalld public zone target is ACCEPT"; return 1; }
    nft list tables | grep -q 'table inet firewalld' || { log_error "table inet firewalld missing"; return 1; }
    log_ok "firewalld (target=${target}) and nftables verified."

    # Auditd active rules
    local rule_count
    rule_count="$(auditctl -l | grep -cv '^No rules' || true)"
    (( rule_count > 0 )) || { log_error "auditd loaded 0 rules"; return 1; }
    log_ok "auditd active rules: ${rule_count}"

    # Fail2ban sshd jail
    fail2ban-client status sshd >/dev/null || { log_error "fail2ban sshd jail inactive"; return 1; }
    log_ok "fail2ban sshd jail active."

    # Docker & Compose + security invariants
    docker --version >/dev/null
    docker compose version >/dev/null
    ! ss -tlpnH | grep -Eq '(:2375|:2376)\b' || { log_error "Docker TCP socket exposed!"; return 1; }
    ! id -nG lane | tr ' ' '\n' | grep -Fxq "docker" || { log_error "lane must not be in docker group!"; return 1; }
    log_ok "Docker CE, Compose, closed TCP socket, and group invariant verified."

    # CLI tools & Git (ensure /usr/local/bin is in PATH under sudo secure_path)
    export PATH="/usr/local/sbin:/usr/local/bin:${PATH}"
    local bins=(git nvim bat btop herdr rg fd fzf jq ncdu rsync tree lsof strace tcpdump chronyc)
    local b
    for b in "${bins[@]}"; do
        command -v "$b" >/dev/null 2>&1 || { log_error "Missing expected tool: ${b}"; return 1; }
    done
    log_ok "All expected CLI tools and Git present."

    # Full live validation report
    "${SCRIPT_DIR}/setup.sh" --report
}

if [[ "$POST_REBOOT" -eq 1 ]]; then
    log_section "Scenario 7 & 8: Post-Reboot Persistence Verification"
    verify_live_services_and_network
    log_ok "Post-reboot validation PASSED."
    log_warn "Final manual checks from an EXTERNAL machine:"
    log_warn "  1. ssh -v lane@<vm-ip>                         (must succeed with pubkey; check PQ KEX)"
    log_warn "  2. ssh -o PubkeyAuthentication=no lane@<vm-ip> (must be rejected)"
    log_warn "  3. ssh root@<vm-ip>                            (must be rejected)"
    log_warn "  4. nmap -Pn -sT -p 1-65535 <vm-ip>             (only allowed ports open)"
    exit 0
fi

if [[ -z "$PUBKEY_FILE" || ! -f "$PUBKEY_FILE" ]]; then
    log_error "--ssh-pubkey-file <path> is required for initial VM bootstrap test."
    exit 2
fi

log_section "Scenario 3: Dry-Run Simulation"
"${SCRIPT_DIR}/setup.sh" --dry-run --non-interactive --server-name "$SERVER_NAME_ARG" --ssh-pubkey-file "$PUBKEY_FILE"

log_section "Scenario 1: First Full Installation"
"${SCRIPT_DIR}/setup.sh" --all --non-interactive --server-name "$SERVER_NAME_ARG" --ssh-pubkey-file "$PUBKEY_FILE"
UUID_AFTER_RUN1="$(awk -F= '$1=="UUID"{print $2}' /etc/server-identity)"

log_section "Scenario 2: Second Full Installation (Idempotency)"
"${SCRIPT_DIR}/setup.sh" --all --non-interactive --server-name "$SERVER_NAME_ARG" --ssh-pubkey-file "$PUBKEY_FILE"
UUID_AFTER_RUN2="$(awk -F= '$1=="UUID"{print $2}' /etc/server-identity)"
if [[ "$UUID_AFTER_RUN1" != "$UUID_AFTER_RUN2" ]]; then
    log_error "UUID changed between runs (${UUID_AFTER_RUN1} -> ${UUID_AFTER_RUN2})!"
    exit 1
fi
log_ok "UUID preserved across idempotent second run: ${UUID_AFTER_RUN2}"

log_section "Scenario 4: Single Module Execution"
"${SCRIPT_DIR}/setup.sh" --module firewall --non-interactive

log_section "Scenario 5 & 6: Simulated Module Failure & Rollback Verification"
"${SCRIPT_DIR}/tests/test-security.sh"

verify_live_services_and_network

log_ok "Pre-reboot VM scenarios 1-6 PASSED. Now run 'sudo reboot' and then:"
log_ok "  sudo ${SCRIPT_DIR}/tests/test-almalinux10-vm.sh --post-reboot"
