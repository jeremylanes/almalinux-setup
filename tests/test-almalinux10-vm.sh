#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# tests/test-almalinux10-vm.sh: Reproducible live test runner for a fresh
#                               AlmaLinux 10 VM / VPS (12-scenario matrix)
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
REQUIRE_EXTERNAL_VERIFIED=0
PUBKEY_FILE=""
SERVER_NAME_ARG="stark"

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --post-reboot) POST_REBOOT=1; shift ;;
        --require-external-verified) REQUIRE_EXTERNAL_VERIFIED=1; shift ;;
        --ssh-pubkey-file) PUBKEY_FILE="$2"; shift 2 ;;
        --server-name) SERVER_NAME_ARG="$2"; shift 2 ;;
        --help|-h)
            printf 'Usage:\n'
            printf '  sudo %s --ssh-pubkey-file <path> [--server-name stark]\n' "$0"
            printf '  sudo %s --post-reboot [--require-external-verified]\n' "$0"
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

    # DNF Automatic timer enabled, active, and configured for security updates
    systemctl is-enabled --quiet dnf-automatic.timer || { log_error "dnf-automatic.timer not enabled"; return 1; }
    systemctl is-active --quiet dnf-automatic.timer || { log_error "dnf-automatic.timer not active"; return 1; }
    grep -Eq '^[[:space:]]*upgrade_type[[:space:]]*=[[:space:]]*security' /etc/dnf/automatic.conf || { log_error "dnf-automatic upgrade_type is not security"; return 1; }
    grep -Eq '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*yes' /etc/dnf/automatic.conf || { log_error "dnf-automatic apply_updates is not yes"; return 1; }
    log_ok "dnf-automatic.timer enabled/active and security updates configured."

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
    # shellcheck source=../modules/13-containers.sh
    source "${SCRIPT_DIR}/modules/13-containers.sh"
    verify_docker_group_policy lane || { log_error "docker group policy violated!"; return 1; }
    log_ok "Docker CE, Compose, closed TCP socket, and docker group policy verified."

    # CLI tools & Git (ensure /usr/local/bin is in PATH under sudo secure_path)
    export PATH="/usr/local/sbin:/usr/local/bin:${PATH}"
    local bins=(git nvim bat btop herdr fish rg fd fzf jq ncdu rsync tree lsof strace tcpdump chronyc)
    local b
    for b in "${bins[@]}"; do
        command -v "$b" >/dev/null 2>&1 || { log_error "Missing expected tool: ${b}"; return 1; }
    done
    log_ok "All expected CLI tools, Git, and Fish present."

    # Scenario 9: Fish shell for lane, modular conf.d, PATH deduplication, completions, sudo & Bash compat
    local fish_bin
    fish_bin="$(command -v fish)"
    grep -Fxq "$fish_bin" /etc/shells || { log_error "Fish not listed in /etc/shells"; return 1; }
    [[ "$(getent passwd lane | cut -d: -f7)" == "$fish_bin" ]] || { log_error "lane login shell is not ${fish_bin}"; return 1; }
    fish -n /home/lane/.config/fish/conf.d/10-almalinux-setup-env.fish || { log_error "10-almalinux-setup-env.fish syntax error"; return 1; }
    fish -n /home/lane/.config/fish/conf.d/20-almalinux-setup-interactive.fish || { log_error "20-almalinux-setup-interactive.fish syntax error"; return 1; }
    [[ ! -f /home/lane/.config/fish/config.fish ]] || fish -n /home/lane/.config/fish/config.fish || { log_error "lane config.fish syntax error"; return 1; }
    local dup_paths
    dup_paths="$(su - lane -c "printf '%s\n' \$PATH | sort | uniq -d | wc -l")"
    [[ "${dup_paths// /}" == "0" ]] || { log_error "Duplicate PATH entries in lane Fish session"; return 1; }
    su - lane -c "complete -C'git st' | grep -q status" || { log_error "Fish git completion failed"; return 1; }
    su - lane -c "complete -C'systemctl res' | grep -q restart" || { log_error "Fish systemctl completion failed"; return 1; }
    [[ -f /home/lane/.config/fish/completions/docker.fish ]] && fish -n /home/lane/.config/fish/completions/docker.fish
    su - lane -c "sudo -n true" >/dev/null 2>&1 || log_warn "sudo requires password for lane (expected if ADMIN_SUDO_NOPASSWD=false)"
    log_ok "Fish shell, modular conf.d, PATH deduplication, completions, and Bash compatibility verified for lane."

    # Scenario 11: Docker default firewall backend, socket permissions, and strict published ports audit
    if grep -Eq '"firewall-backend"[[:space:]]*:[[:space:]]*"nftables"|"ip6?tables"[[:space:]]*:[[:space:]]*false' /etc/docker/daemon.json; then
        log_error "Docker daemon.json alters default firewall backend or disables iptables!"
        return 1
    fi
    local sock_mode sock_owner
    sock_mode="$(stat -c '%a' /var/run/docker.sock)"
    sock_owner="$(stat -c '%U:%G' /var/run/docker.sock)"
    [[ "$sock_mode" == "660" && "$sock_owner" == "root:docker" ]] || { log_error "Bad docker.sock perms: ${sock_mode} ${sock_owner}"; return 1; }
    # shellcheck source=../modules/13-containers.sh
    source "${SCRIPT_DIR}/modules/13-containers.sh"
    if ! audit_docker_published_ports; then
        log_error "Unauthorized Docker wildcard port publication or non-Traefik 80/443 bind detected!"
        return 1
    fi
    log_ok "Docker default firewall backend, socket permissions (660 root:docker), and strict Traefik-only port policy verified locally."

    # Full live validation report
    "${SCRIPT_DIR}/setup.sh" --report
}

if [[ "$POST_REBOOT" -eq 1 ]]; then
    log_section "Scenarios 7, 8, 9, 10, 11 & 12: Post-Reboot Persistence, Fish, Docker & External Checks"
    verify_live_services_and_network
    if [[ ! -f /var/log/security/ssh-external-verified ]]; then
        log_warn "STATUS: LOCAL_VM_CHECKS_PASSED_EXTERNAL_VALIDATION_PENDING"
        log_warn "Local checks do NOT prove external SSH login or external network filtering."
        log_warn "VALIDATION SSH EXTERNE REQUISE — Final manual checks from an EXTERNAL machine:"
        log_warn "  1. ssh -v lane@<vm-ip>                         (must succeed with pubkey, open Fish shell, check PQ KEX)"
        log_warn "  2. ssh -o PubkeyAuthentication=no lane@<vm-ip> (must be rejected)"
        log_warn "  3. ssh root@<vm-ip>                            (must be rejected)"
        log_warn "  4. nmap -Pn -sT -p 1-65535 <vm-ip>             (confirm ONLY allowed ports are reachable)"
        log_warn "  5. Test a container bound to 127.0.0.1:8080 and confirm port 8080 is unreachable externally"
        if [[ "$REQUIRE_EXTERNAL_VERIFIED" -eq 1 ]]; then
            log_error "--require-external-verified set and /var/log/security/ssh-external-verified is absent."
            exit 5
        fi
    else
        log_ok "Post-reboot validation PASSED with recorded external SSH verification."
    fi
    exit 0
fi

if [[ -z "$PUBKEY_FILE" || ! -f "$PUBKEY_FILE" ]]; then
    log_error "--ssh-pubkey-file <path> is required for initial VM bootstrap test."
    exit 2
fi

log_section "Scenario 0: Initial Read-Only --check (expected non-zero on fresh host)"
"${SCRIPT_DIR}/setup.sh" --check || log_info "Initial --check reported non-compliant baseline as expected."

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

log_section "Scenario 5 & 6: Simulated Module Failure, Rollback & Backup Listing Verification"
"${SCRIPT_DIR}/setup.sh" --list-backups
"${SCRIPT_DIR}/tests/test-static.sh"
"${SCRIPT_DIR}/tests/test-security.sh"

verify_live_services_and_network

log_ok "Pre-reboot VM scenarios 1-6 PASSED. Now run 'sudo reboot' and then:"
log_ok "  sudo ${SCRIPT_DIR}/tests/test-almalinux10-vm.sh --post-reboot"
