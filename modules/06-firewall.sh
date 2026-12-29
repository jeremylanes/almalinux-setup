#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/06-firewall.sh: firewalld (nftables backend) & Docker interaction
# =============================================================================

# Modular helper functions for future port/service management
firewall_add_service() {
    local svc="$1"
    local zone="${2:-${FIREWALL_DEFAULT_ZONE:-public}}"
    run_cmd firewall-cmd --permanent --zone="$zone" --add-service="$svc"
    run_cmd firewall-cmd --reload
    log_ok "Added service '${svc}' to firewalld zone '${zone}'."
}

firewall_add_port() {
    local port_spec="$1"
    local zone="${2:-${FIREWALL_DEFAULT_ZONE:-public}}"
    if [[ ! "$port_spec" =~ ^[0-9]{1,5}/(tcp|udp)$ ]]; then
        log_error "Invalid port spec '${port_spec}' (expected e.g. 8443/tcp)."
        return "$EXIT_VALIDATION"
    fi
    run_cmd firewall-cmd --permanent --zone="$zone" --add-port="$port_spec"
    run_cmd firewall-cmd --reload
    log_ok "Added port '${port_spec}' to firewalld zone '${zone}'."
}

firewall_remove_port() {
    local port_spec="$1"
    local zone="${2:-${FIREWALL_DEFAULT_ZONE:-public}}"
    run_cmd firewall-cmd --permanent --zone="$zone" --remove-port="$port_spec"
    run_cmd firewall-cmd --reload
    log_ok "Removed port '${port_spec}' from firewalld zone '${zone}'."
}

_module_06_check_docker_interaction() {
    if command -v docker >/dev/null 2>&1 || is_service_active docker; then
        log_warn "Docker interacts directly with netfilter/nftables; published container ports (-p 0.0.0.0:PORT:PORT) can bypass standard firewalld zone rules."
        log_info "Best practice: bind internal containers to 127.0.0.1 or attach them to isolated Docker networks behind Traefik."
        if [[ "$DRY_RUN" -eq 0 ]] && firewall-cmd --get-zones 2>/dev/null | grep -qw "docker"; then
            log_info "Detected firewalld 'docker' zone created by Docker Engine."
        fi
    fi
}

module_06_firewall() {
    log_section "Module 06: Firewall (firewalld / nftables)"

    install_packages firewalld nftables
    enable_and_start_service firewalld

    local zone="${FIREWALL_DEFAULT_ZONE:-public}"
    local allowed_services="${FIREWALL_ALLOWED_SERVICES:-ssh http https}"
    local extra_ports="${FIREWALL_EXTRA_PORTS:-}"
    local ssh_port="${SSH_PORT:-22}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would set default zone='${zone}', allow services='${allowed_services}', extra_ports='${extra_ports}'."
        _module_06_check_docker_interaction
        return 0
    fi

    # Verify nftables backend (standard on AlmaLinux 10)
    if [[ -f /etc/firewalld/firewalld.conf ]]; then
        local backend
        backend="$(awk -F= '/^FirewallBackend=/{print $2}' /etc/firewalld/firewalld.conf || true)"
        if [[ "$backend" == "nftables" ]]; then
            log_ok "firewalld backend confirmed: nftables."
        else
            log_warn "firewalld FirewallBackend is '${backend:-unknown}' (expected 'nftables' on AlmaLinux 10)."
        fi
    fi

    firewall-cmd --set-default-zone="$zone" >/dev/null

    local changed=0
    local svc
    for svc in $allowed_services; do
        if ! firewall-cmd --permanent --zone="$zone" --query-service="$svc" >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --add-service="$svc" >/dev/null
            log_ok "Allowed service '${svc}' in zone '${zone}'."
            changed=1
        fi
    done

    # Optionally remove dhcpv6-client if not requested
    if [[ "${FIREWALL_ALLOW_DHCPV6:-false}" != "true" ]]; then
        if firewall-cmd --permanent --zone="$zone" --query-service="dhcpv6-client" >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --remove-service="dhcpv6-client" >/dev/null
            log_info "Removed unused 'dhcpv6-client' service from zone '${zone}'."
            changed=1
        fi
    fi

    # Support custom SSH port alongside default service
    if [[ "$ssh_port" != "22" ]]; then
        if ! firewall-cmd --permanent --zone="$zone" --query-port="${ssh_port}/tcp" >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --add-port="${ssh_port}/tcp" >/dev/null
            log_ok "Allowed custom SSH port ${ssh_port}/tcp in zone '${zone}'."
            changed=1
        fi
    fi

    local p
    for p in $extra_ports; do
        if [[ "$p" =~ ^[0-9]{1,5}/(tcp|udp)$ ]]; then
            if ! firewall-cmd --permanent --zone="$zone" --query-port="$p" >/dev/null 2>&1; then
                firewall-cmd --permanent --zone="$zone" --add-port="$p" >/dev/null
                log_ok "Allowed extra port '${p}' in zone '${zone}'."
                changed=1
            fi
        else
            log_warn "Ignoring invalid FIREWALL_EXTRA_PORTS entry: ${p}"
        fi
    done

    if [[ "$changed" -eq 1 ]]; then
        firewall-cmd --reload >/dev/null
        log_ok "Reloaded firewalld rules."
    else
        log_ok "firewalld zone '${zone}' already matches target policy."
    fi

    # Explicitly verify forbidden sensitive ports are not exposed
    local forbidden_port
    for forbidden_port in 5432/tcp 6379/tcp 2375/tcp 2376/tcp; do
        if firewall-cmd --zone="$zone" --query-port="$forbidden_port" >/dev/null 2>&1; then
            log_warn "Sensitive port ${forbidden_port} is open in firewalld zone '${zone}'!"
        fi
    done

    _module_06_check_docker_interaction

    log_info "Active firewalld configuration:"
    firewall-cmd --zone="$zone" --list-all | sed 's/^/  /'
    if command -v ss >/dev/null 2>&1; then
        log_info "Listening sockets (ss -tulpn):"
        ss -tulpn | sed 's/^/  /'
    fi
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    # shellcheck source=../lib/logging.sh
    source "${SCRIPT_DIR}/lib/logging.sh"
    # shellcheck source=../lib/validation.sh
    source "${SCRIPT_DIR}/lib/validation.sh"
    # shellcheck source=../lib/backup.sh
    source "${SCRIPT_DIR}/lib/backup.sh"
    # shellcheck source=../lib/common.sh
    source "${SCRIPT_DIR}/lib/common.sh"
    load_configs "${SCRIPT_DIR}/config"
    module_06_firewall
fi
