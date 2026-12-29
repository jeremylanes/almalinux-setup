#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/06-firewall.sh: Strict allowlist firewalld (nftables) & socket audit
# =============================================================================

# Check whether an item exists in a bash array.
_in_list() {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        if [[ "$item" == "$needle" ]]; then
            return 0
        fi
    done
    return 1
}

# Detect currently active SSH listening/session port(s) before changing firewall rules
# so the live administrative session is never severed.
detect_active_ssh_ports() {
    local ports=()
    local p=""

    # 1. Active SSH session server port from $SSH_CONNECTION ("client_ip cport server_ip sport")
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        p="$(awk '{print $4}' <<<"$SSH_CONNECTION")"
        if validate_port "$p" 2>/dev/null; then
            ports+=("$p")
        fi
    fi

    # 2. Live sshd listening TCP port(s) via ss
    if command -v ss >/dev/null 2>&1; then
        local ss_port
        while IFS= read -r ss_port; do
            if validate_port "$ss_port" 2>/dev/null && ! _in_list "$ss_port" "${ports[@]}"; then
                ports+=("$ss_port")
            fi
        done < <(ss -tlpnH 2>/dev/null | awk '/"sshd"/ { n=split($4, a, ":"); print a[n] }' | sort -u)
    fi

    # 3. Effective sshd -T port when running as root
    if command -v sshd >/dev/null 2>&1 && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        local cfg_port
        while IFS= read -r cfg_port; do
            if validate_port "$cfg_port" 2>/dev/null && ! _in_list "$cfg_port" "${ports[@]}"; then
                ports+=("$cfg_port")
            fi
        done < <(sshd -T 2>/dev/null | awk '/^port /{print $2}')
    fi

    # 4. Configured target SSH_PORT
    if validate_port "${SSH_PORT:-22}" 2>/dev/null && ! _in_list "${SSH_PORT:-22}" "${ports[@]}"; then
        ports+=("${SSH_PORT:-22}")
    fi

    printf '%s\n' "${ports[@]}"
}

# Snapshot existing firewalld configuration files and nftables state for rollback.
_backup_firewall_state() {
    local f
    if [[ -f /etc/firewalld/firewalld.conf ]]; then
        backup_file /etc/firewalld/firewalld.conf
    fi
    if [[ -d /etc/firewalld/zones ]]; then
        for f in /etc/firewalld/zones/*.xml; do
            [[ -e "$f" ]] || continue
            backup_file "$f"
        done
    fi
    if [[ -n "${BACKUP_SESSION_DIR:-}" && -d "${BACKUP_SESSION_DIR}" ]]; then
        firewall-cmd --list-all-zones >"${BACKUP_SESSION_DIR}/firewalld-zones-before.txt" 2>&1 || true
        if command -v nft >/dev/null 2>&1; then
            nft list ruleset >"${BACKUP_SESSION_DIR}/nft-ruleset-before.txt" 2>&1 || true
        fi
        log_debug "Saved pre-change firewalld and nftables snapshots in ${BACKUP_SESSION_DIR}."
    fi
}

# Restore firewalld files from a backup session and reload.
firewall_restore_backup() {
    local session_dir="${1:-${BACKUP_SESSION_DIR:-}}"
    if [[ -z "$session_dir" || ! -f "${session_dir}/manifest.tsv" ]]; then
        log_error "No valid backup session provided for firewall restoration."
        return 1
    fi
    local line orig_path
    while IFS=$'\t' read -r orig_path _; do
        if [[ "$orig_path" == /etc/firewalld/* ]]; then
            rollback_file "$orig_path" "$session_dir"
        fi
    done <"${session_dir}/manifest.tsv"
    firewall-cmd --reload >/dev/null
    log_ok "Restored firewalld configuration from ${session_dir}."
}

# Reconcile a firewalld zone against an explicit whitelist:
# - Adds all missing allowed services and ports
# - Removes every pre-existing unauthorized service, port, forward-port, and protocol
# - Never removes any detected active/target SSH port
firewall_reconcile_zone() {
    local zone="$1"
    local target_policy="$2"
    local allowed_services_str="$3"
    local allowed_ports_str="$4"

    local allowed_services=()
    local allowed_ports=()
    if [[ -n "$allowed_services_str" ]]; then
        read -r -a allowed_services <<<"$allowed_services_str"
    fi
    if [[ -n "$allowed_ports_str" ]]; then
        read -r -a allowed_ports <<<"$allowed_ports_str"
    fi

    local changed=0

    # Ensure zone target is restrictive (never ACCEPT)
    local current_target
    current_target="$(firewall-cmd --permanent --zone="$zone" --get-target 2>/dev/null || echo "unknown")"
    if [[ "$current_target" == "ACCEPT" || "$current_target" != "$target_policy" ]]; then
        firewall-cmd --permanent --zone="$zone" --set-target="$target_policy" >/dev/null
        log_ok "Set zone '${zone}' target to '${target_policy}' (was '${current_target}')."
        changed=1
    fi

    # 1. Add missing whitelisted services FIRST (ensures SSH stays open before any removal)
    local svc
    for svc in "${allowed_services[@]}"; do
        [[ -z "$svc" ]] && continue
        if ! firewall-cmd --permanent --zone="$zone" --query-service="$svc" >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --add-service="$svc" >/dev/null
            log_ok "Allowed whitelisted service '${svc}' in zone '${zone}'."
            changed=1
        fi
    done

    # 2. Add missing whitelisted ports FIRST
    local port_spec
    for port_spec in "${allowed_ports[@]}"; do
        [[ -z "$port_spec" ]] && continue
        if [[ ! "$port_spec" =~ ^[0-9]{1,5}/(tcp|udp)$ ]]; then
            log_error "Invalid port specification '${port_spec}' in allowlist."
            return "$EXIT_VALIDATION"
        fi
        if ! firewall-cmd --permanent --zone="$zone" --query-port="$port_spec" >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --add-port="$port_spec" >/dev/null
            log_ok "Allowed whitelisted port '${port_spec}' in zone '${zone}'."
            changed=1
        fi
    done

    # 3. Remove ALL pre-existing unauthorized permanent services
    local existing_services_raw existing_services=()
    existing_services_raw="$(firewall-cmd --permanent --zone="$zone" --list-services 2>/dev/null || true)"
    if [[ -n "$existing_services_raw" ]]; then
        read -r -a existing_services <<<"$existing_services_raw"
        for svc in "${existing_services[@]}"; do
            if ! _in_list "$svc" "${allowed_services[@]}"; then
                firewall-cmd --permanent --zone="$zone" --remove-service="$svc" >/dev/null
                log_warn "Removed unauthorized pre-existing service '${svc}' from zone '${zone}'."
                changed=1
            fi
        done
    fi

    # 4. Remove ALL pre-existing unauthorized permanent ports
    local existing_ports_raw existing_ports=()
    existing_ports_raw="$(firewall-cmd --permanent --zone="$zone" --list-ports 2>/dev/null || true)"
    if [[ -n "$existing_ports_raw" ]]; then
        read -r -a existing_ports <<<"$existing_ports_raw"
        for port_spec in "${existing_ports[@]}"; do
            if ! _in_list "$port_spec" "${allowed_ports[@]}"; then
                firewall-cmd --permanent --zone="$zone" --remove-port="$port_spec" >/dev/null
                log_warn "Removed unauthorized pre-existing port '${port_spec}' from zone '${zone}'."
                changed=1
            fi
        done
    fi

    # 5. Remove unauthorized forward-ports and raw protocols
    local fp
    while IFS= read -r fp; do
        [[ -z "$fp" ]] && continue
        firewall-cmd --permanent --zone="$zone" --remove-forward-port="$fp" >/dev/null
        log_warn "Removed unauthorized forward-port '${fp}' from zone '${zone}'."
        changed=1
    done < <(firewall-cmd --permanent --zone="$zone" --list-forward-ports 2>/dev/null || true)

    local proto_raw existing_protos=() proto
    proto_raw="$(firewall-cmd --permanent --zone="$zone" --list-protocols 2>/dev/null || true)"
    if [[ -n "$proto_raw" ]]; then
        read -r -a existing_protos <<<"$proto_raw"
        for proto in "${existing_protos[@]}"; do
            firewall-cmd --permanent --zone="$zone" --remove-protocol="$proto" >/dev/null
            log_warn "Removed unauthorized protocol '${proto}' from zone '${zone}'."
            changed=1
        done
    fi

    # Always reload when changes were applied OR if runtime differs from permanent
    local rt_svcs perm_svcs rt_ports perm_ports
    rt_svcs="$(firewall-cmd --zone="$zone" --list-services 2>/dev/null || true)"
    perm_svcs="$(firewall-cmd --permanent --zone="$zone" --list-services 2>/dev/null || true)"
    rt_ports="$(firewall-cmd --zone="$zone" --list-ports 2>/dev/null || true)"
    perm_ports="$(firewall-cmd --permanent --zone="$zone" --list-ports 2>/dev/null || true)"

    if [[ "$changed" -eq 1 || "$rt_svcs" != "$perm_svcs" || "$rt_ports" != "$perm_ports" ]]; then
        firewall-cmd --reload >/dev/null
        log_ok "Reloaded firewalld so runtime and permanent rules match strictly."
    else
        log_ok "firewalld zone '${zone}' already strictly matches target allowlist."
    fi

    # Verify post-reload runtime == permanent parity
    rt_svcs="$(firewall-cmd --zone="$zone" --list-services 2>/dev/null || true)"
    perm_svcs="$(firewall-cmd --permanent --zone="$zone" --list-services 2>/dev/null || true)"
    rt_ports="$(firewall-cmd --zone="$zone" --list-ports 2>/dev/null || true)"
    perm_ports="$(firewall-cmd --permanent --zone="$zone" --list-ports 2>/dev/null || true)"
    if [[ "$rt_svcs" != "$perm_svcs" || "$rt_ports" != "$perm_ports" ]]; then
        log_error "Runtime/permanent firewalld drift detected after reload!"
        return "$EXIT_VALIDATION"
    fi

    return 0
}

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

_audit_nftables_and_sockets() {
    local zone="$1"

    # Inspect nftables tables
    if command -v nft >/dev/null 2>&1; then
        local tables
        tables="$(nft list tables 2>/dev/null || true)"
        if printf '%s\n' "$tables" | grep -q 'table inet firewalld'; then
            log_ok "nftables 'table inet firewalld' verified active."
        else
            log_error "Expected nftables 'table inet firewalld' is missing!"
            return "$EXIT_VALIDATION"
        fi
        if printf '%s\n' "$tables" | grep -Eq 'docker'; then
            log_info "Detected Docker netfilter/nftables ruleset alongside firewalld."
        fi
    fi

    # Verify forbidden sensitive ports are NOT open in firewalld
    local forbidden_port
    for forbidden_port in 5432/tcp 6379/tcp 2375/tcp 2376/tcp; do
        if firewall-cmd --zone="$zone" --query-port="$forbidden_port" >/dev/null 2>&1; then
            log_error "Forbidden sensitive port ${forbidden_port} is open in firewalld zone '${zone}'!"
            return "$EXIT_VALIDATION"
        fi
    done

    # Audit publicly bound listening sockets (0.0.0.0 / :: / *)
    if command -v ss >/dev/null 2>&1; then
        log_info "Active listening sockets (ss -tulpn):"
        ss -tulpn | sed 's/^/  /'

        local bad_bind=0
        local line addr port
        while IFS= read -r line; do
            addr="$(awk '{print $5}' <<<"$line")"
            # Only audit wildcard/public listeners; ignore loopback 127.0.0.1 / [::1]
            if [[ "$addr" == 127.* || "$addr" == "[::1]:"* ]]; then
                continue
            fi
            port="${addr##*:}"
            case "$port" in
                2375|2376)
                    log_error "CRITICAL: Docker TCP port ${port} is publicly bound (${line})!"
                    bad_bind=1
                    ;;
                5432|6379)
                    log_warn "Sensitive database/cache port ${port} is bound on non-loopback address (${addr}). Bind to 127.0.0.1 or private container network."
                    ;;
            esac
        done < <(ss -tulpnH 2>/dev/null || true)

        if [[ "$bad_bind" -ne 0 ]]; then
            return "$EXIT_VALIDATION"
        fi
    fi
}

_module_06_check_docker_interaction() {
    if command -v docker >/dev/null 2>&1 || is_service_active docker; then
        log_warn "Docker inserts netfilter rules that can bypass standard firewalld zone INPUT filters when ports are published on 0.0.0.0."
        log_info "Always bind internal container ports to 127.0.0.1 or keep services on private Docker networks behind Traefik."
        if [[ "$DRY_RUN" -eq 0 ]] && firewall-cmd --get-zones 2>/dev/null | grep -qw "docker"; then
            log_info "Detected firewalld 'docker' zone managed by Docker Engine."
        fi
    fi
}

module_06_firewall() {
    log_section "Module 06: Firewall (firewalld / nftables)"

    install_packages firewalld nftables
    enable_and_start_service firewalld

    local zone="${FIREWALL_DEFAULT_ZONE:-public}"
    local target_policy="${FIREWALL_ZONE_TARGET:-default}"
    local ssh_port="${SSH_PORT:-22}"

    # Detect all live/configured SSH ports BEFORE building allowlist
    local ssh_ports=()
    local p
    while IFS= read -r p; do
        [[ -n "$p" ]] && ssh_ports+=("$p")
    done < <(detect_active_ssh_ports)
    log_info "Protected SSH port(s) detected: ${ssh_ports[*]}"

    # Construct strict service allowlist
    local allowed_services=()
    local svc
    if [[ -n "${FIREWALL_ALLOWED_SERVICES:-}" ]]; then
        read -r -a allowed_services <<<"${FIREWALL_ALLOWED_SERVICES}"
    fi
    if [[ "${FIREWALL_ALLOW_DHCPV6:-false}" == "true" ]] && ! _in_list "dhcpv6-client" "${allowed_services[@]}"; then
        allowed_services+=("dhcpv6-client")
    fi

    # Construct strict port allowlist (extra ports + every active/configured non-22 SSH port)
    local allowed_ports=()
    if [[ -n "${FIREWALL_EXTRA_PORTS:-}" ]]; then
        read -r -a allowed_ports <<<"${FIREWALL_EXTRA_PORTS}"
    fi
    for p in "${ssh_ports[@]}"; do
        if [[ "$p" == "22" ]]; then
            if ! _in_list "ssh" "${allowed_services[@]}" && ! _in_list "22/tcp" "${allowed_ports[@]}"; then
                allowed_ports+=("22/tcp")
            fi
        else
            if ! _in_list "${p}/tcp" "${allowed_ports[@]}"; then
                allowed_ports+=("${p}/tcp")
            fi
        fi
    done

    # If configured SSH_PORT != 22 and no active session uses 22, do not keep port 22 open via 'ssh' service
    if [[ "$ssh_port" != "22" ]] && ! _in_list "22" "${ssh_ports[@]}"; then
        local filtered_svcs=()
        for svc in "${allowed_services[@]}"; do
            [[ "$svc" != "ssh" ]] && filtered_svcs+=("$svc")
        done
        allowed_services=("${filtered_svcs[@]}")
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would back up /etc/firewalld/, reconcile zone='${zone}' (target=${target_policy}), allow services='${allowed_services[*]}', allow ports='${allowed_ports[*]}', and remove all unauthorized openings."
        _module_06_check_docker_interaction
        return 0
    fi

    # Verify nftables backend (required on AlmaLinux 10)
    if [[ -f /etc/firewalld/firewalld.conf ]]; then
        local backend
        backend="$(awk -F= '/^FirewallBackend=/{print $2}' /etc/firewalld/firewalld.conf || true)"
        if [[ "$backend" == "nftables" ]]; then
            log_ok "firewalld backend confirmed: nftables."
        else
            log_error "firewalld FirewallBackend is '${backend:-unknown}'; expected 'nftables' on AlmaLinux 10."
            return "$EXIT_VALIDATION"
        fi
    fi

    # Back up existing firewalld config and snapshot rulesets before modification
    _backup_firewall_state

    # Audit active zones before changing rules
    log_info "Active firewalld zones before reconciliation:"
    firewall-cmd --get-active-zones 2>/dev/null | sed 's/^/  /' || true

    firewall-cmd --set-default-zone="$zone" >/dev/null
    firewall_reconcile_zone "$zone" "$target_policy" "${allowed_services[*]}" "${allowed_ports[*]}" || {
        log_error "Firewall reconciliation failed; restoring pre-change backup."
        firewall_restore_backup || true
        return "$EXIT_VALIDATION"
    }

    _audit_nftables_and_sockets "$zone" || return "$EXIT_VALIDATION"
    _module_06_check_docker_interaction

    log_info "Active firewalld configuration after strict reconciliation:"
    firewall-cmd --zone="$zone" --list-all | sed 's/^/  /'
    log_info "External verification recommended: run 'nmap -Pn -sT <server-ip>' from an external host to confirm only allowed ports are reachable."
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
