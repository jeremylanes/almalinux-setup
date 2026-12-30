#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/06-firewall.sh: Exhaustive firewalld (nftables) audit & allowlist
# =============================================================================

_FW_KEPT_LOG=()
_FW_REMOVED_LOG=()
_FW_CONTROLLED_LOG=()
_FW_LIMITATIONS_LOG=()
_FW_AUDIT_BLOCKERS=()
_FW_PRIMARY_IFACE=""
_FW_PRIMARY_IFACE_ZONE=""

_fw_reset_report_buffers() {
    _FW_KEPT_LOG=()
    _FW_REMOVED_LOG=()
    _FW_CONTROLLED_LOG=()
    _FW_LIMITATIONS_LOG=()
    _FW_AUDIT_BLOCKERS=()
    _FW_PRIMARY_IFACE=""
    _FW_PRIMARY_IFACE_ZONE=""
}

# Detect the primary outbound network interface from IPv4 (or IPv6) default route.
detect_primary_network_interface() {
    local iface=""
    if command -v ip >/dev/null 2>&1; then
        iface="$(ip -4 route show default 2>/dev/null | awk '/default/ { for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')"
        if [[ -z "$iface" ]]; then
            iface="$(ip -6 route show default 2>/dev/null | awk '/default/ { for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')"
        fi
    fi
    printf '%s' "$iface"
}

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

# Back up firewalld config and zone XML files, explicitly tracking the target
# zone XML even if absent pre-run (fresh AlmaLinux 10 uses /usr/lib/firewalld/
# until first permanent write) so rollback cleanly removes newly created XML.
backup_firewall_zone_files() {
    local zone="${1:-${FIREWALL_DEFAULT_ZONE:-public}}"
    local fw_etc_dir="${2:-/etc/firewalld}"
    local f
    if [[ -f "${fw_etc_dir}/firewalld.conf" ]]; then
        backup_file "${fw_etc_dir}/firewalld.conf"
    fi
    if [[ -d "${fw_etc_dir}/zones" ]]; then
        for f in "${fw_etc_dir}/zones/"*.xml; do
            [[ -e "$f" ]] || continue
            backup_file "$f"
        done
    fi
    backup_file "${fw_etc_dir}/zones/${zone}.xml"
}

# Snapshot existing firewalld configuration files and nftables state for rollback.
_backup_firewall_state() {
    local zone="${1:-${FIREWALL_DEFAULT_ZONE:-public}}"
    backup_firewall_zone_files "$zone" "/etc/firewalld"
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
    local orig_path
    while IFS=$'\t' read -r orig_path _; do
        if [[ "$orig_path" == /etc/firewalld/* ]]; then
            rollback_file "$orig_path" "$session_dir"
        fi
    done <"${session_dir}/manifest.tsv"
    firewall-cmd --reload >/dev/null
    log_ok "Restored firewalld configuration from ${session_dir}."
}

# Audit ALL active & permanent zones, interfaces, sources, rich rules, direct
# rules, custom policies (via --info-policy), and external nftables tables (via
# nft list table) without blindly breaking VPS or Docker networking.
# Populates _FW_AUDIT_BLOCKERS for any unreconciled bypass of default_zone.
firewall_audit_extended_state() {
    local default_zone="$1"
    local active_zones=()

    # 1. Active zones, interface bindings, and source bindings (sources take precedence over interfaces in firewalld)
    local active_zones_raw
    active_zones_raw="$(firewall-cmd --get-active-zones 2>/dev/null || true)"
    if [[ -n "$active_zones_raw" ]]; then
        local zline current_z=""
        while IFS= read -r zline; do
            if [[ "$zline" =~ ^[A-Za-z0-9_.-]+$ ]]; then
                current_z="$zline"
                active_zones+=("$current_z")
                if [[ "$current_z" == "$default_zone" || "$current_z" == "docker" ]]; then
                    _FW_KEPT_LOG+=("active-zone: ${current_z}")
                else
                    local z_svcs z_ports z_rich
                    z_svcs="$(firewall-cmd --zone="$current_z" --list-services 2>/dev/null || true)"
                    z_ports="$(firewall-cmd --zone="$current_z" --list-ports 2>/dev/null || true)"
                    z_rich="$(firewall-cmd --zone="$current_z" --list-rich-rules 2>/dev/null | tr '\n' ';' || true)"
                    log_error "Unreconciled active firewalld zone '${current_z}' outside '${default_zone}' (services='${z_svcs:-none}', ports='${z_ports:-none}', rich='${z_rich:-none}')."
                    _FW_CONTROLLED_LOG+=("non-default active-zone (unreconciled): ${current_z} [services=${z_svcs:-none}; ports=${z_ports:-none}]")
                    _FW_AUDIT_BLOCKERS+=("Active non-default zone '${current_z}' bypasses '${default_zone}' allowlist (services='${z_svcs:-none}', ports='${z_ports:-none}').")
                fi

                # Audit zone sources explicitly (runtime and permanent)
                local z_sources_rt z_sources_perm
                z_sources_rt="$(firewall-cmd --zone="$current_z" --list-sources 2>/dev/null || true)"
                z_sources_perm="$(firewall-cmd --permanent --zone="$current_z" --list-sources 2>/dev/null || true)"
                if [[ -n "$z_sources_rt" || -n "$z_sources_perm" ]]; then
                    if [[ "$current_z" != "$default_zone" && "$current_z" != "docker" ]]; then
                        log_error "Zone '${current_z}' has source bindings (runtime='${z_sources_rt:-none}', permanent='${z_sources_perm:-none}'); source rules override interface zone '${default_zone}'."
                        _FW_LIMITATIONS_LOG+=("Source bindings in zone '${current_z}' (runtime='${z_sources_rt:-none}', permanent='${z_sources_perm:-none}') override interface zone '${default_zone}'.")
                        _FW_AUDIT_BLOCKERS+=("Source bindings in zone '${current_z}' (runtime='${z_sources_rt:-none}', permanent='${z_sources_perm:-none}') bypass '${default_zone}'.")
                    else
                        _FW_CONTROLLED_LOG+=("zone '${current_z}' sources: runtime='${z_sources_rt:-none}' permanent='${z_sources_perm:-none}'")
                    fi
                fi
            elif [[ -n "$current_z" && "$zline" =~ interfaces:|sources: ]]; then
                _FW_CONTROLLED_LOG+=("zone '${current_z}' binding: ${zline#"${zline%%[![:space:]]*}"}")
            fi
        done <<<"$active_zones_raw"
    fi

    # 1b. Audit permanent zones with source bindings even if not currently active
    local all_perm_zones_raw all_perm_zones=() pz pz_src
    all_perm_zones_raw="$(firewall-cmd --permanent --get-zones 2>/dev/null || true)"
    if [[ -n "$all_perm_zones_raw" ]]; then
        read -r -a all_perm_zones <<<"$all_perm_zones_raw"
        for pz in "${all_perm_zones[@]}"; do
            [[ -z "$pz" || "$pz" == "$default_zone" || "$pz" == "docker" ]] && continue
            pz_src="$(firewall-cmd --permanent --zone="$pz" --list-sources 2>/dev/null || true)"
            if [[ -n "$pz_src" ]]; then
                log_error "Permanent non-default zone '${pz}' has source bindings ('${pz_src}'); sources bypass interface zone '${default_zone}'."
                _FW_LIMITATIONS_LOG+=("Permanent zone '${pz}' source bindings ('${pz_src}') take precedence over '${default_zone}'.")
                _FW_AUDIT_BLOCKERS+=("Permanent zone '${pz}' source bindings ('${pz_src}') bypass '${default_zone}'.")
            fi
        done
    fi

    # Verify primary network interface zone alignment
    if [[ -n "${_FW_PRIMARY_IFACE:-}" ]]; then
        if [[ -n "${_FW_PRIMARY_IFACE_ZONE:-}" && "${_FW_PRIMARY_IFACE_ZONE}" != "$default_zone" ]]; then
            log_error "Primary interface '${_FW_PRIMARY_IFACE}' is bound to zone '${_FW_PRIMARY_IFACE_ZONE}' (not '${default_zone}'); '${default_zone}' allowlist does NOT protect it."
            _FW_CONTROLLED_LOG+=("primary interface '${_FW_PRIMARY_IFACE}' bound to non-default zone '${_FW_PRIMARY_IFACE_ZONE}'")
            _FW_LIMITATIONS_LOG+=("Primary interface '${_FW_PRIMARY_IFACE}' is in zone '${_FW_PRIMARY_IFACE_ZONE}', not '${default_zone}'; rules in '${default_zone}' do not filter it until rebound.")
            _FW_AUDIT_BLOCKERS+=("Primary interface '${_FW_PRIMARY_IFACE}' is in zone '${_FW_PRIMARY_IFACE_ZONE}' instead of '${default_zone}' (set FIREWALL_MOVE_PRIMARY_IFACE=true or rebind manually).")
        else
            _FW_KEPT_LOG+=("primary interface '${_FW_PRIMARY_IFACE}' -> zone '${default_zone}'")
        fi
    fi

    # 2. Rich rules (permanent and runtime) across default_zone AND all non-docker active zones
    local audit_zones=("$default_zone")
    local az
    for az in "${active_zones[@]}"; do
        [[ "$az" == "$default_zone" || "$az" == "docker" ]] && continue
        audit_zones+=("$az")
    done

    local rr
    for az in "${audit_zones[@]}"; do
        while IFS= read -r rr; do
            [[ -z "$rr" ]] && continue
            if [[ "$rr" == *"reject"* || "$rr" == *"drop"* ]]; then
                _FW_CONTROLLED_LOG+=("permanent rich-rule in '${az}' (deny/ban kept): ${rr}")
            elif [[ "$az" == "$default_zone" && "${FIREWALL_PRUNE_UNKNOWN_RICH_RULES:-false}" == "true" ]]; then
                firewall-cmd --permanent --zone="$default_zone" --remove-rich-rule="$rr" >/dev/null
                log_warn "Removed unauthorized permanent rich-rule: ${rr}"
                _FW_REMOVED_LOG+=("permanent rich-rule (${az}): ${rr}")
            else
                log_error "Unreconciled permanent rich-rule permitting traffic in zone '${az}': ${rr}"
                _FW_CONTROLLED_LOG+=("permanent rich-rule in '${az}' (unreconciled): ${rr}")
                _FW_LIMITATIONS_LOG+=("Permanent rich-rule not auto-pruned (${az}): ${rr}")
                _FW_AUDIT_BLOCKERS+=("Permanent permissive rich-rule in zone '${az}' bypasses allowlist: ${rr}")
            fi
        done < <(firewall-cmd --permanent --zone="$az" --list-rich-rules 2>/dev/null || true)

        while IFS= read -r rr; do
            [[ -z "$rr" ]] && continue
            if [[ "$rr" == *"reject"* || "$rr" == *"drop"* ]]; then
                _FW_CONTROLLED_LOG+=("runtime rich-rule in '${az}' (deny/ban, e.g. fail2ban): ${rr}")
            else
                log_error "Runtime permissive rich-rule detected in zone '${az}': ${rr}"
                _FW_CONTROLLED_LOG+=("runtime rich-rule in '${az}' (permissive): ${rr}")
                _FW_AUDIT_BLOCKERS+=("Runtime permissive rich-rule in zone '${az}' bypasses allowlist: ${rr}")
            fi
        done < <(firewall-cmd --zone="$az" --list-rich-rules 2>/dev/null || true)
    done

    # 3. Direct rules (deprecated on AlmaLinux 10; audit & flag as blocking bypass)
    local direct_rules
    direct_rules="$(firewall-cmd --direct --get-all-rules 2>/dev/null || true)"
    if [[ -n "$direct_rules" ]]; then
        log_error "Deprecated firewalld --direct rules detected (bypass zone allowlists; not auto-flushed):"
        while IFS= read -r rr; do
            [[ -z "$rr" ]] && continue
            _FW_CONTROLLED_LOG+=("direct-rule (deprecated, unreconciled): ${rr}")
            _FW_AUDIT_BLOCKERS+=("Deprecated firewalld --direct rule bypasses zone allowlist: ${rr}")
        done <<<"$direct_rules"
        _FW_LIMITATIONS_LOG+=("Deprecated firewalld --direct rules exist and bypass zone allowlists; migrate or remove manually.")
    else
        _FW_KEPT_LOG+=("direct-rules: none (clean)")
    fi

    # 4. Firewalld policies: audit ACTIVE policies strictly via --get-active-policies
    #    (fallback to --info-policy '(active)' check). Disabled built-in policy sets
    #    shipped by firewalld 2.4+ (e.g., gateway-*) are inactive and not enforced.
    local active_policies=()
    local active_pol_raw pline
    if active_pol_raw="$(firewall-cmd --get-active-policies 2>/dev/null)"; then
        while IFS= read -r pline; do
            if [[ "$pline" =~ ^[A-Za-z0-9_.-]+$ ]]; then
                active_policies+=("$pline")
            fi
        done <<<"$active_pol_raw"
    else
        local fallback_raw fallback_pols=() fpol fhead
        fallback_raw="$(firewall-cmd --get-policies 2>/dev/null || true)"
        if [[ -n "$fallback_raw" ]]; then
            read -r -a fallback_pols <<<"$fallback_raw"
            for fpol in "${fallback_pols[@]}"; do
                [[ -z "$fpol" ]] && continue
                fhead="$(firewall-cmd --info-policy="$fpol" 2>/dev/null | head -n 1 || true)"
                if [[ "$fhead" == *"(active)"* ]]; then
                    active_policies+=("$fpol")
                fi
            done
        fi
    fi

    local pol
    for pol in "${active_policies[@]}"; do
        [[ -z "$pol" ]] && continue
        case "$pol" in
            allow-host-ipv6|docker-forwarding)
                _FW_KEPT_LOG+=("firewalld active policy (system/docker): ${pol}")
                ;;
            *)
                local pol_info pol_summary
                pol_info="$(firewall-cmd --info-policy="$pol" 2>/dev/null || true)"
                pol_summary="$(printf '%s\n' "$pol_info" | awk -F': ' '/target:|ingress-zones:|egress-zones:|services:|ports:|rich rules:/ && $2 != "" { printf "%s=%s ", $1, $2 }' | sed 's/[[:space:]]\+/ /g; s/ $//' || true)"
                log_error "Custom active firewalld policy '${pol}' detected (${pol_summary:-details unavailable}); not reconciled with target allowlist."
                _FW_CONTROLLED_LOG+=("firewalld active policy (unreconciled): ${pol} [${pol_summary:-no details}]")
                _FW_AUDIT_BLOCKERS+=("Custom active firewalld policy '${pol}' (${pol_summary:-uninspected}) may permit traffic outside '${default_zone}'.")
                ;;
        esac
    done

    # Record inactive/disabled policies transparently (never treated as active bypasses)
    local all_pol_raw all_pols=()
    all_pol_raw="$(firewall-cmd --get-policies 2>/dev/null || true)"
    if [[ -n "$all_pol_raw" ]]; then
        read -r -a all_pols <<<"$all_pol_raw"
        for pol in "${all_pols[@]}"; do
            [[ -z "$pol" ]] && continue
            if ! _in_list "$pol" "${active_policies[@]}"; then
                _FW_KEPT_LOG+=("firewalld policy inactive/disabled: ${pol}")
            fi
        done
    fi

    # 5. External nftables tables outside firewalld (inspect actual rules, not only table names)
    if command -v nft >/dev/null 2>&1; then
        local tline fam tname rule_lines
        while IFS= read -r tline; do
            [[ -z "$tline" ]] && continue
            if [[ "$tline" == "table inet firewalld" ]]; then
                _FW_KEPT_LOG+=("nftables: ${tline}")
            elif [[ "$tline" == *"docker"* \
                || "$tline" == "table ip filter" || "$tline" == "table ip nat" || "$tline" == "table ip raw" \
                || "$tline" == "table ip6 filter" || "$tline" == "table ip6 nat" || "$tline" == "table ip6 raw" ]]; then
                _FW_CONTROLLED_LOG+=("nftables (Docker/compat): ${tline}")
                _FW_LIMITATIONS_LOG+=("Docker/netfilter table '${tline}' operates outside firewalld zone INPUT filtering; bind internal containers to 127.0.0.1.")
            else
                fam="$(awk '{print $2}' <<<"$tline")"
                tname="$(awk '{print $3}' <<<"$tline")"
                rule_lines="0"
                if [[ -n "$fam" && -n "$tname" ]]; then
                    rule_lines="$(nft list table "$fam" "$tname" 2>/dev/null | grep -cE '^[[:space:]]+(accept|drop|reject|jump|goto|dnat|snat|masquerade|tcp|udp|ip|ip6|meta|ct|iif|oif)' || true)"
                fi
                log_error "External nftables table outside firewalld/Docker detected: ${tline} (~${rule_lines} rule statements)."
                _FW_CONTROLLED_LOG+=("nftables (external, unreconciled): ${tline} (~${rule_lines} rules)")
                _FW_LIMITATIONS_LOG+=("External nftables table '${tline}' (~${rule_lines} rules) is not managed by firewalld.")
                _FW_AUDIT_BLOCKERS+=("Unmanaged external nftables table '${tline}' (~${rule_lines} rules) operates independently of firewalld.")
            fi
        done < <(nft list tables 2>/dev/null || true)
    fi
}

# Reconcile a firewalld zone against an explicit whitelist:
# - Adds all missing allowed services, ports, and configured ICMP blocks
# - Removes every pre-existing unauthorized service, port, source-port,
#   forward-port, protocol, and unauthorized masquerade on default zone
# - Never removes any detected active/target SSH port
firewall_reconcile_zone() {
    local zone="$1"
    local target_policy="$2"
    local allowed_services_str="$3"
    local allowed_ports_str="$4"

    local allowed_services=()
    local allowed_ports=()
    local allowed_icmp_blocks=()
    if [[ -n "$allowed_services_str" ]]; then
        read -r -a allowed_services <<<"$allowed_services_str"
    fi
    if [[ -n "$allowed_ports_str" ]]; then
        read -r -a allowed_ports <<<"$allowed_ports_str"
    fi
    if [[ -n "${FIREWALL_ICMP_BLOCKS:-}" ]]; then
        read -r -a allowed_icmp_blocks <<<"${FIREWALL_ICMP_BLOCKS}"
    fi

    local changed=0

    # Ensure zone target is restrictive (never ACCEPT)
    local current_target
    current_target="$(firewall-cmd --permanent --zone="$zone" --get-target 2>/dev/null || echo "unknown")"
    if [[ "$current_target" == "ACCEPT" || "$current_target" != "$target_policy" ]]; then
        firewall-cmd --permanent --zone="$zone" --set-target="$target_policy" >/dev/null
        log_ok "Set zone '${zone}' target to '${target_policy}' (was '${current_target}')."
        _FW_REMOVED_LOG+=("permissive target '${current_target}' replaced by '${target_policy}'")
        changed=1
    fi
    _FW_KEPT_LOG+=("zone '${zone}' target: ${target_policy}")

    # 1. Add missing whitelisted services FIRST (ensures SSH stays open before any removal)
    local svc
    for svc in "${allowed_services[@]}"; do
        [[ -z "$svc" ]] && continue
        if ! firewall-cmd --permanent --zone="$zone" --query-service="$svc" >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --add-service="$svc" >/dev/null
            log_ok "Allowed whitelisted service '${svc}' in zone '${zone}'."
            changed=1
        fi
        _FW_KEPT_LOG+=("service: ${svc}")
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
        _FW_KEPT_LOG+=("port: ${port_spec}")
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
                _FW_REMOVED_LOG+=("service: ${svc}")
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
                _FW_REMOVED_LOG+=("port: ${port_spec}")
                changed=1
            fi
        done
    fi

    # 5. Remove unauthorized source-ports
    local existing_sports_raw existing_sports=() sp
    existing_sports_raw="$(firewall-cmd --permanent --zone="$zone" --list-source-ports 2>/dev/null || true)"
    if [[ -n "$existing_sports_raw" ]]; then
        read -r -a existing_sports <<<"$existing_sports_raw"
        for sp in "${existing_sports[@]}"; do
            firewall-cmd --permanent --zone="$zone" --remove-source-port="$sp" >/dev/null
            log_warn "Removed unauthorized source-port '${sp}' from zone '${zone}'."
            _FW_REMOVED_LOG+=("source-port: ${sp}")
            changed=1
        done
    fi

    # 6. Remove unauthorized forward-ports and raw protocols
    local fp
    while IFS= read -r fp; do
        [[ -z "$fp" ]] && continue
        firewall-cmd --permanent --zone="$zone" --remove-forward-port="$fp" >/dev/null
        log_warn "Removed unauthorized forward-port '${fp}' from zone '${zone}'."
        _FW_REMOVED_LOG+=("forward-port: ${fp}")
        changed=1
    done < <(firewall-cmd --permanent --zone="$zone" --list-forward-ports 2>/dev/null || true)

    local proto_raw existing_protos=() proto
    proto_raw="$(firewall-cmd --permanent --zone="$zone" --list-protocols 2>/dev/null || true)"
    if [[ -n "$proto_raw" ]]; then
        read -r -a existing_protos <<<"$proto_raw"
        for proto in "${existing_protos[@]}"; do
            firewall-cmd --permanent --zone="$zone" --remove-protocol="$proto" >/dev/null
            log_warn "Removed unauthorized protocol '${proto}' from zone '${zone}'."
            _FW_REMOVED_LOG+=("protocol: ${proto}")
            changed=1
        done
    fi

    # 7. Masquerading policy on default zone (never touches docker zone)
    if [[ "${FIREWALL_ALLOW_MASQUERADE:-false}" == "false" ]]; then
        if firewall-cmd --permanent --zone="$zone" --query-masquerade >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --remove-masquerade >/dev/null
            log_warn "Disabled unauthorized masquerading on zone '${zone}'."
            _FW_REMOVED_LOG+=("masquerade on zone '${zone}'")
            changed=1
        fi
        _FW_KEPT_LOG+=("masquerade on zone '${zone}': disabled")
    else
        _FW_CONTROLLED_LOG+=("masquerade on zone '${zone}': allowed by config")
    fi

    # 8. ICMP blocks & ICMP block inversion audit & reconciliation (default preserves PMTUD/NDP)
    local icmp_raw existing_icmps=() ic
    icmp_raw="$(firewall-cmd --permanent --zone="$zone" --list-icmp-blocks 2>/dev/null || true)"
    if [[ -n "$icmp_raw" ]]; then
        read -r -a existing_icmps <<<"$icmp_raw"
        for ic in "${existing_icmps[@]}"; do
            if ! _in_list "$ic" "${allowed_icmp_blocks[@]}"; then
                _FW_CONTROLLED_LOG+=("existing icmp-block (kept): ${ic}")
            fi
        done
    fi
    for ic in "${allowed_icmp_blocks[@]}"; do
        [[ -z "$ic" ]] && continue
        if ! firewall-cmd --permanent --zone="$zone" --query-icmp-block="$ic" >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --add-icmp-block="$ic" >/dev/null
            changed=1
        fi
        _FW_KEPT_LOG+=("icmp-block: ${ic}")
    done

    if [[ "${FIREWALL_ICMP_BLOCK_INVERSION:-false}" == "false" ]]; then
        if firewall-cmd --permanent --zone="$zone" --query-icmp-block-inversion >/dev/null 2>&1; then
            firewall-cmd --permanent --zone="$zone" --remove-icmp-block-inversion >/dev/null
            log_warn "Disabled unexpected icmp-block-inversion on zone '${zone}' (protects PMTUD/NDP)."
            _FW_REMOVED_LOG+=("icmp-block-inversion on zone '${zone}'")
            changed=1
        fi
        _FW_KEPT_LOG+=("icmp-block-inversion on zone '${zone}': disabled")
    else
        _FW_CONTROLLED_LOG+=("icmp-block-inversion on zone '${zone}': enabled by config")
    fi

    # Always reload when changes were applied OR if runtime differs from permanent
    _zone_state_sig() {
        local mode_flag="$1"
        local z="$2"
        local args=()
        [[ -n "$mode_flag" ]] && args+=("$mode_flag")
        local inv="no" masq="no"
        firewall-cmd "${args[@]}" --zone="$z" --query-icmp-block-inversion >/dev/null 2>&1 && inv="yes"
        firewall-cmd "${args[@]}" --zone="$z" --query-masquerade >/dev/null 2>&1 && masq="yes"
        printf 's=%s|p=%s|sp=%s|fp=%s|pr=%s|ib=%s|inv=%s|m=%s' \
            "$(firewall-cmd "${args[@]}" --zone="$z" --list-services 2>/dev/null || true)" \
            "$(firewall-cmd "${args[@]}" --zone="$z" --list-ports 2>/dev/null || true)" \
            "$(firewall-cmd "${args[@]}" --zone="$z" --list-source-ports 2>/dev/null || true)" \
            "$(firewall-cmd "${args[@]}" --zone="$z" --list-forward-ports 2>/dev/null | tr '\n' ',' || true)" \
            "$(firewall-cmd "${args[@]}" --zone="$z" --list-protocols 2>/dev/null || true)" \
            "$(firewall-cmd "${args[@]}" --zone="$z" --list-icmp-blocks 2>/dev/null || true)" \
            "$inv" "$masq"
    }

    local rt_sig perm_sig
    rt_sig="$(_zone_state_sig "" "$zone")"
    perm_sig="$(_zone_state_sig "--permanent" "$zone")"

    if [[ "$changed" -eq 1 || "$rt_sig" != "$perm_sig" ]]; then
        firewall-cmd --reload >/dev/null
        log_ok "Reloaded firewalld so runtime and permanent rules match strictly."
    else
        log_ok "firewalld zone '${zone}' already strictly matches target allowlist."
    fi

    # Verify full post-reload runtime == permanent parity across all zone attributes
    rt_sig="$(_zone_state_sig "" "$zone")"
    perm_sig="$(_zone_state_sig "--permanent" "$zone")"
    if [[ "$rt_sig" != "$perm_sig" ]]; then
        log_error "Runtime/permanent firewalld drift detected after reload! (rt='${rt_sig}' perm='${perm_sig}')"
        return "$EXIT_VALIDATION"
    fi

    return 0
}

_write_firewall_audit_report() {
    local zone="$1"
    local report_file="${FIREWALL_AUDIT_REPORT:-/var/log/security/firewall-audit-report.txt}"
    local tmp_rep
    tmp_rep="$(mktemp)"
    register_temp_path "$tmp_rep"

    local compliance_status="PASS (no unreconciled firewalld/nftables bypasses detected)"
    if [[ "${#_FW_AUDIT_BLOCKERS[@]}" -gt 0 ]]; then
        compliance_status="INCOMPLETE (${#_FW_AUDIT_BLOCKERS[@]} unreconciled bypass(es) require action)"
    fi

    {
        printf '================================================================================\n'
        printf 'ALMALINUX-SETUP FIREWALL AUDIT & RECONCILIATION REPORT\n'
        printf 'Generated UTC     : %s\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
        printf 'Compliance Status : %s\n' "$compliance_status"
        printf 'Default Zone      : %s (target=%s)\n' "$zone" "${FIREWALL_ZONE_TARGET:-default}"
        printf 'Primary Interface : %s (zone=%s)\n' "${_FW_PRIMARY_IFACE:-unknown}" "${_FW_PRIMARY_IFACE_ZONE:-default (${zone})}"
        printf 'IPv4 Policy       : inbound allowlist on %s; masquerade=%s; Docker manages container NAT/bridges\n' "$zone" "${FIREWALL_ALLOW_MASQUERADE:-false}"
        printf 'IPv6 Policy       : inbound allowlist on %s; dhcpv6-client=%s; icmp-blocks=%s\n' "$zone" "${FIREWALL_ALLOW_DHCPV6:-false}" "${FIREWALL_ICMP_BLOCKS:-none (PMTUD/NDP preserved)}"
        printf '================================================================================\n\n'
        printf '1. Rules Kept / Allowed\n'
        if [[ "${#_FW_KEPT_LOG[@]}" -gt 0 ]]; then
            printf '  - %s\n' "${_FW_KEPT_LOG[@]}"
        else
            printf '  - None\n'
        fi
        printf '\n2. Unauthorized Rules Removed\n'
        if [[ "${#_FW_REMOVED_LOG[@]}" -gt 0 ]]; then
            printf '  - %s\n' "${_FW_REMOVED_LOG[@]}"
        else
            printf '  - None (zone was already clean)\n'
        fi
        printf '\n3. Rules Preserved Under Explicit Control / Manual Review\n'
        if [[ "${#_FW_CONTROLLED_LOG[@]}" -gt 0 ]]; then
            printf '  - %s\n' "${_FW_CONTROLLED_LOG[@]}"
        else
            printf '  - None\n'
        fi
        printf '\n4. Blocking Findings (Unreconciled Bypasses of Allowlist)\n'
        if [[ "${#_FW_AUDIT_BLOCKERS[@]}" -gt 0 ]]; then
            printf '  - %s\n' "${_FW_AUDIT_BLOCKERS[@]}"
        else
            printf '  - None\n'
        fi
        printf '\n5. Known Security Limitations (Must Be Verified Externally)\n'
        printf '  - firewalld alone does NOT guarantee filtering of Docker containers bound to 0.0.0.0.\n'
        printf '  - Confirm real external exposure with: nmap -Pn -sT -p 1-65535 <server-ip>\n'
        if [[ "${#_FW_LIMITATIONS_LOG[@]}" -gt 0 ]]; then
            printf '  - %s\n' "${_FW_LIMITATIONS_LOG[@]}"
        fi
        printf '================================================================================\n'
    } >"$tmp_rep"

    write_file_atomic "$tmp_rep" "$report_file" 0640 root:root
    rm -f "$tmp_rep"
    log_ok "Firewall audit report written to ${report_file}."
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
                    _FW_LIMITATIONS_LOG+=("Sensitive port ${port} listening on ${addr}.")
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
    _fw_reset_report_buffers

    install_packages firewalld nftables
    enable_and_start_service firewalld

    local zone="${FIREWALL_DEFAULT_ZONE:-public}"
    local target_policy="${FIREWALL_ZONE_TARGET:-default}"
    local ssh_port="${SSH_PORT:-22}"

    # Detect primary network interface and all live/configured SSH ports BEFORE changes
    _FW_PRIMARY_IFACE="$(detect_primary_network_interface)"
    if [[ -n "$_FW_PRIMARY_IFACE" ]]; then
        log_info "Primary outbound network interface detected: ${_FW_PRIMARY_IFACE}"
    else
        log_warn "Could not auto-detect primary outbound network interface from routing table."
    fi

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
        log_dryrun "Would back up /etc/firewalld/, audit all zones/rich-rules/direct-rules/policies/nftables, reconcile zone='${zone}' (target=${target_policy}), allow services='${allowed_services[*]}', allow ports='${allowed_ports[*]}', and write firewall audit report."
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

    # Inspect primary interface zone binding and preview rules scheduled for removal
    if [[ -n "$_FW_PRIMARY_IFACE" ]]; then
        _FW_PRIMARY_IFACE_ZONE="$(firewall-cmd --get-zone-of-interface="$_FW_PRIMARY_IFACE" 2>/dev/null || true)"
        log_info "Primary interface '${_FW_PRIMARY_IFACE}' firewalld zone: ${_FW_PRIMARY_IFACE_ZONE:-default (${zone})}"
    fi

    local preview_rm=()
    local ex_raw ex_arr=() ex_item
    ex_raw="$(firewall-cmd --permanent --zone="$zone" --list-services 2>/dev/null || true)"
    if [[ -n "$ex_raw" ]]; then
        read -r -a ex_arr <<<"$ex_raw"
        for ex_item in "${ex_arr[@]}"; do
            if ! _in_list "$ex_item" "${allowed_services[@]}"; then
                preview_rm+=("service:${ex_item}")
            fi
        done
    fi
    ex_raw="$(firewall-cmd --permanent --zone="$zone" --list-ports 2>/dev/null || true)"
    if [[ -n "$ex_raw" ]]; then
        ex_arr=()
        read -r -a ex_arr <<<"$ex_raw"
        for ex_item in "${ex_arr[@]}"; do
            if ! _in_list "$ex_item" "${allowed_ports[@]}"; then
                preview_rm+=("port:${ex_item}")
            fi
        done
    fi
    if [[ "${#preview_rm[@]}" -gt 0 ]]; then
        log_info "Pre-change audit: unauthorized entries scheduled for removal from '${zone}': ${preview_rm[*]}"
    else
        log_info "Pre-change audit: no unauthorized services/ports found in zone '${zone}'."
    fi

    # Back up existing firewalld config and snapshot rulesets before modification
    _backup_firewall_state "$zone"

    firewall-cmd --set-default-zone="$zone" >/dev/null
    firewall_reconcile_zone "$zone" "$target_policy" "${allowed_services[*]}" "${allowed_ports[*]}" || {
        log_error "Firewall reconciliation failed; restoring pre-change backup."
        firewall_restore_backup || true
        return "$EXIT_VALIDATION"
    }

    # Explicitly rebind primary interface into target zone ONLY if operator opted in
    # (after target zone already allows all active SSH ports above).
    if [[ -n "$_FW_PRIMARY_IFACE" && -n "$_FW_PRIMARY_IFACE_ZONE" && "$_FW_PRIMARY_IFACE_ZONE" != "$zone" ]]; then
        if [[ "${FIREWALL_MOVE_PRIMARY_IFACE:-false}" == "true" ]]; then
            log_info "Moving primary interface '${_FW_PRIMARY_IFACE}' from '${_FW_PRIMARY_IFACE_ZONE}' to '${zone}' (SSH already allowed)..."
            firewall-cmd --permanent --zone="$zone" --change-interface="$_FW_PRIMARY_IFACE" >/dev/null
            firewall-cmd --reload >/dev/null
            _FW_PRIMARY_IFACE_ZONE="$(firewall-cmd --get-zone-of-interface="$_FW_PRIMARY_IFACE" 2>/dev/null || true)"
            log_ok "Primary interface '${_FW_PRIMARY_IFACE}' rebound to zone '${_FW_PRIMARY_IFACE_ZONE:-$zone}'."
        fi
    fi

    firewall_audit_extended_state "$zone"
    _audit_nftables_and_sockets "$zone" || return "$EXIT_VALIDATION"
    _module_06_check_docker_interaction
    _write_firewall_audit_report "$zone"

    if declare -f record_operation >/dev/null 2>&1; then
        record_operation "firewall" "partial" "Reconciled firewalld zone '${zone}' (target=${target_policy}, services=${allowed_services[*]}, ports=${allowed_ports[*]})"
    fi

    if [[ "${#_FW_AUDIT_BLOCKERS[@]}" -gt 0 ]]; then
        log_error "Firewall audit found ${#_FW_AUDIT_BLOCKERS[@]} unreconciled bypass(es) outside zone '${zone}' (see ${FIREWALL_AUDIT_REPORT:-/var/log/security/firewall-audit-report.txt}):"
        local _blk
        for _blk in "${_FW_AUDIT_BLOCKERS[@]}"; do
            log_error "  - ${_blk}"
        done
        if [[ "${FIREWALL_STRICT_AUDIT:-true}" == "true" ]]; then
            log_error "FIREWALL_STRICT_AUDIT=true: refusing to report global allowlist compliance while unreconciled bypasses exist."
            return "$EXIT_VALIDATION"
        fi
        log_warn "FIREWALL_STRICT_AUDIT=false: continuing despite unreconciled bypasses (operator accepted manual audit responsibility)."
    fi

    log_info "Active firewalld configuration after reconciliation:"
    firewall-cmd --zone="$zone" --list-all | sed 's/^/  /'
    log_info "External verification required: run 'nmap -Pn -sT -p 1-65535 <server-ip>' from an external host."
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
