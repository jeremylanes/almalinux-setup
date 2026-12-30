#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/13-containers.sh: Docker Engine (CE), hardened daemon.json & Compose
# =============================================================================

_SCRIPT_ROOT_13="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

_validate_json_file() {
    local file="$1"
    if command -v jq >/dev/null 2>&1; then
        jq empty "$file" >/dev/null 2>&1
        return $?
    fi
    return 0
}

# Verify Docker daemon has zero TCP exposure in configs, systemd units, or live sockets.
verify_docker_no_tcp_exposure() {
    local daemon_json="${1:-${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}}"

    if [[ -d /etc/systemd/system/docker.service.d ]] && grep -RqsE 'tcp://' /etc/systemd/system/docker.service.d/ 2>/dev/null; then
        log_error "Insecure Docker TCP socket detected in /etc/systemd/system/docker.service.d/."
        return 1
    fi
    if [[ -f /usr/lib/systemd/system/docker.service ]] && grep -qsE 'tcp://' /usr/lib/systemd/system/docker.service 2>/dev/null; then
        log_error "Insecure Docker TCP socket detected in /usr/lib/systemd/system/docker.service."
        return 1
    fi
    if [[ -f "$daemon_json" ]] && grep -qsE 'tcp://' "$daemon_json" 2>/dev/null; then
        log_error "Insecure Docker TCP listener detected in ${daemon_json}."
        return 1
    fi
    if command -v ss >/dev/null 2>&1; then
        if ss -tlpnH 2>/dev/null | grep -Eq '(:2375|:2376)\b'; then
            log_error "CRITICAL: Live TCP listener detected on Docker API port 2375/2376!"
            return 1
        fi
    fi
    return 0
}

# Verify docker group membership obeys policy:
# - When DOCKER_ADD_ADMIN_USER=true: ONLY ADMIN_USER may belong to 'docker'
#   (any other non-admin account in 'docker' fails closed).
# - When DOCKER_ADD_ADMIN_USER=false: NO user (not even ADMIN_USER) may belong to 'docker'.
verify_docker_group_policy() {
    local admin_user="${1:-${ADMIN_USER:-lane}}"
    local group_entry="${2:-$(getent group docker 2>/dev/null || true)}"

    if [[ -z "$group_entry" ]]; then
        return 0
    fi

    local members_csv
    members_csv="$(awk -F: '{print $4}' <<<"$group_entry")"
    if [[ -z "$members_csv" ]]; then
        return 0
    fi

    local members=()
    IFS=',' read -r -a members <<<"$members_csv"
    local m
    for m in "${members[@]}"; do
        [[ -z "$m" ]] && continue
        if [[ "${DOCKER_ADD_ADMIN_USER:-true}" == "true" ]]; then
            if [[ "$m" != "$admin_user" ]]; then
                log_error "Security invariant violated: non-admin user '${m}' belongs to the root-equivalent 'docker' group (only '${admin_user}' is permitted)."
                return 1
            fi
        else
            log_error "Security invariant violated: user '${m}' belongs to the 'docker' group while DOCKER_ADD_ADMIN_USER=false."
            return 1
        fi
    done
    return 0
}

# Verify Docker daemon keeps its default production firewall backend:
# - Never force experimental Docker 29 "firewall-backend": "nftables"
# - Never disable "iptables": false or "ip6tables": false (breaks container NAT/bridges)
verify_docker_firewall_config() {
    local daemon_json="${1:-${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}}"
    if [[ ! -f "$daemon_json" ]]; then
        return 0
    fi
    if command -v jq >/dev/null 2>&1; then
        local fw_backend ipt ip6t
        fw_backend="$(jq -r '."firewall-backend" // empty' "$daemon_json" 2>/dev/null || true)"
        ipt="$(jq -r 'if has("iptables") then (.iptables | tostring) else "" end' "$daemon_json" 2>/dev/null || true)"
        ip6t="$(jq -r 'if has("ip6tables") then (.ip6tables | tostring) else "" end' "$daemon_json" 2>/dev/null || true)"

        if [[ "$fw_backend" == "nftables" ]]; then
            log_error "Docker daemon.json enables experimental 'firewall-backend: nftables'. Keep the default production backend."
            return 1
        fi
        if [[ "$ipt" == "false" || "$ip6t" == "false" ]]; then
            log_error "Docker daemon.json disables iptables/ip6tables (iptables=${ipt:-default}, ip6tables=${ip6t:-default}); this breaks container networking."
            return 1
        fi
    else
        if grep -Eq '"firewall-backend"[[:space:]]*:[[:space:]]*"nftables"' "$daemon_json"; then
            log_error "Docker daemon.json enables experimental 'firewall-backend: nftables'."
            return 1
        fi
        if grep -Eq '"ip6?tables"[[:space:]]*:[[:space:]]*false' "$daemon_json"; then
            log_error "Docker daemon.json disables iptables/ip6tables."
            return 1
        fi
    fi
    return 0
}

# Validate Docker published container ports from tab-separated lines:
#   <container_name>\t<image>\t<ports>
# Fails (return 1) if ANY non-loopback host binding (0.0.0.0 / [::] / :: / explicit
# host IPv4 or IPv6) publishes:
#   - a port range, OR
#   - a port outside DOCKER_PUBLIC_PROXY_PORTS (default: 80 443), OR
#   - any allowed port from a container whose image repository (before :tag or @digest)
#     is NOT in DOCKER_PUBLIC_PROXY_IMAGES (Traefik).
# Loopback binds (127.0.0.1 / [::1] / ::1) and private container networks pass cleanly.
# Exported for unit testing and reused by 15-validation.sh and VM tests.
validate_docker_published_ports_lines() {
    local lines="$1"
    local allowed_ports_str="${DOCKER_PUBLIC_PROXY_PORTS:-80 443}"
    local allowed_images_str="${DOCKER_PUBLIC_PROXY_IMAGES:-traefik library/traefik docker.io/traefik docker.io/library/traefik}"

    local allowed_ports=()
    local allowed_images=()
    if [[ -n "$allowed_ports_str" ]]; then
        read -r -a allowed_ports <<<"$allowed_ports_str"
    fi
    if [[ -n "$allowed_images_str" ]]; then
        read -r -a allowed_images <<<"$allowed_images_str"
    fi

    local violations=0
    local cname cimage cimage_repo ports mapping bind_ip host_port port_range port_allowed img_allowed ap ai
    while IFS=$'\t' read -r cname cimage ports; do
        [[ -z "$cname" || -z "$ports" ]] && continue
        cimage_repo="${cimage%%[:@]*}"
        img_allowed=0
        for ai in "${allowed_images[@]}"; do
            if [[ "$cimage_repo" == "$ai" ]]; then
                img_allowed=1
                break
            fi
        done
        IFS=',' read -r -a _pmaps <<<"$ports"
        for mapping in "${_pmaps[@]}"; do
            mapping="${mapping#"${mapping%%[![:space:]]*}"}"
            if [[ "$mapping" =~ ^(\[[^]]+\]|::1|::|[0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:]+):([0-9]+)(-[0-9]+)?-\> ]]; then
                bind_ip="${BASH_REMATCH[1]}"
                host_port="${BASH_REMATCH[3]}"
                port_range="${BASH_REMATCH[4]}"

                # Loopback-only bindings are safe
                if [[ "$bind_ip" == 127.* || "$bind_ip" == "[::1]" || "$bind_ip" == "::1" ]]; then
                    continue
                fi

                if [[ -n "$port_range" ]]; then
                    log_error "Unauthorized public Docker port range: container '${cname}' (image=${cimage}) publishes ${host_port}${port_range} on ${bind_ip} (${mapping})."
                    violations=$((violations + 1))
                    continue
                fi

                port_allowed=0
                for ap in "${allowed_ports[@]}"; do
                    if [[ "$host_port" == "$ap" ]]; then
                        port_allowed=1
                        break
                    fi
                done
                if [[ "$port_allowed" -eq 0 ]]; then
                    log_error "Unauthorized public Docker port: container '${cname}' (image=${cimage}) publishes port ${host_port} on ${bind_ip} (${mapping}). Bind internal services to 127.0.0.1 or private Compose networks."
                    violations=$((violations + 1))
                elif [[ "$img_allowed" -eq 0 ]]; then
                    log_error "Unauthorized proxy port binding: non-Traefik container '${cname}' (image=${cimage}) publishes public port ${host_port} on ${bind_ip} (${mapping}). Only Traefik (${allowed_images_str}) may bind public ports ${allowed_ports_str}."
                    violations=$((violations + 1))
                fi
            fi
        done
    done <<<"$lines"

    [[ "$violations" -eq 0 ]]
}

# Audit live Docker container port publications; returns non-zero on unauthorized exposure.
audit_docker_published_ports() {
    if ! command -v docker >/dev/null 2>&1 || ! is_service_active docker; then
        return 0
    fi
    local lines
    lines="$(docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null || true)"
    if [[ -z "$lines" ]]; then
        log_debug "No running Docker containers to audit for published ports."
        return 0
    fi
    validate_docker_published_ports_lines "$lines"
}

# Verify Docker Unix socket has strict 0660 root:docker permissions (never world-accessible).
verify_docker_socket_permissions() {
    local sock="${1:-/var/run/docker.sock}"
    if [[ ! -S "$sock" && ! -e "$sock" ]]; then
        log_error "Docker socket not found: ${sock}"
        return 1
    fi
    local mode owner_grp
    mode="$(stat -c '%a' "$sock")"
    owner_grp="$(stat -c '%U:%G' "$sock")"
    if (( (8#${mode} & 8#007) != 0 )); then
        log_error "CRITICAL: Docker socket ${sock} is world-accessible (mode=${mode}, expected 660)."
        return 1
    fi
    if [[ "${EUID:-$(id -u)}" -eq 0 && "$owner_grp" != "root:docker" ]]; then
        log_error "Unexpected Docker socket ownership on ${sock}: ${owner_grp} (expected root:docker)."
        return 1
    fi
    return 0
}

module_13_containers() {
    log_section "Module 13: Containers (Docker Engine CE)"

    if [[ "${CONTAINER_ENGINE:-docker}" != "docker" ]]; then
        log_error "Unsupported container engine '${CONTAINER_ENGINE}'."
        return "$EXIT_VALIDATION"
    fi

    # Refuse simultaneous Docker + Podman installation without explicit cleanup
    if pkg_installed podman-docker || pkg_installed podman; then
        log_error "Conflicting Podman package detected (podman / podman-docker). Remove Podman explicitly before installing Docker CE."
        if [[ "$DRY_RUN" -eq 0 ]]; then
            return "$EXIT_VALIDATION"
        fi
    fi

    local repo_url="${DOCKER_REPO_URL:-https://download.docker.com/linux/centos/docker-ce.repo}"
    local repo_file="/etc/yum.repos.d/docker-ce.repo"

    if [[ ! -f "$repo_file" ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            log_dryrun "Would add official Docker CE repository: ${repo_url}"
        else
            log_info "Adding official Docker CE repository..."
            dnf config-manager --add-repo "$repo_url"
        fi
    else
        log_ok "Docker CE repository already configured: ${repo_file}"
    fi

    if [[ "$DRY_RUN" -eq 0 && -f "$repo_file" ]]; then
        if ! grep -q '^gpgcheck=1' "$repo_file"; then
            log_error "Docker repository ${repo_file} does not enforce gpgcheck=1. Refusing unsigned packages."
            return "$EXIT_VALIDATION"
        fi
        log_ok "Verified GPG signature verification enabled in ${repo_file}."
    fi

    local docker_pkgs=(
        docker-ce
        docker-ce-cli
        containerd.io
        docker-buildx-plugin
        docker-compose-plugin
    )
    install_packages "${docker_pkgs[@]}"

    local daemon_json="${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}"
    local tmp_dj
    tmp_dj="$(mktemp)"
    register_temp_path "$tmp_dj"

    render_template "${_SCRIPT_ROOT_13}/templates/docker-daemon.json" "$tmp_dj" \
        "DOCKER_ICC=${DOCKER_ICC:-false}" \
        "DOCKER_NO_NEW_PRIVILEGES=${DOCKER_NO_NEW_PRIVILEGES:-true}" \
        "DOCKER_LIVE_RESTORE=${DOCKER_LIVE_RESTORE:-true}" \
        "DOCKER_USERLAND_PROXY=${DOCKER_USERLAND_PROXY:-false}" \
        "DOCKER_SELINUX_ENABLED=${DOCKER_SELINUX_ENABLED:-true}" \
        "DOCKER_LOG_MAX_SIZE=${DOCKER_LOG_MAX_SIZE:-20m}" \
        "DOCKER_LOG_MAX_FILE=${DOCKER_LOG_MAX_FILE:-5}"

    write_file_atomic "$tmp_dj" "$daemon_json" 0644 root:root _validate_json_file
    local daemon_changed="${LAST_WRITE_CHANGED:-0}"
    rm -f "$tmp_dj"

    enable_and_start_service containerd
    enable_and_start_service docker

    if [[ "$DRY_RUN" -eq 0 ]]; then
        if is_service_active firewalld; then
            if ! firewall-cmd --reload >/dev/null; then
                log_error "firewall-cmd --reload failed before restarting Docker; aborting to preserve consistent firewall state."
                return "$EXIT_VALIDATION"
            fi
            # Restart Docker after firewalld reload (or daemon.json change) so
            # Docker's netfilter chains and docker zone are guaranteed intact.
            systemctl restart docker
            if ! is_service_active firewalld || ! is_service_active docker; then
                log_error "Post-reload check failed: firewalld or docker is inactive after restart."
                return "$EXIT_VALIDATION"
            fi
            if command -v nft >/dev/null 2>&1 && ! nft list tables 2>/dev/null | grep -q 'table inet firewalld'; then
                log_error "Post-reload check failed: nftables 'table inet firewalld' missing after Docker restart."
                return "$EXIT_VALIDATION"
            fi
            if firewall-cmd --get-zones 2>/dev/null | grep -qw "docker"; then
                log_info "firewalld 'docker' zone active (note: firewalld does NOT filter wildcard 0.0.0.0 container ports; bind internal services to 127.0.0.1)."
            fi
        elif [[ "$daemon_changed" -eq 1 ]]; then
            log_info "Restarting Docker daemon to apply updated ${daemon_json}..."
            systemctl restart docker
        fi

        verify_docker_no_tcp_exposure "$daemon_json" || return "$EXIT_VALIDATION"
        log_ok "Verified zero Docker TCP socket exposure."

        verify_docker_firewall_config "$daemon_json" || return "$EXIT_VALIDATION"
        log_ok "Verified Docker default firewall backend preserved (no experimental nftables override, iptables/ip6tables intact)."

        verify_docker_socket_permissions "/var/run/docker.sock" || return "$EXIT_VALIDATION"
        log_ok "Verified /var/run/docker.sock permissions (0660 root:docker)."

        local admin_user="${ADMIN_USER:-lane}"
        if [[ "${DOCKER_ADD_ADMIN_USER:-true}" == "true" ]] && id "$admin_user" >/dev/null 2>&1 && getent group docker >/dev/null 2>&1; then
            if ! id -nG "$admin_user" | tr ' ' '\n' | grep -Fxq "docker"; then
                usermod -aG docker "$admin_user"
                if declare -f record_operation >/dev/null 2>&1; then
                    record_operation "user" "partial" "Added primary admin '${admin_user}' to 'docker' group (non-admin accounts remain blocked)"
                fi
                log_ok "Added primary admin '${admin_user}' to 'docker' group (reconnect SSH for group membership to take effect)."
            else
                log_ok "Primary admin '${admin_user}' already in 'docker' group."
            fi
        fi

        verify_docker_group_policy "$admin_user" || return "$EXIT_VALIDATION"
        if [[ "${DOCKER_ADD_ADMIN_USER:-true}" == "true" ]]; then
            log_ok "Verified 'docker' group restricted exclusively to primary admin '${admin_user}' (no non-admin members)."
        else
            log_ok "Verified no users belong to the root-equivalent 'docker' group."
        fi

        audit_docker_published_ports || return "$EXIT_VALIDATION"
        log_ok "Verified no unauthorized wildcard Docker container port publications."

        # Generate native Docker + Compose V2 Fish completions if Fish is enabled
        if [[ "${ENABLE_FISH_SHELL:-true}" == "true" && -f "${_SCRIPT_ROOT_13}/modules/12-tools.sh" ]]; then
            # shellcheck source=./12-tools.sh
            source "${_SCRIPT_ROOT_13}/modules/12-tools.sh"
            generate_docker_fish_completions "${ADMIN_USER:-lane}"
        fi

        if command -v nft >/dev/null 2>&1; then
            log_debug "Active nftables tables: $(nft list tables 2>/dev/null | tr '\n' '; ')"
        fi

        # Refresh auditd watch rules so newly installed /etc/docker & dockerd are audited immediately
        if is_service_active auditd && [[ -f "${_SCRIPT_ROOT_13}/modules/09-audit.sh" ]]; then
            # shellcheck source=./09-audit.sh
            source "${_SCRIPT_ROOT_13}/modules/09-audit.sh"
            audit_refresh_rules || log_warn "Could not refresh auditd rules after Docker install."
        fi

        log_info "Docker version: $(docker --version 2>/dev/null || echo 'unavailable')"
        log_info "Docker Compose version: $(docker compose version 2>/dev/null || echo 'unavailable')"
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
    module_13_containers
fi
