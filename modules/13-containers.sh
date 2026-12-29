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

_module_13_check_socket_exposure() {
    if [[ -d /etc/systemd/system/docker.service.d ]] && grep -RqsE 'tcp://' /etc/systemd/system/docker.service.d/ 2>/dev/null; then
        log_error "Insecure Docker TCP socket detected in /etc/systemd/system/docker.service.d/."
        return "$EXIT_VALIDATION"
    fi
    if [[ -f "${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}" ]] && grep -qsE 'tcp://' "${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}" 2>/dev/null; then
        log_error "Insecure Docker TCP listener detected in ${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}."
        return "$EXIT_VALIDATION"
    fi
    log_ok "No unencrypted or TCP Docker daemon socket exposure detected."
}

module_13_containers() {
    log_section "Module 13: Containers (Docker Engine CE)"

    if [[ "${CONTAINER_ENGINE:-docker}" != "docker" ]]; then
        log_error "Unsupported container engine '${CONTAINER_ENGINE}'."
        return "$EXIT_VALIDATION"
    fi

    local repo_url="${DOCKER_REPO_URL:-https://download.docker.com/linux/centos/docker-ce.repo}"
    local repo_file="/etc/yum.repos.d/docker-ce.repo"

    if [[ ! -f "$repo_file" ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            log_dryrun "Would add official Docker CE repository: ${repo_url}"
        else
            log_info "Adding official Docker CE repository..."
            dnf config-manager --add-repo "$repo_url"
            if [[ -f "$repo_file" ]] && ! grep -q '^gpgcheck=1' "$repo_file"; then
                log_warn "Verify GPG signature checking is enabled in ${repo_file}."
            fi
        fi
    else
        log_ok "Docker CE repository already configured: ${repo_file}"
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
    rm -f "$tmp_dj"

    _module_13_check_socket_exposure || return "$EXIT_VALIDATION"

    enable_and_start_service containerd
    enable_and_start_service docker

    if [[ "$DRY_RUN" -eq 0 ]]; then
        if is_service_active firewalld; then
            firewall-cmd --reload >/dev/null 2>&1 || true
            log_info "Reloaded firewalld to preserve clean Docker/firewalld state."
        fi
        log_info "Docker version: $(docker --version 2>/dev/null || echo 'unavailable')"
        log_info "Docker Compose version: $(docker compose version 2>/dev/null || echo 'unavailable')"
        log_info "Security invariant preserved: no users were automatically added to the 'docker' group."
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
