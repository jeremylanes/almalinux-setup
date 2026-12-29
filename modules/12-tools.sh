#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/12-tools.sh: System utilities, Herdr (SHA-256 verified), safe aliases
# =============================================================================

_SCRIPT_ROOT_12="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Pure validator for Herdr download origin & SHA-256 checksum (exported for tests).
validate_herdr_release_metadata() {
    local bin_url="$1"
    local expected_sha="${2,,}"

    if [[ ! "$bin_url" =~ ^https://github\.com/herdrdev/herdr/releases/download/ ]]; then
        log_error "Rejected unexpected Herdr download URL: ${bin_url}"
        return 1
    fi
    if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
        log_error "Missing or invalid SHA-256 checksum ('${expected_sha}'). Refusing unverified binary."
        return 1
    fi
    return 0
}

# Verify a downloaded binary against an expected SHA-256 digest (exported for tests).
verify_binary_sha256() {
    local file_path="$1"
    local expected_sha="${2,,}"
    if [[ ! -f "$file_path" ]]; then
        log_error "Cannot verify SHA-256: file missing (${file_path})."
        return 1
    fi
    if ! printf '%s  %s\n' "$expected_sha" "$file_path" | sha256sum -c - >/dev/null 2>&1; then
        log_error "SHA-256 verification FAILED for ${file_path}!"
        return 1
    fi
    return 0
}

_install_herdr() {
    if [[ "${HERDR_INSTALL:-true}" != "true" ]]; then
        log_info "Herdr installation disabled (HERDR_INSTALL=false)."
        return 0
    fi

    local install_dir="${HERDR_INSTALL_DIR:-/usr/local/bin}"
    local target_bin="${install_dir}/herdr"
    local manifest_url="${HERDR_MANIFEST_URL:-https://herdr.dev/latest.json}"
    local req_version="${HERDR_VERSION:-latest}"

    local raw_arch platform_key
    raw_arch="$(uname -m)"
    case "$raw_arch" in
        x86_64|amd64) platform_key="linux-x86_64" ;;
        aarch64|arm64) platform_key="linux-aarch64" ;;
        *)
            log_warn "Herdr does not provide a prebuilt release binary for architecture '${raw_arch}'."
            if [[ "${HERDR_OPTIONAL:-false}" == "true" ]]; then
                return 0
            fi
            return "$EXIT_PREREQ"
            ;;
    esac

    if [[ -x "$target_bin" ]]; then
        local current_ver
        current_ver="$("$target_bin" --version 2>/dev/null || echo 'unknown')"
        if [[ "$req_version" == "latest" ]]; then
            log_ok "Herdr already installed at ${target_bin} (${current_ver})."
            return 0
        elif [[ "$current_ver" == *"$req_version"* ]]; then
            log_ok "Herdr ${req_version} already installed at ${target_bin} (${current_ver})."
            return 0
        fi
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would fetch ${manifest_url}, verify SHA-256 for ${platform_key}, test shared libraries and --version, and install ${target_bin}."
        return 0
    fi

    require_cmd curl jq sha256sum || {
        log_error "curl, jq, and sha256sum are required to safely verify and install Herdr."
        return "$EXIT_PREREQ"
    }

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    register_temp_path "$tmp_dir"
    local manifest_file="${tmp_dir}/latest.json"

    local resolved_ver="" bin_url="" expected_sha=""
    log_info "Fetching official Herdr release manifest from ${manifest_url}..."
    if curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 10 --max-time 30 -o "$manifest_file" "$manifest_url"; then
        if [[ "$req_version" == "latest" ]]; then
            resolved_ver="$(jq -r '.version // empty' "$manifest_file")"
            bin_url="$(jq -r --arg k "$platform_key" '.assets[$k] // empty' "$manifest_file")"
            expected_sha="$(jq -r --arg k "$platform_key" '.sha256[$k] // empty' "$manifest_file")"
        else
            resolved_ver="$req_version"
            bin_url="$(jq -r --arg v "$req_version" --arg k "$platform_key" '.releases[$v].assets[$k] // empty' "$manifest_file")"
            expected_sha="$(jq -r --arg v "$req_version" --arg k "$platform_key" '.releases[$v].sha256[$k] // empty' "$manifest_file")"
        fi
    else
        log_warn "Official Herdr manifest (${manifest_url}) is currently unreachable."
        # Direct GitHub fallback ONLY when both version and SHA-256 are explicitly pinned
        if [[ "$req_version" != "latest" && -n "${HERDR_SHA256:-}" ]]; then
            resolved_ver="$req_version"
            bin_url="https://github.com/herdrdev/herdr/releases/download/v${req_version#v}/herdr-${platform_key}"
            expected_sha="${HERDR_SHA256}"
            log_info "Using pinned GitHub release fallback: ${bin_url}"
        else
            log_error "Cannot safely verify Herdr without manifest or pinned HERDR_VERSION + HERDR_SHA256. Never installing unverified binary."
            [[ "${HERDR_OPTIONAL:-false}" == "true" ]] && return 0
            return "$EXIT_PREREQ"
        fi
    fi

    if [[ -n "${HERDR_SHA256:-}" ]]; then
        expected_sha="${HERDR_SHA256,,}"
    else
        expected_sha="${expected_sha,,}"
    fi

    if ! validate_herdr_release_metadata "$bin_url" "$expected_sha"; then
        [[ "${HERDR_OPTIONAL:-false}" == "true" ]] && return 0
        return "$EXIT_VALIDATION"
    fi

    local bin_file="${tmp_dir}/herdr-${platform_key}"
    log_info "Downloading Herdr v${resolved_ver} (${platform_key})..."
    if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 -o "$bin_file" "$bin_url"; then
        log_error "Failed to download Herdr binary from ${bin_url}."
        [[ "${HERDR_OPTIONAL:-false}" == "true" ]] && return 0
        return 1
    fi

    if ! verify_binary_sha256 "$bin_file" "$expected_sha"; then
        return "$EXIT_VALIDATION"
    fi
    log_ok "SHA-256 checksum verified for Herdr v${resolved_ver} (${platform_key})."

    chmod 0755 "$bin_file"

    # Check shared library / glibc compatibility before running
    if command -v ldd >/dev/null 2>&1; then
        local missing_libs
        missing_libs="$(ldd "$bin_file" 2>&1 | grep -E 'not found|version .* not found' || true)"
        if [[ -n "$missing_libs" ]]; then
            log_error "Herdr binary has incompatible or missing shared libraries on this host:"
            log_error "${missing_libs}"
            log_error "Build Herdr from official source release tarball (https://github.com/herdrdev/herdr/releases) using Cargo."
            [[ "${HERDR_OPTIONAL:-false}" == "true" ]] && return 0
            return "$EXIT_PREREQ"
        fi
    fi

    if ! "$bin_file" --version >/dev/null 2>&1; then
        log_error "Downloaded Herdr binary failed execution check (--version)."
        [[ "${HERDR_OPTIONAL:-false}" == "true" ]] && return 0
        return "$EXIT_VALIDATION"
    fi

    write_file_atomic "$bin_file" "$target_bin" 0755 root:root
    rm -rf "$tmp_dir"
    log_ok "Herdr v${resolved_ver} installed to ${target_bin}."
}

module_12_tools() {
    log_section "Module 12: System Tools & Herdr"

    # Explicitly excludes htop, tmux, and zellij per project requirements.
    local requested_pkgs=(
        neovim
        bat
        btop
        git
        curl
        wget
        jq
        unzip
        tar
        tree
        ncdu
        rsync
        ripgrep
        fd-find
        fzf
        bash-completion
        chrony
        lsof
        strace
        tcpdump
        bind-utils
        iproute
        iputils
    )

    local installable=()
    local unavailable=()
    local pkg
    for pkg in "${requested_pkgs[@]}"; do
        if pkg_installed "$pkg"; then
            log_debug "Tool already installed: ${pkg}"
        elif [[ "$DRY_RUN" -eq 1 ]]; then
            installable+=("$pkg")
        elif pkg_available "$pkg"; then
            installable+=("$pkg")
        else
            unavailable+=("$pkg")
        fi
    done

    if [[ "${#installable[@]}" -gt 0 ]]; then
        install_packages "${installable[@]}"
    else
        log_ok "All available RPM tools are already installed."
    fi

    if [[ "${#unavailable[@]}" -gt 0 ]]; then
        log_error "Requested packages not found in enabled repositories (verify EPEL 10 and CRB): ${unavailable[*]}"
        if [[ "${TOOLS_ALLOW_MISSING:-false}" != "true" && "$DRY_RUN" -eq 0 ]]; then
            return "$EXIT_PREREQ"
        fi
    fi

    _install_herdr

    # Install non-destructive interactive aliases (does not shadow cat/grep)
    write_file_atomic "${_SCRIPT_ROOT_12}/templates/profile-aliases.sh" "/etc/profile.d/90-almalinux-setup-tools.sh" 0644 root:root
    log_ok "Interactive shell aliases installed to /etc/profile.d/90-almalinux-setup-tools.sh."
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
    module_12_tools
fi
