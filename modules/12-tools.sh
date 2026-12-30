#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/12-tools.sh: System utilities, Herdr (SHA-256), Fish for admin user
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

# Pure validator for Neovim official release origin & SHA-256 (exported for tests).
validate_neovim_release_metadata() {
    local tarball_url="$1"
    local expected_sha="${2,,}"

    if [[ ! "$tarball_url" =~ ^https://github\.com/neovim/neovim/releases/download/v[0-9]+\.[0-9]+\.[0-9]+/nvim-linux-(x86_64|arm64)\.tar\.gz$ ]]; then
        log_error "Rejected unexpected Neovim download URL: ${tarball_url}"
        return 1
    fi
    if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
        log_error "Missing or invalid Neovim SHA-256 checksum ('${expected_sha}'). Refusing unverified release."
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

_validate_fish_syntax() {
    local file="$1"
    if command -v fish >/dev/null 2>&1; then
        fish -n "$file" >/dev/null 2>&1
        return $?
    fi
    return 0
}

# Generate official Docker + Compose V2 Fish completions for ADMIN_USER only
# when not already provided by system/vendor packages.
# Callable from both 12-tools.sh and 13-containers.sh.
generate_docker_fish_completions() {
    local admin_user="${1:-${ADMIN_USER:-lane}}"
    if [[ "${ENABLE_FISH_SHELL:-true}" != "true" ]]; then
        return 0
    fi
    if ! command -v docker >/dev/null 2>&1 || ! command -v fish >/dev/null 2>&1; then
        return 0
    fi
    if ! id "$admin_user" >/dev/null 2>&1 || [[ ! -d "/home/${admin_user}" ]]; then
        return 0
    fi

    # Avoid generating redundant user completions if system/vendor packages
    # already provide working Docker + Compose V2 completions.
    local sys_comp
    for sys_comp in \
        /usr/share/fish/completions/docker.fish \
        /usr/share/fish/vendor_completions.d/docker.fish \
        /etc/fish/completions/docker.fish; do
        if [[ -f "$sys_comp" ]]; then
            if env HOME="/home/${admin_user}" fish --no-config -c "complete -C'docker comp'" 2>/dev/null | grep -q compose; then
                log_ok "System Fish completion (${sys_comp}) already covers docker & compose; skipping duplicate generation."
                return 0
            fi
        fi
    done

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would generate Docker + Compose Fish completions in /home/${admin_user}/.config/fish/completions/docker.fish"
        return 0
    fi

    local comp_dir="/home/${admin_user}/.config/fish/completions"
    mkdir -p "$comp_dir"
    chmod 0700 "$comp_dir"
    chown "${admin_user}:${admin_user}" "$comp_dir"

    local tmp_comp
    tmp_comp="$(mktemp)"
    register_temp_path "$tmp_comp"
    if docker completion fish >"$tmp_comp" 2>/dev/null && [[ -s "$tmp_comp" ]]; then
        write_file_atomic "$tmp_comp" "${comp_dir}/docker.fish" 0600 "${admin_user}:${admin_user}" _validate_fish_syntax
        log_ok "Generated native Docker & Compose V2 Fish completions for '${admin_user}'."
    else
        log_warn "Installed Docker CLI does not support 'docker completion fish'; falling back to Fish built-in docker completions if present."
    fi
    rm -f "$tmp_comp"
}

# Deploy modular Fish configuration into ~/.config/fish/{conf.d,functions,completions,config.fish}.
# Preserves any pre-existing custom user config.fish (backs up, never silently overwrites).
# Exported for unit testing.
deploy_fish_user_config() {
    local admin_user="$1"
    local home_dir="${2:-/home/${admin_user}}"

    local cfg_root="${home_dir}/.config"
    local fish_dir="${cfg_root}/fish"
    local conf_d="${fish_dir}/conf.d"
    local func_dir="${fish_dir}/functions"
    local comp_dir="${fish_dir}/completions"

    mkdir -p "$cfg_root" "$fish_dir" "$conf_d" "$func_dir" "$comp_dir"
    chmod 0750 "$cfg_root"
    chmod 0700 "$fish_dir" "$conf_d" "$func_dir" "$comp_dir"
    chown "${admin_user}:${admin_user}" "$cfg_root" "$fish_dir" "$conf_d" "$func_dir" "$comp_dir"

    # 1. Modular conf.d snippets (environment/PATH + minimal interactive abbreviations)
    local tmp_env tmp_int
    tmp_env="$(mktemp)"
    tmp_int="$(mktemp)"
    register_temp_path "$tmp_env"
    register_temp_path "$tmp_int"

    render_template "${_SCRIPT_ROOT_12}/templates/fish-conf.d-10-env.fish" "$tmp_env" \
        "ADMIN_USER=${admin_user}"
    write_file_atomic "$tmp_env" "${conf_d}/10-almalinux-setup-env.fish" 0600 "${admin_user}:${admin_user}" _validate_fish_syntax
    rm -f "$tmp_env"

    render_template "${_SCRIPT_ROOT_12}/templates/fish-conf.d-20-interactive.fish" "$tmp_int" \
        "ADMIN_USER=${admin_user}"
    write_file_atomic "$tmp_int" "${conf_d}/20-almalinux-setup-interactive.fish" 0600 "${admin_user}:${admin_user}" _validate_fish_syntax
    rm -f "$tmp_int"

    # 2. Minimal config.fish: preserve pre-existing user-authored config.fish safely
    local user_cfg="${fish_dir}/config.fish"
    if [[ -f "$user_cfg" ]] && ! grep -q '# Managed by almalinux-setup' "$user_cfg"; then
        backup_file "$user_cfg"
        chmod 0600 "$user_cfg"
        chown "${admin_user}:${admin_user}" "$user_cfg"
        if ! _validate_fish_syntax "$user_cfg"; then
            log_error "Pre-existing ${user_cfg} has Fish syntax errors; refusing to switch login shell."
            return "$EXIT_VALIDATION"
        fi
        log_info "Preserved pre-existing custom ${user_cfg} (backed up; managed settings placed in conf.d/)."
    else
        local tmp_fish
        tmp_fish="$(mktemp)"
        register_temp_path "$tmp_fish"
        render_template "${_SCRIPT_ROOT_12}/templates/fish-config.fish" "$tmp_fish" \
            "ADMIN_USER=${admin_user}"
        write_file_atomic "$tmp_fish" "$user_cfg" 0600 "${admin_user}:${admin_user}" _validate_fish_syntax
        rm -f "$tmp_fish"
    fi

    # 3. Verify permissions on Fish directories and managed files
    local d perm
    for d in "$fish_dir" "$conf_d" "$func_dir" "$comp_dir"; do
        perm="$(stat -c '%a' "$d")"
        if [[ "$perm" != "700" ]]; then
            log_error "Fish directory permission check failed: ${d} mode=${perm} (expected 700)."
            return "$EXIT_VALIDATION"
        fi
    done
    local f
    for f in "${conf_d}/10-almalinux-setup-env.fish" "${conf_d}/20-almalinux-setup-interactive.fish" "$user_cfg"; do
        [[ -f "$f" ]] || continue
        perm="$(stat -c '%a' "$f")"
        if [[ "$perm" != "600" ]]; then
            log_error "Fish config permission check failed: ${f} mode=${perm} (expected 600)."
            return "$EXIT_VALIDATION"
        fi
        if ! _validate_fish_syntax "$f"; then
            log_error "Fish syntax verification failed: ${f}"
            return "$EXIT_VALIDATION"
        fi
    done
}

# Configure Fish as the interactive login shell ONLY for ADMIN_USER (never root
# or other system accounts; Bash remains the shell for all system scripts).
# Strict safe ordering: verify binary -> /etc/shells -> deploy & validate config
# -> verify permissions -> back up old shell -> switch shell (restore on failure).
_configure_fish_for_admin() {
    if [[ "${ENABLE_FISH_SHELL:-true}" != "true" ]]; then
        log_info "Fish shell setup disabled (ENABLE_FISH_SHELL=false)."
        return 0
    fi

    local admin_user="${ADMIN_USER:-lane}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would verify fish binary, register in /etc/shells, deploy & validate modular /home/${admin_user}/.config/fish/{conf.d,functions,completions,config.fish}, back up previous shell, and set login shell for '${admin_user}' only."
        return 0
    fi

    # Step 1: Verify Fish binary installed
    local fish_bin
    fish_bin="$(command -v fish 2>/dev/null || true)"
    if [[ -z "$fish_bin" || ! -x "$fish_bin" ]]; then
        log_error "Fish binary not found after package installation."
        return "$EXIT_PREREQ"
    fi
    log_ok "Verified Fish binary path: ${fish_bin}"

    # Step 2: Register and verify Fish in /etc/shells
    if [[ -f /etc/shells ]]; then
        if ! grep -Fxq "$fish_bin" /etc/shells; then
            local tmp_sh
            tmp_sh="$(mktemp)"
            register_temp_path "$tmp_sh"
            cp /etc/shells "$tmp_sh"
            printf '%s\n' "$fish_bin" >>"$tmp_sh"
            write_file_atomic "$tmp_sh" /etc/shells 0644 root:root
            rm -f "$tmp_sh"
            log_ok "Added ${fish_bin} to /etc/shells."
        fi
        if ! grep -Fxq "$fish_bin" /etc/shells; then
            log_error "Failed to verify ${fish_bin} in /etc/shells; refusing to change login shell."
            return "$EXIT_VALIDATION"
        fi
    else
        log_error "/etc/shells missing; refusing to change login shell."
        return "$EXIT_PREREQ"
    fi

    if ! id "$admin_user" >/dev/null 2>&1; then
        log_warn "Admin user '${admin_user}' does not exist yet; skipping per-user Fish configuration."
        return 0
    fi

    # Steps 3-8: Deploy modular Fish config (backing up pre-existing files),
    # install completions, validate syntax (fish -n), verify permissions & SELinux
    deploy_fish_user_config "$admin_user" "/home/${admin_user}" || return "$EXIT_VALIDATION"
    generate_docker_fish_completions "$admin_user"

    local fish_dir="/home/${admin_user}/.config/fish"
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -RF "$fish_dir" >/dev/null 2>&1 || true
    fi

    # Step 9: Verify Fish starts cleanly for ADMIN_USER BEFORE changing login shell
    if ! su -s "$fish_bin" "$admin_user" -c "true" >/dev/null 2>&1; then
        log_error "Fish startup verification failed for '${admin_user}'; keeping existing login shell unchanged."
        return "$EXIT_VALIDATION"
    fi
    log_ok "Verified Fish starts cleanly for '${admin_user}' before shell switch."

    # Step 10: Audit Fish commands & completions BEFORE changing login shell
    local comp_dir="${fish_dir}/completions"
    local comp_paths=(/usr/share/fish/completions /usr/share/fish/vendor_completions.d /etc/fish/completions "$comp_dir")
    local tool found_comp p probe
    for tool in git systemctl journalctl dnf firewall-cmd docker; do
        found_comp=0
        for p in "${comp_paths[@]}"; do
            if [[ -f "${p}/${tool}.fish" ]]; then
                found_comp=1
                break
            fi
        done
        if [[ "$found_comp" -eq 0 ]]; then
            case "$tool" in
                git) probe="git st" ;;
                systemctl) probe="systemctl res" ;;
                journalctl) probe="journalctl --" ;;
                dnf) probe="dnf in" ;;
                firewall-cmd) probe="firewall-cmd --list" ;;
                docker) probe="docker comp" ;;
            esac
            if env HOME="/home/${admin_user}" "$fish_bin" --no-config -c "complete -C'${probe}'" 2>/dev/null | grep -q .; then
                found_comp=1
            fi
        fi
        if [[ "$found_comp" -eq 1 ]]; then
            log_ok "Fish completion available: ${tool}"
        elif [[ "$tool" == "docker" ]] && ! command -v docker >/dev/null 2>&1; then
            log_info "Fish completion for 'docker' will be generated during Module 13 (Containers)."
        else
            log_warn "Fish completion for '${tool}' not detected (depends on upstream/optional package)."
        fi
    done

    # Steps 11-13: Back up current shell, switch via usermod -s, verify with getent passwd
    local current_shell
    current_shell="$(getent passwd "$admin_user" | cut -d: -f7 || true)"
    if [[ "$current_shell" != "$fish_bin" ]]; then
        record_shell_backup "$admin_user" "$current_shell"
        if ! usermod -s "$fish_bin" "$admin_user"; then
            log_error "usermod failed while setting login shell of '${admin_user}' to ${fish_bin}."
            if [[ -n "$current_shell" && -x "$current_shell" ]] && grep -Fxq "$current_shell" /etc/shells; then
                usermod -s "$current_shell" "$admin_user" >/dev/null 2>&1 || true
            fi
            return 1
        fi
        local verified_shell
        verified_shell="$(getent passwd "$admin_user" | cut -d: -f7 || true)"
        if [[ "$verified_shell" != "$fish_bin" ]]; then
            log_error "Login shell verification mismatch for '${admin_user}' (got '${verified_shell}', expected '${fish_bin}'); restoring '${current_shell}'."
            if [[ -n "$current_shell" && -x "$current_shell" ]] && grep -Fxq "$current_shell" /etc/shells; then
                usermod -s "$current_shell" "$admin_user" >/dev/null 2>&1 || true
            fi
            return "$EXIT_VALIDATION"
        fi
        if declare -f record_operation >/dev/null 2>&1; then
            record_operation "user" "partial" "Changed login shell of '${admin_user}' from '${current_shell}' to '${fish_bin}' (reversible via shell-backup.tsv)"
        fi
        log_ok "Set and verified login shell of '${admin_user}' -> ${verified_shell} (previous '${current_shell}' backed up)."
    else
        log_ok "Login shell of '${admin_user}' already set to ${fish_bin}."
    fi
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

    # Smoke-test the downloaded binary as unprivileged user 'nobody' when root
    local ver_rc=0
    if [[ "${EUID:-$(id -u)}" -eq 0 ]] && command -v runuser >/dev/null 2>&1 && id nobody >/dev/null 2>&1; then
        chmod 0755 "$tmp_dir"
        runuser -u nobody -- env HOME="$tmp_dir" "$bin_file" --version >/dev/null 2>&1 || ver_rc=$?
    else
        "$bin_file" --version >/dev/null 2>&1 || ver_rc=$?
    fi
    if [[ "$ver_rc" -ne 0 ]]; then
        log_error "Downloaded Herdr binary failed execution check (--version)."
        [[ "${HERDR_OPTIONAL:-false}" == "true" ]] && return 0
        return "$EXIT_VALIDATION"
    fi

    write_file_atomic "$bin_file" "$target_bin" 0755 root:root
    rm -rf "$tmp_dir"
    log_ok "Herdr v${resolved_ver} installed to ${target_bin}."
}

# Install official Neovim release tarball (SHA-256 verified) under /opt/nvim
# and expose /usr/local/bin/nvim so LazyVim (>= 0.11.2) runs identically to local.
_install_neovim_official() {
    if [[ "${NEOVIM_INSTALL_OFFICIAL:-true}" != "true" ]]; then
        return 0
    fi

    local req_ver="${NEOVIM_VERSION:-v0.13.0}"
    local raw_arch nvim_arch expected_sha=""
    raw_arch="$(uname -m)"
    case "$raw_arch" in
        x86_64|amd64)
            nvim_arch="x86_64"
            expected_sha="${NEOVIM_SHA256_X86_64:-}"
            ;;
        aarch64|arm64)
            nvim_arch="arm64"
            expected_sha="${NEOVIM_SHA256_ARM64:-}"
            ;;
        *)
            log_error "Official Neovim release tarball is not configured for architecture '${raw_arch}'."
            return "$EXIT_PREREQ"
            ;;
    esac

    local target_link="/usr/local/bin/nvim"
    local target_dir="/opt/nvim"
    if [[ -x "${target_dir}/bin/nvim" && -L "$target_link" ]]; then
        local installed_ver
        installed_ver="$("${target_dir}/bin/nvim" --version 2>/dev/null | head -n 1 || true)"
        if [[ "$installed_ver" == *"${req_ver}"* ]]; then
            log_ok "Official Neovim ${req_ver} already installed (${installed_ver})."
            return 0
        fi
    fi

    local tarball_url="https://github.com/neovim/neovim/releases/download/${req_ver}/nvim-linux-${nvim_arch}.tar.gz"
    expected_sha="${expected_sha,,}"
    if ! validate_neovim_release_metadata "$tarball_url" "$expected_sha"; then
        return "$EXIT_VALIDATION"
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would download official Neovim ${req_ver} (${nvim_arch}), verify SHA-256, install to ${target_dir}, and symlink ${target_link}."
        return 0
    fi

    require_cmd curl tar sha256sum || return "$EXIT_PREREQ"

    local tmp_dir
    tmp_dir="$(mktemp -d)"
    register_temp_path "$tmp_dir"
    local tarball_path="${tmp_dir}/nvim-linux-${nvim_arch}.tar.gz"

    log_info "Downloading official Neovim ${req_ver} (${nvim_arch})..."
    if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 180 \
        -o "$tarball_path" "$tarball_url"; then
        log_error "Failed to download Neovim from ${tarball_url}."
        return 1
    fi

    if ! verify_binary_sha256 "$tarball_path" "$expected_sha"; then
        return "$EXIT_VALIDATION"
    fi
    log_ok "SHA-256 checksum verified for Neovim ${req_ver} (${nvim_arch})."

    local stage_dir
    stage_dir="$(mktemp -d "/opt/.nvim-install.XXXXXX")"
    register_temp_path "$stage_dir"
    tar --no-same-owner -xzf "$tarball_path" --strip-components=1 -C "$stage_dir"
    chmod -R a+rX "$stage_dir"
    chmod 0755 "$stage_dir" "${stage_dir}/bin/nvim"
    chown -R root:root "$stage_dir"

    # Smoke-test extracted binary as unprivileged user 'nobody' when root
    local ver_rc=0
    if [[ "${EUID:-$(id -u)}" -eq 0 ]] && command -v runuser >/dev/null 2>&1 && id nobody >/dev/null 2>&1; then
        runuser -u nobody -- env HOME="$tmp_dir" "${stage_dir}/bin/nvim" --version >/dev/null 2>&1 || ver_rc=$?
    else
        "${stage_dir}/bin/nvim" --version >/dev/null 2>&1 || ver_rc=$?
    fi
    if [[ "$ver_rc" -ne 0 ]]; then
        log_error "Extracted Neovim binary failed execution check (--version)."
        return "$EXIT_VALIDATION"
    fi

    if [[ -d "$target_dir" ]]; then
        local old_dir="${target_dir}.prev.$$"
        mv "$target_dir" "$old_dir"
        mv "$stage_dir" "$target_dir"
        rm -rf "$old_dir"
    else
        mv "$stage_dir" "$target_dir"
    fi

    mkdir -p /usr/local/bin
    ln -sfn "${target_dir}/bin/nvim" "$target_link"
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -RF "$target_dir" "$target_link" >/dev/null 2>&1 || true
    fi
    if declare -f record_operation >/dev/null 2>&1; then
        record_operation "tool" "partial" "Installed official Neovim ${req_ver} to ${target_dir} (${target_link})"
    fi
    log_ok "Official Neovim ${req_ver} installed to ${target_dir} (${target_link})."
}

# Deploy LazyVim starter + snacks picker configuration into ~/.config/nvim/ for
# ADMIN_USER while preserving any pre-existing custom user init.lua.
# Exported for unit testing.
deploy_lazyvim_user_config() {
    local admin_user="$1"
    local home_dir="${2:-/home/${admin_user}}"

    local cfg_root="${home_dir}/.config"
    local nvim_dir="${cfg_root}/nvim"
    local lua_cfg="${nvim_dir}/lua/config"
    local lua_plug="${nvim_dir}/lua/plugins"

    mkdir -p "$cfg_root" "$nvim_dir" "$lua_cfg" "$lua_plug"
    chmod 0750 "$cfg_root"
    chmod 0700 "$nvim_dir" "${nvim_dir}/lua" "$lua_cfg" "$lua_plug"
    chown "${admin_user}:${admin_user}" "$cfg_root" "$nvim_dir" "${nvim_dir}/lua" "$lua_cfg" "$lua_plug"

    local user_init="${nvim_dir}/init.lua"
    if [[ -f "$user_init" ]] && ! grep -q -- '-- Managed by almalinux-setup' "$user_init"; then
        backup_file "$user_init"
        chmod 0600 "$user_init"
        chown "${admin_user}:${admin_user}" "$user_init"
        log_info "Preserved pre-existing custom ${user_init} (backed up; skipping LazyVim overwrite)."
        return 0
    fi

    local tmp_f
    tmp_f="$(mktemp)"
    register_temp_path "$tmp_f"

    render_template "${_SCRIPT_ROOT_12}/templates/nvim-init.lua" "$tmp_f" "ADMIN_USER=${admin_user}"
    write_file_atomic "$tmp_f" "$user_init" 0600 "${admin_user}:${admin_user}"

    write_file_atomic "${_SCRIPT_ROOT_12}/templates/nvim-lazy.lua" "${lua_cfg}/lazy.lua" 0600 "${admin_user}:${admin_user}"
    write_file_atomic "${_SCRIPT_ROOT_12}/templates/nvim-options.lua" "${lua_cfg}/options.lua" 0600 "${admin_user}:${admin_user}"
    write_file_atomic "${_SCRIPT_ROOT_12}/templates/nvim-keymaps.lua" "${lua_cfg}/keymaps.lua" 0600 "${admin_user}:${admin_user}"
    write_file_atomic "${_SCRIPT_ROOT_12}/templates/nvim-autocmds.lua" "${lua_cfg}/autocmds.lua" 0600 "${admin_user}:${admin_user}"
    write_file_atomic "${_SCRIPT_ROOT_12}/templates/nvim-plugins-snacks.lua" "${lua_plug}/snacks.lua" 0600 "${admin_user}:${admin_user}"

    rm -f "$tmp_f"
}

# Configure LazyVim for ADMIN_USER only (never root) and pre-sync plugins as
# ADMIN_USER so the first interactive launch matches the local workstation.
_configure_lazyvim_for_admin() {
    if [[ "${ENABLE_LAZYVIM:-true}" != "true" ]]; then
        log_info "LazyVim setup disabled (ENABLE_LAZYVIM=false)."
        return 0
    fi

    local admin_user="${ADMIN_USER:-lane}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would deploy LazyVim config to /home/${admin_user}/.config/nvim/ and pre-sync plugins as '${admin_user}'."
        return 0
    fi

    if ! id "$admin_user" >/dev/null 2>&1; then
        log_warn "Admin user '${admin_user}' does not exist yet; skipping LazyVim configuration."
        return 0
    fi

    deploy_lazyvim_user_config "$admin_user" "/home/${admin_user}"

    local nvim_dir="/home/${admin_user}/.config/nvim"
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -RF "$nvim_dir" >/dev/null 2>&1 || true
    fi

    if command -v nvim >/dev/null 2>&1; then
        log_info "Pre-syncing LazyVim plugins for '${admin_user}' (running unprivileged, never as root)..."
        if su -s /bin/bash "$admin_user" -c 'PATH="/usr/local/bin:/usr/bin:/bin:$PATH" timeout 180 nvim --headless "+Lazy! sync" +qa' >/dev/null 2>&1; then
            log_ok "LazyVim plugins synced for '${admin_user}'."
        else
            log_warn "LazyVim headless plugin sync did not complete immediately; plugins will finish installing on first 'nvim' launch."
        fi
    fi
}

module_12_tools() {
    log_section "Module 12: System Tools, Neovim/LazyVim, Herdr & Fish Shell"

    # Explicitly excludes htop, tmux, and zellij per project requirements.
    local requested_pkgs=(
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

    if [[ "${NEOVIM_INSTALL_OFFICIAL:-true}" != "true" ]]; then
        requested_pkgs+=(neovim)
    fi

    if [[ "${ENABLE_LAZYVIM:-true}" == "true" ]]; then
        requested_pkgs+=(gcc)
    fi

    if [[ "${ENABLE_FISH_SHELL:-true}" == "true" ]]; then
        requested_pkgs+=(fish)
    fi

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

    _install_neovim_official
    _configure_lazyvim_for_admin
    _install_herdr
    _configure_fish_for_admin

    # Install non-destructive interactive Bash aliases (does not shadow cat/grep)
    write_file_atomic "${_SCRIPT_ROOT_12}/templates/profile-aliases.sh" "/etc/profile.d/90-almalinux-setup-tools.sh" 0644 root:root
    log_ok "Interactive Bash shell aliases installed to /etc/profile.d/90-almalinux-setup-tools.sh."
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
