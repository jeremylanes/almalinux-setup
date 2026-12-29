#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# install.sh: One-shot bootstrapper for almalinux-setup (no git clone required)
# =============================================================================
# Recommended usage (downloads full script before executing, keeps TTY intact):
#   curl -fsSL --proto '=https' --tlsv1.2 \
#     https://raw.githubusercontent.com/jeremylanes/almalinux-setup/main/install.sh \
#     -o /tmp/almalinux-setup-install.sh \
#   && sudo bash /tmp/almalinux-setup-install.sh -- --all --server-name stark --ssh-pubkey-file /path/to/lane.pub
#
# For production reproducibility, pin an immutable tag or commit SHA and pass --sha256:
#   sudo bash /tmp/almalinux-setup-install.sh --ref v1.0.0 --sha256 <64-hex> -- --all ...
# =============================================================================

_INSTALL_TMP_DIR=""

_cleanup_installer() {
    if [[ -n "${_INSTALL_TMP_DIR:-}" && -d "${_INSTALL_TMP_DIR}" ]]; then
        rm -rf "${_INSTALL_TMP_DIR}"
    fi
}

main() {
    local version="1.0.0"
    local repo="jeremylanes/almalinux-setup"
    local ref="main"
    local expected_sha256="${ALMALINUX_SETUP_SHA256:-}"
    local install_dir="/opt/almalinux-setup"
    local symlink_path="/usr/local/sbin/almalinux-setup"
    local local_archive=""
    local no_symlink=0
    local setup_args=()

    print_usage() {
        cat <<EOF
almalinux-setup installer v${version}

Installs almalinux-setup without requiring git, validates archive integrity and
Bash syntax, installs to /opt/almalinux-setup, and optionally runs setup.sh.

Usage:
  sudo bash install.sh [INSTALLER OPTIONS] [-- SETUP.SH OPTIONS...]

Installer Options:
  --repo <owner/name>   GitHub repository (default: jeremylanes/almalinux-setup)
  --ref <tag|sha|br>    Git tag, commit SHA, or branch (default: main)
  --sha256 <64-hex>     Verify downloaded archive against expected SHA-256 digest
  --install-dir <dir>   Target installation directory (default: /opt/almalinux-setup)
  --archive <file.tgz>  Install from a local tarball (offline / testing)
  --no-symlink          Do not create /usr/local/sbin/almalinux-setup symlink
  --help, -h            Show this help message
  --version, -V         Show installer version

Examples:
  # Install only (then run: sudo almalinux-setup --all ...)
  sudo bash install.sh

  # Install pinned release with SHA-256 check and run setup immediately
  sudo bash install.sh --ref v1.0.0 --sha256 <64-hex> -- \\
    --all --server-name stark --ssh-pubkey-file /root/lane.pub
EOF
    }

    log_info()  { printf '[INFO ] %s\n' "$*"; }
    log_ok()    { printf '[OK   ] %s\n' "$*"; }
    log_warn()  { printf '[WARN ] %s\n' "$*" >&2; }
    log_error() { printf '[ERROR] %s\n' "$*" >&2; }

    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --repo)
                [[ "$#" -ge 2 ]] || { log_error "--repo requires a value."; exit 2; }
                repo="$2"
                shift 2
                ;;
            --ref)
                [[ "$#" -ge 2 ]] || { log_error "--ref requires a value."; exit 2; }
                ref="$2"
                shift 2
                ;;
            --sha256)
                [[ "$#" -ge 2 ]] || { log_error "--sha256 requires a 64-hex digest."; exit 2; }
                expected_sha256="${2,,}"
                shift 2
                ;;
            --install-dir)
                [[ "$#" -ge 2 ]] || { log_error "--install-dir requires a path."; exit 2; }
                install_dir="$2"
                shift 2
                ;;
            --archive)
                [[ "$#" -ge 2 ]] || { log_error "--archive requires a file path."; exit 2; }
                local_archive="$2"
                shift 2
                ;;
            --no-symlink)
                no_symlink=1
                shift
                ;;
            --help|-h)
                print_usage
                exit 0
                ;;
            --version|-V)
                printf 'almalinux-setup-installer %s\n' "$version"
                exit 0
                ;;
            --)
                shift
                setup_args=("$@")
                break
                ;;
            *)
                log_error "Unknown installer option: '$1'. Pass setup.sh flags after '--'."
                exit 2
                ;;
        esac
    done

    # Strict input validation
    if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
        log_error "Invalid GitHub repository format: '${repo}'"
        exit 5
    fi
    if [[ -z "$ref" || "$ref" == *".."* || ! "$ref" =~ ^[A-Za-z0-9._/-]+$ ]]; then
        log_error "Invalid git ref: '${ref}'"
        exit 5
    fi
    if [[ -n "$expected_sha256" && ! "$expected_sha256" =~ ^[0-9a-f]{64}$ ]]; then
        log_error "Invalid SHA-256 digest (must be 64 lowercase hex characters)."
        exit 5
    fi
    if [[ "$install_dir" != /* || "$install_dir" == "/" || "$install_dir" == *".."* ]]; then
        log_error "Unsafe install directory: '${install_dir}'"
        exit 5
    fi

    # Require root for default system installation
    if [[ "$install_dir" == /opt/* || "$no_symlink" -eq 0 ]]; then
        if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
            log_error "Root privileges required to install into ${install_dir}. Re-run with sudo."
            exit 3
        fi
    fi

    local req_cmd
    for req_cmd in bash tar sha256sum mktemp; do
        if ! command -v "$req_cmd" >/dev/null 2>&1; then
            log_error "Required command not found: ${req_cmd}"
            exit 3
        fi
    done

    _INSTALL_TMP_DIR="$(mktemp -d)"
    trap '_cleanup_installer' EXIT
    local tmp_dir="${_INSTALL_TMP_DIR}"

    local archive_path="${tmp_dir}/almalinux-setup.tar.gz"
    if [[ -n "$local_archive" ]]; then
        if [[ ! -f "$local_archive" ]]; then
            log_error "Local archive not found: ${local_archive}"
            exit 5
        fi
        cp "$local_archive" "$archive_path"
        log_info "Using local archive: ${local_archive}"
    else
        if ! command -v curl >/dev/null 2>&1; then
            log_error "Required command 'curl' not found."
            exit 3
        fi

        if [[ "$ref" == "main" || "$ref" == "master" ]]; then
            log_warn "Using mutable branch ref '${ref}'. For production reproducibility, pin a tag (--ref v1.0.0) or commit SHA with --sha256."
        fi

        local download_url="https://codeload.github.com/${repo}/tar.gz/${ref}"
        log_info "Downloading ${download_url}..."
        if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 --max-time 120 \
            -o "$archive_path" "$download_url"; then
            log_error "Failed to download archive from ${download_url}."
            exit 1
        fi
    fi

    local actual_sha256
    actual_sha256="$(sha256sum "$archive_path" | awk '{print $1}')"
    log_info "Archive SHA-256: ${actual_sha256}"

    if [[ -n "$expected_sha256" ]]; then
        if [[ "$actual_sha256" != "$expected_sha256" ]]; then
            log_error "SHA-256 MISMATCH! Expected=${expected_sha256} Actual=${actual_sha256}. Aborting!"
            exit 5
        fi
        log_ok "SHA-256 integrity verified."
    else
        log_warn "No --sha256 supplied; skipping pinned archive digest check."
    fi

    local extract_dir="${tmp_dir}/extracted"
    mkdir -p "$extract_dir"
    tar --no-same-owner --no-same-permissions -xzf "$archive_path" --strip-components=1 -C "$extract_dir"

    # Verify expected project structure and Bash syntax BEFORE installing
    local required_file
    for required_file in setup.sh lib/common.sh lib/logging.sh lib/validation.sh lib/backup.sh config/server.conf; do
        if [[ ! -f "${extract_dir}/${required_file}" ]]; then
            log_error "Archive missing expected file: ${required_file}"
            exit 5
        fi
    done

    local sh_file
    for sh_file in "${extract_dir}/setup.sh" "${extract_dir}/lib/"*.sh "${extract_dir}/modules/"*.sh; do
        [[ -f "$sh_file" ]] || continue
        if ! bash -n "$sh_file"; then
            log_error "Syntax check failed for ${sh_file}"
            exit 5
        fi
    done
    log_ok "Archive structure and Bash syntax verified."

    # Atomic installation into target directory (preserving any existing config/local.conf)
    local saved_local_conf=""
    if [[ -f "${install_dir}/config/local.conf" ]]; then
        saved_local_conf="${tmp_dir}/local.conf.saved"
        cp -p "${install_dir}/config/local.conf" "$saved_local_conf"
        log_info "Preserving existing ${install_dir}/config/local.conf"
    fi

    local parent_dir
    parent_dir="$(dirname "$install_dir")"
    mkdir -p "$parent_dir"

    local stage_dir
    stage_dir="$(mktemp -d "${parent_dir}/.almalinux-setup-install.XXXXXX")"
    cp -a "${extract_dir}/." "$stage_dir/"
    if [[ -n "$saved_local_conf" ]]; then
        cp -p "$saved_local_conf" "${stage_dir}/config/local.conf"
    fi

    chmod 0750 "$stage_dir"
    chmod +x "${stage_dir}/setup.sh" "${stage_dir}/modules/"*.sh
    if [[ -d "${stage_dir}/tests" ]]; then
        chmod +x "${stage_dir}/tests/"*.sh
    fi
    chmod 0644 "${stage_dir}/lib/"*.sh
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        chown -R root:root "$stage_dir"
    fi

    if [[ -d "$install_dir" ]]; then
        local old_dir="${install_dir}.prev.$$"
        mv "$install_dir" "$old_dir"
        mv "$stage_dir" "$install_dir"
        rm -rf "$old_dir"
    else
        mv "$stage_dir" "$install_dir"
    fi

    if [[ "$no_symlink" -eq 0 ]]; then
        mkdir -p "$(dirname "$symlink_path")"
        ln -sfn "${install_dir}/setup.sh" "$symlink_path"
        log_ok "Installed symlink: ${symlink_path} -> ${install_dir}/setup.sh"
    fi

    log_ok "almalinux-setup installed cleanly to ${install_dir}."

    if [[ "${#setup_args[@]}" -gt 0 ]]; then
        log_info "Launching ${install_dir}/setup.sh ${setup_args[*]}"
        # If invoked via a pipe without TTY on stdin, reconnect /dev/tty for interactive prompts
        if [[ ! -t 0 && -r /dev/tty ]]; then
            exec "${install_dir}/setup.sh" "${setup_args[@]}" </dev/tty
        else
            exec "${install_dir}/setup.sh" "${setup_args[@]}"
        fi
    else
        log_info "Next steps:"
        log_info "  sudo almalinux-setup --check"
        log_info "  sudo almalinux-setup --dry-run --server-name stark --ssh-pubkey-file /path/to/lane.pub"
        log_info "  sudo almalinux-setup --all --server-name stark --ssh-pubkey-file /path/to/lane.pub"
    fi
}

main "$@"
