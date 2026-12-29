#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# install.sh: Ephemeral one-shot runner for almalinux-setup (zero repo install)
# =============================================================================
# Default behavior: downloads the archive into a temporary directory, verifies
# integrity and Bash syntax, executes setup.sh directly, and removes the
# temporary files on exit (leaves nothing installed in /opt or /usr/local).
#
# Quick one-shot execution on a fresh AlmaLinux 10 server (pinned production):
#   curl -fsSL --proto '=https' --tlsv1.2 \
#     https://raw.githubusercontent.com/jeremylanes/almalinux-setup/<tag-or-sha>/install.sh \
#     -o /tmp/almalinux-setup.sh \
#   && sudo bash /tmp/almalinux-setup.sh --ref <tag-or-sha> --sha256 <64-hex> ; \
#   rm -f /tmp/almalinux-setup.sh
#
# Dev/testing on mutable main requires explicit opt-in: --allow-unverified.
# Pass --keep only if you want to keep /opt/almalinux-setup installed on disk.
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
    local ref=""
    local expected_sha256="${ALMALINUX_SETUP_SHA256:-}"
    local allow_unverified=0
    local keep_installed=0
    local install_dir="/opt/almalinux-setup"
    local symlink_path="/usr/local/sbin/almalinux-setup"
    local local_archive=""
    local no_symlink=0
    local setup_args=()

    print_usage() {
        cat <<EOF
almalinux-setup one-shot runner v${version}

Downloads almalinux-setup into a temporary directory, enforces pinned ref and
SHA-256 integrity verification by default, validates Bash syntax, runs setup.sh,
and cleans up temporary files on exit. Pass --keep to install under /opt/almalinux-setup.

Usage:
  sudo bash install.sh --ref <tag|sha> --sha256 <64-hex> [RUNNER OPTIONS] [SETUP.SH OPTIONS...]

Runner Options:
  --repo <owner/name>   GitHub repository (default: jeremylanes/almalinux-setup)
  --ref <tag|sha>       Pinned Git tag or commit SHA (required unless --allow-unverified)
  --sha256 <64-hex>     Expected archive SHA-256 digest (required unless --allow-unverified)
  --allow-unverified    Explicitly allow mutable branch (main) or unverified SHA-256 (dev only)
  --keep                Keep files installed in /opt/almalinux-setup after run
  --install-dir <dir>   Target directory when using --keep (default: /opt/almalinux-setup)
  --no-symlink          Do not create /usr/local/sbin/almalinux-setup with --keep
  --archive <file.tgz>  Use a local tarball (offline / testing)
  --installer-help      Show this runner help message
  --installer-version   Show runner version

All other options (--all, --dry-run, --check, --report, --rollback, --module,
--server-name, --ssh-pubkey, --ssh-pubkey-file, --non-interactive, --verbose,
--help, --version) are forwarded directly to setup.sh.

Example (pinned production run):
  curl -fsSL --proto '=https' --tlsv1.2 \\
    https://raw.githubusercontent.com/jeremylanes/almalinux-setup/<tag-or-sha>/install.sh \\
    -o /tmp/almalinux-setup.sh \\
  && sudo bash /tmp/almalinux-setup.sh --ref <tag-or-sha> --sha256 <64-hex> ; \\
  rm -f /tmp/almalinux-setup.sh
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
            --allow-unverified)
                allow_unverified=1
                shift
                ;;
            --keep)
                keep_installed=1
                shift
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
            --installer-help)
                print_usage
                exit 0
                ;;
            --installer-version)
                printf 'almalinux-setup-runner %s\n' "$version"
                exit 0
                ;;
            --)
                shift
                setup_args+=("$@")
                break
                ;;
            *)
                setup_args+=("$1")
                shift
                ;;
        esac
    done

    # Strict input validation & fail-closed reproducibility/integrity gates
    if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
        log_error "Invalid GitHub repository format: '${repo}'"
        exit 5
    fi
    if [[ -z "$local_archive" ]]; then
        if [[ -z "$ref" ]]; then
            if [[ "$allow_unverified" -eq 1 ]]; then
                ref="main"
            else
                log_error "Refusing unpinned download: pass --ref <tag-or-commit-sha> --sha256 <64-hex> (or explicit --allow-unverified for dev)."
                exit 5
            fi
        fi
        if [[ "$ref" == *".."* || ! "$ref" =~ ^[A-Za-z0-9._/-]+$ ]]; then
            log_error "Invalid git ref: '${ref}'"
            exit 5
        fi
        if [[ "$ref" == "main" || "$ref" == "master" ]]; then
            if [[ "$allow_unverified" -ne 1 ]]; then
                log_error "Refusing mutable branch ref '${ref}' without --allow-unverified. Pin a release tag or commit SHA (--ref v1.0.0 --sha256 <64-hex>)."
                exit 5
            fi
            log_warn "Explicit --allow-unverified set: using mutable branch ref '${ref}'."
        fi
    elif [[ -n "$ref" && ( "$ref" == *".."* || ! "$ref" =~ ^[A-Za-z0-9._/-]+$ ) ]]; then
        log_error "Invalid git ref: '${ref}'"
        exit 5
    fi
    if [[ -n "$expected_sha256" && ! "$expected_sha256" =~ ^[0-9a-f]{64}$ ]]; then
        log_error "Invalid SHA-256 digest (must be 64 lowercase hex characters)."
        exit 5
    fi
    if [[ -z "$expected_sha256" && "$allow_unverified" -ne 1 ]]; then
        log_error "Refusing unverified archive: --sha256 <64-hex> is required by default (pass --allow-unverified only for development/testing)."
        exit 5
    fi
    if [[ "$keep_installed" -eq 1 ]]; then
        if [[ "$install_dir" != /* || "$install_dir" == "/" || "$install_dir" == *".."* ]]; then
            log_error "Unsafe install directory: '${install_dir}'"
            exit 5
        fi
        if [[ "$install_dir" == /opt/* || "$no_symlink" -eq 0 ]]; then
            if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
                log_error "Root privileges required to install into ${install_dir}. Re-run with sudo."
                exit 3
            fi
        fi
    elif [[ "${#setup_args[@]}" -eq 0 ]]; then
        # Zero-parameter invocation defaults to interactive full setup (--all)
        setup_args=(--all)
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
        log_warn "Explicit --allow-unverified set: skipping pinned SHA-256 check (digest=${actual_sha256})."
    fi

    local extract_dir="${tmp_dir}/extracted"
    mkdir -p "$extract_dir"
    tar --no-same-owner --no-same-permissions -xzf "$archive_path" --strip-components=1 -C "$extract_dir"

    # Verify expected project structure and Bash syntax BEFORE running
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
    chmod +x "${extract_dir}/setup.sh" "${extract_dir}/modules/"*.sh
    log_ok "Archive structure and Bash syntax verified."

    local run_root="$extract_dir"

    if [[ "$keep_installed" -eq 1 ]]; then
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

        log_ok "almalinux-setup kept in ${install_dir}."
        run_root="$install_dir"
    fi

    if [[ "${#setup_args[@]}" -gt 0 ]]; then
        log_info "Running setup.sh ${setup_args[*]}"
        local rc=0
        # Run as child (not exec) so EXIT trap removes _INSTALL_TMP_DIR cleanly
        if [[ ! -t 0 && -r /dev/tty ]]; then
            "${run_root}/setup.sh" "${setup_args[@]}" </dev/tty || rc=$?
        else
            "${run_root}/setup.sh" "${setup_args[@]}" || rc=$?
        fi
        exit "$rc"
    fi
}

main "$@"
