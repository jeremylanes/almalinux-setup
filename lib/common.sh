#!/usr/bin/env bash
# shellcheck shell=bash
# =============================================================================
# lib/common.sh: Shared runtime helpers, locking, error traps, atomic writes
# =============================================================================

if [[ -n "${_ALMALINUX_SETUP_COMMON_LOADED:-}" ]]; then
    return 0
fi
readonly _ALMALINUX_SETUP_COMMON_LOADED=1

# Ensure /usr/local/bin and sbin paths are always reachable even under
# AlmaLinux 10 sudo's restrictive secure_path (/sbin:/bin:/usr/sbin:/usr/bin).
case ":${PATH:-}:" in
    *":/usr/local/bin:"*) ;;
    *) PATH="/usr/local/bin:${PATH:-/usr/bin:/bin}" ;;
esac
case ":${PATH}:" in
    *":/usr/local/sbin:"*) ;;
    *) PATH="/usr/local/sbin:${PATH}" ;;
esac
case ":${PATH}:" in
    *":/usr/sbin:"*) ;;
    *) PATH="${PATH}:/usr/sbin:/sbin" ;;
esac
export PATH

readonly ALMALINUX_SETUP_VERSION="1.0.0"

# Consistent exit codes
readonly EXIT_OK=0
readonly EXIT_ERR=1
readonly EXIT_USAGE=2
readonly EXIT_PREREQ=3
readonly EXIT_LOCKED=4
readonly EXIT_VALIDATION=5
readonly EXIT_ROLLBACK=6

# Runtime flags (may be overridden by CLI before calling helpers)
DRY_RUN="${DRY_RUN:-0}"
NON_INTERACTIVE="${NON_INTERACTIVE:-0}"
VERBOSE="${VERBOSE:-0}"
CHECK_ONLY="${CHECK_ONLY:-0}"
OS_RELEASE_FILE="${OS_RELEASE_FILE:-/etc/os-release}"
LOCK_FILE="${LOCK_FILE:-/run/almalinux-setup.lock}"

_LOCK_FD=""
_TEMP_PATHS=()
_ROLLBACK_ON_ERROR="${_ROLLBACK_ON_ERROR:-0}"
_ROLLBACK_PERFORMED=0
LAST_WRITE_CHANGED=0

register_temp_path() {
    local path="$1"
    _TEMP_PATHS+=("$path")
}

cleanup_temp_paths() {
    local path
    if [[ "${#_TEMP_PATHS[@]}" -eq 0 ]]; then
        return 0
    fi
    for path in "${_TEMP_PATHS[@]}"; do
        if [[ -n "$path" && -e "$path" ]]; then
            rm -rf "$path" 2>/dev/null || true
        fi
    done
    _TEMP_PATHS=()
}

_on_error_trap() {
    local exit_code="$1"
    local line_no="$2"
    local cmd="${3:-unknown}"
    log_error "Command failed (exit=${exit_code}, line=${line_no}): ${cmd}"
    if [[ "${_ROLLBACK_ON_ERROR:-0}" -eq 1 && "${_ROLLBACK_PERFORMED:-0}" -eq 0 && -n "${BACKUP_SESSION_DIR:-}" && -f "${BACKUP_SESSION_DIR}/manifest.tsv" ]]; then
        _ROLLBACK_PERFORMED=1
        log_warn "Attempting automatic rollback from session: ${BACKUP_SESSION_DIR}"
        if rollback_session "$BACKUP_SESSION_DIR"; then
            log_ok "Automatic rollback completed."
        else
            log_error "Automatic rollback encountered errors. Inspect ${BACKUP_SESSION_DIR}."
            return "$EXIT_ROLLBACK"
        fi
    fi
    return "$exit_code"
}

_on_exit_trap() {
    cleanup_temp_paths
    release_lock
}

setup_traps() {
    trap '_on_error_trap $? $LINENO "$BASH_COMMAND"' ERR
    trap '_on_exit_trap' EXIT
}

acquire_lock() {
    local lock_path="${1:-$LOCK_FILE}"
    local lock_dir
    lock_dir="$(dirname "$lock_path")"

    if [[ ! -d "$lock_dir" ]]; then
        mkdir -p "$lock_dir" 2>/dev/null || {
            log_error "Cannot create lock directory: ${lock_dir}"
            return "$EXIT_LOCKED"
        }
    fi

    if ! command -v flock >/dev/null 2>&1; then
        log_error "Required command 'flock' not found (install util-linux)."
        return "$EXIT_PREREQ"
    fi

    exec {_LOCK_FD}>"$lock_path"
    if ! flock -n "$_LOCK_FD"; then
        log_error "Another instance of almalinux-setup is already running (lock: ${lock_path})."
        exec {_LOCK_FD}>&- 2>/dev/null || true
        _LOCK_FD=""
        return "$EXIT_LOCKED"
    fi
    log_debug "Acquired exclusive lock: ${lock_path}"
    return 0
}

release_lock() {
    if [[ -n "${_LOCK_FD:-}" ]]; then
        flock -u "$_LOCK_FD" 2>/dev/null || true
        exec {_LOCK_FD}>&- 2>/dev/null || true
        _LOCK_FD=""
    fi
}

run_cmd() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would execute: $*"
        return 0
    fi
    log_debug "Executing: $*"
    "$@"
}

confirm_action() {
    local prompt="$1"
    local default_yes="${2:-false}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would prompt for confirmation: ${prompt}"
        return 0
    fi

    if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
        if [[ "$default_yes" == "true" ]]; then
            log_info "Non-interactive mode: proceeding with default-safe action (${prompt})"
            return 0
        fi
        log_error "Non-interactive mode: refusing unconfirmed destructive/high-risk action (${prompt})"
        return 1
    fi

    if [[ ! -t 0 ]]; then
        log_warn "No interactive TTY available for prompt: ${prompt}"
        if [[ "$default_yes" == "true" ]]; then
            return 0
        fi
        return 1
    fi

    local reply=""
    local hint="[y/N]"
    if [[ "$default_yes" == "true" ]]; then
        hint="[Y/n]"
    fi
    read -r -p "${prompt} ${hint}: " reply
    case "${reply,,}" in
        y|yes) return 0 ;;
        n|no) return 1 ;;
        "")
            if [[ "$default_yes" == "true" ]]; then
                return 0
            else
                return 1
            fi
            ;;
        *) return 1 ;;
    esac
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        log_error "This operation requires root privileges. Re-run with sudo."
        return "$EXIT_PREREQ"
    fi
    return 0
}

require_cmd() {
    local cmd
    local missing=0
    for cmd in "$@"; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log_error "Required command not found: ${cmd}"
            missing=1
        fi
    done
    [[ "$missing" -eq 0 ]]
}

pkg_installed() {
    local pkg="$1"
    rpm -q "$pkg" >/dev/null 2>&1
}

pkg_available() {
    local pkg="$1"
    dnf -q list --available "$pkg" >/dev/null 2>&1 || rpm -q "$pkg" >/dev/null 2>&1
}

install_packages() {
    local to_install=()
    local pkg
    for pkg in "$@"; do
        if pkg_installed "$pkg"; then
            log_debug "Package already installed: ${pkg}"
        else
            to_install+=("$pkg")
        fi
    done

    if [[ "${#to_install[@]}" -eq 0 ]]; then
        log_ok "All requested packages are already installed."
        return 0
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would install packages: ${to_install[*]}"
        return 0
    fi

    log_info "Installing packages: ${to_install[*]}"
    dnf install -y "${to_install[@]}"
    if declare -f record_operation >/dev/null 2>&1; then
        record_operation "package" "non-reversible" "Installed RPM packages: ${to_install[*]}"
    fi
}

# Pure Bash template renderer replacing {{KEY}} placeholders with values.
# Usage: render_template <template_file> <output_file> KEY1=VAL1 KEY2=VAL2 ...
# Fails if any unreplaced {{PLACEHOLDER}} remains in the rendered output.
render_template() {
    local template_file="$1"
    local output_file="$2"
    shift 2

    if [[ ! -f "$template_file" ]]; then
        log_error "Template file not found: ${template_file}"
        return 1
    fi

    local content
    # Preserve trailing newline safely by appending sentinel and stripping it
    content="$(cat "$template_file"; printf '__EOF_SENTINEL__')"
    content="${content%__EOF_SENTINEL__}"

    local pair key val
    for pair in "$@"; do
        key="${pair%%=*}"
        val="${pair#*=}"
        content="${content//"{{$key}}"/"$val"}"
    done

    if [[ "$content" =~ \{\{[A-Z0-9_]+\}\} ]]; then
        log_error "Unreplaced placeholder '${BASH_REMATCH[0]}' in template ${template_file}"
        return "$EXIT_VALIDATION"
    fi

    printf '%s' "$content" >"$output_file"
}

# Atomically install a rendered/staged file with backup, optional validator,
# strict permissions, ownership, and SELinux context restoration.
# Usage: write_file_atomic <src_tmp> <dest_path> <mode> <owner:group> [validator_cmd...]
write_file_atomic() {
    local src_file="$1"
    local dest_path="$2"
    local mode="${3:-0644}"
    local owner_group="${4:-root:root}"
    shift 4 || true
    local validator=("$@")

    if [[ ! -f "$src_file" ]]; then
        log_error "Source file missing for atomic write: ${src_file}"
        return 1
    fi

    if [[ "${#validator[@]}" -gt 0 ]]; then
        if ! "${validator[@]}" "$src_file"; then
            log_error "Validation failed for staged file targeting ${dest_path}"
            return "$EXIT_VALIDATION"
        fi
    fi

    LAST_WRITE_CHANGED=0

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would write ${dest_path} (mode=${mode}, owner=${owner_group})"
        return 0
    fi

    # Skip write if destination already has identical content, mode, and owner
    if [[ -f "$dest_path" ]] && cmp -s "$src_file" "$dest_path"; then
        local current_mode current_owner
        current_mode="$(stat -c '%a' "$dest_path" 2>/dev/null || echo "")"
        current_owner="$(stat -c '%U:%G' "$dest_path" 2>/dev/null || echo "")"
        if [[ "$current_mode" == "${mode#0}" || "$current_mode" == "$mode" ]]; then
            if [[ "$current_owner" == "$owner_group" ]]; then
                log_debug "Unchanged file (idempotent skip): ${dest_path}"
                return 0
            fi
        fi
    fi

    local dest_dir
    dest_dir="$(dirname "$dest_path")"
    if [[ ! -d "$dest_dir" ]]; then
        mkdir -p "$dest_dir"
    fi

    backup_file "$dest_path" || {
        log_error "Backup failed before writing ${dest_path}"
        return 1
    }

    local staged
    staged="$(mktemp "${dest_dir}/.almalinux-setup.XXXXXX")"
    register_temp_path "$staged"
    cp "$src_file" "$staged"
    chmod "$mode" "$staged"
    chown "$owner_group" "$staged"
    mv -f "$staged" "$dest_path"
    LAST_WRITE_CHANGED=1

    if command -v restorecon >/dev/null 2>&1; then
        # restorecon may return non-zero on non-SELinux filesystems or unit-test tmpfs
        restorecon -F "$dest_path" >/dev/null 2>&1 || true
    fi

    log_ok "Updated ${dest_path} (mode=${mode}, owner=${owner_group})"
}

is_service_active() {
    local svc="$1"
    systemctl is-active --quiet "$svc" 2>/dev/null
}

enable_and_start_service() {
    local svc="$1"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would enable and start service: ${svc}"
        return 0
    fi
    systemctl enable "$svc" >/dev/null
    if is_service_active "$svc"; then
        log_debug "Service already active: ${svc}"
    else
        systemctl start "$svc"
    fi
    if declare -f record_operation >/dev/null 2>&1; then
        record_operation "service" "partial" "Enabled and started systemd unit: ${svc}"
    fi
    log_ok "Service enabled and active: ${svc}"
}

reload_or_restart_service() {
    local svc="$1"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would reload or restart service: ${svc}"
        return 0
    fi
    if is_service_active "$svc"; then
        if ! systemctl reload "$svc" 2>/dev/null; then
            systemctl restart "$svc"
        fi
        log_ok "Reloaded service: ${svc}"
    else
        systemctl enable --now "$svc" >/dev/null
        log_ok "Started service: ${svc}"
    fi
}

# Load and statically validate all configuration files before sourcing.
load_configs() {
    local config_dir="$1"
    local files=(
        "${config_dir}/server.conf"
        "${config_dir}/security.conf"
        "${config_dir}/ssh.conf"
        "${config_dir}/logging.conf"
        "${config_dir}/containers.conf"
    )
    local f
    for f in "${files[@]}"; do
        if [[ ! -f "$f" ]]; then
            log_error "Missing required configuration file: ${f}"
            return "$EXIT_VALIDATION"
        fi
        validate_config_file "$f" || return "$EXIT_VALIDATION"
        # shellcheck source=/dev/null
        source "$f"
    done

    if [[ -f "${config_dir}/local.conf" ]]; then
        log_info "Loading local configuration override: ${config_dir}/local.conf"
        validate_config_file "${config_dir}/local.conf" || return "$EXIT_VALIDATION"
        # shellcheck source=/dev/null
        source "${config_dir}/local.conf"
    fi

    validate_all_configs || return "$EXIT_VALIDATION"
}
