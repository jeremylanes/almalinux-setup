#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/03-users.sh: Admin user, RBAC helpers, POSIX ACLs, and safe sudoers
# =============================================================================

_SCRIPT_ROOT_03="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

_ensure_group() {
    local grp="$1"
    if getent group "$grp" >/dev/null 2>&1; then
        log_debug "Group already exists: ${grp}"
        return 0
    fi
    run_cmd groupadd "$grp"
    log_ok "Created group: ${grp}"
}

# Reusable role/user management API -------------------------------------------

create_user() {
    local username="$1"
    local ssh_pubkey="${2:-}"
    local role_group="${3:-}"
    local allow_ssh="${4:-true}"

    if ! validate_username "$username"; then
        log_error "Invalid username: ${username}"
        return "$EXIT_VALIDATION"
    fi
    if [[ "$username" == "root" ]]; then
        log_error "Refusing to manage root via create_user."
        return "$EXIT_VALIDATION"
    fi
    if [[ "$role_group" == "wheel" || "$role_group" == "docker" ]]; then
        log_error "Ordinary users created via create_user must not be added to privileged group '${role_group}'."
        return "$EXIT_VALIDATION"
    fi

    if ! id "$username" >/dev/null 2>&1; then
        run_cmd useradd -m -s /bin/bash -U "$username"
        log_ok "Created user '${username}' with personal primary group and /bin/bash."
    else
        log_debug "User already exists: ${username}"
    fi

    if [[ -d "/home/${username}" ]]; then
        run_cmd chmod 0750 "/home/${username}"
    fi

    if [[ -n "$role_group" ]]; then
        _ensure_group "$role_group"
        run_cmd usermod -aG "$role_group" "$username"
        log_ok "Added '${username}' to role group '${role_group}'."
    fi

    if [[ "$allow_ssh" == "true" ]]; then
        local ssh_grp="${SSH_ALLOW_GROUP:-ssh-users}"
        _ensure_group "$ssh_grp"
        run_cmd usermod -aG "$ssh_grp" "$username"
    fi

    if [[ -n "$ssh_pubkey" ]]; then
        _install_ssh_pubkey_for_user "$username" "$ssh_pubkey"
    fi
}

remove_user() {
    local username="$1"
    local remove_home="${2:-false}"

    if ! validate_username "$username"; then
        log_error "Invalid username: ${username}"
        return "$EXIT_VALIDATION"
    fi
    if [[ "$username" == "root" || "$username" == "${ADMIN_USER:-lane}" ]]; then
        log_error "Refusing to remove protected account: ${username}"
        return "$EXIT_VALIDATION"
    fi
    if ! id "$username" >/dev/null 2>&1; then
        log_info "User does not exist (idempotent skip): ${username}"
        return 0
    fi

    if ! confirm_action "Remove user account '${username}' (remove_home=${remove_home})?" "false"; then
        log_warn "Removal of '${username}' cancelled."
        return 1
    fi

    # Remove dedicated sudoers file if present
    local sudo_file="/etc/sudoers.d/20-user-${username}"
    if [[ -f "$sudo_file" ]]; then
        backup_file "$sudo_file"
        run_cmd rm -f "$sudo_file"
    fi

    if [[ "$remove_home" == "true" ]]; then
        run_cmd userdel -r "$username"
    else
        run_cmd userdel "$username"
    fi
    log_ok "Removed user '${username}'."
}

# List regular human/login user accounts (UID 1000..65533) other than root,
# the configured admin user, and the active SUDO_USER (if any).
list_other_regular_users() {
    local admin_user="${1:-${ADMIN_USER:-lane}}"
    local passwd_file="${2:-/etc/passwd}"
    local active_sudo="${SUDO_USER:-}"

    [[ -r "$passwd_file" ]] || return 0

    awk -F: -v admin="$admin_user" -v sudo_u="$active_sudo" '
        {
            uid = $3 + 0
            if (uid >= 1000 && uid < 65534 && $1 != "root" && $1 != admin && (sudo_u == "" || $1 != sudo_u)) {
                print $1
            }
        }
    ' "$passwd_file"
}

# Interactive end-of-setup cleanup: for each regular user account other than
# ADMIN_USER (e.g., pre-installed cloud user like 'almalinux'), explicitly ask
# whether to remove the account and its home directory. Never auto-deletes in
# non-interactive mode.
prompt_cleanup_other_users() {
    local admin_user="${1:-${ADMIN_USER:-lane}}"
    local passwd_file="${2:-/etc/passwd}"

    local other_users=()
    local u
    while IFS= read -r u; do
        [[ -n "$u" ]] && other_users+=("$u")
    done < <(list_other_regular_users "$admin_user" "$passwd_file")

    if [[ "${#other_users[@]}" -eq 0 ]]; then
        log_debug "No other regular user accounts found besides '${admin_user}'."
        return 0
    fi

    log_section "Optional Cleanup: Other Regular User Accounts"
    local uid home_dir
    for u in "${other_users[@]}"; do
        uid="$(awk -F: -v user="$u" '$1 == user { print $3; exit }' "$passwd_file")"
        home_dir="$(awk -F: -v user="$u" '$1 == user { print $6; exit }' "$passwd_file")"

        if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
            log_dryrun "Would prompt to delete extra regular user '${u}' (uid=${uid}, home=${home_dir})."
            continue
        fi

        if [[ "${NON_INTERACTIVE:-0}" -eq 1 || ! -t 0 ]]; then
            log_info "Extra regular user detected: '${u}' (uid=${uid}, home=${home_dir}). Remove manually if unwanted: sudo userdel -r ${u}"
            continue
        fi

        if confirm_action "Delete extra user '${u}' (uid=${uid}, home=${home_dir}) and its home directory?" "false"; then
            local sudo_file="/etc/sudoers.d/20-user-${u}"
            if [[ -f "$sudo_file" ]]; then
                backup_file "$sudo_file"
                rm -f "$sudo_file"
            fi
            local cloud_sudo="/etc/sudoers.d/90-cloud-init-users"
            if [[ -f "$cloud_sudo" ]] && grep -Eq "^[[:space:]]*${u}[[:space:]]+" "$cloud_sudo"; then
                local tmp_cs
                tmp_cs="$(mktemp)"
                register_temp_path "$tmp_cs"
                awk -v user="$u" '$1 == user { next } { print }' "$cloud_sudo" >"$tmp_cs"
                write_file_atomic "$tmp_cs" "$cloud_sudo" 0440 root:root visudo -cf
                rm -f "$tmp_cs"
            fi
            if command -v loginctl >/dev/null 2>&1; then
                loginctl terminate-user "$u" >/dev/null 2>&1 || true
            fi
            if userdel -r "$u"; then
                if declare -f record_operation >/dev/null 2>&1; then
                    record_operation "user" "non-reversible" "Deleted extra regular user '${u}' and home directory"
                fi
                log_ok "Deleted user '${u}' and its home directory."
            else
                log_warn "Could not delete user '${u}' automatically; inspect active processes or run: sudo userdel -r ${u}"
            fi
        else
            log_info "Kept user '${u}'."
        fi
    done
}

grant_directory_access() {
    local username="$1"
    local target_dir="$2"
    local perms="${3:-rx}"

    validate_username "$username" || return "$EXIT_VALIDATION"
    validate_path_safe "$target_dir" || return "$EXIT_VALIDATION"
    if [[ ! "$perms" =~ ^[rwxX-]+$ ]]; then
        log_error "Invalid ACL permissions '${perms}' (expected subset of rwxX-)."
        return "$EXIT_VALIDATION"
    fi
    require_cmd setfacl getfacl || return "$EXIT_PREREQ"

    if [[ "$DRY_RUN" -eq 0 ]] && ! id "$username" >/dev/null 2>&1; then
        log_error "Cannot grant directory access: user '${username}' does not exist."
        return "$EXIT_VALIDATION"
    fi

    if [[ ! -d "$target_dir" ]]; then
        run_cmd mkdir -p "$target_dir"
        run_cmd chmod 0750 "$target_dir"
    fi

    run_cmd setfacl -R -m "u:${username}:${perms}" "$target_dir"
    run_cmd setfacl -R -d -m "u:${username}:${perms}" "$target_dir"
    if [[ "$DRY_RUN" -eq 0 ]]; then
        if ! getfacl -p "$target_dir" 2>/dev/null | grep -Eq "^user:${username}:"; then
            log_error "Failed to verify POSIX ACL for '${username}' on ${target_dir}."
            return "$EXIT_VALIDATION"
        fi
    fi
    log_ok "Granted POSIX ACL '${perms}' on ${target_dir} to '${username}'."
}

revoke_directory_access() {
    local username="$1"
    local target_dir="$2"

    validate_username "$username" || return "$EXIT_VALIDATION"
    validate_path_safe "$target_dir" || return "$EXIT_VALIDATION"
    require_cmd setfacl || return "$EXIT_PREREQ"

    if [[ ! -d "$target_dir" ]]; then
        log_warn "Directory does not exist: ${target_dir}"
        return 0
    fi

    run_cmd setfacl -R -x "u:${username}" "$target_dir"
    run_cmd setfacl -R -d -x "u:${username}" "$target_dir"
    log_ok "Revoked POSIX ACL on ${target_dir} from '${username}'."
}

# Verify an existing sudo target binary/script cannot be tampered with by
# non-root users (must not be group/world-writable; must be owned by root when root).
verify_sudo_command_ownership() {
    local cmd_path="$1"
    if [[ ! -e "$cmd_path" ]]; then
        return 0
    fi
    if [[ -L "$cmd_path" ]]; then
        log_error "Refusing sudo target symlink: ${cmd_path}"
        return 1
    fi
    local mode
    mode="$(stat -c '%a' "$cmd_path" 2>/dev/null || echo '777')"
    if (( (8#${mode} & 8#022) != 0 )); then
        log_error "Refusing group/world-writable sudo target '${cmd_path}' (mode=${mode})."
        return 1
    fi
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        local owner
        owner="$(stat -c '%U' "$cmd_path" 2>/dev/null || echo '')"
        if [[ "$owner" != "root" ]]; then
            log_error "Refusing sudo target '${cmd_path}' not owned by root (owner=${owner})."
            return 1
        fi
    fi
    return 0
}

grant_sudo_command() {
    local username="$1"
    local cmd_path="$2"
    local run_as="${3:-root}"

    validate_username "$username" || return "$EXIT_VALIDATION"
    validate_username "$run_as" || return "$EXIT_VALIDATION"
    validate_sudo_command "$cmd_path" || return "$EXIT_VALIDATION"
    verify_sudo_command_ownership "$cmd_path" || return "$EXIT_VALIDATION"
    require_cmd visudo || return "$EXIT_PREREQ"

    local sudo_file="/etc/sudoers.d/20-user-${username}"
    local rule_line="${username} ALL=(${run_as}) NOEXEC: ${cmd_path}"
    local tmp_sudo
    tmp_sudo="$(mktemp)"
    register_temp_path "$tmp_sudo"

    if [[ -f "$sudo_file" ]]; then
        cp "$sudo_file" "$tmp_sudo"
        if grep -Fqx "$rule_line" "$tmp_sudo"; then
            log_ok "Sudo command rule already present for '${username}': ${cmd_path}"
            rm -f "$tmp_sudo"
            return 0
        fi
    else
        cat >"$tmp_sudo" <<EOF
# Managed by almalinux-setup (least-privilege explicit sudo commands).
Defaults:${username} use_pty, logfile="/var/log/security/sudo.log", env_reset
EOF
    fi

    printf '%s\n' "$rule_line" >>"$tmp_sudo"
    write_file_atomic "$tmp_sudo" "$sudo_file" 0440 root:root visudo -cf
    rm -f "$tmp_sudo"
    log_ok "Granted restricted NOEXEC sudo command to '${username}': ${cmd_path}"
}

revoke_sudo_command() {
    local username="$1"
    local cmd_path="$2"

    validate_username "$username" || return "$EXIT_VALIDATION"
    validate_path_safe "$cmd_path" || return "$EXIT_VALIDATION"
    local sudo_file="/etc/sudoers.d/20-user-${username}"
    if [[ ! -f "$sudo_file" ]]; then
        log_info "No sudoers file found for '${username}' (idempotent skip)."
        return 0
    fi

    local tmp_sudo
    tmp_sudo="$(mktemp)"
    register_temp_path "$tmp_sudo"
    awk -v cmd="$cmd_path" '
        /^[[:space:]]*#/ || /^[[:space:]]*$/ || /^[[:space:]]*Defaults/ { print; next }
        $NF == cmd { next }
        { print }
    ' "$sudo_file" >"$tmp_sudo"
    write_file_atomic "$tmp_sudo" "$sudo_file" 0440 root:root visudo -cf
    rm -f "$tmp_sudo"
    log_ok "Revoked sudo command '${cmd_path}' from '${username}'."
}

# Internal helpers ------------------------------------------------------------

# Detect an existing valid SSH public key already authorized on the current
# server (e.g., /root/.ssh/authorized_keys or invoking SUDO_USER) to offer as
# a safe default when pressing Enter interactively.
_detect_default_ssh_pubkey() {
    local files=()
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" && -s "/home/${SUDO_USER}/.ssh/authorized_keys" ]]; then
        files+=("/home/${SUDO_USER}/.ssh/authorized_keys")
    fi
    if [[ -s "/root/.ssh/authorized_keys" ]]; then
        files+=("/root/.ssh/authorized_keys")
    fi

    if [[ "${#files[@]}" -eq 0 ]]; then
        return 1
    fi

    local f line
    for f in "${files[@]}"; do
        line="$(tr -d '\r' <"$f" | grep -vE '^[[:space:]]*(#|$)' | head -n 1 || true)"
        if [[ -n "$line" ]] && validate_ssh_pubkey "$line" 2>/dev/null; then
            printf '%s\t%s' "$f" "$line"
            return 0
        fi
    done
    return 1
}

# Interactively prompt the operator for a valid SSH public key (or file path)
# with retry loop so a copy-paste mistake never aborts or triggers a rollback.
# Optional 3rd arg: default public key offered when pressing Enter.
prompt_for_ssh_pubkey() {
    local admin_user="$1"
    local max_attempts="${2:-5}"
    local default_key="${3:-}"
    local default_source="${4:-}"
    local attempt=0
    local raw_input=""
    local candidate=""

    if [[ -z "$default_key" && "${EUID:-$(id -u)}" -eq 0 ]]; then
        local detected=""
        if detected="$(_detect_default_ssh_pubkey)"; then
            default_source="${detected%%$'\t'*}"
            default_key="${detected#*$'\t'}"
        fi
    fi

    printf '\n' >&2
    printf 'SSH public key required for admin user '\''%s'\'' (key-only SSH access).\n' "$admin_user" >&2
    if [[ -n "$default_key" ]]; then
        local key_type key_comment
        key_type="$(awk '{print $1}' <<<"$default_key")"
        key_comment="$(awk '{print $3}' <<<"$default_key")"
        printf 'Detected valid key%s: %s %s\n' "${default_source:+ in ${default_source}}" "$key_type" "${key_comment:-(no comment)}" >&2
        printf 'Press Enter to reuse this key, or paste another public key / file path:\n' >&2
    else
        printf 'On your local machine, run: cat ~/.ssh/id_ed25519.pub\n' >&2
        printf 'Paste the full public key line below (or enter a file path on this server):\n' >&2
    fi

    while (( attempt < max_attempts )); do
        attempt=$((attempt + 1))
        local prompt_text="SSH public key for ${admin_user}: "
        if [[ -n "$default_key" ]]; then
            prompt_text="SSH public key for ${admin_user} [Enter to reuse detected key]: "
        fi
        if ! read -r -p "$prompt_text" raw_input; then
            log_error "End of input while waiting for SSH public key."
            return 1
        fi
        raw_input="${raw_input%$'\r'}"
        raw_input="${raw_input#"${raw_input%%[![:space:]]*}"}"
        raw_input="${raw_input%"${raw_input##*[![:space:]]}"}"

        if [[ -z "$raw_input" ]]; then
            if [[ -n "$default_key" ]] && validate_ssh_pubkey "$default_key"; then
                printf '%s' "$default_key"
                return 0
            fi
            log_warn "Empty input (attempt ${attempt}/${max_attempts}). Paste the full ssh-ed25519 line."
            continue
        fi

        if [[ -f "$raw_input" ]]; then
            candidate="$(tr -d '\r' <"$raw_input" | grep -vE '^[[:space:]]*(#|$)' | head -n 1 || true)"
        else
            candidate="$raw_input"
        fi

        if validate_ssh_pubkey "$candidate"; then
            printf '%s' "$candidate"
            return 0
        fi
        log_warn "Please try again (attempt ${attempt}/${max_attempts}). Never paste a private key."
    done

    log_error "Failed to obtain a valid SSH public key after ${max_attempts} attempts."
    return 1
}

_resolve_admin_pubkey() {
    local admin_user="$1"

    if [[ -n "${CLI_SSH_PUBKEY:-}" ]]; then
        printf '%s' "$CLI_SSH_PUBKEY"
        return 0
    fi
    if [[ -n "${CLI_SSH_PUBKEY_FILE:-}" && -f "${CLI_SSH_PUBKEY_FILE}" ]]; then
        tr -d '\r' <"${CLI_SSH_PUBKEY_FILE}" | grep -vE '^[[:space:]]*(#|$)' | head -n 1
        return 0
    fi
    if [[ -n "${ADMIN_SSH_PUBKEY:-}" ]]; then
        printf '%s' "$ADMIN_SSH_PUBKEY"
        return 0
    fi
    if [[ -n "${ADMIN_SSH_PUBKEY_FILE:-}" && -f "${ADMIN_SSH_PUBKEY_FILE}" ]]; then
        tr -d '\r' <"${ADMIN_SSH_PUBKEY_FILE}" | grep -vE '^[[:space:]]*(#|$)' | head -n 1
        return 0
    fi
    if [[ -s "/home/${admin_user}/.ssh/authorized_keys" ]]; then
        tr -d '\r' <"/home/${admin_user}/.ssh/authorized_keys" | grep -vE '^[[:space:]]*(#|$)' | head -n 1
        return 0
    fi
    if [[ "${NON_INTERACTIVE:-0}" -eq 0 && "${DRY_RUN:-0}" -eq 0 && -t 0 ]]; then
        prompt_for_ssh_pubkey "$admin_user"
        return $?
    fi
    return 1
}

_install_ssh_pubkey_for_user() {
    local username="$1"
    local pubkey="$2"

    validate_ssh_pubkey "$pubkey" || return "$EXIT_VALIDATION"

    local home_dir="/home/${username}"
    local ssh_dir="${home_dir}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would configure ${ssh_dir} (0700) and ${auth_keys} (0600) for '${username}'."
        return 0
    fi

    mkdir -p "$ssh_dir"
    chmod 0700 "$ssh_dir"
    chown "${username}:${username}" "$ssh_dir"

    local tmp_ak
    tmp_ak="$(mktemp)"
    register_temp_path "$tmp_ak"
    if [[ -f "$auth_keys" ]]; then
        cp "$auth_keys" "$tmp_ak"
    fi
    if ! grep -Fqx "$pubkey" "$tmp_ak"; then
        printf '%s\n' "$pubkey" >>"$tmp_ak"
    fi
    write_file_atomic "$tmp_ak" "$auth_keys" 0600 "${username}:${username}"
    rm -f "$tmp_ak"

    if command -v restorecon >/dev/null 2>&1; then
        restorecon -RF "$ssh_dir" >/dev/null 2>&1 || true
    fi
    log_ok "SSH public key configured for '${username}' with strict permissions."
}

# Interactively prompt for primary admin username (Enter keeps configured default, e.g. lane).
prompt_for_admin_user() {
    local default_user="${1:-lane}"
    local max_attempts="${2:-5}"
    local attempt=0
    local input=""

    printf '\n' >&2
    while (( attempt < max_attempts )); do
        attempt=$((attempt + 1))
        if ! read -r -p "Admin username [${default_user}]: " input; then
            printf '%s' "$default_user"
            return 0
        fi
        input="${input%$'\r'}"
        input="${input#"${input%%[![:space:]]*}"}"
        input="${input%"${input##*[![:space:]]}"}"
        if [[ -z "$input" ]]; then
            printf '%s' "$default_user"
            return 0
        fi
        input="${input,,}"
        if [[ "$input" == "root" ]]; then
            log_warn "Admin user cannot be 'root' (attempt ${attempt}/${max_attempts})."
            continue
        fi
        if validate_username "$input"; then
            printf '%s' "$input"
            return 0
        fi
        log_warn "Invalid Linux username '${input}' (use lowercase letters, digits, '-' or '_')."
    done

    log_error "Failed to obtain a valid admin username after ${max_attempts} attempts."
    return 1
}

module_03_users() {
    log_section "Module 03: Admin User, RBAC & Sudoers"

    local admin_user="${CLI_ADMIN_USER:-${ADMIN_USER:-lane}}"
    if [[ -z "${CLI_ADMIN_USER:-}" && "${NON_INTERACTIVE:-0}" -eq 0 && "${DRY_RUN:-0}" -eq 0 && -t 0 ]]; then
        admin_user="$(prompt_for_admin_user "$admin_user")" || return "$EXIT_VALIDATION"
    fi
    ADMIN_USER="$admin_user"
    export ADMIN_USER

    local ssh_group="${SSH_ALLOW_GROUP:-ssh-users}"
    local apps_dir="${APPS_BASE_DIR:-/opt/apps}"

    _ensure_group "$ssh_group"

    if ! id "$admin_user" >/dev/null 2>&1; then
        run_cmd useradd -m -s /bin/bash -U "$admin_user"
        if declare -f record_operation >/dev/null 2>&1; then
            record_operation "user" "non-reversible" "Created admin user '${admin_user}' and personal group"
        fi
        log_ok "Created admin user '${admin_user}'."
    else
        log_ok "Admin user '${admin_user}' already exists."
    fi

    # Idempotently ensure shell and group memberships without reverting Fish on re-runs
    local current_shell=""
    current_shell="$(getent passwd "$admin_user" 2>/dev/null | cut -d: -f7 || true)"
    if [[ "${ENABLE_FISH_SHELL:-true}" == "true" && "$current_shell" == */fish ]]; then
        log_debug "Preserving Fish login shell (${current_shell}) for '${admin_user}'."
    elif [[ "$current_shell" != "/bin/bash" ]]; then
        run_cmd usermod -s /bin/bash "$admin_user"
    fi
    local req_grp
    for req_grp in wheel "$ssh_group"; do
        if ! id -nG "$admin_user" 2>/dev/null | tr ' ' '\n' | grep -Fxq "$req_grp"; then
            run_cmd usermod -aG "$req_grp" "$admin_user"
        fi
    done
    if [[ -d "/home/${admin_user}" ]]; then
        run_cmd chmod 0750 "/home/${admin_user}"
    fi

    # Resolve & validate SSH public key before configuring SSH
    local pubkey=""
    if pubkey="$(_resolve_admin_pubkey "$admin_user")"; then
        _install_ssh_pubkey_for_user "$admin_user" "$pubkey"
    else
        log_error "No SSH public key found for '${admin_user}'."
        log_error "Supply one via --ssh-pubkey, --ssh-pubkey-file, ADMIN_SSH_PUBKEY, or /home/${admin_user}/.ssh/authorized_keys."
        if [[ "${DRY_RUN:-0}" -eq 1 ]]; then
            log_warn "Dry-run continuing; real execution will abort to prevent SSH lockout."
        else
            return "$EXIT_VALIDATION"
        fi
    fi

    # Render and validate sudoers drop-in with visudo -cf
    local sudo_spec="ALL"
    if [[ "${ADMIN_SUDO_NOPASSWD:-true}" == "true" ]]; then
        sudo_spec="NOPASSWD: ALL"
        log_info "Configuring passwordless sudo for '${admin_user}' (SSH key-only; all sudo I/O logged to /var/log/security/sudo.log and auditd)."
    fi

    local tmp_sudo
    tmp_sudo="$(mktemp)"
    register_temp_path "$tmp_sudo"
    render_template "${_SCRIPT_ROOT_03}/templates/sudoers-admin" "$tmp_sudo" \
        "ADMIN_USER=${admin_user}" \
        "ADMIN_SUDO_SPEC=${sudo_spec}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would validate and install /etc/sudoers.d/10-almalinux-setup-admin"
    else
        mkdir -p /var/log/security
        chmod 0750 /var/log/security
        write_file_atomic "$tmp_sudo" "/etc/sudoers.d/10-almalinux-setup-admin" 0440 root:root visudo -cf
    fi
    rm -f "$tmp_sudo"

    # Check if admin has a local password set when passworded sudo is required
    if [[ "${ADMIN_SUDO_NOPASSWD:-false}" == "false" && "$DRY_RUN" -eq 0 ]]; then
        local pw_status
        pw_status="$(passwd -S "$admin_user" 2>/dev/null | awk '{print $2}' || true)"
        if [[ "$pw_status" != "PS" && "$pw_status" != "P" ]]; then
            if [[ "${NON_INTERACTIVE:-0}" -eq 0 && -t 0 ]]; then
                log_info "Admin user '${admin_user}' needs a local password for sudo (SSH password login stays disabled)."
                if confirm_action "Set local sudo password for '${admin_user}' now?" "true"; then
                    local pw_try=0
                    while (( pw_try < 3 )); do
                        pw_try=$((pw_try + 1))
                        if passwd "$admin_user"; then
                            log_ok "Local sudo password configured for '${admin_user}'."
                            break
                        fi
                        log_warn "Password update did not succeed (attempt ${pw_try}/3)."
                    done
                else
                    log_warn "Remember to run 'sudo passwd ${admin_user}' before closing your root session."
                fi
            else
                log_warn "User '${admin_user}' does not have a local password set yet; run 'sudo passwd ${admin_user}' for passworded sudo access."
            fi
        fi
    fi

    # Prepare base application isolation directory
    if [[ ! -d "$apps_dir" ]]; then
        run_cmd mkdir -p "$apps_dir"
    fi
    run_cmd chown root:root "$apps_dir"
    run_cmd chmod 0751 "$apps_dir"
    log_ok "Application base directory ready: ${apps_dir} (0751 root:root)."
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
    module_03_users
fi
