#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/04-ssh.sh: Maximum-security OpenSSH hardening with anti-lockout gate
# =============================================================================

_SCRIPT_ROOT_04="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Intersect a comma-separated preferred algorithm list against live "ssh -Q <type>".
_filter_supported_algorithms() {
    local query_type="$1"
    local preferred_csv="$2"

    local supported
    supported="$(ssh -Q "$query_type" 2>/dev/null || true)"
    if [[ -z "$supported" ]]; then
        printf '%s' ""
        return 0
    fi

    local result=()
    local alg
    local _pref_arr=()
    IFS=',' read -r -a _pref_arr <<<"$preferred_csv"
    for alg in "${_pref_arr[@]}"; do
        alg="${alg#"${alg%%[![:space:]]*}"}"
        alg="${alg%"${alg##*[![:space:]]}"}"
        [[ -z "$alg" ]] && continue
        if printf '%s\n' "$supported" | grep -Fxq "$alg"; then
            result+=("$alg")
        fi
    done

    local IFS=','
    printf '%s' "${result[*]}"
}

# Verify StrictModes-compatible ownership and permissions on a user's home,
# .ssh directory, and authorized_keys file. Exported for unit testing.
verify_ssh_key_permissions() {
    local admin_user="$1"
    local home_dir="${2:-/home/${admin_user}}"
    local ssh_dir="${home_dir}/.ssh"
    local auth_keys="${ssh_dir}/authorized_keys"

    if [[ ! -d "$home_dir" ]]; then
        log_error "LOCKOUT PREVENTION: Home directory missing: ${home_dir}"
        return 1
    fi

    local home_perm
    home_perm="$(stat -c '%a' "$home_dir")"
    if (( (8#${home_perm} & 8#022) != 0 )); then
        log_error "LOCKOUT PREVENTION: ${home_dir} has group/world write permission (mode=${home_perm}), which breaks OpenSSH StrictModes."
        return 1
    fi

    if [[ ! -d "$ssh_dir" ]]; then
        log_error "LOCKOUT PREVENTION: SSH directory missing: ${ssh_dir}"
        return 1
    fi
    local ssh_perm
    ssh_perm="$(stat -c '%a' "$ssh_dir")"
    if [[ "$ssh_perm" != "700" ]]; then
        log_error "LOCKOUT PREVENTION: ${ssh_dir} mode is ${ssh_perm}, expected 700."
        return 1
    fi

    if [[ ! -s "$auth_keys" ]]; then
        log_error "LOCKOUT PREVENTION: No SSH public keys found in ${auth_keys}."
        return 1
    fi
    local ak_perm
    ak_perm="$(stat -c '%a' "$auth_keys")"
    if [[ "$ak_perm" != "600" ]]; then
        log_error "LOCKOUT PREVENTION: ${auth_keys} mode is ${ak_perm}, expected 600."
        return 1
    fi

    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        local ssh_owner ak_owner
        ssh_owner="$(stat -c '%U' "$ssh_dir")"
        ak_owner="$(stat -c '%U' "$auth_keys")"
        if [[ "$ssh_owner" != "$admin_user" || "$ak_owner" != "$admin_user" ]]; then
            log_error "LOCKOUT PREVENTION: ${ssh_dir} (${ssh_owner}) and ${auth_keys} (${ak_owner}) must be owned by '${admin_user}'."
            return 1
        fi
    fi

    local first_key
    first_key="$(tr -d '\r' <"$auth_keys" | grep -vE '^[[:space:]]*(#|$)' | head -n 1 || true)"
    if [[ -z "$first_key" ]] || ! validate_ssh_pubkey "$first_key"; then
        log_error "LOCKOUT PREVENTION: No valid OpenSSH public key found in ${auth_keys}."
        return 1
    fi

    return 0
}

# Verify that at least one authorized SSH key in authorized_keys is permitted by
# the effective PubkeyAcceptedAlgorithms CSV list (prevents ECDSA / FIDO2 lockout).
verify_admin_key_alg_permitted() {
    local auth_keys="$1"
    local allowed_csv="$2"

    if [[ ! -s "$auth_keys" || -z "$allowed_csv" ]]; then
        log_error "LOCKOUT PREVENTION: Missing authorized_keys or PubkeyAcceptedAlgorithms list."
        return 1
    fi

    local allowed_arr=()
    IFS=',' read -r -a allowed_arr <<<"$allowed_csv"

    local line key_type alg
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        key_type="$(awk '{print $1}' <<<"$line")"
        [[ -z "$key_type" ]] && continue
        if [[ "$key_type" == "ssh-rsa" ]]; then
            for alg in "${allowed_arr[@]}"; do
                if [[ "$alg" == "rsa-sha2-512" || "$alg" == "rsa-sha2-256" ]]; then
                    return 0
                fi
            done
        else
            for alg in "${allowed_arr[@]}"; do
                if [[ "$alg" == "$key_type" ]]; then
                    return 0
                fi
            done
        fi
    done <"$auth_keys"

    log_error "LOCKOUT PREVENTION: No key in ${auth_keys} is permitted by PubkeyAcceptedAlgorithms (${allowed_csv})."
    return 1
}

_pre_lockout_gate() {
    local admin_user="${ADMIN_USER:-lane}"
    local ssh_group="${SSH_ALLOW_GROUP:-ssh-users}"

    if ! id "$admin_user" >/dev/null 2>&1; then
        log_error "LOCKOUT PREVENTION: Admin user '${admin_user}' does not exist."
        return 1
    fi

    if ! id -nG "$admin_user" | tr ' ' '\n' | grep -Fxq "$ssh_group"; then
        log_error "LOCKOUT PREVENTION: Admin user '${admin_user}' is not a member of '${ssh_group}'."
        return 1
    fi

    verify_ssh_key_permissions "$admin_user" "/home/${admin_user}" || return 1

    # Verify sshd_config includes drop-in directory and warn about 00-* precedence collisions
    if [[ -f /etc/ssh/sshd_config ]]; then
        if ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
            log_error "LOCKOUT PREVENTION: /etc/ssh/sshd_config does not include /etc/ssh/sshd_config.d/*.conf."
            return 1
        fi
    fi

    local f
    for f in /etc/ssh/sshd_config.d/00-*.conf; do
        [[ -e "$f" ]] || continue
        log_warn "Earlier SSH drop-in detected (${f}): OpenSSH first-match-wins means directives in 00-*.conf override 01-almalinux-setup-hardening.conf."
    done

    # Ensure Ed25519 host key exists with strict permissions
    if [[ ! -f /etc/ssh/ssh_host_ed25519_key ]]; then
        log_info "Generating missing SSH Ed25519 host key..."
        ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
    fi
    chmod 0600 /etc/ssh/ssh_host_ed25519_key
    chown root:root /etc/ssh/ssh_host_ed25519_key

    log_ok "Anti-lockout verification passed for '${admin_user}' (group=${ssh_group}, StrictModes OK)."
}

# Ensure custom SSH port is permitted by SELinux and firewalld BEFORE reloading sshd.
_ensure_ssh_port_reachable() {
    local ssh_port="$1"

    if [[ "$ssh_port" != "22" ]] && command -v semanage >/dev/null 2>&1; then
        if ! semanage port -l | awk '$1=="ssh_port_t" && $2=="tcp" {print}' | grep -qw "$ssh_port"; then
            log_info "Registering custom SSH port ${ssh_port}/tcp in SELinux (ssh_port_t)..."
            semanage port -a -t ssh_port_t -p tcp "$ssh_port" || semanage port -m -t ssh_port_t -p tcp "$ssh_port"
        fi
    fi

    if is_service_active firewalld && command -v firewall-cmd >/dev/null 2>&1; then
        local zone="${FIREWALL_DEFAULT_ZONE:-public}"
        if [[ "$ssh_port" == "22" ]]; then
            if ! firewall-cmd --zone="$zone" --query-service=ssh >/dev/null 2>&1 \
                && ! firewall-cmd --zone="$zone" --query-port=22/tcp >/dev/null 2>&1; then
                log_info "Opening ssh (22/tcp) in firewalld zone '${zone}' before sshd reload..."
                firewall-cmd --permanent --zone="$zone" --add-service=ssh >/dev/null
                firewall-cmd --reload >/dev/null
            fi
        else
            if ! firewall-cmd --zone="$zone" --query-port="${ssh_port}/tcp" >/dev/null 2>&1; then
                log_info "Opening custom SSH port ${ssh_port}/tcp in firewalld zone '${zone}' before sshd reload..."
                firewall-cmd --permanent --zone="$zone" --add-port="${ssh_port}/tcp" >/dev/null
                firewall-cmd --reload >/dev/null
            fi
        fi
        log_ok "Verified firewalld permits SSH port ${ssh_port}/tcp before sshd reload."
    fi
}

# Verify relevant PAM configuration for OpenSSH when UsePAM yes is enabled.
verify_sshd_pam_config() {
    local pam_file="${1:-/etc/pam.d/sshd}"
    if [[ ! -r "$pam_file" ]]; then
        log_error "PAM configuration missing or unreadable: ${pam_file} (required when UsePAM yes is active)."
        return 1
    fi
    if ! grep -Eq '^[[:space:]]*account[[:space:]]+' "$pam_file"; then
        log_error "PAM configuration ${pam_file} lacks required 'account' stack entries."
        return 1
    fi
    if ! grep -Eq '^[[:space:]]*session[[:space:]]+' "$pam_file"; then
        log_error "PAM configuration ${pam_file} lacks required 'session' stack entries."
        return 1
    fi
    if ! grep -Eq 'pam_nologin\.so' "$pam_file"; then
        log_warn "PAM configuration ${pam_file} does not reference pam_nologin.so (review RHEL/AlmaLinux authselect profile)."
    fi
    return 0
}

# Verify all mandatory effective directives reported by sshd -T.
verify_sshd_effective_config() {
    local eff="$1"
    local expected_port="$2"
    local expected_max_tries="$3"
    local expected_grace="$4"
    local expected_group="$5"

    local check_pairs=(
        "port ${expected_port}"
        "permitrootlogin no"
        "passwordauthentication no"
        "kbdinteractiveauthentication no"
        "permitemptypasswords no"
        "pubkeyauthentication yes"
        "authenticationmethods publickey"
        "usepam yes"
        "x11forwarding no"
        "permituserenvironment no"
        "maxauthtries ${expected_max_tries}"
        "logingracetime ${expected_grace}"
    )

    local expected
    for expected in "${check_pairs[@]}"; do
        if ! printf '%s\n' "$eff" | grep -Fxq "$expected"; then
            log_error "Effective sshd -T mismatch! Expected '${expected}'."
            return 1
        fi
    done

    if ! printf '%s\n' "$eff" | grep -Eq "^allowgroups .*\b${expected_group}\b"; then
        log_error "Effective sshd -T mismatch! Expected allowgroups to contain '${expected_group}'."
        return 1
    fi

    return 0
}

module_04_ssh() {
    log_section "Module 04: OpenSSH Hardening"

    install_packages openssh-server openssh-clients

    if [[ "$DRY_RUN" -eq 0 ]]; then
        _pre_lockout_gate || return "$EXIT_VALIDATION"
    else
        log_dryrun "Would run anti-lockout verification (StrictModes, key, group, host key) for '${ADMIN_USER:-lane}'."
    fi

    # Build verified algorithm lists from live OpenSSH capabilities
    local kex_list ciphers_list macs_list hostkey_list pubkey_list
    kex_list="$(_filter_supported_algorithms kex "${SSH_PREFERRED_KEX}")"
    ciphers_list="$(_filter_supported_algorithms cipher "${SSH_PREFERRED_CIPHERS}")"
    macs_list="$(_filter_supported_algorithms mac "${SSH_PREFERRED_MACS}")"
    hostkey_list="$(_filter_supported_algorithms sig "${SSH_PREFERRED_HOSTKEY_ALGS}")"
    pubkey_list="$(_filter_supported_algorithms sig "${SSH_PREFERRED_PUBKEY_ALGS:-${SSH_PREFERRED_HOSTKEY_ALGS}}")"

    if [[ -z "$kex_list" || -z "$ciphers_list" || -z "$macs_list" || -z "$hostkey_list" || -z "$pubkey_list" ]]; then
        log_error "Failed to intersect preferred SSH algorithms with live 'ssh -Q' capabilities."
        return "$EXIT_VALIDATION"
    fi

    if [[ "$DRY_RUN" -eq 0 ]]; then
        verify_admin_key_alg_permitted "/home/${ADMIN_USER:-lane}/.ssh/authorized_keys" "$pubkey_list" || return "$EXIT_VALIDATION"
    fi

    # Detect hybrid post-quantum KEX availability without silent downgrade
    local has_pqc_kex=0
    if [[ "$kex_list" == *"mlkem768x25519-sha256"* || "$kex_list" == *"sntrup761x25519-sha512"* ]]; then
        has_pqc_kex=1
        log_ok "Hybrid post-quantum SSH KEX available: ${kex_list%%,*}"
    else
        log_warn "No hybrid post-quantum SSH KEX detected on this OpenSSH version; using classical curve25519-sha256."
        if [[ "${SSH_REQUIRE_PQC_KEX:-false}" == "true" ]]; then
            log_error "SSH_REQUIRE_PQC_KEX=true: refusing to fall back silently to classical KEX."
            return "$EXIT_VALIDATION"
        fi
    fi

    local allow_groups="${SSH_ALLOW_GROUP:-ssh-users}"
    if [[ -n "${SSH_EXTRA_ALLOW_GROUPS:-}" ]]; then
        allow_groups="${allow_groups} ${SSH_EXTRA_ALLOW_GROUPS}"
    fi

    local allow_users_directive="# Group-based AllowGroups access control active (extensible for future users)."
    if [[ -n "${SSH_EXTRA_ALLOW_USERS:-}" ]]; then
        allow_users_directive="AllowUsers ${SSH_EXTRA_ALLOW_USERS}"
    fi

    local ssh_port="${SSH_PORT:-22}"
    local dropin="${SSH_DROPIN_FILE:-/etc/ssh/sshd_config.d/01-almalinux-setup-hardening.conf}"
    local tmp_ssh
    tmp_ssh="$(mktemp)"
    register_temp_path "$tmp_ssh"

    render_template "${_SCRIPT_ROOT_04}/templates/ssh-hardening.conf" "$tmp_ssh" \
        "SSH_PORT=${ssh_port}" \
        "SSH_ALLOW_GROUPS=${allow_groups}" \
        "SSH_ALLOW_USERS_DIRECTIVE=${allow_users_directive}" \
        "SSH_MAX_AUTH_TRIES=${SSH_MAX_AUTH_TRIES}" \
        "SSH_LOGIN_GRACE_TIME=${SSH_LOGIN_GRACE_TIME}" \
        "SSH_MAX_SESSIONS=${SSH_MAX_SESSIONS}" \
        "SSH_MAX_STARTUPS=${SSH_MAX_STARTUPS}" \
        "SSH_CLIENT_ALIVE_INTERVAL=${SSH_CLIENT_ALIVE_INTERVAL}" \
        "SSH_CLIENT_ALIVE_COUNT_MAX=${SSH_CLIENT_ALIVE_COUNT_MAX}" \
        "SSH_ALLOW_TCP_FORWARDING=${SSH_ALLOW_TCP_FORWARDING}" \
        "SSH_ALLOW_AGENT_FORWARDING=${SSH_ALLOW_AGENT_FORWARDING}" \
        "SSH_KEX_ALGORITHMS=${kex_list}" \
        "SSH_CIPHERS=${ciphers_list}" \
        "SSH_MACS=${macs_list}" \
        "SSH_HOSTKEY_ALGORITHMS=${hostkey_list}" \
        "SSH_PUBKEY_ALGORITHMS=${pubkey_list}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would ensure port ${ssh_port}/tcp is permitted, install ${dropin}, validate with 'sshd -t' and 'sshd -T', and reload sshd."
        rm -f "$tmp_ssh"
        return 0
    fi

    _ensure_ssh_port_reachable "$ssh_port"

    # Install with backup and verify full sshd config via sshd -t; rollback on failure
    write_file_atomic "$tmp_ssh" "$dropin" 0600 root:root
    rm -f "$tmp_ssh"

    if ! sshd -t 2>&1; then
        log_error "sshd -t validation failed after writing ${dropin}. Rolling back!"
        rollback_file "$dropin" || true
        return "$EXIT_VALIDATION"
    fi
    log_ok "sshd -t syntax validation passed."

    # Verify PAM stack for UsePAM yes (RHEL/AlmaLinux 10)
    if ! verify_sshd_pam_config /etc/pam.d/sshd; then
        log_error "PAM verification failed for /etc/pam.d/sshd. Rolling back ${dropin}."
        rollback_file "$dropin" || true
        return "$EXIT_VALIDATION"
    fi
    log_ok "Verified /etc/pam.d/sshd stack (UsePAM yes)."

    # Verify all effective runtime directives via sshd -T
    local eff eff_pubkey_algs
    eff="$(sshd -T 2>/dev/null)"
    if ! verify_sshd_effective_config "$eff" "$ssh_port" "${SSH_MAX_AUTH_TRIES}" "${SSH_LOGIN_GRACE_TIME}" "${SSH_ALLOW_GROUP:-ssh-users}"; then
        log_error "Effective sshd -T verification failed. Rolling back ${dropin}."
        rollback_file "$dropin" || true
        return "$EXIT_VALIDATION"
    fi
    eff_pubkey_algs="$(printf '%s\n' "$eff" | awk '/^pubkeyacceptedalgorithms /{print $2; exit}')"
    if ! verify_admin_key_alg_permitted "/home/${ADMIN_USER:-lane}/.ssh/authorized_keys" "$eff_pubkey_algs"; then
        log_error "Effective sshd -T PubkeyAcceptedAlgorithms does not permit admin SSH key. Rolling back ${dropin}."
        rollback_file "$dropin" || true
        return "$EXIT_VALIDATION"
    fi
    log_ok "Effective sshd -T directives verified (port=${ssh_port}, pqc_kex=${has_pqc_kex})."

    # Reload sshd without terminating active sessions, then verify service is actually active
    if [[ "${LAST_WRITE_CHANGED:-1}" -eq 1 ]] || ! is_service_active sshd; then
        reload_or_restart_service sshd
    else
        log_ok "sshd configuration unchanged and service already active."
    fi
    if ! is_service_active sshd; then
        log_error "sshd is NOT active after reload! Rolling back ${dropin} and restarting sshd."
        rollback_file "$dropin" || true
        systemctl restart sshd >/dev/null 2>&1 || true
        return "$EXIT_VALIDATION"
    fi
    log_ok "Verified sshd systemd service is active."

    log_warn "MANDATORY INDEPENDENT SSH TEST: Keep this session open and test from an EXTERNAL machine:"
    log_warn "  1. ssh -v -p ${ssh_port} ${ADMIN_USER:-lane}@<server-ip>                         (must succeed)"
    log_warn "  2. ssh -o PubkeyAuthentication=no -p ${ssh_port} ${ADMIN_USER:-lane}@<server-ip> (must fail)"
    log_warn "  3. ssh -p ${ssh_port} root@<server-ip>                                           (must fail)"

    local ext_marker="/var/log/security/ssh-external-verified"
    rm -f "$ext_marker" 2>/dev/null || true
    if [[ "${NON_INTERACTIVE:-0}" -eq 0 && -t 0 ]]; then
        if confirm_action "Have you verified a NEW independent SSH login as '${ADMIN_USER:-lane}' from another terminal?" "false"; then
            mkdir -p /var/log/security
            printf 'verified_utc=%s user=%s port=%s\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" "${ADMIN_USER:-lane}" "${ssh_port}" >"$ext_marker"
            chmod 0640 "$ext_marker"
            log_ok "Independent external SSH validation confirmed by operator."
        else
            log_warn "VALIDATION SSH EXTERNE REQUISE: external SSH check NOT confirmed. Keep this session open or run: sudo ./setup.sh --rollback"
        fi
    else
        log_warn "VALIDATION SSH EXTERNE REQUISE: non-interactive mode cannot verify a new SSH login from an external host automatically."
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
    module_04_ssh
fi
