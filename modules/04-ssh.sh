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

    local auth_keys="/home/${admin_user}/.ssh/authorized_keys"
    if [[ ! -s "$auth_keys" ]]; then
        log_error "LOCKOUT PREVENTION: No SSH public keys found in ${auth_keys}."
        return 1
    fi

    local first_key
    first_key="$(tr -d '\r' <"$auth_keys" | grep -vE '^[[:space:]]*(#|$)' | head -n 1 || true)"
    if [[ -z "$first_key" ]] || ! validate_ssh_pubkey "$first_key"; then
        log_error "LOCKOUT PREVENTION: No valid OpenSSH public key found in ${auth_keys}."
        return 1
    fi

    log_ok "Anti-lockout verification passed for '${admin_user}' (group=${ssh_group})."
}

module_04_ssh() {
    log_section "Module 04: OpenSSH Hardening"

    install_packages openssh-server openssh-clients

    if [[ "$DRY_RUN" -eq 0 ]]; then
        _pre_lockout_gate || return "$EXIT_VALIDATION"
    else
        log_dryrun "Would run anti-lockout verification for '${ADMIN_USER:-lane}'."
    fi

    # Build verified algorithm lists from live OpenSSH capabilities
    local kex_list ciphers_list macs_list hostkey_list
    kex_list="$(_filter_supported_algorithms kex "${SSH_PREFERRED_KEX}")"
    ciphers_list="$(_filter_supported_algorithms cipher "${SSH_PREFERRED_CIPHERS}")"
    macs_list="$(_filter_supported_algorithms mac "${SSH_PREFERRED_MACS}")"
    hostkey_list="$(_filter_supported_algorithms sig "${SSH_PREFERRED_HOSTKEY_ALGS}")"

    if [[ -z "$kex_list" || -z "$ciphers_list" || -z "$macs_list" || -z "$hostkey_list" ]]; then
        log_error "Failed to intersect preferred SSH algorithms with live 'ssh -Q' capabilities."
        return "$EXIT_VALIDATION"
    fi

    # Detect hybrid post-quantum KEX availability without silent downgrade
    local has_pqc_kex=0
    if [[ "$kex_list" == *"mlkem768x25519-sha256"* || "$kex_list" == *"sntrup761x25519-sha512"* ]]; then
        has_pqc_kex=1
        log_ok "Hybrid post-quantum SSH KEX available: ${kex_list%%,*}"
    else
        log_warn "No hybrid post-quantum SSH KEX detected on this OpenSSH version."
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

    # Check if SELinux label needed for non-standard SSH port
    local ssh_port="${SSH_PORT:-22}"
    if [[ "$ssh_port" != "22" && "$DRY_RUN" -eq 0 ]] && command -v semanage >/dev/null 2>&1; then
        if ! semanage port -l | awk '$1=="ssh_port_t" && $2=="tcp" {print}' | grep -qw "$ssh_port"; then
            log_info "Registering custom SSH port ${ssh_port}/tcp in SELinux (ssh_port_t)..."
            semanage port -a -t ssh_port_t -p tcp "$ssh_port" || semanage port -m -t ssh_port_t -p tcp "$ssh_port"
        fi
    fi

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
        "SSH_PUBKEY_ALGORITHMS=${hostkey_list}"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would install ${dropin}, validate with 'sshd -t', verify with 'sshd -T', and reload sshd."
        rm -f "$tmp_ssh"
        return 0
    fi

    # Install with backup and verify full sshd config via sshd -t; rollback on failure
    write_file_atomic "$tmp_ssh" "$dropin" 0600 root:root
    rm -f "$tmp_ssh"

    if ! sshd -t 2>&1; then
        log_error "sshd -t validation failed after writing ${dropin}. Rolling back!"
        rollback_file "$dropin" || true
        return "$EXIT_VALIDATION"
    fi
    log_ok "sshd -t syntax validation passed."

    # Verify effective runtime directives via sshd -T
    local eff
    eff="$(sshd -T 2>/dev/null)"
    local check_pairs=(
        "permitrootlogin no"
        "passwordauthentication no"
        "kbdinteractiveauthentication no"
        "permitemptypasswords no"
        "pubkeyauthentication yes"
        "x11forwarding no"
        "permituserenvironment no"
    )
    local expected
    for expected in "${check_pairs[@]}"; do
        if ! printf '%s\n' "$eff" | grep -Fxq "$expected"; then
            log_error "Effective sshd -T mismatch! Expected '${expected}'. Rolling back ${dropin}."
            rollback_file "$dropin" || true
            return "$EXIT_VALIDATION"
        fi
    done
    log_ok "Effective sshd -T security directives verified (pqc_kex=${has_pqc_kex})."

    # Reload sshd without terminating active sessions
    reload_or_restart_service sshd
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
