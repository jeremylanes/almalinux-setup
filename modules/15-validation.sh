#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/15-validation.sh: Honest live system verification & setup report
# =============================================================================

_VAL_FAILS=0
_VAL_WARNS=0
_VAL_PASSES=0

_report_line() {
    local status="$1"
    local label="$2"
    local detail="${3:-}"
    case "$status" in
        OK)   _VAL_PASSES=$((_VAL_PASSES + 1)) ;;
        WARN) _VAL_WARNS=$((_VAL_WARNS + 1)) ;;
        FAIL) _VAL_FAILS=$((_VAL_FAILS + 1)) ;;
    esac
    if [[ -n "$detail" ]]; then
        printf '  [%-4s] %s (%s)\n' "$status" "$label" "$detail"
    else
        printf '  [%-4s] %s\n' "$status" "$label"
    fi
}

module_15_validation() {
    _VAL_FAILS=0
    _VAL_WARNS=0
    _VAL_PASSES=0

    printf '\nALMALINUX SETUP REPORT\n\n'

    # --- System ---
    printf 'System\n'
    if validate_os_almalinux10 "${OS_RELEASE_FILE:-/etc/os-release}" 2>/dev/null; then
        _report_line OK "AlmaLinux 10"
    else
        _report_line FAIL "AlmaLinux 10" "unsupported host OS"
    fi

    local id_file="${SERVER_IDENTITY_FILE:-/etc/server-identity}"
    if [[ -f "$id_file" ]]; then
        local uuid_val name_val host_val
        uuid_val="$(awk -F= '$1=="UUID"{print $2; exit}' "$id_file")"
        name_val="$(awk -F= '$1=="NAME"{print $2; exit}' "$id_file")"
        host_val="$(hostnamectl --static 2>/dev/null || hostname -s 2>/dev/null || true)"
        if [[ -n "$name_val" && "$host_val" == "$name_val" ]]; then
            _report_line OK "Hostname" "$host_val"
        else
            _report_line WARN "Hostname" "runtime=${host_val:-unknown}, identity=${name_val:-unset}"
        fi
        if [[ "$uuid_val" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
            _report_line OK "UUID" "$uuid_val"
        else
            _report_line FAIL "UUID" "missing or invalid in ${id_file}"
        fi
    else
        _report_line FAIL "Hostname" "${id_file} not found"
        _report_line FAIL "UUID" "${id_file} not found"
    fi

    # --- Users ---
    printf '\nUsers\n'
    local admin_user="${ADMIN_USER:-lane}"
    if id "$admin_user" >/dev/null 2>&1; then
        _report_line OK "$admin_user"
    else
        _report_line FAIL "$admin_user" "account missing"
    fi
    if [[ -f /etc/sudoers.d/10-almalinux-setup-admin ]]; then
        if command -v visudo >/dev/null 2>&1 && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
            if visudo -cf /etc/sudoers.d/10-almalinux-setup-admin >/dev/null 2>&1; then
                _report_line OK "sudo" "validated with visudo"
            else
                _report_line FAIL "sudo" "visudo validation failed"
            fi
        else
            _report_line SKIP "sudo" "requires root to validate sudoers file"
        fi
    else
        _report_line FAIL "sudo" "/etc/sudoers.d/10-almalinux-setup-admin missing"
    fi
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        local ak="/home/${admin_user}/.ssh/authorized_keys"
        if [[ -s "$ak" ]]; then
            local ak_perm
            ak_perm="$(stat -c '%a' "$ak" 2>/dev/null || echo '')"
            if [[ "$ak_perm" == "600" ]]; then
                _report_line OK "SSH public key" "mode 0600"
            else
                _report_line WARN "SSH public key" "mode=${ak_perm}, expected 600"
            fi
        else
            _report_line FAIL "SSH public key" "no keys in ${ak}"
        fi
    else
        _report_line SKIP "SSH public key" "requires root to inspect authorized_keys"
    fi

    # --- SSH ---
    printf '\nSSH\n'
    if command -v sshd >/dev/null 2>&1 && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        local eff
        eff="$(sshd -T 2>/dev/null || true)"
        if printf '%s\n' "$eff" | grep -Fxq "permitrootlogin no"; then
            _report_line OK "Root login disabled"
        else
            _report_line FAIL "Root login disabled" "permitrootlogin is not no"
        fi
        if printf '%s\n' "$eff" | grep -Fxq "passwordauthentication no"; then
            _report_line OK "Password authentication disabled"
        else
            _report_line FAIL "Password authentication disabled" "passwordauthentication is not no"
        fi
        if printf '%s\n' "$eff" | grep -Fxq "pubkeyauthentication yes"; then
            _report_line OK "Public key authentication enabled"
        else
            _report_line FAIL "Public key authentication enabled" "pubkeyauthentication is not yes"
        fi
        if printf '%s\n' "$eff" | grep -Eq '^kexalgorithms .*mlkem768x25519-sha256'; then
            _report_line OK "Post-quantum KEX availability" "mlkem768x25519-sha256 active"
        elif printf '%s\n' "$eff" | grep -Eq '^kexalgorithms .*sntrup761x25519-sha512'; then
            _report_line OK "Post-quantum KEX availability" "sntrup761x25519-sha512 active"
        else
            _report_line WARN "Post-quantum KEX availability" "hybrid PQ KEX not active"
        fi
    else
        _report_line SKIP "Root login disabled" "requires root and sshd"
        _report_line SKIP "Password authentication disabled" "requires root and sshd"
        _report_line SKIP "Public key authentication enabled" "requires root and sshd"
        _report_line SKIP "Post-quantum KEX availability" "requires root and sshd"
    fi

    # --- Security ---
    printf '\nSecurity\n'
    if command -v getenforce >/dev/null 2>&1; then
        local se_mode
        se_mode="$(getenforce)"
        if [[ "$se_mode" == "Enforcing" ]]; then
            _report_line OK "SELinux enforcing"
        else
            _report_line FAIL "SELinux enforcing" "mode=${se_mode}"
        fi
    else
        _report_line SKIP "SELinux enforcing" "getenforce not found"
    fi

    if is_service_active firewalld; then
        _report_line OK "Firewalld active"
    else
        _report_line FAIL "Firewalld active" "service inactive"
    fi

    if is_service_active fail2ban; then
        _report_line OK "Fail2ban active"
    else
        _report_line FAIL "Fail2ban active" "service inactive"
    fi

    if is_service_active auditd; then
        _report_line OK "Auditd active"
    else
        _report_line FAIL "Auditd active" "service inactive"
    fi

    # --- Updates ---
    printf '\nUpdates\n'
    if systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then
        _report_line OK "DNF Automatic enabled"
    else
        _report_line FAIL "DNF Automatic enabled" "dnf-automatic.timer not enabled"
    fi

    # --- Tools ---
    printf '\nTools\n'
    if command -v nvim >/dev/null 2>&1; then _report_line OK "Neovim"; else _report_line FAIL "Neovim" "not installed"; fi
    if command -v bat >/dev/null 2>&1; then _report_line OK "Bat"; else _report_line FAIL "Bat" "not installed"; fi
    if command -v herdr >/dev/null 2>&1; then _report_line OK "Herdr"; else _report_line FAIL "Herdr" "not installed"; fi
    if command -v btop >/dev/null 2>&1; then _report_line OK "Btop"; else _report_line FAIL "Btop" "not installed"; fi

    # --- Containers ---
    printf '\nContainers\n'
    if command -v docker >/dev/null 2>&1 && is_service_active docker; then
        _report_line OK "Docker Engine" "$(docker --version 2>/dev/null | head -n1)"
    elif command -v docker >/dev/null 2>&1; then
        _report_line WARN "Docker Engine" "binary present, service inactive"
    else
        _report_line FAIL "Docker Engine" "not installed"
    fi

    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        _report_line OK "Docker Compose"
    else
        _report_line FAIL "Docker Compose" "plugin unavailable"
    fi

    printf '\nSummary: passed=%d warnings=%d failed=%d\n' "$_VAL_PASSES" "$_VAL_WARNS" "$_VAL_FAILS"
    if [[ "$_VAL_FAILS" -eq 0 ]]; then
        printf 'RESULT: SUCCESS\n'
        return "$EXIT_OK"
    fi
    printf 'RESULT: FAILED\n'
    return "$EXIT_VALIDATION"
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
    module_15_validation
fi
