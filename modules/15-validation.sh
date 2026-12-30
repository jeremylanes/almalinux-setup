#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/15-validation.sh: Honest live system verification & setup report
# =============================================================================

_VAL_FAILS=0
_VAL_WARNS=0
_VAL_PASSES=0
_VAL_SKIPS=0

_report_line() {
    local status="$1"
    local label="$2"
    local detail="${3:-}"
    case "$status" in
        OK)   _VAL_PASSES=$((_VAL_PASSES + 1)) ;;
        WARN) _VAL_WARNS=$((_VAL_WARNS + 1)) ;;
        FAIL) _VAL_FAILS=$((_VAL_FAILS + 1)) ;;
        SKIP) _VAL_SKIPS=$((_VAL_SKIPS + 1)) ;;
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
    _VAL_SKIPS=0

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
        local uuid_val expected_host host_val
        uuid_val="$(awk -F= '$1=="UUID"{print $2; exit}' "$id_file")"
        expected_host="$(awk -F= '$1=="HOSTNAME"{print $2; exit}' "$id_file")"
        host_val="$(hostnamectl --static 2>/dev/null || hostname -s 2>/dev/null || true)"
        if [[ -n "$expected_host" && "$host_val" == "$expected_host" ]]; then
            _report_line OK "Hostname" "$host_val"
        else
            _report_line WARN "Hostname" "runtime=${host_val:-unknown}, identity=${expected_host:-unset}"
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

    if is_service_active chronyd; then
        _report_line OK "Chrony time sync" "chronyd active"
    else
        _report_line FAIL "Chrony time sync" "chronyd inactive"
    fi

    # --- Users ---
    printf '\nUsers\n'
    local admin_user="${ADMIN_USER:-lane}"
    # If running standalone --report without --admin-user, honor the admin user
    # configured in /etc/sudoers.d/10-almalinux-setup-admin when present.
    if [[ -z "${CLI_ADMIN_USER:-}" && -r /etc/sudoers.d/10-almalinux-setup-admin ]]; then
        local detected_admin=""
        detected_admin="$(awk '$2 == "ALL=(ALL)" { print $1; exit }' /etc/sudoers.d/10-almalinux-setup-admin || true)"
        if [[ -n "$detected_admin" ]]; then
            admin_user="$detected_admin"
        fi
    fi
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
        local ssh_dir="/home/${admin_user}/.ssh"
        local ak="${ssh_dir}/authorized_keys"
        if [[ -d "$ssh_dir" && -s "$ak" ]]; then
            local dir_perm ak_perm
            dir_perm="$(stat -c '%a' "$ssh_dir" 2>/dev/null || echo '')"
            ak_perm="$(stat -c '%a' "$ak" 2>/dev/null || echo '')"
            if [[ "$dir_perm" == "700" && "$ak_perm" == "600" ]]; then
                _report_line OK "SSH public key & permissions" ".ssh=0700, authorized_keys=0600"
            else
                _report_line FAIL "SSH public key & permissions" ".ssh=${dir_perm}, authorized_keys=${ak_perm}"
            fi
        else
            _report_line FAIL "SSH public key & permissions" "no keys in ${ak}"
        fi
    else
        _report_line SKIP "SSH public key & permissions" "requires root to inspect authorized_keys"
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
        if printf '%s\n' "$eff" | grep -Fxq "passwordauthentication no" \
            && printf '%s\n' "$eff" | grep -Fxq "kbdinteractiveauthentication no" \
            && printf '%s\n' "$eff" | grep -Fxq "permitemptypasswords no"; then
            _report_line OK "Password authentication disabled"
        else
            _report_line FAIL "Password authentication disabled" "password or kbdinteractive still enabled"
        fi
        if printf '%s\n' "$eff" | grep -Fxq "pubkeyauthentication yes" \
            && printf '%s\n' "$eff" | grep -Fxq "authenticationmethods publickey"; then
            _report_line OK "Public key authentication enabled"
        else
            _report_line FAIL "Public key authentication enabled" "pubkeyauthentication/authenticationmethods mismatch"
        fi
        if printf '%s\n' "$eff" | grep -Eq '^kexalgorithms .*mlkem768x25519-sha256'; then
            _report_line OK "Post-quantum KEX availability" "mlkem768x25519-sha256 active"
        elif printf '%s\n' "$eff" | grep -Eq '^kexalgorithms .*sntrup761x25519-sha512'; then
            _report_line OK "Post-quantum KEX availability" "sntrup761x25519-sha512 active"
        else
            _report_line WARN "Post-quantum KEX availability" "hybrid PQ KEX not active; classical curve25519 used"
        fi
        if [[ -f /var/log/security/ssh-external-verified ]]; then
            _report_line OK "External SSH login check" "confirmed by operator"
        else
            _report_line WARN "External SSH login check" "VALIDATION SSH EXTERNE REQUISE - independent login test not yet confirmed"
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
        local zone="${FIREWALL_DEFAULT_ZONE:-public}"
        local target=""
        target="$(firewall-cmd --permanent --zone="$zone" --get-target 2>/dev/null || echo 'unknown')"
        local fw_rep="${FIREWALL_AUDIT_REPORT:-/var/log/security/firewall-audit-report.txt}"
        if [[ "$target" == "ACCEPT" ]]; then
            _report_line FAIL "Firewalld active & restrictive" "zone '${zone}' target is ACCEPT"
        elif [[ -r "$fw_rep" ]] && grep -q '^Compliance Status : INCOMPLETE' "$fw_rep"; then
            _report_line FAIL "Firewalld active & restrictive" "unreconciled bypasses recorded in ${fw_rep}"
        else
            _report_line OK "Firewalld active & restrictive" "zone=${zone}, target=${target}"
        fi
    else
        _report_line FAIL "Firewalld active & restrictive" "service inactive"
    fi

    if [[ "${EUID:-$(id -u)}" -eq 0 ]] && command -v nft >/dev/null 2>&1; then
        if nft list tables 2>/dev/null | grep -q 'table inet firewalld'; then
            _report_line OK "nftables ruleset" "table inet firewalld loaded"
        else
            _report_line FAIL "nftables ruleset" "table inet firewalld missing"
        fi
    else
        _report_line SKIP "nftables ruleset" "requires root and nft"
    fi

    if is_service_active fail2ban; then
        if [[ "${EUID:-$(id -u)}" -eq 0 ]] && command -v fail2ban-client >/dev/null 2>&1; then
            if fail2ban-client status sshd >/dev/null 2>&1; then
                _report_line OK "Fail2ban active" "sshd jail active"
            else
                _report_line FAIL "Fail2ban active" "sshd jail inactive"
            fi
        else
            _report_line OK "Fail2ban active"
        fi
    else
        _report_line FAIL "Fail2ban active" "service inactive"
    fi

    if is_service_active auditd; then
        if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
            if command -v auditctl >/dev/null 2>&1; then
                local rcount
                rcount="$(auditctl -l 2>/dev/null | grep -cv '^No rules' || true)"
                if [[ "${rcount:-0}" -gt 0 ]]; then
                    _report_line OK "Auditd active" "${rcount} rules loaded"
                else
                    _report_line FAIL "Auditd active" "0 rules loaded"
                fi
            else
                _report_line FAIL "Auditd active" "auditctl missing (install audit-rules)"
            fi
        else
            _report_line SKIP "Auditd active" "requires root to verify loaded rules"
        fi
    else
        _report_line FAIL "Auditd active" "service inactive"
    fi

    if [[ -d /var/log/journal ]] && is_service_active systemd-journald; then
        _report_line OK "Journald persistent" "/var/log/journal present"
    else
        _report_line FAIL "Journald persistent" "/var/log/journal missing or journald inactive"
    fi

    if command -v sysctl >/dev/null 2>&1; then
        local syncookies hardlinks dumpable
        syncookies="$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null || echo '')"
        hardlinks="$(sysctl -n fs.protected_hardlinks 2>/dev/null || echo '')"
        dumpable="$(sysctl -n fs.suid_dumpable 2>/dev/null || echo '')"
        if [[ "$syncookies" == "1" && "$hardlinks" == "1" && "$dumpable" == "0" ]]; then
            _report_line OK "Sysctl hardening" "syncookies=1, hardlinks=1, suid_dumpable=0"
        else
            _report_line WARN "Sysctl hardening" "syncookies=${syncookies}, hardlinks=${hardlinks}, suid_dumpable=${dumpable}"
        fi
    fi

    # --- Updates ---
    printf '\nUpdates\n'
    if systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null \
        && systemctl is-active --quiet dnf-automatic.timer 2>/dev/null; then
        if [[ -r /etc/dnf/automatic.conf ]] \
            && grep -Eq '^[[:space:]]*upgrade_type[[:space:]]*=[[:space:]]*security' /etc/dnf/automatic.conf \
            && grep -Eq '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*yes' /etc/dnf/automatic.conf; then
            _report_line OK "DNF Automatic enabled" "timer active, security updates applied automatically"
        else
            _report_line WARN "DNF Automatic enabled" "timer active, verify /etc/dnf/automatic.conf security/apply settings"
        fi
    else
        _report_line FAIL "DNF Automatic enabled" "dnf-automatic.timer not enabled and active"
    fi

    # --- Tools ---
    printf '\nTools\n'
    local herdr_bin="${HERDR_INSTALL_DIR:-/usr/local/bin}/herdr"
    if command -v nvim >/dev/null 2>&1; then
        _report_line OK "Neovim" "$(nvim --version 2>/dev/null | head -n 1 || echo 'installed')"
    else
        _report_line FAIL "Neovim" "not installed"
    fi
    if [[ "${ENABLE_LAZYVIM:-true}" == "true" ]]; then
        if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
            if [[ -f "/home/${admin_user}/.config/nvim/init.lua" && -f "/home/${admin_user}/.config/nvim/lua/config/lazy.lua" ]]; then
                _report_line OK "LazyVim (${admin_user})" "/home/${admin_user}/.config/nvim"
            else
                _report_line FAIL "LazyVim (${admin_user})" "missing config in /home/${admin_user}/.config/nvim"
            fi
        else
            _report_line SKIP "LazyVim (${admin_user})" "requires root to inspect user config"
        fi
    fi
    if command -v bat >/dev/null 2>&1; then _report_line OK "Bat"; else _report_line FAIL "Bat" "not installed"; fi
    if [[ -x "$herdr_bin" ]] || command -v herdr >/dev/null 2>&1; then _report_line OK "Herdr"; else _report_line FAIL "Herdr" "not installed"; fi
    if command -v btop >/dev/null 2>&1; then _report_line OK "Btop"; else _report_line FAIL "Btop" "not installed"; fi
    if command -v git >/dev/null 2>&1; then _report_line OK "Git"; else _report_line FAIL "Git" "not installed"; fi
    if command -v rg >/dev/null 2>&1 && command -v fd >/dev/null 2>&1 && command -v fzf >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
        _report_line OK "Core CLI utilities" "rg, fd, fzf, jq"
    else
        _report_line FAIL "Core CLI utilities" "one or more of rg/fd/fzf/jq missing"
    fi
    if [[ "${ENABLE_FISH_SHELL:-true}" == "true" ]]; then
        local fish_bin
        fish_bin="$(command -v fish 2>/dev/null || true)"
        if [[ -n "$fish_bin" && -x "$fish_bin" ]]; then
            if [[ -f /etc/shells ]] && grep -Fxq "$fish_bin" /etc/shells; then
                local admin_sh
                admin_sh="$(getent passwd "$admin_user" 2>/dev/null | cut -d: -f7 || true)"
                if [[ "$admin_sh" == "$fish_bin" ]]; then
                    local fish_dir="/home/${admin_user}/.config/fish"
                    local fish_cfg="${fish_dir}/config.fish"
                    local fish_env="${fish_dir}/conf.d/10-almalinux-setup-env.fish"
                    local fish_int="${fish_dir}/conf.d/20-almalinux-setup-interactive.fish"
                    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
                        if [[ -f "$fish_env" && -f "$fish_int" ]] \
                            && fish -n "$fish_env" >/dev/null 2>&1 \
                            && fish -n "$fish_int" >/dev/null 2>&1 \
                            && { [[ ! -f "$fish_cfg" ]] || fish -n "$fish_cfg" >/dev/null 2>&1; }; then
                            _report_line OK "Fish shell (${admin_user})" "${fish_bin}, conf.d + config.fish valid"
                        else
                            _report_line FAIL "Fish shell (${admin_user})" "missing or invalid Fish files under ${fish_dir}"
                        fi
                    else
                        _report_line OK "Fish shell (${admin_user})" "${fish_bin}"
                    fi
                else
                    _report_line FAIL "Fish shell (${admin_user})" "login shell is '${admin_sh}', expected '${fish_bin}'"
                fi
            else
                _report_line FAIL "Fish shell (${admin_user})" "${fish_bin} not listed in /etc/shells"
            fi
        else
            _report_line FAIL "Fish shell (${admin_user})" "fish not installed"
        fi
    fi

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

    if command -v ss >/dev/null 2>&1 && ss -tlpnH 2>/dev/null | grep -Eq '(:2375|:2376)\b'; then
        _report_line FAIL "Docker TCP socket closed" "port 2375/2376 listening"
    else
        _report_line OK "Docker TCP socket closed"
    fi

    if [[ -S /var/run/docker.sock ]]; then
        local sock_mode sock_owner
        sock_mode="$(stat -c '%a' /var/run/docker.sock 2>/dev/null || echo '')"
        sock_owner="$(stat -c '%U:%G' /var/run/docker.sock 2>/dev/null || echo '')"
        if (( (8#${sock_mode:-777} & 8#007) == 0 )) && [[ "$sock_owner" == "root:docker" ]]; then
            _report_line OK "Docker socket permissions" "${sock_mode} ${sock_owner}"
        else
            _report_line FAIL "Docker socket permissions" "${sock_mode} ${sock_owner} (expected 660 root:docker)"
        fi
    else
        _report_line SKIP "Docker socket permissions" "/var/run/docker.sock not present"
    fi

    local _val_root
    _val_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    if [[ -f "${_val_root}/modules/13-containers.sh" ]]; then
        # shellcheck source=./13-containers.sh
        source "${_val_root}/modules/13-containers.sh"
    fi

    if [[ "${DOCKER_ADD_ADMIN_USER:-true}" == "true" ]]; then
        if id "$admin_user" >/dev/null 2>&1 && id -nG "$admin_user" | tr ' ' '\n' | grep -Fxq "docker"; then
            if declare -f verify_docker_group_policy >/dev/null 2>&1 && verify_docker_group_policy "$admin_user" >/dev/null 2>&1; then
                _report_line OK "Docker group access" "only ${admin_user} (non-admin accounts blocked)"
            else
                _report_line FAIL "Docker group access" "unauthorized non-admin user found in docker group"
            fi
        else
            _report_line FAIL "Docker group access" "${admin_user} missing from docker group (DOCKER_ADD_ADMIN_USER=true)"
        fi
    else
        if declare -f verify_docker_group_policy >/dev/null 2>&1 && ! verify_docker_group_policy "$admin_user" >/dev/null 2>&1; then
            _report_line FAIL "Admin not in docker group" "unexpected member in docker group"
        else
            _report_line OK "Admin not in docker group"
        fi
    fi

    if [[ -f "${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}" ]]; then
        if grep -Eq '"firewall-backend"[[:space:]]*:[[:space:]]*"nftables"|"ip6?tables"[[:space:]]*:[[:space:]]*false' "${DOCKER_DAEMON_JSON:-/etc/docker/daemon.json}"; then
            _report_line FAIL "Docker firewall backend" "experimental nftables or disabled iptables detected in daemon.json"
        else
            _report_line OK "Docker firewall backend" "default production backend preserved"
        fi
    fi

    if command -v docker >/dev/null 2>&1 && is_service_active docker; then
        if declare -f audit_docker_published_ports >/dev/null 2>&1; then
            if audit_docker_published_ports >/dev/null 2>&1; then
                _report_line OK "Docker published ports" "only Traefik (80/443) or loopback/private binds"
            else
                _report_line FAIL "Docker published ports" "unauthorized wildcard container port or non-Traefik 80/443 bind detected"
            fi
        fi
    fi

    printf '\nSummary: passed=%d warnings=%d failed=%d skipped=%d\n' "$_VAL_PASSES" "$_VAL_WARNS" "$_VAL_FAILS" "$_VAL_SKIPS"
    if [[ ! -f /var/log/security/ssh-external-verified ]]; then
        printf 'Human Action Required:\n'
        printf '  - VALIDATION SSH EXTERNE REQUISE: test a new SSH login as %s from an external machine.\n' "$admin_user"
        printf '  - Verify external port exposure with: nmap -Pn -sT -p 1-65535 <server-ip>\n'
    fi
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
