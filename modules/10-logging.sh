#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/10-logging.sh: journald persistence, log layout, rsyslog & remote TLS
# =============================================================================

_SCRIPT_ROOT_10="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

_enable_audisp_syslog_plugin() {
    local plugin_conf="/etc/audit/plugins.d/syslog.conf"
    if [[ ! -f "$plugin_conf" ]]; then
        log_warn "audispd syslog plugin (${plugin_conf}) not found; install audispd-plugins to forward auditd events over TLS."
        return 0
    fi
    local tmp_pl
    tmp_pl="$(mktemp)"
    register_temp_path "$tmp_pl"
    awk '
        BEGIN { done = 0 }
        /^[[:space:]]*active[[:space:]]*=/ { print "active = yes"; done = 1; next }
        { print }
        END { if (!done) print "active = yes" }
    ' "$plugin_conf" >"$tmp_pl"
    write_file_atomic "$tmp_pl" "$plugin_conf" 0640 root:root
    rm -f "$tmp_pl"
    if [[ "${LAST_WRITE_CHANGED:-0}" -eq 1 && "$DRY_RUN" -eq 0 ]] && is_service_active auditd; then
        systemctl kill -s HUP auditd >/dev/null 2>&1 || service auditd reload >/dev/null 2>&1 || true
    fi
    log_ok "Enabled SELinux-safe audisp-syslog plugin for remote audit forwarding."
}

module_10_logging() {
    log_section "Module 10: System Logging (journald & rsyslog)"

    # Logical log separation without relocating native /var/log/audit or /var/log/journal
    local dirs=(
        "${LOG_SECURITY_DIR:-/var/log/security}"
        "${LOG_APPLICATIONS_DIR:-/var/log/applications}"
        "${LOG_SYSTEM_DIR:-/var/log/system}"
    )
    local d
    for d in "${dirs[@]}"; do
        if [[ ! -d "$d" ]]; then
            run_cmd mkdir -p "$d"
            run_cmd chmod 0750 "$d"
            run_cmd chown root:root "$d"
        fi
        if [[ "$DRY_RUN" -eq 0 ]] && command -v restorecon >/dev/null 2>&1; then
            restorecon -F "$d" >/dev/null 2>&1 || true
        fi
    done
    log_ok "Logical log directories ensured under /var/log/{security,applications,system}."

    # Configure persistent systemd-journald drop-in
    local journald_dropin="/etc/systemd/journald.conf.d/10-almalinux-setup.conf"
    local tmp_j
    tmp_j="$(mktemp)"
    register_temp_path "$tmp_j"

    render_template "${_SCRIPT_ROOT_10}/templates/journald-hardening.conf" "$tmp_j" \
        "JOURNALD_STORAGE=${JOURNALD_STORAGE:-persistent}" \
        "JOURNALD_COMPRESS=${JOURNALD_COMPRESS:-yes}" \
        "JOURNALD_SEAL=${JOURNALD_SEAL:-yes}" \
        "JOURNALD_SYSTEM_MAX_USE=${JOURNALD_SYSTEM_MAX_USE:-1G}" \
        "JOURNALD_SYSTEM_KEEP_FREE=${JOURNALD_SYSTEM_KEEP_FREE:-2G}" \
        "JOURNALD_SYSTEM_MAX_FILE_SIZE=${JOURNALD_SYSTEM_MAX_FILE_SIZE:-100M}" \
        "JOURNALD_MAX_RETENTION_SEC=${JOURNALD_MAX_RETENTION_SEC:-30day}" \
        "JOURNALD_RATE_LIMIT_INTERVAL=${JOURNALD_RATE_LIMIT_INTERVAL:-30s}" \
        "JOURNALD_RATE_LIMIT_BURST=${JOURNALD_RATE_LIMIT_BURST:-10000}"

    write_file_atomic "$tmp_j" "$journald_dropin" 0644 root:root
    local journald_changed="${LAST_WRITE_CHANGED:-0}"
    rm -f "$tmp_j"

    if [[ "$DRY_RUN" -eq 0 ]]; then
        if [[ ! -d /var/log/journal ]]; then
            mkdir -p /var/log/journal
            journald_changed=1
        fi
        if command -v systemd-tmpfiles >/dev/null 2>&1; then
            systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
        fi
        if [[ "$journald_changed" -eq 1 ]]; then
            systemctl restart systemd-journald
            log_ok "systemd-journald restarted with persistent storage."
        else
            log_ok "systemd-journald already configured with persistent storage."
        fi
    else
        log_dryrun "Would ensure /var/log/journal and restart systemd-journald if changed."
    fi

    # Install and configure rsyslog for security routing and optional remote TLS
    install_packages rsyslog logrotate

    local rsyslog_sec="/etc/rsyslog.d/50-almalinux-setup-security.conf"
    local tmp_rs
    tmp_rs="$(mktemp)"
    register_temp_path "$tmp_rs"
    cat >"$tmp_rs" <<EOF
# Managed by almalinux-setup. Route authpriv/security events cleanly.
authpriv.*    ${LOG_SECURITY_DIR:-/var/log/security}/auth.log
EOF
    write_file_atomic "$tmp_rs" "$rsyslog_sec" 0644 root:root
    local rsyslog_changed="${LAST_WRITE_CHANGED:-0}"
    rm -f "$tmp_rs"

    # Logrotate policy for custom security/application logs
    local logrotate_file="/etc/logrotate.d/almalinux-setup"
    local tmp_lr
    tmp_lr="$(mktemp)"
    register_temp_path "$tmp_lr"
    cat >"$tmp_lr" <<EOF
${LOG_SECURITY_DIR:-/var/log/security}/*.log
${LOG_APPLICATIONS_DIR:-/var/log/applications}/*.log
${LOG_SYSTEM_DIR:-/var/log/system}/*.log
{
    weekly
    rotate 12
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root root
    sharedscripts
    postrotate
        /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
}
EOF
    write_file_atomic "$tmp_lr" "$logrotate_file" 0644 root:root
    rm -f "$tmp_lr"

    # Optional remote TLS forwarding
    local remote_conf="/etc/rsyslog.d/90-almalinux-setup-remote-tls.conf"
    if [[ "${RSYSLOG_REMOTE_ENABLED:-false}" == "true" ]]; then
        install_packages rsyslog-gnutls

        if [[ "$DRY_RUN" -eq 0 ]]; then
            if [[ ! -r "${RSYSLOG_REMOTE_CA_CERT:-}" ]]; then
                log_error "RSYSLOG_REMOTE_CA_CERT file not readable: ${RSYSLOG_REMOTE_CA_CERT:-unset}"
                return "$EXIT_VALIDATION"
            fi
        fi

        local mtls_lines=""
        if [[ -n "${RSYSLOG_REMOTE_CLIENT_CERT:-}" || -n "${RSYSLOG_REMOTE_CLIENT_KEY:-}" ]]; then
            if [[ "$DRY_RUN" -eq 0 && ( ! -r "${RSYSLOG_REMOTE_CLIENT_CERT:-}" || ! -r "${RSYSLOG_REMOTE_CLIENT_KEY:-}" ) ]]; then
                log_error "mTLS client cert/key missing or unreadable."
                return "$EXIT_VALIDATION"
            fi
            mtls_lines="    DefaultNetstreamDriverCertFile=\"${RSYSLOG_REMOTE_CLIENT_CERT}\""$'\n'"    DefaultNetstreamDriverKeyFile=\"${RSYSLOG_REMOTE_CLIENT_KEY}\""
        else
            mtls_lines="    # Server-authenticated TLS (client cert/key not configured)"
        fi

        local tmp_rem
        tmp_rem="$(mktemp)"
        register_temp_path "$tmp_rem"
        render_template "${_SCRIPT_ROOT_10}/templates/rsyslog-remote-tls.conf.example" "$tmp_rem" \
            "RSYSLOG_REMOTE_HOST=${RSYSLOG_REMOTE_HOST}" \
            "RSYSLOG_REMOTE_PORT=${RSYSLOG_REMOTE_PORT}" \
            "RSYSLOG_REMOTE_CA_CERT=${RSYSLOG_REMOTE_CA_CERT}" \
            "RSYSLOG_REMOTE_MTLS_LINES=${mtls_lines}" \
            "RSYSLOG_REMOTE_PERMITTED_PEER=${RSYSLOG_REMOTE_PERMITTED_PEER:-${RSYSLOG_REMOTE_HOST}}"
        write_file_atomic "$tmp_rem" "$remote_conf" 0640 root:root
        [[ "${LAST_WRITE_CHANGED:-0}" -eq 1 ]] && rsyslog_changed=1
        rm -f "$tmp_rem"

        _enable_audisp_syslog_plugin
    else
        log_info "Remote TLS syslog forwarding is disabled (RSYSLOG_REMOTE_ENABLED=false). See templates/rsyslog-remote-tls.conf.example."
    fi

    if [[ "$DRY_RUN" -eq 0 ]] && command -v rsyslogd >/dev/null 2>&1; then
        if ! rsyslogd -N1 >/dev/null 2>&1; then
            log_error "rsyslogd -N1 validation failed. Rolling back remote TLS config if modified."
            rsyslogd -N1 2>&1 || true
            if [[ "${RSYSLOG_REMOTE_ENABLED:-false}" == "true" ]]; then
                rollback_file "$remote_conf" || true
            fi
            return "$EXIT_VALIDATION"
        fi
        log_ok "rsyslogd -N1 configuration test passed."
    fi

    enable_and_start_service rsyslog
    if [[ "$rsyslog_changed" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
        systemctl restart rsyslog
        log_ok "Restarted rsyslog to apply updated logging rules."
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
    module_10_logging
fi
