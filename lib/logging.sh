#!/usr/bin/env bash
# shellcheck shell=bash
# =============================================================================
# lib/logging.sh: Timestamped structured logging with secret redaction
# =============================================================================

if [[ -n "${_ALMALINUX_SETUP_LOGGING_LOADED:-}" ]]; then
    return 0
fi
readonly _ALMALINUX_SETUP_LOGGING_LOADED=1

LOG_FILE="${LOG_FILE:-}"
LOG_TO_FILE=0
LOG_COLORS_ENABLED=0

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    LOG_COLORS_ENABLED=1
fi

if [[ "$LOG_COLORS_ENABLED" -eq 1 ]]; then
    readonly _CLR_RESET=$'\033[0m'
    readonly _CLR_BLUE=$'\033[0;34m'
    readonly _CLR_GREEN=$'\033[0;32m'
    readonly _CLR_YELLOW=$'\033[0;33m'
    readonly _CLR_RED=$'\033[0;31m'
    readonly _CLR_CYAN=$'\033[0;36m'
    readonly _CLR_BOLD=$'\033[1m'
else
    readonly _CLR_RESET=""
    readonly _CLR_BLUE=""
    readonly _CLR_GREEN=""
    readonly _CLR_YELLOW=""
    readonly _CLR_RED=""
    readonly _CLR_CYAN=""
    readonly _CLR_BOLD=""
fi

_log_timestamp() {
    date -u +"%Y-%m-%dT%H:%M:%SZ"
}

# Mask common secret patterns (private keys, passwords, tokens, auth headers)
# before emitting messages to stdout or log files.
redact_secrets() {
    local input="$1"
    local output="$input"

    if [[ "$output" == *"PRIVATE KEY"* ]]; then
        printf '%s' '[REDACTED_PRIVATE_KEY]'
        return 0
    fi

    # Redact common key=value / key: value secret assignments (case-insensitive)
    output="$(printf '%s' "$output" | sed -E \
        -e 's/([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy])([[:space:]]*[:=][[:space:]]*)[^[:space:]"'"'"';,]+/\1\2[REDACTED]/g' \
        -e 's/([Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy])([[:space:]]*[:=][[:space:]]*["'"'"'])[^"'"'"']+/\1\2[REDACTED]/g' \
        -e 's/([Aa]uthorization:[[:space:]]*(Bearer|Basic)[[:space:]]+)[^[:space:]]+/\1[REDACTED]/g')"

    printf '%s' "$output"
}

init_logging() {
    local target_file="${1:-${SETUP_LOG_FILE:-/var/log/security/almalinux-setup.log}}"
    local target_dir
    target_dir="$(dirname "$target_file")"

    if [[ "${DRY_RUN:-0}" -eq 1 && ! -w "$target_dir" ]]; then
        LOG_TO_FILE=0
        LOG_FILE=""
        return 0
    fi

    if [[ ! -d "$target_dir" ]]; then
        if mkdir -p "$target_dir" 2>/dev/null; then
            chmod 0750 "$target_dir" 2>/dev/null || true
        else
            LOG_TO_FILE=0
            LOG_FILE=""
            return 0
        fi
    fi

    if touch "$target_file" 2>/dev/null; then
        chmod 0640 "$target_file" 2>/dev/null || true
        LOG_FILE="$target_file"
        LOG_TO_FILE=1
    else
        LOG_TO_FILE=0
        LOG_FILE=""
    fi
}

_log_emit() {
    local level="$1"
    local color="$2"
    local stream="${3:-stdout}"
    shift 3
    local raw_msg="$*"
    local safe_msg
    safe_msg="$(redact_secrets "$raw_msg")"
    local ts
    ts="$(_log_timestamp)"
    local plain_line
    printf -v plain_line '%s [%-6s] %s' "$ts" "$level" "$safe_msg"

    if [[ "$stream" == "stderr" ]]; then
        printf '%s%s%s\n' "$color" "$plain_line" "$_CLR_RESET" >&2
    else
        printf '%s%s%s\n' "$color" "$plain_line" "$_CLR_RESET"
    fi

    if [[ "$LOG_TO_FILE" -eq 1 && -n "$LOG_FILE" ]]; then
        printf '%s\n' "$plain_line" >>"$LOG_FILE" 2>/dev/null || true
    fi
}

log_debug() {
    if [[ "${VERBOSE:-0}" -eq 1 ]]; then
        _log_emit "DEBUG" "$_CLR_CYAN" "stdout" "$@"
    fi
}

log_info() {
    _log_emit "INFO" "$_CLR_BLUE" "stdout" "$@"
}

log_ok() {
    _log_emit "OK" "$_CLR_GREEN" "stdout" "$@"
}

log_warn() {
    _log_emit "WARN" "$_CLR_YELLOW" "stderr" "$@"
}

log_error() {
    _log_emit "ERROR" "$_CLR_RED" "stderr" "$@"
}

log_dryrun() {
    _log_emit "DRYRUN" "$_CLR_CYAN" "stdout" "$@"
}

log_section() {
    local title="$1"
    local line
    printf -v line '\n%s=== %s ===%s' "$_CLR_BOLD" "$title" "$_CLR_RESET"
    printf '%s\n' "$line"
    if [[ "$LOG_TO_FILE" -eq 1 && -n "$LOG_FILE" ]]; then
        printf '%s [SECT  ] === %s ===\n' "$(_log_timestamp)" "$title" >>"$LOG_FILE" 2>/dev/null || true
    fi
}
