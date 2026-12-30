#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# setup.sh: Main orchestrator for almalinux-setup (AlmaLinux 10 hardening)
# =============================================================================

SCRIPT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load core libraries
# shellcheck source=lib/logging.sh
source "${SCRIPT_ROOT}/lib/logging.sh"
# shellcheck source=lib/validation.sh
source "${SCRIPT_ROOT}/lib/validation.sh"
# shellcheck source=lib/backup.sh
source "${SCRIPT_ROOT}/lib/backup.sh"
# shellcheck source=lib/common.sh
source "${SCRIPT_ROOT}/lib/common.sh"

# Module execution registry (strict dependency order)
readonly ALL_MODULES=(
    "00-preflight"
    "01-system"
    "02-identity"
    "03-users"
    "04-ssh"
    "05-crypto"
    "06-firewall"
    "07-selinux"
    "08-fail2ban"
    "09-audit"
    "10-logging"
    "11-updates"
    "12-tools"
    "13-containers"
    "14-sysctl"
    "15-validation"
)

# CLI state
MODE=""
SELECTED_MODULES=()
CONFIG_DIR="${SCRIPT_ROOT}/config"
CLI_SERVER_NAME=""
CLI_ADMIN_USER=""
CLI_SSH_PUBKEY=""
CLI_SSH_PUBKEY_FILE=""
ROLLBACK_TARGET=""

print_usage() {
    cat <<EOF
almalinux-setup v${ALMALINUX_SETUP_VERSION} - Production bootstrap & hardening for AlmaLinux 10

Usage:
  sudo ./setup.sh [OPTIONS]

Primary Modes:
  --all                    Run all modules in strict dependency order
  --check                  Run read-only pre-flight checks and validation report
  --dry-run                Simulate full bootstrap without modifying the system
  --module <name>          Run a specific module (repeatable; e.g., ssh, audit, docker)
  --report                 Run live system validation and print status report
  --rollback [session_dir] Roll back files from the specified or latest backup session
  --list-backups           List available backup sessions under /var/backups/almalinux-setup
  --list-modules           List available modules

Configuration Overrides:
  --server-name <name>     Manual Marvel-inspired hostname (e.g., stark)
  --admin-user <name>      Primary admin username (default: lane)
  --ssh-pubkey <key>       Admin SSH public key string
  --ssh-pubkey-file <path> Path to file containing admin SSH public key
  --config-dir <dir>       Alternate config directory (default: ./config)

General Options:
  --non-interactive        Run without interactive prompts (requires explicit config)
  --verbose                Enable debug logging
  --help                   Show this help message
  --version                Show version and exit
EOF
}

resolve_module_id() {
    local input="${1,,}"
    # Friendly aliases
    case "$input" in
        docker|podman|container|containers) input="containers" ;;
        preflight|pre) input="preflight" ;;
        system|base|chrony) input="system" ;;
        identity|hostname|uuid) input="identity" ;;
        user|users|sudo|rbac) input="users" ;;
        ssh|sshd|openssh) input="ssh" ;;
        crypto|pqc|pq) input="crypto" ;;
        firewall|firewalld) input="firewall" ;;
        selinux) input="selinux" ;;
        fail2ban|f2b) input="fail2ban" ;;
        audit|auditd) input="audit" ;;
        log|logs|logging|journald|rsyslog) input="logging" ;;
        update|updates|dnf-automatic) input="updates" ;;
        tool|tools|herdr|fish|nvim|neovim|lazyvim) input="tools" ;;
        sysctl|kernel) input="sysctl" ;;
        valid|validate|validation|report) input="validation" ;;
    esac

    local m
    for m in "${ALL_MODULES[@]}"; do
        if [[ "$m" == "$input" || "${m#*-}" == "$input" ]]; then
            printf '%s' "$m"
            return 0
        fi
    done
    return 1
}

run_module_by_id() {
    local mod_id="$1"
    local mod_file="${SCRIPT_ROOT}/modules/${mod_id}.sh"
    if [[ ! -f "$mod_file" ]]; then
        log_error "Module file not found: ${mod_file}"
        return "$EXIT_ERR"
    fi

    # shellcheck source=/dev/null
    source "$mod_file"
    local fn_name="module_${mod_id//-/_}"
    if ! declare -f "$fn_name" >/dev/null 2>&1; then
        log_error "Module function '${fn_name}' not defined in ${mod_file}"
        return "$EXIT_ERR"
    fi
    "$fn_name"
}

parse_args() {
    if [[ "$#" -eq 0 ]]; then
        print_usage
        exit "$EXIT_USAGE"
    fi

    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --all)
                MODE="all"
                shift
                ;;
            --check)
                MODE="check"
                CHECK_ONLY=1
                shift
                ;;
            --dry-run)
                DRY_RUN=1
                if [[ -z "$MODE" ]]; then
                    MODE="all"
                fi
                shift
                ;;
            --module)
                if [[ "$#" -lt 2 ]]; then
                    log_error "Option --module requires a module name."
                    exit "$EXIT_USAGE"
                fi
                local resolved
                if ! resolved="$(resolve_module_id "$2")"; then
                    log_error "Unknown module: '$2'. Use --list-modules to inspect valid names."
                    exit "$EXIT_USAGE"
                fi
                SELECTED_MODULES+=("$resolved")
                MODE="module"
                shift 2
                ;;
            --report)
                MODE="report"
                CHECK_ONLY=1
                shift
                ;;
            --rollback)
                MODE="rollback"
                if [[ "$#" -ge 2 && "$2" != -* ]]; then
                    ROLLBACK_TARGET="$2"
                    shift 2
                else
                    shift
                fi
                ;;
            --list-backups)
                MODE="list-backups"
                CHECK_ONLY=1
                shift
                ;;
            --list-modules)
                printf '%s\n' "${ALL_MODULES[@]}"
                exit "$EXIT_OK"
                ;;
            --server-name)
                [[ "$#" -ge 2 ]] || { log_error "--server-name requires a value."; exit "$EXIT_USAGE"; }
                CLI_SERVER_NAME="$2"
                shift 2
                ;;
            --admin-user)
                [[ "$#" -ge 2 ]] || { log_error "--admin-user requires a value."; exit "$EXIT_USAGE"; }
                CLI_ADMIN_USER="$2"
                shift 2
                ;;
            --ssh-pubkey)
                [[ "$#" -ge 2 ]] || { log_error "--ssh-pubkey requires a value."; exit "$EXIT_USAGE"; }
                CLI_SSH_PUBKEY="$2"
                shift 2
                ;;
            --ssh-pubkey-file)
                [[ "$#" -ge 2 ]] || { log_error "--ssh-pubkey-file requires a path."; exit "$EXIT_USAGE"; }
                CLI_SSH_PUBKEY_FILE="$2"
                shift 2
                ;;
            --config-dir)
                [[ "$#" -ge 2 ]] || { log_error "--config-dir requires a directory path."; exit "$EXIT_USAGE"; }
                CONFIG_DIR="$2"
                shift 2
                ;;
            --non-interactive)
                NON_INTERACTIVE=1
                shift
                ;;
            --verbose)
                VERBOSE=1
                shift
                ;;
            --help|-h)
                print_usage
                exit "$EXIT_OK"
                ;;
            --version|-V)
                printf 'almalinux-setup %s\n' "$ALMALINUX_SETUP_VERSION"
                exit "$EXIT_OK"
                ;;
            *)
                log_error "Unknown option: '$1'. Run with --help for usage."
                exit "$EXIT_USAGE"
                ;;
        esac
    done

    if [[ -z "$MODE" ]]; then
        print_usage
        exit "$EXIT_USAGE"
    fi
}

main() {
    setup_traps
    parse_args "$@"

    load_configs "$CONFIG_DIR" || exit "$EXIT_VALIDATION"
    if [[ -n "${CLI_ADMIN_USER:-}" ]]; then
        if ! validate_username "$CLI_ADMIN_USER" || [[ "$CLI_ADMIN_USER" == "root" ]]; then
            log_error "Invalid --admin-user '${CLI_ADMIN_USER}'."
            exit "$EXIT_VALIDATION"
        fi
        ADMIN_USER="$CLI_ADMIN_USER"
    fi
    init_logging "${SETUP_LOG_FILE:-/var/log/security/almalinux-setup.log}"

    export CLI_SERVER_NAME CLI_ADMIN_USER CLI_SSH_PUBKEY CLI_SSH_PUBKEY_FILE ADMIN_USER

    case "$MODE" in
        list-backups)
            list_backups
            exit "$EXIT_OK"
            ;;
        rollback)
            require_root || exit "$EXIT_PREREQ"
            acquire_lock || exit "$EXIT_LOCKED"
            rollback_session "$ROLLBACK_TARGET"
            exit $?
            ;;
        check)
            local pre_rc=0 val_rc=0
            run_module_by_id "00-preflight" || pre_rc=$?
            run_module_by_id "15-validation" || val_rc=$?
            if [[ "$pre_rc" -ne 0 ]]; then
                exit "$pre_rc"
            fi
            exit "$val_rc"
            ;;
        report)
            local rep_rc=0
            run_module_by_id "15-validation" || rep_rc=$?
            exit "$rep_rc"
            ;;
        module)
            if [[ "$DRY_RUN" -eq 0 && "$CHECK_ONLY" -eq 0 ]]; then
                require_root || exit "$EXIT_PREREQ"
                acquire_lock || exit "$EXIT_LOCKED"
                init_backup_session
                _ROLLBACK_ON_ERROR=1
            fi
            local m
            for m in "${SELECTED_MODULES[@]}"; do
                # Invoke directly (not on LHS of ||) so set -Eeuo pipefail and
                # the ERR trap rollback remain active throughout the module.
                run_module_by_id "$m"
            done
            _ROLLBACK_ON_ERROR=0
            log_ok "Requested module execution completed."
            exit "$EXIT_OK"
            ;;
        all)
            if [[ "$DRY_RUN" -eq 0 ]]; then
                require_root || exit "$EXIT_PREREQ"
                acquire_lock || exit "$EXIT_LOCKED"
                init_backup_session
                _ROLLBACK_ON_ERROR=1
                log_info "Starting full almalinux-setup bootstrap (backup session: ${BACKUP_SESSION_DIR})."
            else
                log_dryrun "Starting full almalinux-setup DRY-RUN simulation (no system changes will be made)."
            fi

            local m
            for m in "${ALL_MODULES[@]}"; do
                if [[ "$m" == "15-validation" ]]; then
                    # Mutating provisioning is finished; NEVER roll back the entire
                    # server because the read-only final validation report has a FAIL.
                    _ROLLBACK_ON_ERROR=0
                    if [[ "$DRY_RUN" -eq 1 ]]; then
                        log_dryrun "Skipping live validation report pass during --dry-run."
                        continue
                    fi
                fi
                # Invoke directly (not on LHS of ||) so set -Eeuo pipefail and
                # the ERR trap rollback remain active throughout mutating modules.
                run_module_by_id "$m"
            done

            _ROLLBACK_ON_ERROR=0
            if [[ "$DRY_RUN" -eq 0 ]]; then
                if ! declare -f prompt_cleanup_other_users >/dev/null 2>&1; then
                    # shellcheck source=modules/03-users.sh
                    source "${SCRIPT_ROOT}/modules/03-users.sh"
                fi
                prompt_cleanup_other_users "$ADMIN_USER"
            fi
            log_ok "almalinux-setup completed successfully."
            exit "$EXIT_OK"
            ;;
    esac
}

main "$@"
