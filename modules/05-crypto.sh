#!/usr/bin/env bash
# shellcheck shell=bash
set -Eeuo pipefail
# =============================================================================
# modules/05-crypto.sh: Crypto-policies & post-quantum readiness assessment
# =============================================================================

module_05_crypto() {
    log_section "Module 05: Cryptographic Policy & Post-Quantum Report"

    local target_policy="${CRYPTO_POLICY:-DEFAULT}"
    local report_file="${CRYPTO_REPORT_FILE:-/var/log/security/crypto-report.txt}"

    local current_policy="unavailable"
    if command -v update-crypto-policies >/dev/null 2>&1; then
        current_policy="$(update-crypto-policies --show 2>/dev/null || echo "unknown")"
        log_info "Current system crypto policy: ${current_policy}"

        if [[ "$current_policy" != "$target_policy" ]]; then
            if [[ "$target_policy" == "FUTURE" ]]; then
                log_warn "Applying FUTURE crypto policy may break older SSH/TLS clients."
            fi
            run_cmd update-crypto-policies --set "$target_policy"
            log_ok "System crypto policy set to ${target_policy}."
            current_policy="$target_policy"
        else
            log_ok "System crypto policy already set to ${target_policy}."
        fi
    else
        log_warn "update-crypto-policies command not found on this system."
    fi

    # Collect live capability snapshots (never assume support)
    local openssl_ver="unavailable"
    local openssl_kems="unavailable"
    local openssl_sigs="unavailable"
    if command -v openssl >/dev/null 2>&1; then
        openssl_ver="$(openssl version 2>/dev/null || echo "unknown")"
        openssl_kems="$(openssl list -kem-algorithms 2>/dev/null | head -n 40 || echo "not supported by installed OpenSSL")"
        openssl_sigs="$(openssl list -signature-algorithms 2>/dev/null | grep -iE 'ml-dsa|dilithium|slh-dsa|sphincs|ed25519|ed448' | head -n 30 || echo "none matched")"
    fi

    local ssh_ver="unavailable"
    local ssh_kex_avail="unavailable"
    local ssh_key_avail="unavailable"
    local ssh_sig_avail="unavailable"
    if command -v ssh >/dev/null 2>&1; then
        ssh_ver="$(ssh -V 2>&1 || echo "unknown")"
        ssh_kex_avail="$(ssh -Q kex 2>/dev/null || echo "unavailable")"
        ssh_key_avail="$(ssh -Q key 2>/dev/null || echo "unavailable")"
        ssh_sig_avail="$(ssh -Q sig 2>/dev/null || echo "unavailable")"
    fi

    local sshd_kex_eff="unavailable"
    local sshd_ciphers_eff="unavailable"
    local sshd_macs_eff="unavailable"
    if command -v sshd >/dev/null 2>&1 && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        sshd_kex_eff="$(sshd -T 2>/dev/null | awk '/^kexalgorithms /{print $2}' || echo "unavailable")"
        sshd_ciphers_eff="$(sshd -T 2>/dev/null | awk '/^ciphers /{print $2}' || echo "unavailable")"
        sshd_macs_eff="$(sshd -T 2>/dev/null | awk '/^macs /{print $2}' || echo "unavailable")"
    fi

    local pq_status="NOT_AVAILABLE"
    if [[ "$ssh_kex_avail" == *"mlkem768x25519-sha256"* ]]; then
        pq_status="AVAILABLE_MLKEM768_HYBRID"
    elif [[ "$ssh_kex_avail" == *"sntrup761x25519-sha512"* ]]; then
        pq_status="AVAILABLE_SNTRUP761_HYBRID"
    fi

    local tmp_report
    tmp_report="$(mktemp)"
    register_temp_path "$tmp_report"
    cat >"$tmp_report" <<EOF
================================================================================
ALMALINUX-SETUP POST-QUANTUM CRYPTOGRAPHY REPORT
Generated (UTC): $(date -u +"%Y-%m-%dT%H:%M:%SZ")
================================================================================

1. System Crypto Policy
   Active policy : ${current_policy}
   Target policy : ${target_policy}
   Experimental  : Not enabled (no unverified .pmod overrides applied)

2. Component Versions
   OpenSSL       : ${openssl_ver}
   OpenSSH       : ${ssh_ver}

3. Post-Quantum Classification (Do Not Conflate Primitives)
   - Key Exchange (KEX)     : Hybrid PQ/classical (mlkem768x25519-sha256 preferred; NIST FIPS 203 ML-KEM-768 + X25519)
   - Authentication / Host  : Ed25519 (ssh-ed25519) is CLASSICAL elliptic-curve cryptography, NOT post-quantum.
   - Digital Signatures     : Check OpenSSL ML-DSA / SLH-DSA output below; SSH PQ host certs are not yet universally supported by clients.
   - Symmetric Encryption   : ChaCha20-Poly1305 / AES-256-GCM (quantum-resistant at 256-bit security margin against Grover's algorithm).
   - TLS Certificates       : Dependent on reverse proxy (e.g., Traefik/Go TLS) and CA ecosystem support.

4. SSH KEX Status
   Assessment               : ${pq_status}
   Effective sshd KEX       : ${sshd_kex_eff}
   Effective sshd Ciphers   : ${sshd_ciphers_eff}
   Effective sshd MACs      : ${sshd_macs_eff}

5. Refused / Deprecated Algorithms (Excluded from sshd Policy)
   - diffie-hellman-group1-sha1, diffie-hellman-group14-sha1, diffie-hellman-group-exchange-sha1
   - ssh-rsa (SHA-1 signatures), ssh-dss (DSA)
   - 3des-cbc, aes*-cbc, arcfour*
   - hmac-md5*, hmac-sha1*, umac-64*

6. Available OpenSSH KEX Algorithms (ssh -Q kex)
${ssh_kex_avail}

7. Available OpenSSH Key & Signature Algorithms (ssh -Q key / ssh -Q sig)
-- Keys --
${ssh_key_avail}
-- Signatures --
${ssh_sig_avail}

8. Available OpenSSL KEM Algorithms (openssl list -kem-algorithms)
${openssl_kems}

9. Available OpenSSL PQ/EdDSA Signature Algorithms
${openssl_sigs}

10. Technical Limitations & Client Compatibility
    - Clients older than OpenSSH 9.9 (for mlkem768x25519-sha256) or OpenSSH 9.0
      (for sntrup761x25519-sha512) fall back to curve25519-sha256 unless removed.
    - Verify actual negotiated KEX on client side via: ssh -v <user>@<host>
    - Look for: "kex: algorithm: mlkem768x25519-sha256"
================================================================================
EOF

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log_dryrun "Would write crypto report to ${report_file} (status=${pq_status})."
    else
        write_file_atomic "$tmp_report" "$report_file" 0640 root:root
        log_ok "Crypto report written to ${report_file} (status=${pq_status})."
    fi
    rm -f "$tmp_report"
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
    module_05_crypto
fi
