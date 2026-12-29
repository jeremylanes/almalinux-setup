# almalinux-setup

A modular, auditable, idempotent system bootstrap and hardening tool for **AlmaLinux 10** production servers running containerized workloads (Django, Gunicorn, Traefik, Redis/Celery, Docker Compose) with external PostgreSQL and object storage.

## Table of Contents

1. [Design Principles & Security Invariants](#design-principles--security-invariants)
2. [Architecture](#architecture)
3. [Prerequisites](#prerequisites)
4. [Installation](#installation)
5. [Configuration](#configuration)
6. [Usage & CLI Options](#usage--cli-options)
7. [Modules Reference](#modules-reference)
8. [User, Role & Permission Management](#user-role--permission-management)
9. [SSH Key Management & Anti-Lockout Safety](#ssh-key-management--anti-lockout-safety)
10. [Key Technical Decisions](#key-technical-decisions)
11. [Logging, Audit & Tamper-Resistance Limits](#logging-audit--tamper-resistance-limits)
12. [Automatic Updates & Maintenance](#automatic-updates--maintenance)
13. [Rollback & Recovery Procedure](#rollback--recovery-procedure)
14. [Testing & Verification](#testing--verification)
15. [Known Limitations & Security Boundaries](#known-limitations--security-boundaries)
16. [Official References](#official-references)

---

## Design Principles & Security Invariants

Priority order: **Security > Reliability > Traceability > Reproducibility > Simplicity > Maintainability > AlmaLinux 10 Compatibility**.

Non-negotiable invariants enforced by configuration validation and runtime checks:

- No root SSH login (`PermitRootLogin no`).
- No SSH password or keyboard-interactive authentication (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`).
- No passwordless admin SSH lockouts (validated public key required before hardening).
- SELinux strictly `Enforcing` (never disabled or auto-permissived).
- `firewalld` (`nftables` backend) enabled with restrictive policy (`ssh`, `http`, `https` only).
- No Docker TCP daemon socket exposure and no automatic `docker` group membership.
- No secrets, private keys, or tokens printed to logs (`redact_secrets`).
- No `curl | bash` installers; binary downloads require official HTTPS origin and SHA-256 verification.
- Exclusive execution locking via `flock` and automatic rollback on failure.

---

## Architecture

```text
almalinux-setup/
├── setup.sh                         # Main CLI orchestrator
├── install.sh                       # One-shot installer (no git clone required)
├── Makefile                         # lint, test, check, dry-run, report, clean
├── LICENSE                          # MIT + NO CLAUDE License (MITNC-1.0)
├── .gitignore                       # Ignores local.conf, logs, backups, reports
├── config/
│   ├── server.conf                  # Identity, admin user, repos, Herdr, chrony, updates
│   ├── security.conf                # SELinux, crypto-policy, firewall, fail2ban, audit, sysctl
│   ├── ssh.conf                     # OpenSSH port, groups, PQC-first algorithm preferences
│   ├── logging.conf                 # journald, log directories, optional remote TLS rsyslog
│   └── containers.conf              # Docker Engine CE and hardened daemon.json settings
├── modules/
│   ├── 00-preflight.sh              # OS, privilege, disk, SSH drop-in, and port checks
│   ├── 01-system.sh                 # CRB, EPEL 10, chrony, umask 027, disable unused services
│   ├── 02-identity.sh               # Persistent UUID + Marvel-inspired name + hostnamectl
│   ├── 03-users.sh                  # lane admin, ssh-users, sudoers, RBAC/ACL helper API
│   ├── 04-ssh.sh                    # Drop-in hardening, anti-lockout gate, sshd -t/-T checks
│   ├── 05-crypto.sh                 # crypto-policies & post-quantum assessment report
│   ├── 06-firewall.sh               # firewalld/nftables setup & Docker interaction checks
│   ├── 07-selinux.sh                # Enforcing verification, fcontext, AVC review
│   ├── 08-fail2ban.sh               # sshd jail with firewallcmd-rich-rules & sshd-session
│   ├── 09-audit.sh                  # auditd.conf + persistent arch-aware audit rules
│   ├── 10-logging.sh                # Persistent journald, rsyslog, logrotate, remote TLS
│   ├── 11-updates.sh                # dnf-automatic (DNF4) security updates
│   ├── 12-tools.sh                  # 23 RPM tools + SHA-256 verified Herdr + safe aliases
│   ├── 13-containers.sh             # Docker Engine CE + Compose plugin + hardened daemon.json
│   ├── 14-sysctl.sh                 # Docker-safe sysctl hardening & core dump restrictions
│   └── 15-validation.sh             # Honest live status report
├── templates/
│   ├── ssh-hardening.conf
│   ├── fail2ban-sshd.local
│   ├── sudoers-admin
│   ├── auditd-hardening.rules
│   ├── journald-hardening.conf
│   ├── rsyslog-remote-tls.conf.example
│   ├── dnf-automatic.conf
│   ├── docker-daemon.json
│   ├── sysctl-hardening.conf
│   └── profile-aliases.sh
├── lib/
│   ├── common.sh                    # Traps, flock, atomic writes, pure-Bash template engine
│   ├── logging.sh                   # Timestamped logger with secret redaction
│   ├── validation.sh                # Static config parser, OS/key/sudo GTFOBins validators
│   └── backup.sh                    # Session backups with manifest-driven rollback
└── tests/
    ├── test-config.sh               # Syntax, config, validator, redaction, template tests
    ├── test-idempotency.sh          # UUID, backup/rollback, lock, OS gate, dry-run tests
    ├── test-security.sh             # Firewall allowlist, StrictModes, ERR-trap rollback, audit, Herdr, Docker
    └── test-almalinux10-vm.sh       # Live 8-scenario validation suite for fresh AlmaLinux 10 VMs
```

---

## Prerequisites

- Fresh **AlmaLinux 10** (`x86_64` or `aarch64`) host.
- Root or `sudo` access for initial provisioning.
- Outbound HTTPS connectivity to AlmaLinux, EPEL 10, Docker CE, `herdr.dev`, and GitHub release endpoints.
- At least 2 GiB free disk space on `/`.
- An SSH **public key** (preferably `ssh-ed25519` generated locally with a strong passphrase). Never copy a private key to the server.

---

## Installation

### Option A: One-shot install without `git clone` (Recommended on fresh servers)

Download `install.sh` to a file first (avoiding raw `curl | bash` so the full script is fetched before execution and interactive TTY prompts remain intact), then run it to install `/opt/almalinux-setup` and `/usr/local/sbin/almalinux-setup`:

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/jeremylanes/almalinux-setup/main/install.sh \
  -o /tmp/almalinux-setup-install.sh \
&& sudo bash /tmp/almalinux-setup-install.sh
```

You can also install and launch `setup.sh` in a single command by passing `setup.sh` flags after `--`:

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/jeremylanes/almalinux-setup/main/install.sh \
  -o /tmp/almalinux-setup-install.sh \
&& sudo bash /tmp/almalinux-setup-install.sh -- \
  --all --server-name stark --ssh-pubkey-file /path/to/lane.pub
```

For production reproducibility, pin an immutable tag or commit SHA and verify the tarball digest:

```bash
sudo bash /tmp/almalinux-setup-install.sh \
  --ref v1.0.0 \
  --sha256 <64-hex-sha256-of-release-tarball> \
  -- --all --server-name stark --ssh-pubkey-file /path/to/lane.pub
```

Once installed, run the tool anywhere via `sudo almalinux-setup ...`.

### Option B: From a local repository copy

```bash
chmod +x setup.sh install.sh modules/*.sh tests/*.sh
make lint
make test
```

---

## Configuration

Edit defaults under `config/` or create a gitignored override file `config/local.conf` (validated statically before sourcing; command substitutions, backticks, and `$` expansions are rejected):

- `config/server.conf`: `SERVER_NAME`, `SERVER_TIMEZONE`, `ADMIN_USER`, `ADMIN_SSH_PUBKEY` / `ADMIN_SSH_PUBKEY_FILE`, `ADMIN_SUDO_NOPASSWD`, `HERDR_*`, `DNF_AUTOMATIC_*`.
- `config/security.conf`: `SELINUX_MODE="enforcing"`, `CRYPTO_POLICY`, `FIREWALL_*`, `FAIL2BAN_*`, `AUDIT_*`, `SYSCTL_*`, `USER_DEFAULT_UMASK`.
- `config/ssh.conf`: `SSH_PORT`, `SSH_ALLOW_GROUP="ssh-users"`, `SSH_EXTRA_ALLOW_GROUPS`, `SSH_REQUIRE_PQC_KEX`, preferred algorithms.
- `config/logging.conf`: `JOURNALD_*`, logical log dirs, optional `RSYSLOG_REMOTE_*` TLS forwarding.
- `config/containers.conf`: `DOCKER_REPO_URL`, `DOCKER_*` hardening flags, `DOCKER_AUTO_ADD_USERS="false"`.

---

## Usage & CLI Options

```bash
# Inspect available modules and flags
./setup.sh --help
./setup.sh --version
./setup.sh --list-modules

# Read-only audit and simulation
sudo ./setup.sh --check
sudo ./setup.sh --dry-run --server-name stark

# Full production bootstrap (interactive confirmation enabled)
sudo ./setup.sh --all --server-name stark --ssh-pubkey-file /path/to/lane.pub

# Full non-interactive bootstrap (requires SERVER_NAME and pubkey in config or CLI)
sudo ./setup.sh --all --non-interactive --server-name stark --ssh-pubkey-file /path/to/lane.pub

# Run individual modules (friendly aliases supported)
sudo ./setup.sh --module ssh
sudo ./setup.sh --module audit
sudo ./setup.sh --module docker

# Print live verification report
sudo ./setup.sh --report

# Roll back latest or specified backup session
sudo ./setup.sh --rollback
sudo ./setup.sh --rollback /var/backups/almalinux-setup/<session-id>
```

---

## Modules Reference

| Module | Alias | Purpose |
|---|---|---|
| `00-preflight` | `preflight` | OS check (AlmaLinux 10), root check, disk check, SSH drop-in & socket audit |
| `01-system` | `system` | CRB + EPEL 10, `chronyd`, timezone, `umask 027`, disable unnecessary services |
| `02-identity` | `identity` | Persistent UUID via `uuidgen` (never regenerated), Marvel name, `hostnamectl` |
| `03-users` | `users` | `lane` admin (`wheel` + `ssh-users`), pubkey setup, `visudo -cf`, RBAC/ACL API |
| `04-ssh` | `ssh` | Anti-lockout gate, `01-almalinux-setup-hardening.conf`, `sshd -t`/`-T`, reload |
| `05-crypto` | `crypto` | `update-crypto-policies`, live PQC capability report at `/var/log/security/crypto-report.txt` |
| `06-firewall` | `firewall` | `firewalld`/`nftables`, `ssh`/`http`/`https`, Docker interaction check |
| `07-selinux` | `selinux` | Enforcing verification, `semanage fcontext` for `/opt/apps`, AVC inspection |
| `08-fail2ban` | `fail2ban` | `firewallcmd-rich-rules`, OpenSSH 9.9 `sshd-session` journal match, `fail2ban-client -t` |
| `09-audit` | `audit` | `auditd.conf` rotation/disk limits, arch-aware rules, `augenrules --load` |
| `10-logging` | `logging` | Persistent `journald`, `/var/log/{security,applications,system}`, `rsyslog`, logrotate, optional TLS |
| `11-updates` | `updates` | `dnf-automatic` (DNF4) security updates, `reboot = never` by default |
| `12-tools` | `tools` | 23 RPM tools + verified Herdr binary + non-shadowing interactive aliases |
| `13-containers` | `docker` | Official Docker CE repo, hardened `daemon.json`, no TCP socket, Compose plugin |
| `14-sysctl` | `sysctl` | Justified Docker-safe sysctl parameters & disabled core dumps |
| `15-validation` | `report` | Genuine live status report (`[OK]`, `[WARN]`, `[FAIL]`, `[SKIP]`) |

---

## User, Role & Permission Management

`modules/03-users.sh` provides reusable least-privilege functions for non-admin application accounts (never added to `wheel`):

- `create_user <username> [ssh_pubkey] [role_group] [allow_ssh]`
- `remove_user <username> [remove_home]`
- `grant_directory_access <username> <target_dir> [perms]` (POSIX ACLs via `setfacl -R`)
- `revoke_directory_access <username> <target_dir>`
- `grant_sudo_command <username> <abs_cmd_path> [run_as]` (rejects wildcards and GTFOBins/shell-escape binaries, applies `NOEXEC:`, validates with `visudo -cf`)
- `revoke_sudo_command <username> <abs_cmd_path>`

Example isolation under `/opt/apps/` (`0751 root:root`):

```bash
source modules/03-users.sh
create_user api-deploy "ssh-ed25519 AAAA..." api-team true
grant_directory_access api-deploy /opt/apps/api rwx
```

`api-deploy` cannot read or traverse `/opt/apps/worker` or `/opt/apps/monitoring` unless explicitly granted ACL access.

---

## SSH Key Management & Anti-Lockout Safety

- Module `03-users` resolves the admin SSH public key in order: `--ssh-pubkey` -> `--ssh-pubkey-file` -> `ADMIN_SSH_PUBKEY` -> `ADMIN_SSH_PUBKEY_FILE` -> existing `/home/lane/.ssh/authorized_keys`.
- If no valid key is available, execution stops before disabling root login or password authentication.
- Module `04-ssh` verifies `lane` exists, belongs to `ssh-users`, has `StrictModes`-compliant ownership and permissions (`/home/lane` non-group/world-writable, `.ssh` `0700`, `authorized_keys` `0600`), verifies the Ed25519 host key, and ensures the configured `SSH_PORT` is permitted by SELinux and `firewalld` before reloading `sshd`.
- Because OpenSSH parses drop-ins alphabetically and keeps the **first** value for each directive, the drop-in is named `01-almalinux-setup-hardening.conf` so it takes precedence over vendor files such as `40-redhat-crypto-policies.conf` or `50-redhat.conf`.
- Access control uses `AllowGroups ssh-users` rather than a static `AllowUsers lane`, allowing future authorized users to be onboarded cleanly by adding them to `ssh-users`.
- Changes are validated with `sshd -t`, verified with `sshd -T` across all mandatory directives, and applied via `systemctl reload sshd` (keeping active sessions alive).
- **Mandatory external verification**: `sshd -t` alone does NOT prove external login works. Keep your active admin session open and test from an external workstation:

```bash
# 1. Must succeed using lane's Ed25519 key (inspect kex: mlkem768x25519-sha256)
ssh -v -p 22 lane@<server-ip>

# 2. Must be rejected (password auth disabled)
ssh -o PubkeyAuthentication=no -p 22 lane@<server-ip>

# 3. Must be rejected (root login disabled)
ssh -p 22 root@<server-ip>
```

---

## Key Technical Decisions

### 1. Docker Engine (CE) over Podman
For a production stack built around Docker Compose, Traefik (which watches the local Docker socket or relies on Docker networking labels), Gunicorn, and Redis/Celery, **Docker Engine CE** (`docker-ce`, `docker-ce-cli`, `containerd.io`, `docker-buildx-plugin`, `docker-compose-plugin`) provides maximum compatibility without `podman-compose` edge cases. Podman is not installed alongside Docker.

Hardening applied to `/etc/docker/daemon.json`:
- `icc: false`, `no-new-privileges: true`, `live-restore: true`, `userland-proxy: false`, `selinux-enabled: true`, bounded `json-file` log rotation.
- Never expose TCP port `2375`/`2376`; never automatically add users to the `docker` group.
- Container workload recommendations: non-root `USER`, `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges:true`, CPU/memory limits, healthchecks, private bridge networks, Docker secrets, and SELinux volume labels (`:Z` private / `:z` shared).

### 2. Strict Firewall Allowlist & Docker / `nftables` Interaction
On AlmaLinux 10, `firewalld` uses `nftables`, and `--direct` rules are deprecated. Module `06-firewall` enforces a strict allowlist:
- Detects all live and configured SSH ports (`$SSH_CONNECTION`, `ss -tlpn`, `sshd -T`, `SSH_PORT`) before touching rules so active sessions cannot be severed.
- Backs up `/etc/firewalld/firewalld.conf`, `/etc/firewalld/zones/*.xml`, `firewall-cmd --list-all-zones`, and `nft list ruleset` before applying changes.
- Enforces a restrictive zone target (`FIREWALL_ZONE_TARGET="default"` or `"DROP"`, never `ACCEPT`), removes all pre-existing unauthorized services, ports, forward-ports, and protocols, reloads `firewalld`, verifies permanent/runtime parity, and checks `nft list tables` and `ss -tulpnH`.
- Published Docker ports (`-p 0.0.0.0:PORT:PORT`) can still bypass `firewalld` `INPUT` rules because Docker inserts netfilter NAT/FORWARD rules. Always bind internal services to `127.0.0.1` (`127.0.0.1:8000:8000`) or isolate backends on internal Compose networks behind Traefik.
- Verify external exposure from an outside machine:

```bash
nmap -Pn -sT -p 1-65535 <server-ip>
```

### 3. Post-Quantum Cryptography (PQC)
AlmaLinux 10 ships OpenSSH 9.9 and modern OpenSSL (3.2/3.5+ across 10.x minor releases) with `crypto-policies` (`DEFAULT`) already prioritizing hybrid post-quantum key exchange (`mlkem768x25519-sha256`, NIST FIPS 203 ML-KEM-768 + X25519).
- Module `04-ssh` queries `ssh -Q` live and never assumes an algorithm exists or silently degrades when `SSH_REQUIRE_PQC_KEX=true`.
- Module `05-crypto` generates `/var/log/security/crypto-report.txt` distinguishing KEX, authentication, signatures, symmetric ciphers, and TLS certificates. **Ed25519 is classical elliptic-curve cryptography, not post-quantum.**
- Verify negotiated KEX from a client with `ssh -v lane@<host>` and look for `mlkem768x25519-sha256`.

### 4. Herdr Terminal Multiplexer
**Herdr** (`https://github.com/herdrdev/herdr`, docs: `https://herdr.dev/`) is a Rust-based terminal multiplexer built for managing terminal sessions and AI coding agents. It is not packaged in AlmaLinux 10 base/EPEL repositories, so `modules/12-tools.sh`:
1. Downloads `https://herdr.dev/latest.json` over HTTPS (`--tlsv1.2`).
2. Extracts the architecture binary URL (`linux-x86_64` or `linux-aarch64`) and 64-hex SHA-256 checksum using `jq`.
3. Rejects any URL outside `https://github.com/herdrdev/herdr/releases/download/`.
4. Verifies `sha256sum -c` and runs `--version` before atomically installing to `/usr/local/bin/herdr`.
5. Never executes `curl | bash`.

### 5. Fail2ban & OpenSSH 9.9 (`sshd-session`)
OpenSSH >= 9.8 splits per-connection session handling into `sshd-session`. `templates/fail2ban-sshd.local` explicitly sets `journalmatch = _SYSTEMD_UNIT=sshd.service + _COMM=sshd + _COMM=sshd-session` and uses `banaction = firewallcmd-rich-rules` for native `firewalld`/`nftables` integration.

### 6. Automatic Updates (`dnf-automatic`)
AlmaLinux 10 retains the DNF4 `dnf-automatic` package and `/etc/dnf/automatic.conf` (not Fedora's `dnf5-plugin-automatic`). Default configuration applies security updates only with `reboot = never`.

### 7. Safe Interactive Aliases
`templates/profile-aliases.sh` checks `case "$-" in *i*)` and deliberately avoids shadowing native `cat` or `grep` (using `bcat`, `rggrep`, `fdf`, `ll`, and `EDITOR=nvim`) so system scripts and pipelines are never broken. `htop`, `tmux`, and `zellij` are excluded.

---

## Logging, Audit & Tamper-Resistance Limits

- Native `/var/log/audit/` (`auditd`) and `/var/log/journal/` (`systemd-journald`) remain in their default system paths. `journald` sets `ForwardToSyslog=no` because AlmaLinux 10 `rsyslog` reads journald natively via `imjournal`.
- Custom logical directories `/var/log/{security,applications,system}` hold `auth.log`, `sudo.log`, `almalinux-setup.log`, and `crypto-report.txt`.
- Audit rules avoid noisy `/var/lib/docker/` watches, filter out absent paths so `augenrules --load` never fails before Docker is installed, and refresh automatically after `13-containers` installs Docker CE.
- **Important limitation**: Local logs (even with `auditd` and `AUDIT_IMMUTABLE_RULES=true`) are **not** tamper-proof against a compromised `root` account or full disk exhaustion. For production assurance, enable TLS remote forwarding (`RSYSLOG_REMOTE_ENABLED="true"` in `config/logging.conf`), which validates certificate paths, deploys `/etc/rsyslog.d/90-almalinux-setup-remote-tls.conf` (validated with `rsyslogd -N1`), and enables the SELinux-compliant `/etc/audit/plugins.d/syslog.conf` (`audisp-syslog`) plugin to stream audit events to an independent collector with append-only / WORM storage.

---

## Automatic Updates & Maintenance

Check timers and pending updates:

```bash
systemctl list-timers --all 'dnf-automatic*'
sudo dnf check-update
sudo ausearch -m AVC,USER_AVC -ts recent
sudo fail2ban-client status sshd
sudo auditctl -s
sudo firewall-cmd --list-all
```

---

## Rollback & Recovery Procedure

Every mutating run creates a timestamped session under `/var/backups/almalinux-setup/<UTC-timestamp>-<pid>/` containing original file snapshots and a `manifest.tsv` tracking both modified and newly created files.

- If an unhandled error occurs during a run, automatic rollback restores the pre-run snapshot.
- Manual rollback:

```bash
sudo ./setup.sh --rollback
sudo ./setup.sh --rollback /var/backups/almalinux-setup/20261229T120000Z-1234
```

- Emergency SSH recovery: use your cloud provider's serial/VNC console, log in as root or `lane`, inspect `/var/log/security/almalinux-setup.log`, run `sudo ./setup.sh --rollback`, and verify `sudo sshd -t && sudo systemctl reload sshd`.

---

## Testing & Verification

Run local automated tests (safe on non-AlmaLinux hosts; zero system modifications):

```bash
make lint
make test
```

- `tests/test-config.sh`: verifies `bash -n` syntax on all scripts, static config injection rejection, security invariant enforcement (`SELINUX_MODE`, `CRYPTO_POLICY`, `ADMIN_USER`, `DOCKER_AUTO_ADD_USERS`, `SSH_PORT`, `FIREWALL_ZONE_TARGET`, `SERVER_DOMAIN`), hostname/username/SSH pubkey/sudo GTFOBins validators, secret redaction, template rendering completeness (including `jq empty` JSON check), and CLI options.
- `tests/test-idempotency.sh`: verifies AlmaLinux 10 OS version gating, UUID preservation across re-runs, backup + double-write + full rollback, validator-gated atomic write failure safety, `flock` concurrency locking, and `--dry-run` simulation on mocked AlmaLinux 10 `os-release`.
- `tests/test-security.sh`: verifies strict firewall allowlist removal (mocked `firewall-cmd`), live SSH port detection, `StrictModes` permission checks, full `sshd -T` verification, non-interactive refusal of unconfirmed destructive prompts, real `ERR`-trap automatic rollback on simulated module failure, conditional auditd path filtering, Herdr URL/SHA-256 rejection, Docker TCP socket rejection, FQDN identity handling, and exact sudo revocation.
- `tests/test-almalinux10-vm.sh`: live 8-scenario validation script for a fresh AlmaLinux 10 VM/VPS:

```bash
# Phase A (scenarios 1-6: dry-run, full install, idempotent re-run, single module, failure+rollback, live check)
sudo ./tests/test-almalinux10-vm.sh --ssh-pubkey-file /path/to/lane.pub --server-name stark

# Phase B (scenarios 7-8: reboot persistence and full live validation)
sudo reboot
sudo ./tests/test-almalinux10-vm.sh --post-reboot
```

---

## Known Limitations & Security Boundaries

- **Live AlmaLinux 10 verification**: Unit/idempotency tests validate logic and safety locally; full package installation and systemd integration require a real AlmaLinux 10 target host.
- **No `audit2allow` automation**: SELinux AVC denials are reported for human review and never silently converted into permissive policy modules.
- **Local password for sudo**: When `ADMIN_SUDO_NOPASSWD="false"`, an administrator must set a strong local password for `lane` (`sudo passwd lane`) to execute `sudo` commands.
- **Post-quantum certificates & host keys**: Hybrid PQ KEX (`mlkem768x25519-sha256`) protects session key exchange against harvest-now-decrypt-later attacks; SSH host/user authentication with Ed25519 remains classical until PQ authentication standards see universal client support.
- **Immutable audit rules**: `AUDIT_IMMUTABLE_RULES="false"` by default so rules can be refined without rebooting; enable `"true"` once validated in production.

---

## Official References

- AlmaLinux 10 Documentation & Release Notes: https://wiki.almalinux.org/
- Red Hat Enterprise Linux 10 Security & Hardening / Crypto Policies: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/
- OpenSSH Manual (`sshd_config`, `ssh-keygen`, release notes): https://www.openssh.com/manual.html
- OpenSSL Documentation (KEM & Signature Algorithms): https://docs.openssl.org/
- NIST Post-Quantum Cryptography (FIPS 203 ML-KEM / FIPS 204 ML-DSA / FIPS 205 SLH-DSA): https://csrc.nist.gov/projects/post-quantum-cryptography
- Docker Engine Installation & Firewall Integration: https://docs.docker.com/engine/install/centos/ and https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Podman Documentation: https://docs.podman.io/
- firewalld Documentation: https://firewalld.org/documentation/
- SELinux Project & RHEL SELinux Guide: https://github.com/SELinuxProject/selinux/wiki
- Linux Audit (`auditd`, `augenrules`): https://man7.org/linux/man-pages/man8/augenrules.8.html
- Fail2ban Manual: https://www.fail2ban.org/
- systemd (`journald.conf`, `systemd-coredump`): https://www.freedesktop.org/software/systemd/man/
- Herdr Official Docs & Repository: https://herdr.dev/ and https://github.com/herdrdev/herdr

---

## License

This project is licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`), a source-available license (not OSI Open Source). See [LICENSE](LICENSE) for the full text and https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE for the upstream frozen license text.
