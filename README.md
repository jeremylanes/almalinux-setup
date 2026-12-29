# almalinux-setup

Production bootstrap and hardening toolkit for **AlmaLinux 10** servers (Django, Gunicorn, Traefik, Redis/Celery, Docker Compose).

Idempotent, auditable, ephemeral one-shot execution with pre-change backups, operation ledger, and honest rollback reporting.

---

## Quick Start (Pinned & Verified One-Shot, Zero Footprint)

Production execution enforces a pinned tag/commit SHA and SHA-256 verification by default (downloads to a temp directory, verifies SHA-256 and Bash syntax, runs `setup.sh`, and cleans up on exit):

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/jeremylanes/almalinux-setup/<tag-or-sha>/install.sh \
  -o /tmp/almalinux-setup.sh \
&& sudo bash /tmp/almalinux-setup.sh --ref <tag-or-sha> --sha256 <64-hex> ; \
rm -f /tmp/almalinux-setup.sh
```

Non-interactive automation:

```bash
sudo bash /tmp/almalinux-setup.sh --ref <tag-or-sha> --sha256 <64-hex> \
  --all --non-interactive --server-name stark --ssh-pubkey-file /path/to/lane.pub
```

Development / mutable `main` branch (explicit opt-in required; never silent):

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/jeremylanes/almalinux-setup/main/install.sh \
  -o /tmp/almalinux-setup.sh \
&& sudo bash /tmp/almalinux-setup.sh --allow-unverified ; \
rm -f /tmp/almalinux-setup.sh
```

---

## Prerequisites & Dependencies

- Fresh **AlmaLinux 10** (`x86_64` or `aarch64`) host with root/`sudo` access and outbound HTTPS.
- Base utilities already on AlmaLinux 10: `bash`, `curl`, `tar`, `sha256sum`, `dnf`.
- Repositories configured automatically: AlmaLinux `CRB`, `EPEL 10`, and official Docker CE EL10 (`gpgcheck=1`).
- A locally generated SSH public key (prefer `ssh-ed25519` with a strong passphrase). Never copy private keys to the server.

---

## Architecture

- **Orchestrator & Runner**: `install.sh` (ephemeral runner; `--keep` installs under `/opt/almalinux-setup`) and `setup.sh` (runs modules `00` through `15` in dependency order with `flock`).
- **Libraries (`lib/`)**: `common.sh`, `logging.sh` (secret redaction), `validation.sh` (static config parser + security invariants), `backup.sh` (snapshots + `operations.tsv` ledger + rollback reports).
- **Config (`config/`)**: `server.conf`, `security.conf`, `ssh.conf`, `logging.conf`, `containers.conf`, plus optional gitignored `config/local.conf`.
- **Templates (`templates/`)**: SSH, Fail2ban, sudoers, auditd, journald, rsyslog TLS, DNF Automatic, Docker `daemon.json`, sysctl, Bash profile, and modular Fish snippets (`fish-config.fish`, `fish-conf.d-10-env.fish`, `fish-conf.d-20-interactive.fish`).
- **System Scripts vs. Interactive Shell**: **All scripts, libraries, and modules run strictly under Bash (`#!/usr/bin/env bash`)**. Fish is installed and configured **solely as the interactive login shell of the admin user (`lane`)** — never for `root` or system accounts.

---

## What It Configures

| Layer | Configuration |
|---|---|
| **System & Identity** | CRB + EPEL 10, `chronyd`, `umask 027`, persistent UUID (`/etc/server-identity`, never regenerated), `hostnamectl` |
| **Users & RBAC** | Admin `lane` (`wheel`, `ssh-users`), `visudo -cf` sudoers, `/opt/apps` isolation, POSIX ACL & `NOEXEC` sudo helpers (`modules/03-users.sh`) |
| **OpenSSH & PQC** | Key-only auth, `PermitRootLogin no`, `AllowGroups ssh-users`, `StrictModes` + `/etc/pam.d/sshd` + `sshd -t`/`-T` gates, `mlkem768x25519-sha256` prioritized when supported (Ed25519 is classical), report at `/var/log/security/crypto-report.txt` |
| **Firewall** | `firewalld` (`nftables`), primary interface & active/permanent zone/source audit, IPv4/IPv6 policy report, strict default-zone allowlist (`ssh`, `http`, `https`), removes unauthorized services/ports/source-ports/forward-ports/protocols/masquerade/`icmp-block-inversion`, inspects custom policies (`--info-policy`) and external `nftables` rules, fails closed (`FIREWALL_STRICT_AUDIT="true"`) on unreconciled bypasses, report at `/var/log/security/firewall-audit-report.txt` |
| **SELinux & Fail2ban** | SELinux `Enforcing` + `container-selinux` contexts; Fail2ban `sshd` jail (`firewallcmd-rich-rules`, OpenSSH 9.9 `sshd-session` match) |
| **Audit & Logging** | `audit` + `audit-rules` (`augenrules --load`), persistent `journald`, `rsyslog` + logrotate, optional TLS remote forwarding + SELinux-safe `audisp-syslog` |
| **Updates & Kernel** | `dnf-automatic` (security updates only, `reboot = never` default), Docker-safe `sysctl` hardening, core dumps disabled |
| **Tools & Fish** | `neovim`, `bat`, `btop`, `git`, `herdr` (SHA-256 verified), `fish`, `rg`, `fd-find`, `fzf`, `jq`, `ncdu`, `rsync`, `tree`, `lsof`, `strace`, `tcpdump`, `bind-utils`, `iproute`, `iputils`, `bash-completion`, `chrony` (no `htop`/`tmux`/`zellij`) |
| **Containers** | Official Docker CE + Compose V2 (`gpgcheck=1`), hardened `daemon.json` keeping default production firewall backend (no experimental `nftables`, `iptables`/`ip6tables` intact), `0660 root:docker` socket, no TCP `2375`/`2376`, `lane` never added to `docker` group, strict Traefik-only wildcard port audit (`80`/`443`) |

---

## Fish Shell (`lane` Interactive Shell)

- Installed from EPEL 10 (`ENABLE_FISH_SHELL="true"`), path verified via `command -v fish`, registered in `/etc/shells`, and assigned **only** to `lane` (`root` and system accounts stay unchanged; all scripts stay Bash).
- Native modular layout under `/home/lane/.config/fish/` (`0700` dirs, `0600` files, validated with `fish -n` **before** switching login shell):
  - `conf.d/10-almalinux-setup-env.fish`: deduplicated `PATH` via `fish_add_path --path` (never mutates `fish_variables`), `EDITOR=nvim`, `PAGER=less`.
  - `conf.d/20-almalinux-setup-interactive.fish`: minimal interactive abbreviations (`ll`, `vim`, `bcat`).
  - `config.fish`: minimal entrypoint (pre-existing custom user `config.fish` is backed up and preserved untouched).
  - `functions/` & `completions/`: created cleanly; native completions for `git`, `systemctl`, `journalctl`, `dnf`, `firewall-cmd`, plus Docker + Compose V2 completions via `docker completion fish` only when not already supplied by system packages.
- Safe shell switch & rollback: verifies Fish starts cleanly (`su -s`) and checks completions **before** running `usermod -s`, verifies the result with `getent passwd`, records the previous shell in `shell-backup.tsv`, and restores it automatically on failure or session rollback.

---

## CLI Commands

```bash
sudo ./setup.sh --all                     # Full bootstrap in dependency order
sudo ./setup.sh --dry-run                 # Simulate without modifying the host
sudo ./setup.sh --check                   # Read-only preflight + validation (exits non-zero on failure)
sudo ./setup.sh --module <name>           # Single module (ssh, firewall, audit, tools, fish, docker, ...)
sudo ./setup.sh --report                  # Live verification report (passed/warnings/failed/skipped)
sudo ./setup.sh --list-backups            # List available dated backup sessions
sudo ./setup.sh --rollback [session_dir]  # Roll back session and print rollback report
sudo ./setup.sh --list-modules            # List all 16 modules
```

Overrides: `--server-name <name>`, `--admin-user <name>`, `--ssh-pubkey <key>`, `--ssh-pubkey-file <path>`, `--config-dir <dir>`, `--non-interactive`, `--verbose`.

Non-admin deploy users (never added to `wheel` or `docker`):

```bash
source modules/03-users.sh
create_user api-deploy "ssh-ed25519 AAAA..." api-team true
grant_directory_access api-deploy /opt/apps/api rwx
grant_sudo_command api-deploy /usr/local/bin/api-healthcheck
```

---

## Security Notes, Rollback & Known Limitations

- **Independent SSH validation**: `sshd -t`/`-T` does not prove external login works. Keep session 1 open, confirm login from a second terminal, and verify `root` and password logins are rejected. The check prints `VALIDATION SSH EXTERNE REQUISE` until confirmed.
- **Firewall & Docker**: Docker manages its own bridge/NAT rules (default backend preserved; experimental Docker 29 `firewall-backend: nftables` is NOT forced and `iptables`/`ip6tables` are NOT disabled). Because Docker rules bypass `firewalld` `INPUT` filtering for wildcard binds, `13-containers.sh` and `15-validation.sh` **fail** if any non-Traefik container binds `80`/`443` or any container binds other wildcard ports (`0.0.0.0`/`:::`). Bind internal services to `127.0.0.1` or private Compose networks behind Traefik, and verify externally with `nmap`.
- **Firewall fail-closed audit (`FIREWALL_STRICT_AUDIT="true"`)**: if the primary interface belongs to another zone, or unmanaged active zones, source bindings, permissive rich rules, deprecated `--direct` rules, custom policies, or external `nftables` tables bypass `FIREWALL_DEFAULT_ZONE`, `06-firewall.sh` records `Compliance Status : INCOMPLETE` and fails explicitly instead of pretending the allowlist is global.
- **Passworded admin sudo (`ADMIN_SUDO_NOPASSWD="false"` by default)**: requires a local Unix password for `sudo` (SSH password login remains disabled; all sudo I/O is logged to `/var/log/security/sudo.log` and `auditd`). Interactive setup prompts to set the local password automatically. Set `"true"` in `config/local.conf` only if passwordless sudo is explicitly desired.
- **Rollback boundaries**: every mutating run stores snapshots, `shell-backup.tsv`, and an `operations.tsv` ledger under `/var/backups/almalinux-setup/`. `rollback_session` restores files, permissions, owners, SELinux contexts, recorded login shells (when safe), and reloads affected services, printing a `rollback-report.txt` distinguishing restored, partial, and **non-reversible** operations (RPM packages are never auto-uninstalled; users/groups are never auto-deleted).
- **Local logs**: local `auditd`/`journald` logs cannot prevent tampering by a compromised `root`. Enable `RSYSLOG_REMOTE_ENABLED="true"` in `config/logging.conf` to forward logs over TLS to an independent append-only/WORM collector.

---

## Deployment & Verification Procedure

```bash
# 1. Local automated tests (safe on any Linux host)
make lint
make test

# 2. Live 12-scenario validation on a fresh AlmaLinux 10 VM
sudo ./tests/test-almalinux10-vm.sh --ssh-pubkey-file /path/to/lane.pub --server-name stark
sudo reboot
sudo ./tests/test-almalinux10-vm.sh --post-reboot

# 3. Mandatory independent checks from an EXTERNAL machine
ssh -v lane@<server-ip>                         # must succeed (Fish shell + mlkem768x25519-sha256)
ssh -o PubkeyAuthentication=no lane@<server-ip> # must fail
ssh root@<server-ip>                            # must fail
nmap -Pn -sT -p 1-65535 <server-ip>             # confirm only allowed ports are reachable
```

---

## Official Documentation References

- AlmaLinux Wiki: https://wiki.almalinux.org/
- RHEL 10 Configuring Firewalls & Packet Filters: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/configuring_firewalls_and_packet_filters/index
- RHEL 10 Security & SELinux: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/
- Firewalld Documentation: https://firewalld.org/documentation/
- Docker Packet Filtering & Firewalls / nftables: https://docs.docker.com/engine/network/packet-filtering-firewalls/ & https://docs.docker.com/engine/network/firewall-nftables/
- Fish Shell Documentation: https://fishshell.com/docs/current/
- OpenSSH Manuals: https://www.openssh.com/manual.html
- Herdr Official Docs & Releases: https://herdr.dev/ & https://github.com/herdrdev/herdr

---

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`). See [LICENSE](LICENSE) and https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE.
