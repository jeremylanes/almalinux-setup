# almalinux-setup

Production bootstrap and hardening toolkit for **AlmaLinux 10** servers (Django, Gunicorn, Traefik, Redis/Celery, Docker Compose).

Idempotent, auditable, ephemeral one-shot execution with pre-change backups, operation ledger, and honest rollback reporting.

---

## Quick Start (One-Shot, Interactive, Zero Footprint)

Run on a fresh AlmaLinux 10 server with **zero parameters** (downloads to a temp directory, validates syntax, prompts interactively with sensible defaults, and removes temporary files on exit):

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/jeremylanes/almalinux-setup/main/install.sh \
  -o /tmp/almalinux-setup.sh \
&& sudo bash /tmp/almalinux-setup.sh ; \
rm -f /tmp/almalinux-setup.sh
```

Pinned / non-interactive mode (for automation):

```bash
sudo bash /tmp/almalinux-setup.sh --ref v1.0.0 --sha256 <64-hex> \
  --all --non-interactive --server-name stark --ssh-pubkey-file /path/to/lane.pub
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
- **Templates (`templates/`)**: SSH, Fail2ban, sudoers, auditd, journald, rsyslog TLS, DNF Automatic, Docker `daemon.json`, sysctl, Bash profile, and Fish `config.fish`.
- **System Scripts vs. Interactive Shell**: **All scripts, libraries, and modules run strictly under Bash (`#!/usr/bin/env bash`)**. Fish is installed and configured **solely as the interactive login shell of the admin user (`lane`)** — never for `root` or system accounts.

---

## What It Configures

| Layer | Configuration |
|---|---|
| **System & Identity** | CRB + EPEL 10, `chronyd`, `umask 027`, persistent UUID (`/etc/server-identity`, never regenerated), `hostnamectl` |
| **Users & RBAC** | Admin `lane` (`wheel`, `ssh-users`), `visudo -cf` sudoers, `/opt/apps` isolation, POSIX ACL & `NOEXEC` sudo helpers (`modules/03-users.sh`) |
| **OpenSSH & PQC** | Key-only auth, `PermitRootLogin no`, `AllowGroups ssh-users`, `StrictModes` gate, `sshd -t`/`-T`, `mlkem768x25519-sha256` prioritized when supported (Ed25519 is classical), report at `/var/log/security/crypto-report.txt` |
| **Firewall** | `firewalld` (`nftables`), strict default-zone allowlist (`ssh`, `http`, `https`), removes unauthorized services/ports/source-ports/forward-ports/protocols/masquerade, audits active zones/rich rules/direct rules/policies/external `nftables`, report at `/var/log/security/firewall-audit-report.txt` |
| **SELinux & Fail2ban** | SELinux `Enforcing` + `container-selinux` contexts; Fail2ban `sshd` jail (`firewallcmd-rich-rules`, OpenSSH 9.9 `sshd-session` match) |
| **Audit & Logging** | `audit` + `audit-rules` (`augenrules --load`), persistent `journald`, `rsyslog` + logrotate, optional TLS remote forwarding + SELinux-safe `audisp-syslog` |
| **Updates & Kernel** | `dnf-automatic` (security updates only, `reboot = never` default), Docker-safe `sysctl` hardening, core dumps disabled |
| **Tools & Fish** | `neovim`, `bat`, `btop`, `git`, `herdr` (SHA-256 verified), `fish`, `rg`, `fd-find`, `fzf`, `jq`, `ncdu`, `rsync`, `tree`, `lsof`, `strace`, `tcpdump`, `bind-utils`, `iproute`, `iputils`, `bash-completion`, `chrony` (no `htop`/`tmux`/`zellij`) |
| **Containers** | Official Docker CE + Compose V2 (`gpgcheck=1`), hardened `daemon.json`, `0660 root:docker` socket, no TCP `2375`/`2376`, `lane` never added to `docker` group |

---

## Fish Shell (`lane` Interactive Shell)

- Installed from EPEL 10 (`ENABLE_FISH_SHELL="true"`), path verified via `command -v fish`, registered in `/etc/shells`, and assigned **only** to `lane` (`root` and system accounts stay unchanged).
- Minimal `/home/lane/.config/fish/config.fish` (`0600 lane:lane`, validated via `fish -n`): deduplicated `PATH` via `fish_add_path`, `EDITOR=nvim`, native prompt/history/highlighting/suggestions, no plugins, no secrets, no privileged commands.
- Native completions for `git`, `systemctl`, `journalctl`, `dnf`, `firewall-cmd`, plus official Docker + Compose V2 completions generated via `docker completion fish` into `/home/lane/.config/fish/completions/docker.fish`.

---

## CLI Commands

```bash
sudo ./setup.sh --all                     # Full bootstrap in dependency order
sudo ./setup.sh --dry-run                 # Simulate without modifying the host
sudo ./setup.sh --check                   # Read-only preflight + validation
sudo ./setup.sh --module <name>           # Single module (ssh, firewall, audit, tools, docker, ...)
sudo ./setup.sh --report                  # Live verification report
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

- **Independent SSH validation**: `sshd -t`/`-T` does not prove external login works. Keep session 1 open, confirm login from a second terminal, and verify `root` and password logins are rejected. The check stays `PENDING` until confirmed.
- **Firewall & Docker**: Docker NAT/FORWARD rules and external `nftables` tables can bypass `firewalld` `INPUT` rules if containers publish on `0.0.0.0`. Bind internal services to `127.0.0.1` or private Compose networks behind Traefik, and verify externally with `nmap`.
- **Passwordless admin sudo (`ADMIN_SUDO_NOPASSWD="true"`)**: convenient for key-only admin workflows (all sudo I/O logged to `/var/log/security/sudo.log` and `auditd`), but compromising the admin session grants root without a second local password. Set `"false"` in `config/local.conf` to require a local password.
- **Rollback boundaries**: every mutating run stores snapshots and an `operations.tsv` ledger under `/var/backups/almalinux-setup/`. `rollback_session` restores files, permissions, owners, SELinux contexts, and safely reloads affected services, printing a `rollback-report.txt` distinguishing restored, partial, and **non-reversible** operations (RPM packages are never auto-uninstalled; users/groups require manual review).
- **Local logs**: local `auditd`/`journald` logs cannot prevent tampering by a compromised `root`. Enable `RSYSLOG_REMOTE_ENABLED="true"` in `config/logging.conf` to forward logs over TLS to an independent append-only/WORM collector.

---

## Deployment & Verification Procedure

```bash
# 1. Local automated tests (safe on any Linux host)
make lint
make test

# 2. Live 10-scenario validation on a fresh AlmaLinux 10 VM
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

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`). See [LICENSE](LICENSE) and https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE.
