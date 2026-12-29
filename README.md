# almalinux-setup

Production bootstrap and hardening toolkit for **AlmaLinux 10** servers (Django, Gunicorn, Traefik, Redis/Celery, Docker Compose).

Idempotent, auditable, zero-footprint one-shot execution, with pre-change backups and automatic rollback on failure.

---

## Quick Start (One-Shot, Interactive, No Clone)

Run on a fresh AlmaLinux 10 server with **zero parameters** — it prompts interactively when needed (server name, admin user, SSH public key) and cleans up all temporary files on exit:

```bash
curl -fsSL --proto '=https' --tlsv1.2 \
  https://raw.githubusercontent.com/jeremylanes/almalinux-setup/main/install.sh \
  -o /tmp/almalinux-setup.sh \
&& sudo bash /tmp/almalinux-setup.sh ; \
rm -f /tmp/almalinux-setup.sh
```

Non-interactive / pinned release mode (for automation):

```bash
sudo bash /tmp/almalinux-setup.sh --ref v1.0.0 --sha256 <64-hex> \
  --all --non-interactive --server-name stark --ssh-pubkey-file /path/to/lane.pub
```

### Mandatory Post-Run Check (Keep Your First SSH Session Open)

```bash
# From a SECOND terminal, confirm key login & hybrid PQC KEX before closing session 1
ssh -v lane@<server-ip>                         # must succeed (check mlkem768x25519-sha256)
ssh -o PubkeyAuthentication=no lane@<server-ip> # must fail
ssh root@<server-ip>                            # must fail

# Verify external port exposure from an outside host
nmap -Pn -sT -p 1-65535 <server-ip>
```

---

## What It Configures

| Layer | Configuration |
|---|---|
| **System & Identity** | CRB + EPEL 10, `chronyd`, `umask 027`, persistent UUID (`/etc/server-identity`, never regenerated), `hostnamectl` |
| **Admin & RBAC** | `lane` (`wheel`, `ssh-users`), `visudo -cf` validated sudoers, `/opt/apps` isolation, POSIX ACL & `NOEXEC` sudo helpers (`modules/03-users.sh`) |
| **OpenSSH & PQC** | Key-only auth, `PermitRootLogin no`, `AllowGroups ssh-users`, `StrictModes` anti-lockout gate, `sshd -t`/`-T`, `mlkem768x25519-sha256` prioritized (Ed25519 remains classical), report in `/var/log/security/crypto-report.txt` |
| **Firewall** | `firewalld` (`nftables`), strict allowlist (`ssh`, `http`, `https`) removing unauthorized ports/services, active SSH port preserved, backup & socket audit |
| **SELinux & Fail2ban** | SELinux `Enforcing` + `container-selinux` contexts; Fail2ban `sshd` jail with `firewallcmd-rich-rules` and OpenSSH 9.9 `sshd-session` journal match |
| **Audit & Logging** | `auditd` arch-aware rules (`augenrules --load`), persistent `journald`, `rsyslog` + logrotate, optional TLS forwarding + SELinux-safe `audisp-syslog` |
| **Updates & Kernel** | `dnf-automatic` (security updates only, `reboot = never` default), Docker-safe `sysctl` hardening, core dumps disabled |
| **Tools & Containers** | `neovim`, `bat`, `btop`, `git`, `rg`, `fd`, `fzf`, `jq`, `ncdu`, `rsync`, `herdr` (SHA-256 verified, no `htop`/`tmux`/`zellij`); official Docker CE + Compose plugin with hardened `daemon.json` |

---

## CLI Options

All flags work with both `install.sh` (ephemeral by default; add `--keep` to install under `/opt/almalinux-setup`) and `./setup.sh`:

```bash
sudo ./setup.sh --all                     # Full bootstrap in dependency order
sudo ./setup.sh --dry-run                 # Simulate without modifying the host
sudo ./setup.sh --check                   # Read-only preflight + validation
sudo ./setup.sh --module <name>           # Single module (ssh, firewall, audit, docker, ...)
sudo ./setup.sh --report                  # Live verification report
sudo ./setup.sh --rollback [session_dir]  # Restore pre-run backup snapshot
sudo ./setup.sh --list-modules            # List all 16 modules
```

Useful overrides: `--server-name <name>`, `--admin-user <name>`, `--ssh-pubkey <key>`, `--ssh-pubkey-file <path>`, `--config-dir <dir>`, `--non-interactive`, `--verbose`.

---

## Configuration & Roles

Defaults live in `config/` (`server.conf`, `security.conf`, `ssh.conf`, `logging.conf`, `containers.conf`). Put environment-specific overrides in `config/local.conf` (gitignored, statically validated before sourcing).

For non-admin deploy users (never added to `wheel` or `docker`), source `modules/03-users.sh`:

```bash
source modules/03-users.sh
create_user api-deploy "ssh-ed25519 AAAA..." api-team true
grant_directory_access api-deploy /opt/apps/api rwx
grant_sudo_command api-deploy /usr/local/bin/api-healthcheck
```

Also available: `remove_user`, `revoke_directory_access`, `revoke_sudo_command` (blocks wildcards and GTFOBins/shell-escape binaries).

---

## Security Notes & Rollback

- **Passwordless admin sudo (`ADMIN_SUDO_NOPASSWD="true"`)**: enabled by default for passwordless workflows (SSH key with strong passphrase required; all sudo I/O logged to `/var/log/security/sudo.log` and `auditd`). Note that compromising the admin session grants root without a second password; set `ADMIN_SUDO_NOPASSWD="false"` in `config/local.conf` to require a local sudo password.
- **Docker networking**: published ports (`-p 0.0.0.0:PORT:PORT`) can bypass `firewalld` `INPUT` rules. Bind internal services to `127.0.0.1` or private Compose networks behind Traefik.
- **Docker privileges**: `lane` is never added to the `docker` group (root-equivalent), and Docker TCP (`2375`/`2376`) is strictly forbidden.
- **Local logs limit**: local `auditd`/`journald` logs are not tamper-proof against a compromised `root`. Enable `RSYSLOG_REMOTE_ENABLED="true"` in `config/logging.conf` to stream logs over TLS to an independent append-only/WORM collector.
- **Rollback**: every mutating run stores a snapshot under `/var/backups/almalinux-setup/`. Unhandled errors trigger automatic rollback; manual recovery via `sudo ./setup.sh --rollback`.

---

## Testing

```bash
# Local syntax, config, idempotency, and security unit tests (safe on any Linux host)
make lint
make test

# Live 8-scenario validation on a fresh AlmaLinux 10 VM
sudo ./tests/test-almalinux10-vm.sh --ssh-pubkey-file /path/to/lane.pub --server-name stark
sudo reboot
sudo ./tests/test-almalinux10-vm.sh --post-reboot
```

---

## License

Licensed under the **MIT + NO CLAUDE License (`MITNC-1.0`)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`). See [LICENSE](LICENSE) and https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE.
