# Managed by almalinux-setup. Do not edit manually.
# Installed to /etc/profile.d/90-almalinux-setup-tools.sh
# NOTE: Deliberately does NOT set shell options (set -e / set -u) and only
# applies interactive aliases to avoid affecting system scripts.

case "$-" in
    *i*) ;;
    *) return 0 2>/dev/null || exit 0 ;;
esac

case ":${PATH:-}:" in
    *":/usr/local/bin:"*) ;;
    *) export PATH="/usr/local/bin:${PATH:-/usr/bin:/bin}" ;;
esac

if command -v nvim >/dev/null 2>&1; then
    export EDITOR="nvim"
    export VISUAL="nvim"
    alias vim='nvim'
fi

alias ll='ls -lah'

if command -v bat >/dev/null 2>&1; then
    alias bcat='bat --paging=never'
fi

if command -v rg >/dev/null 2>&1; then
    alias rggrep='rg'
fi

if command -v fd >/dev/null 2>&1; then
    alias fdf='fd'
fi
