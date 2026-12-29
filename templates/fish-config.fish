# Managed by almalinux-setup. Minimal interactive Fish configuration for {{ADMIN_USER}}.
# System scripts remain Bash; this file configures interactive Fish only.
# Keep this file free of credentials, external calls, or privileged operations.

# Suppress default greeting banner
set -g fish_greeting ""

# Build a clean, deduplicated PATH preserving /usr/local/bin priority
set -l _clean_path
for _p in /usr/local/bin /usr/local/sbin "$HOME/.local/bin" $PATH
    if test -d "$_p"; and not contains -- "$_p" $_clean_path
        set -a _clean_path "$_p"
    end
end
set -gx PATH $_clean_path

# Editor and pager environment
if command -q nvim
    set -gx EDITOR nvim
    set -gx VISUAL nvim
end
set -gx PAGER less

# Interactive-only conveniences (minimal, high value, never shadow cat/grep)
if status is-interactive
    abbr -a ll 'ls -lah'
    if command -q nvim
        abbr -a vim nvim
    end
    if command -q bat
        abbr -a bcat 'bat --paging=never'
    end
end
