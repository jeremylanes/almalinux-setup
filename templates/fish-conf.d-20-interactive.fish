# Managed by almalinux-setup. Minimal interactive abbreviations for {{ADMIN_USER}}.
# Loaded automatically from ~/.config/fish/conf.d/ before config.fish.
# Never shadow POSIX tools (cat, grep, ls) or invoke privileged commands.

if status is-interactive
    abbr -a ll 'ls -lah'
    if command -q nvim
        abbr -a vim nvim
    end
    if command -q bat
        abbr -a bcat 'bat --paging=never'
    end
end
