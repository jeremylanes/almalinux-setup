# Managed by almalinux-setup. Environment and clean PATH for {{ADMIN_USER}}.
# Loaded automatically from ~/.config/fish/conf.d/ before config.fish.
# Uses fish_add_path --path so fish_variables is never mutated.

# Deduplicate any inherited parent PATH entries while preserving order
set -l _dedup_path
for _p in $PATH
    if not contains -- "$_p" $_dedup_path
        set -a _dedup_path "$_p"
    end
end
set -gx PATH $_dedup_path

# Prepend standard local binary directories cleanly via native fish_add_path
fish_add_path --path --prepend /usr/local/bin /usr/local/sbin "$HOME/.local/bin"

# Editor and pager environment
if command -q nvim
    set -gx EDITOR nvim
    set -gx VISUAL nvim
end
set -gx PAGER less
