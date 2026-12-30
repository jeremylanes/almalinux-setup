-- Managed by almalinux-setup. Snacks picker defaults (show hidden & ignored files).
local excluded = {
  ".git",
  "node_modules",
  ".venv",
  "__pycache__",
}

return {
  {
    "folke/snacks.nvim",
    opts = {
      picker = {
        sources = {
          explorer = {
            hidden = true,
            ignored = true,
            exclude = excluded,
          },
          files = {
            hidden = true,
            ignored = true,
            exclude = excluded,
          },
          grep = {
            hidden = true,
            ignored = true,
            exclude = excluded,
          },
        },
      },
    },
  },
}
