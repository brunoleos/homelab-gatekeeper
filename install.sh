#!/usr/bin/env bash
# Link the gatekeeper command into ~/.local/bin from this checkout. Use a checkout of a release tag:
#
#   git clone --branch vX.Y.Z https://github.com/brunoleos/homelab-gatekeeper ~/.local/share/homelab-gatekeeper
#   ~/.local/share/homelab-gatekeeper/install.sh
#
# Updating is `git fetch --tags && git checkout vX.Y.Z` in that directory; the links stay valid.
#
#   --opencode   also link the opencode plugin and the skill into ~/.config/opencode/
#   --skill      also link the skill into ~/.claude/skills/ (for Claude Code without the plugin)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "gatekeeper needs Python 3.11 or newer" >&2; exit 1; }
mkdir -p "$HOME/.local/bin"
ln -sfn "$here/bin/gatekeeper" "$HOME/.local/bin/gatekeeper"
echo "gatekeeper $("$HOME/.local/bin/gatekeeper" --version | cut -d' ' -f2) -> $here"

for flag in "$@"; do
  case "$flag" in
    --opencode)
      mkdir -p "$HOME/.config/opencode/plugins" "$HOME/.config/opencode/skills"
      ln -sfn "$here/adapters/opencode/homelab-gatekeeper.js" "$HOME/.config/opencode/plugins/homelab-gatekeeper.js"
      ln -sfn "$here/skills/homelab-gatekeeper" "$HOME/.config/opencode/skills/homelab-gatekeeper"
      echo "opencode: plugin and skill linked" ;;
    --skill)
      mkdir -p "$HOME/.claude/skills"
      ln -sfn "$here/skills/homelab-gatekeeper" "$HOME/.claude/skills/homelab-gatekeeper"
      echo "Claude Code: skill linked" ;;
    *) echo "unknown option: $flag" >&2; exit 2 ;;
  esac
done
