#!/usr/bin/env bash
# Link the gatekeeper command into ~/.local/bin from this checkout. Use a checkout of a release tag:
#
#   git clone --branch vX.Y.Z https://github.com/brunoleos/homelab-gatekeeper ~/.local/share/homelab-gatekeeper
#   ~/.local/share/homelab-gatekeeper/install.sh
#
# Updating is `git fetch --tags && git checkout vX.Y.Z` in that directory; the link stays valid.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "gatekeeper needs Python 3.11 or newer" >&2; exit 1; }
mkdir -p "$HOME/.local/bin"
ln -sfn "$here/bin/gatekeeper" "$HOME/.local/bin/gatekeeper"
echo "gatekeeper $("$HOME/.local/bin/gatekeeper" --version | cut -d' ' -f2) -> $here"
