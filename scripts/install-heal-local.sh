#!/usr/bin/env bash
# Build this checkout and replace the installed `rtk` with it, keeping a backup.
#
#   scripts/install-heal-local.sh              # build + install to ~/.local/bin
#   scripts/install-heal-local.sh /some/dir    # install somewhere else
#   scripts/install-heal-local.sh --rollback   # put the previous binary back
#
# Nothing here touches your hooks or settings: Claude Code already calls
# `rtk hook claude`, so the new binary takes over on the next tool call.
# Build is offline (cargo --offline); it never downloads anything.

set -euo pipefail

cd "$(dirname "$0")/.."

DEFAULT_DIR="$HOME/.local/bin"
MODE="install"
if [ "${1:-}" = "--rollback" ]; then
    MODE="rollback"
    shift
fi
INSTALL_DIR="${1:-$DEFAULT_DIR}"
TARGET="$INSTALL_DIR/rtk"
BACKUP="$INSTALL_DIR/rtk.before-heal"

if [ "$MODE" = "rollback" ]; then
    [ -f "$BACKUP" ] || { echo "error: no backup at $BACKUP" >&2; exit 1; }
    install -m 755 "$BACKUP" "$TARGET"
    echo "restored $TARGET ($("$TARGET" --version))"
    exit 0
fi

command -v cargo >/dev/null || { echo "error: cargo not found" >&2; exit 1; }

echo "building rtk (release, offline)..."
cargo build --release --offline
NEW="target/release/rtk"

# Refuse to install a binary that lacks the feature this script is for.
"$NEW" heal --help >/dev/null 2>&1 \
    || { echo "error: built binary has no 'heal' command; wrong branch?" >&2; exit 1; }

mkdir -p "$INSTALL_DIR"
if [ -f "$TARGET" ] && [ ! -f "$BACKUP" ]; then
    cp -p "$TARGET" "$BACKUP"
    echo "backed up old binary to $BACKUP"
fi
# Replace atomically: a running hook never sees a half-written file.
install -m 755 "$NEW" "$TARGET.new"
mv -f "$TARGET.new" "$TARGET"
echo "installed $TARGET ($("$TARGET" --version))"

case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *) echo "warning: $INSTALL_DIR is not in your PATH" ;;
esac
FOUND="$(command -v rtk || true)"
if [ -n "$FOUND" ] && [ "$FOUND" != "$TARGET" ]; then
    echo "warning: 'rtk' on your PATH is $FOUND, not $TARGET"
fi

# Report, never change, the heal setup.
CONFIG="${XDG_CONFIG_HOME:-$HOME/.config}/rtk/config.toml"
if grep -q '^\[heal\]' "$CONFIG" 2>/dev/null; then
    echo "heal config: found in $CONFIG"
else
    echo "heal config: no [heal] section in $CONFIG (heal stays off)"
fi
if [ -n "${RTK_HEAL_API_KEY:-}" ]; then
    echo "RTK_HEAL_API_KEY: set in this shell"
else
    echo "RTK_HEAL_API_KEY: not set in this shell (open a new terminal, then restart Claude Code)"
fi

cat <<'EOF'

next:
  1. restart Claude Code from a shell that has RTK_HEAL_API_KEY
  2. run a mistyped command, e.g. `ls srcc`; expect a "[rtk: ... ran `ls src`]" banner
  3. check what happened: rtk gain --heals
undo:
  scripts/install-heal-local.sh --rollback    (and `enabled = false` under [heal])
EOF
