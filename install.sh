#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${GEMINI_HANDOFF_REPO:-https://github.com/Sansi-06/gemini-handoff-mcp.git}"
INSTALL_DIR="${GEMINI_HANDOFF_DIR:-$HOME/.gemini-handoff-mcp}"

echo "[gemini-handoff] Checking Node.js >= 22..."
if ! command -v node >/dev/null 2>&1; then
  echo "Error: Node.js is not installed. Please install Node.js >= 22 (https://nodejs.org/)." >&2
  exit 1
fi

NODE_MAJOR="$(node -p "process.versions.node.split('.')[0]")"
if [ "$NODE_MAJOR" -lt 22 ]; then
  echo "Error: Node.js >= 22 is required (detected $(node -v))." >&2
  exit 1
fi

if ! command -v git >/dev/null 2>&1; then
  echo "Error: git is required to install gemini-handoff-mcp." >&2
  exit 1
fi

if [ -d "$INSTALL_DIR/.git" ]; then
  echo "[gemini-handoff] Updating existing installation in $INSTALL_DIR..."
  git -C "$INSTALL_DIR" pull --ff-only
else
  echo "[gemini-handoff] Cloning $REPO_URL to $INSTALL_DIR..."
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi

chmod +x "$INSTALL_DIR/cli/handoff-cli.mjs"

echo "[gemini-handoff] Linking 'gemini-handoff' CLI..."
if npm --prefix "$INSTALL_DIR" link >/dev/null 2>&1; then
  echo "[gemini-handoff] Linked globally via npm link."
else
  mkdir -p "$HOME/.local/bin"
  cat > "$HOME/.local/bin/gemini-handoff" <<EOF
#!/usr/bin/env bash
exec node "$INSTALL_DIR/cli/handoff-cli.mjs" "\$@"
EOF
  chmod +x "$HOME/.local/bin/gemini-handoff"
  echo "[gemini-handoff] Installed wrapper to $HOME/.local/bin/gemini-handoff"
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "[gemini-handoff] Add \$HOME/.local/bin to your PATH to run 'gemini-handoff' anywhere." ;;
  esac
fi

if [ ! -f "$INSTALL_DIR/.env" ]; then
  node "$INSTALL_DIR/cli/handoff-cli.mjs" init-env --out "$INSTALL_DIR/.env"
fi

if ! command -v cloudflared >/dev/null 2>&1; then
  echo "[gemini-handoff] Note: 'cloudflared' was not found. Install it for automatic HTTPS tunnels, or run 'gemini-handoff up --no-tunnel'."
fi

echo ""
echo "[gemini-handoff] Ready! Next steps:"
echo "  1. Start server + tunnel:  gemini-handoff up"
echo "  2. Scan local extensions:  gemini-handoff scan"
echo "  3. Open local console:     http://127.0.0.1:8787/ui/extensions"
