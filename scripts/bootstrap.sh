#!/usr/bin/env bash
# One-command setup from a clone: `pnpm run bootstrap` (heuristics only) or
# `pnpm run bootstrap -- --ml` (also fetch the encoder and train tiers 2-3 on the dev split).
#
# Safe to rerun: an existing mcp-firewall.yaml, encoder or trained model is kept.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
ML=0
for arg in "$@"; do
  case "$arg" in
    --) ;;
    --ml) ML=1 ;;
    -h | --help)
      sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "bootstrap: unknown option $arg (try --ml)" >&2
      exit 2
      ;;
  esac
done

step() { printf '\n== %s\n' "$*"; }
need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "bootstrap: $1 not found. $2" >&2
    exit 1
  }
}

step "checking prerequisites"
need node "Install Node.js 22.12 or newer."
need pnpm "Install pnpm 9 (corepack enable, or npm i -g pnpm@9)."
need uv "Install uv: https://docs.astral.sh/uv/"
node -e 'const [a,b]=process.versions.node.split(".").map(Number); process.exit(a>22||(a===22&&b>=12)?0:1)' || {
  echo "bootstrap: Node.js $(node --version) is too old; 22.12 or newer is required." >&2
  exit 1
}

step "installing JS dependencies"
pnpm install --frozen-lockfile

step "building the proxy"
pnpm -F proxy build

step "setting up the detector"
(cd packages/detector && uv sync)

if [ "$ML" = 1 ]; then
  MODELS="packages/detector/models"
  if [ -d "$MODELS/paraphrase-multilingual-minilm-l12-v2" ]; then
    step "encoder already present"
  else
    step "fetching the encoder (pinned revision, sha256-checked)"
    (cd packages/detector && uv run --group baselines python scripts/fetch_models.py paraphrase-multilingual-minilm-l12-v2)
  fi
  if [ -f "$MODELS/mcpfw-ml-v1/head.onnx" ]; then
    step "tier 2-3 model already trained"
  else
    step "training tiers 2-3 on the dev split (about a minute)"
    (cd packages/detector && uv run --group training python -m training.train_classifier)
  fi
fi

if [ -f mcp-firewall.yaml ]; then
  step "keeping the existing mcp-firewall.yaml"
else
  step "writing mcp-firewall.yaml from policies/example.yaml"
  cp policies/example.yaml mcp-firewall.yaml
fi
node packages/proxy/dist/cli.js check --config mcp-firewall.yaml

# Native path for the client config (Git Bash on Windows would print /c/...).
NATIVE="$(pwd -W 2>/dev/null || pwd)"
CLI="$NATIVE/packages/proxy/dist/cli.js"
cat <<EOF

Done. Next:
  1. Start the detector:  cd packages/detector && uv run python -m uvicorn detector.app:app --port 8787
     $([ "$ML" = 1 ] && echo "(tiers 0-3)" || echo "(tiers 0-1; rerun with --ml for tiers 2-3)")
  2. Edit mcp-firewall.yaml: your servers and their policies.
  3. Point your MCP client at the firewall instead of the server:
       "command": "node", "args": ["$CLI", "--config", "$NATIVE/mcp-firewall.yaml", "--server", "<name>"]
EOF
