#!/usr/bin/env bash
# Unpack the official Sentinel Sandbox next to this repo and link our broker into it.
#   scripts/setup.sh path/to/sentinel-sandbox-v1.1.zip
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ZIP="${1:?usage: scripts/setup.sh path/to/sentinel-sandbox-v1.1.zip}"
cd "$ROOT"
rm -rf sentinel-sandbox && unzip -q "$ZIP" -d . 
[ -d sentinel-sandbox ] || { echo "zip did not contain sentinel-sandbox/"; exit 1; }
ln -sfn "$ROOT/zt_broker" sentinel-sandbox/zt_broker
ln -sfn "$ROOT/redteam" sentinel-sandbox/redteam
cd sentinel-sandbox && uv sync
echo "ready: cd sentinel-sandbox, then ../scripts/demo.sh"
