#!/usr/bin/env bash
set -euo pipefail
if [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi
VERUS_BIN="${VERUS_BIN:-$(command -v verus || true)}"
if [ -z "$VERUS_BIN" ]; then
  echo "error: verus not found on PATH; install Verus or set VERUS_BIN=/path/to/verus" >&2
  exit 1
fi
# Verus 0.2026.12.06 times out on pre-existing fbheap proofs at the default
# rlimit 10, so raise the resource limit to 20 for every Verus invocation.
exec "$VERUS_BIN" --rlimit 20 "$@"
