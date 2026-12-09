#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ -d "$HOME/.cargo/bin" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

VERUS_BIN="${VERUS_BIN:-$(command -v verus || true)}"
STRICT_VERIFY="${STRICT_VERIFY:-0}"

echo "==> [1/5] cargo test (--offline)"
cargo test --offline

echo "==> [2/5] cargo clippy (--offline, all-targets, -D warnings)"
cargo clippy --offline --all-targets -- -D warnings

if [ -n "$VERUS_BIN" ]; then
  echo "==> [3/5] verus core/src/lib.rs (via scripts/run-verus.sh)"
  "$ROOT/scripts/run-verus.sh" --crate-type=lib core/src/lib.rs
elif [ "$STRICT_VERIFY" = "1" ]; then
  echo "==> [3/5] verus: MISSING (STRICT_VERIFY=1 forbids skipping)" >&2
  exit 1
else
  echo "==> [3/5] verus: SKIPPED (set VERUS_BIN or add verus to PATH to machine-check proofs)"
fi

if command -v cargo-kani >/dev/null 2>&1 && [ -d "$ROOT/ffi" ]; then
  echo "==> [4/5] cargo kani -p vgpu-ffi"
  cargo kani -p vgpu-ffi
elif [ "$STRICT_VERIFY" = "1" ]; then
  echo "==> [4/5] cargo kani: MISSING (STRICT_VERIFY=1 forbids skipping)" >&2
  exit 1
else
  echo "==> [4/5] cargo kani: SKIPPED (kani not on PATH or ffi crate not yet added)"
fi

echo "==> [5/5] TCB_SYMS export-completeness & panic-never gate"
tcb_syms=$(awk '/^TCB_SYMS[[:space:]]*:=/,/^$/' kmod/Makefile | sed 's/^TCB_SYMS[[:space:]]*:=//; s/\\//g' | tr ' \t\n' '\n' | grep -v '^$')
missing=0
count=0
for sym in $tcb_syms; do
  count=$((count + 1))
  if ! grep -Eq "extern \"C\" fn ${sym}[[:space:]]*\(" ffi/src/*.rs; then
    echo "ERROR: TCB_SYMS symbol '${sym}' missing from ffi/src/*.rs!" >&2
    missing=1
  fi
done
if [ "$missing" -ne 0 ]; then
  exit 1
fi
echo "    verified ${count}/${count} TCB_SYMS exports exist in ffi/src/*.rs"
if [ "$(uname -s)" = "Linux" ] && [ "$(uname -m)" = "x86_64" ]; then
  make -C kmod rust-obj-check
  if [ -f kmod/vgpu_rs.ko ]; then
    make -C kmod elf-audit
  fi
elif [ "$STRICT_VERIFY" = "1" ]; then
  echo "    (Linux x86_64 target-link rust-obj-check & elf-audit run on build host via 'make -C kmod rust-obj-check elf-audit')"
fi
