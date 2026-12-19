#!/bin/sh
# Compile the Lean model and proofs. Set LEAN_BIN if lean is not on PATH.
set -eu
LEAN_BIN="${LEAN_BIN:-lean}"
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
"$LEAN_BIN" -o "$DIR/Model.olean" "$DIR/Model.lean"
LEAN_PATH="$DIR${LEAN_PATH:+:$LEAN_PATH}" "$LEAN_BIN" "$DIR/Proofs.lean"
echo "Lean model and proofs checked."
