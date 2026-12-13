#!/bin/sh
# Run the full regression suite without Slack/OpenAI credentials.
set -eu
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
case "$CARGO_TARGET_DIR" in
    /*) ;;
    *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR"; export CARGO_TARGET_DIR ;;
esac
cargo fmt --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
cargo build --locked --offline
bin="$CARGO_TARGET_DIR/debug/bruce-gateway"
python3 tests/http_smoke.py "$bin"
python3 tests/socket_smoke.py "$bin"
python3 tests/git_repository_smoke.py
