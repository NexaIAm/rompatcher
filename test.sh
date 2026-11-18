#!/bin/bash
# Runs the tests but keeps only the last 20 KB of output.
# tail -c counts bytes, so even one giant line can't flood the context
# (tail -60 counts lines, which is why it failed before).
export PATH="$HOME/.cargo/bin:$PATH"
cargo test --release "$@" 2>&1 | tail -c 20000
# Hand back cargo's exit code, not tail's, so pass/fail is still visible.
exit "${PIPESTATUS[0]}"
