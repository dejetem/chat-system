#!/usr/bin/env bash
# Performance Benchmarking & Profiling Commands
#
# 1. Built-in Rust codec & zero-copy framing benchmark (release profile):
#    cargo run --release -p server --example load_bench -- 200000
#
# 2. HTTP probe / metrics throughput with `wrk` (against a running chat-node on :9090):
#    wrk -t4 -c256 -d30s http://127.0.0.1:9090/healthz
#    wrk -t4 -c64  -d30s http://127.0.0.1:9090/metrics
#
# 3. CPU flamegraph profiling with `cargo-flamegraph`:
#    cargo install flamegraph
#    cargo flamegraph --release -p server --example load_bench -- 500000
#
# 4. Async task & scheduler inspection with `tokio-console`:
#    RUSTFLAGS="--cfg tokio_unstable" cargo run --release -p chat-node
#    tokio-console http://127.0.0.1:6669

set -euo pipefail

ITERATIONS="${1:-100000}"
echo "Running release protocol + zero-copy framing benchmark (${ITERATIONS} iterations)..."
cargo run --release -p server --example load_bench -- "${ITERATIONS}"

