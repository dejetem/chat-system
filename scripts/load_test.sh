#!/usr/bin/env bash
# Target-scale concurrent TCP load test runner.
#
# Examples:
#   # Embedded loopback smoke load test (64 concurrent clients, 25 msgs each across 8 rooms):
#   ./scripts/load_test.sh
#
#   # Live cluster / LoadBalancer load test (1000 concurrent clients):
#   JWT_SECRET="..." ./scripts/load_test.sh --addr 127.0.0.1:8080 --clients 1000 --messages 50 --rooms 32

set -euo pipefail

cargo run --release -p server --example tcp_load_test -- "$@"

