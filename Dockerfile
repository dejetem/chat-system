# ---------- Builder ----------
FROM rust:1-bookworm AS builder

WORKDIR /app

# Copy workspace manifests and sources
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY apps ./apps

# Build release chat-node binary with Cargo cache mounts
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked -p chat-node && \
    cp target/release/chat-node /usr/local/bin/chat-node

# ---------- Runtime ----------
FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 chatnode && \
    useradd --system --uid 10001 --gid chatnode --no-create-home --shell /usr/sbin/nologin chatnode

WORKDIR /app

COPY --from=builder --chown=chatnode:chatnode /usr/local/bin/chat-node /app/chat-node

USER chatnode:chatnode

EXPOSE 8080 9090

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:9090/healthz || exit 1

ENTRYPOINT ["/app/chat-node"]
