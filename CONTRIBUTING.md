# Contributing to Chat System

Thank you for considering contributing to **Chat System** — a distributed, multi-node, custom binary-protocol real-time chat server written in Rust.

---

## 1. Prerequisites

- **Rust (stable)** with `rustfmt` and `clippy` (`rustup component add rustfmt clippy`)
- **Docker & Docker Compose** (optional for unit tests; required for live PostgreSQL 16, Redis 7, MinIO, and 3-node HAProxy cluster tests)

Copy the environment template before running locally:
```bash
cp .env.example .env
```

---

## 2. Workspace Architecture

| Path | Responsibility |
|---|---|
| `crates/protocol` | Custom binary wire protocol (`0xCAFE`, V1), zero-copy decoding, single-pass `encode_into`. **Must have zero networking dependencies.** |
| `crates/config` | Typed environment configuration + startup `.validate()` + redacted `Debug` for secrets. |
| `crates/auth` | JWT (`HS256` / `RS256`) validation, subject binding, and `Role` hierarchy (`user`, `moderator`, `admin`). |
| `crates/cluster` | Node discovery, Redis TTL heartbeats, dead-node reaping, and consistent-hash `RoomPartitioner`. |
| `crates/pubsub` | Cross-node Redis Pub/Sub relay, distributed presence, and typing fan-out (plus in-memory test hub). |
| `crates/storage` | PostgreSQL (`sqlx`) migrations & ciphertext persistence + S3 SigV4 encrypted media storage. |
| `crates/server` | Async Tokio TCP/TLS server, zero-copy `FrameReader`/`FrameWriter`, `RoomManager`, `SessionRegistry`, reliability, rate limiting, observability, and backpressure. |
| `apps/chat-node` | Production node binary wiring all crates together with tuned Tokio runtime & `--migrate-only` mode. |

---

## 3. Architectural Invariants (Please Preserve)

1. **Zero-networking `protocol` crate**: `crates/protocol` must never depend on `tokio`, `std::net`, or I/O runtimes so it remains portable across clients and FFI/WASM bindings.
2. **Protocol backwards compatibility**: Do not renumber existing `MessageType` discriminants (`1..=20`) or break existing `Version::V1` wire layouts.
3. **E2EE / Ciphertext-only server**: Never log, parse plaintext, or add server-side full-text search on message bodies.
4. **Secret redaction**: Any new secret field in `crates/config` must redact its value in `Debug` output and have a unit test verifying redaction.
5. **Async safety**: Never hold `std::sync::RwLock` / `Mutex` guards across `.await` points; keep hot-path fan-out non-blocking (`try_send` fast pass before bounded slow-consumer timeout).
6. **Database migrations**: Add new migrations sequentially under `crates/storage/migrations/` using expand-and-contract patterns so rolling updates remain safe.

---

## 4. Development Workflow & Pull Requests

1. **Fork & branch** from `main` using a descriptive branch name:
   - `feat/<short-name>` for new features
   - `fix/<short-name>` for bug fixes
   - `perf/<short-name>` for performance work
   - `docs/<short-name>` for documentation
2. **Commit in logical stages** using [Conventional Commits](https://www.conventionalcommits.org/):
   - Examples: `feat(protocol): ...`, `fix(server): ...`, `perf(framed): ...`, `test(storage): ...`, `docs: ...`
   - Avoid bundling unrelated changes across many crates into a single commit.
3. **Add tests** for every behavior change (unit tests in the crate + live TCP tests in `crates/server/tests/tcp_server.rs` when touching wire/server behavior).
4. **Run the full verification checklist** before opening a PR:
   ```bash
   # 1. Formatting
   cargo fmt --all -- --check

   # 2. Lints (zero warnings allowed)
   cargo clippy --workspace --all-targets -- -D warnings

   # 3. Full workspace unit & integration tests
   cargo test --workspace

   # 4. (Optional) Live PostgreSQL 16 & Redis 7 tests
   docker compose up -d postgres redis
   TEST_DATABASE_URL="postgres://chat-system:chat-system@127.0.0.1:5432/chat-system-db" \
     cargo test -p storage --test postgres_storage
   TEST_REDIS_URL="redis://127.0.0.1:6379" \
     cargo test -p pubsub --test redis_pubsub
   TEST_REDIS_URL="redis://127.0.0.1:6379" \
     cargo test -p cluster --test redis_cluster

   # 5. If you edited deploy/ or scripts/
   docker compose config --quiet
   bash -n scripts/*.sh
   ```

---

## 5. Versioning & Releases

- **Workspace SemVer**: All crates inherit a single version from `[workspace.package] version` in the root [Cargo.toml](Cargo.toml) (`version.workspace = true`), following [Semantic Versioning 2.0.0](https://semver.org/).
  - Pre-1.0 (`0.x.y`): patch (`0.1.z`) = backwards-compatible fixes; minor (`0.x.0`) = new features or breaking changes.
  - Post-1.0 (`x.y.z`): major = breaking changes; minor = backwards-compatible features; patch = bug fixes.
- **Wire Protocol Version (`Version::V1`)**: The 1-byte protocol version in `crates/protocol/src/version.rs` is independent of Cargo SemVer and only increments when making an incompatible wire-format change.
- **Release process**:
  1. Update `[workspace.package] version` in `Cargo.toml` and move `[Unreleased]` entries into a dated section in [CHANGELOG.md](CHANGELOG.md).
  2. Push an annotated tag matching `v*.*.*` (e.g. `git tag -a v0.1.0 -m "Release v0.1.0" && git push origin v0.1.0`), which triggers `.github/workflows/release.yml` to verify, build/push multi-arch GHCR container images, and publish the GitHub Release.

---

## 6. Code of Conduct & Security

- Please read and follow our [Code of Conduct](CODE_OF_CONDUCT.md).
- **Do not open public issues for security vulnerabilities.** Follow [SECURITY.md](SECURITY.md) for responsible disclosure.

---

## 7. Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository, as defined in the Apache-2.0 license, is dual-licensed under **Apache-2.0** and **MIT**, without any additional terms or conditions.

