# Security Policy

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability** in this repository) or contact the repository maintainers directly with:
- A clear description of the vulnerability and affected crate/component
- Minimal steps to reproduce (or a failing test case)
- Potential impact (e.g. auth bypass, DoS/memory exhaustion, secret leakage, RBAC escalation)

We aim to acknowledge reports within **48 hours** and provide a remediation timeline after triage.

## Security Scope

Areas of particular security sensitivity in this repository include:
- Binary protocol framing and bounds validation (`crates/protocol`, `crates/server/src/framed.rs`)
- JWT signature/issuer/subject validation and RBAC enforcement (`crates/auth`, `crates/server/src/connection.rs`)
- TLS termination and PROXY protocol v2 IP handling (`crates/server/src/tls.rs`, `crates/server/src/proxy_protocol.rs`)
- Rate limiting, connection caps, and backpressure protections (`crates/server/src/rate_limit.rs`, `crates/server/src/server.rs`)
- Secret redaction, S3 SigV4 key validation, and GDPR erasure (`crates/config`, `crates/storage`)

