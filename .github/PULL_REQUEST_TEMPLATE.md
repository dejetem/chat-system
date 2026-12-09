## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (`fix`)
- [ ] New feature (`feat`)
- [ ] Performance improvement (`perf`)
- [ ] Refactor / chore (`refactor` / `chore`)
- [ ] Documentation (`docs`)
- [ ] Infrastructure / deployment (`ci` / `deploy`)

## Verification Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings
- [ ] `cargo test --workspace` passes
- [ ] Added/updated unit or integration tests covering the change
- [ ] Preserved E2EE ciphertext-only handling, secret redaction, and `protocol` zero-networking invariants
- [ ] Updated relevant docs / manifests / `.env.example` if configuration changed

