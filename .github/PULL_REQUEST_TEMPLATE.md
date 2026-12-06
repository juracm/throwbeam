## Summary
Brief description of what this PR changes and why.

## Changes
-
-

## Verification
- [ ] `cargo test --workspace --all-features --locked`
- [ ] `cargo test -p throwbeam-core --no-default-features --locked`
- [ ] `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`
- [ ] `cargo check --workspace --examples --benches --all-features --locked`
- [ ] `cargo deny check advisories bans licenses sources`
- [ ] Hardware or `--demo-sink` loopback smoke test (if touching capture/encode/streaming)

## Clean-Room & Licensing Checklist
- [ ] All third-party dependencies remain strictly permissive (`deny.toml` passes with zero external GPL/LGPL/AGPL additions) and contribution is licensed under `GPL-3.0-or-later`
- [ ] No patent-encumbered codec bundling, proprietary blobs, or DRM circumvention
- [ ] No personal paths, real LAN IPs, real MAC addresses, or credentials introduced in code, tests, or docs
- [ ] Protocol or pipeline doc changes updated under `docs/protocol-specs/` if wire behavior changed
