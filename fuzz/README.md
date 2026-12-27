# ThrowBeam Hostile-LAN Fuzz Targets (`cargo-fuzz`)

This standalone `cargo-fuzz` package exercises `throwbeam-core`'s pure `sans-I/O`
network parsers and encoders against arbitrary untrusted LAN inputs without adding
`libfuzzer-sys` to the main Cargo workspace (`[workspace]` keeps it isolated from
normal `cargo test` / `cargo clippy` / `cargo deny` builds).

## Targets

| Target | Module Exercised | Focus |
| :--- | :--- | :--- |
| `bplist` | `throwbeam_core::bplist` | `bplist00` DAG/node/memory-budget parser + round-trip encoder |
| `tlv8` | `throwbeam_core::airplay2::tlv8` | HomeKit HAP TLV8 coalescing decoder + encoder |
| `http` | `throwbeam_core::airplay2::http`, `discovery` | Incremental HTTP/RTSP stream decoder (single-shot + chunked) & `GET /info` |
| `mdns` | `throwbeam_core::discovery` | RFC 6762 mDNS packet parser, DNS compression pointers, `MdnsRecordCache` |
| `ntp` | `throwbeam_core::airplay2::ntp`, `ptp` | `0xD2`/`0xD3` NTP timing packets, `NtpTimingMachine`, `0xD4` `TimeAnnounce` |
| `ptp` | `throwbeam_core::airplay2::ptp` | `0xD7` PTP / `0xD4` NTP `TimeAnnounce` unpackers & `TimingClock` headers |
| `dmap` | `throwbeam_core::airplay2::dmap` | DMAP/DAAP Now Playing metadata encoder, field sanitization, progress formatting |

## Running Locally

Requires a nightly Rust toolchain and `cargo-fuzz`:

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run --fuzz-dir fuzz bplist -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz tlv8 -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz http -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz mdns -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz ntp -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz ptp -- -max_total_time=60
cargo +nightly fuzz run --fuzz-dir fuzz dmap -- -max_total_time=60
```

Deterministic regression tests for hostile-LAN edge cases also run on every PR in
`throwbeam-core` (`cargo test -p throwbeam-core --all-features --locked`).
