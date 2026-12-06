# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the default branch:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Attack Surface & Threat Model

ThrowBeam parses untrusted local-network traffic and interfaces with native Linux system libraries:

- **LAN Protocol Parsing (`throwbeam-core`):** Multicast DNS (`224.0.0.251:5353`), unicast `GET /info` binary plists (`bplist00`), RTSP responses, HomeKit HAP TLV8 / SRP-6a / X25519 / Ed25519 / ChaCha20-Poly1305 handshakes, and UDP NACK / NTP timing datagrams.
- **Credential & Portal Token Storage:** Long-term Ed25519 pairing credentials (`~/.config/throwbeam/credentials.json`) and per-mode Wayland ScreenCast restore tokens (`$XDG_STATE_HOME/throwbeam/portal_restore_token_*`), written atomically with `0600` permissions.
- **Native Linux FFI (`throwbeam-linux`):** Runtime-loaded VA-API (`libva.so.2`, `libva-drm.so.2`), Cisco `libopenh264.so`, and PipeWire `DMA-BUF` / audio bindings (`pipewire-sys`, `libspa-sys`).

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using GitHub's **Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a vulnerability") on the repository:

- https://github.com/juracm/throwbeam/security/advisories/new

Please include:

1. A clear description of the vulnerability and affected crate/component (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, or `throwbeam-gui`).
2. Minimal reproduction steps, malformed packet/input payload, or proof-of-concept.
3. Environment details (`throwbeam-cli doctor --bundle` output if relevant — note that `doctor` automatically redacts personal paths, hostnames, MACs, LAN IPs, tokens, and keys).

### Response Expectations

- **Acknowledgement:** Within 72 hours of receiving your report.
- **Triage & Fix:** Confirmed vulnerabilities are prioritized for a coordinated patch and advisory release. We ask for reasonable coordinated disclosure before publishing exploit details.
