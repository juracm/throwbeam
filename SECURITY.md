# Security Policy

## Supported Versions

Security fixes apply to the latest release on the default branch:

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using GitHub's **Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a vulnerability"):

- https://github.com/juracm/throwbeam/security/advisories/new

Helpful information to include:

1. A clear description of the vulnerability and the affected crate/component (`throwbeam-core`, `throwbeam-linux`, `throwbeam-cli`, or `throwbeam-gui`).
2. Minimal reproduction steps, sample input, or a proof of concept.
3. Environment details (`throwbeam-cli doctor --bundle` output if relevant — note that `doctor` automatically redacts usernames, home paths, hostnames, MAC addresses, LAN IPs, tokens, and keys).

## Best-Effort Maintenance

ThrowBeam is maintained by a single developer alongside a full-time job. Security reports are reviewed and addressed on a **best-effort basis as time allows**, with **no guaranteed response, triage, or fix timeline**.

Please give reasonable notice before publicly disclosing vulnerability details so a fix can be prepared when possible.
