# Security Policy

## Supported Versions

Security fixes apply to the latest release on the default branch:

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `0.1.x` – `0.2.x` | No (superseded by `0.3.x`) |

## Verifying Releases

Every tagged ThrowBeam release publishes a combined `SHA256SUMS.txt`, a deterministic CycloneDX Software Bill of Materials (`throwbeam_<version>_sbom.cdx.json`), and signed **SLSA Build Provenance** attestations generated in GitHub Actions via Sigstore OIDC (`actions/attest-build-provenance`).

### 1. Verify SLSA Build Provenance (`gh attestation verify`)

Using the [GitHub CLI](https://cli.github.com/), verify that a downloaded `.deb`, `.rpm`, `.flatpak`, `SHA256SUMS.txt`, or SBOM artifact was built directly from this repository's release workflow:

```bash
gh attestation verify <artifact-file> --repo juracm/throwbeam
```

For example:

```bash
gh attestation verify throwbeam_0.3.0_amd64.deb --repo juracm/throwbeam
gh attestation verify throwbeam-0.3.0-1.x86_64.rpm --repo juracm/throwbeam
gh attestation verify throwbeam_0.3.0_x86_64.flatpak --repo juracm/throwbeam
gh attestation verify throwbeam_0.3.0_sbom.cdx.json --repo juracm/throwbeam
```

### 2. Verify SHA-256 Checksums (`SHA256SUMS.txt`)

Download `SHA256SUMS.txt` alongside your release package (optionally verifying `SHA256SUMS.txt` with `gh attestation verify` first) and check file integrity locally:

```bash
curl -fsSLO https://github.com/juracm/throwbeam/releases/download/v<version>/SHA256SUMS.txt
gh attestation verify SHA256SUMS.txt --repo juracm/throwbeam
sha256sum -c --ignore-missing SHA256SUMS.txt
```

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
