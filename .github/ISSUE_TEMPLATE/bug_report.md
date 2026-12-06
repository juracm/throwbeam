---
name: Bug report
about: Report a bug in ThrowBeam (throwbeam-core, throwbeam-linux, throwbeam-cli, or throwbeam-gui)
title: "[bug] "
labels: bug
assignees: ""
---

## Summary
A clear and concise description of what happened and what you expected to happen.

## Steps to Reproduce
1. Command or UI action (e.g., `throwbeam-cli cast --monitor`, `throwbeam-gui --controls`, etc.):
2. Capture mode (`Monitor` / `Single Window` / `Virtual Display`) & audio target:
3. Receiver model and firmware (e.g., Apple TV 4K / tvOS version, AirPlay 2 Smart TV):

## Privacy-Redacted Diagnostic Bundle
Please run `throwbeam-cli doctor --bundle` (or click **Copy Doctor Bundle** inside the Control Sheet's Stream Diagnostics drawer) and paste the output below. It automatically scrubs usernames, home paths, hostnames, Wi-Fi SSIDs/BSSIDs, MAC addresses, private LAN IPs, `.local` hostnames, portal tokens, and keys.

```text
<!-- Paste output of: throwbeam-cli doctor --bundle -->
```

## Logs / Error Output
If applicable, paste relevant terminal logs (with any remaining personal network details removed):

```text
<!-- Paste logs here -->
```

## Additional Context
- Does `throwbeam-cli cast --demo-sink --monitor --duration-secs 5` reproduce the issue without receiver hardware?
- Any relevant compositor, firewall (UFW/firewalld), VA-API driver, or PipeWire notes:
