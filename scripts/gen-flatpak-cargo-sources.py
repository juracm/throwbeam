#!/usr/bin/env python3
# Copyright (c) 2026 juracm
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate deterministic offline Flatpak cargo-sources.json from Cargo.lock.

Uses only the Python 3.11+ standard library (zero pip dependencies) and emits
the exact flatpak-cargo-generator source layout consumed by flatpak-builder.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
CRATE_DOWNLOAD_URL = "https://static.crates.io/crates/{name}/{name}-{version}.crate"
VENDOR_DIR = "cargo/vendor"
CARGO_CONFIG_TOML = (
    "[source.crates-io]\n"
    'replace-with = "vendored-sources"\n'
    "\n"
    "[source.vendored-sources]\n"
    f'directory = "{VENDOR_DIR}"\n'
)


def is_sha256_hex(value: str) -> bool:
    return len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def generate_sources(lockfile_path: Path) -> list[dict[str, Any]]:
    raw = lockfile_path.read_text(encoding="utf-8")
    data = tomllib.loads(raw)

    packages = data.get("package")
    if not isinstance(packages, list):
        raise ValueError(f"{lockfile_path}: missing [[package]] array")

    crates: dict[tuple[str, str], str] = {}
    for pkg in packages:
        if not isinstance(pkg, dict):
            raise ValueError(f"{lockfile_path}: invalid package entry: {pkg!r}")

        name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            raise ValueError(f"{lockfile_path}: package missing name or version: {pkg!r}")

        source = pkg.get("source")
        if source is None:
            # Local workspace member crate; supplied directly by the repo source.
            continue

        if source != CRATES_IO_SOURCE:
            raise ValueError(
                f"{lockfile_path}: unsupported source for {name} {version}: {source!r} "
                f"(only {CRATES_IO_SOURCE!r} is supported)"
            )

        checksum = pkg.get("checksum")
        if not isinstance(checksum, str) or not is_sha256_hex(checksum):
            raise ValueError(
                f"{lockfile_path}: invalid or missing SHA-256 checksum for {name} {version}"
            )
        checksum = checksum.lower()

        key = (name, version)
        existing = crates.get(key)
        if existing is not None and existing != checksum:
            raise ValueError(
                f"{lockfile_path}: conflicting checksums for {name} {version}: "
                f"{existing} vs {checksum}"
            )
        crates[key] = checksum

    if not crates:
        raise ValueError(f"{lockfile_path}: no crates.io packages found")

    sources: list[dict[str, Any]] = []
    for name, version in sorted(crates):
        checksum = crates[(name, version)]
        dest = f"{VENDOR_DIR}/{name}-{version}"
        sources.append(
            {
                "type": "archive",
                "archive-type": "tar-gzip",
                "url": CRATE_DOWNLOAD_URL.format(name=name, version=version),
                "sha256": checksum,
                "dest": dest,
            }
        )
        sources.append(
            {
                "type": "inline",
                "contents": json.dumps(
                    {"files": {}, "package": checksum},
                    sort_keys=True,
                ),
                "dest": dest,
                "dest-filename": ".cargo-checksum.json",
            }
        )

    sources.append(
        {
            "type": "inline",
            "contents": CARGO_CONFIG_TOML,
            "dest": ".cargo",
            "dest-filename": "config.toml",
        }
    )
    return sources


def main(argv: list[str]) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Generate packaging/flatpak/cargo-sources.json from Cargo.lock."
    )
    parser.add_argument(
        "--lockfile",
        type=Path,
        default=repo_root / "Cargo.lock",
        help="Path to Cargo.lock (default: <repo>/Cargo.lock)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "packaging" / "flatpak" / "cargo-sources.json",
        help="Output JSON path (default: <repo>/packaging/flatpak/cargo-sources.json)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if the existing output file does not match Cargo.lock",
    )
    args = parser.parse_args(argv)

    sources = generate_sources(args.lockfile)
    rendered = json.dumps(sources, indent=2) + "\n"
    crate_count = (len(sources) - 1) // 2

    if args.check:
        if not args.output.is_file():
            print(f"error: {args.output} does not exist", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            print(
                f"error: {args.output} is out of date with {args.lockfile}; "
                "run 'python3 scripts/gen-flatpak-cargo-sources.py'",
                file=sys.stderr,
            )
            return 1
        print(f"ok: {args.output} matches {args.lockfile} ({crate_count} crates)")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"wrote {args.output} ({crate_count} crates, {len(sources)} Flatpak source entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
