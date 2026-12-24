#!/usr/bin/env python3
"""Read-only ELF compatibility audit for the shipped Linux Rust packages.

This is a necessary GLIBC compatibility check, not an installed-system test.
It never executes the inspected binaries, loads them, or changes the host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "x86_64-unknown-linux-gnu": "Advanced Micro Devices X86-64",
    "aarch64-unknown-linux-gnu": "AArch64",
}
ASSETS = ("drlink-egress-worker", "drlink-relay", "drlink-mcp-server",
          "libdrlink_egress.so", "libdrlink_mcp_runtime.so")
VERSION_RE = re.compile(r"\d+\.\d+(?:\.\d+)?")
NEEDED_RE = re.compile(r"\bName:\s+(GLIBC_\S+)")


def version_tuple(value):
    if not VERSION_RE.fullmatch(value):
        raise ValueError("invalid numeric GLIBC version: " + value)
    return tuple(int(part) for part in value.split("."))


def inspect_elf(path, target, limit):
    if not path.is_file() or path.is_symlink():
        raise ValueError("missing or non-regular package asset: " + str(path))
    result = subprocess.run(
        ["readelf", "-W", "-h", "--version-info", str(path)],
        check=True, capture_output=True, text=True, timeout=15,
        env=dict(os.environ, LC_ALL="C"),
    )
    header = result.stdout.split("Version symbols section", 1)[0]
    machine = re.search(r"^\s*Machine:\s*(.+)$", header, re.M)
    if (not machine or machine.group(1).strip() != TARGETS[target]
            or not re.search(r"^\s*Class:\s*ELF64\s*$", header, re.M)):
        raise ValueError("ELF target mismatch: " + str(path))
    # Do not mistake a version *definition* or symbol table for an import.
    needs = result.stdout.partition("Version needs section")[2]
    if not needs:
        raise ValueError("missing ELF version-needs section: " + str(path))
    imports = sorted(set(NEEDED_RE.findall(needs)))
    numeric = [name[6:] for name in imports if VERSION_RE.fullmatch(name[6:])]
    unknown = sorted(set(imports) - {"GLIBC_" + value for value in numeric})
    if not numeric:
        raise ValueError("no numeric GLIBC requirements: " + str(path))
    required = max(numeric, key=version_tuple)
    excessive = sorted((value for value in numeric
                        if version_tuple(value) > version_tuple(limit)), key=version_tuple)
    return {
        "target": target, "asset": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "max_required_glibc": required,
        "above_baseline": excessive,
        "unclassified_glibc_imports": unknown,
        "status": "INCOMPATIBLE" if excessive or unknown else "ABI_BASELINE_PASS",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--target", choices=sorted(TARGETS))
    parser.add_argument("--max-glibc", default="2.28")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        version_tuple(args.max_glibc)
        rows = [inspect_elf(args.root / "lib/native" / target / name,
                            target, args.max_glibc)
                for target in ([args.target] if args.target else sorted(TARGETS))
                for name in ASSETS]
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("NATIVE_LINUX_ABI_AUDIT_ERROR=" + str(exc), file=sys.stderr)
        return 2
    passed = all(row["status"] == "ABI_BASELINE_PASS" for row in rows)
    status = "PASS" if passed else "INCOMPATIBLE"
    if args.json:
        print(json.dumps({"baseline": args.max_glibc, "status": status, "assets": rows},
                         indent=2, sort_keys=True))
    else:
        for row in rows:
            print(f'{row["target"]}/{row["asset"]}: GLIBC {row["max_required_glibc"]} '
                  f'{row["status"]}')
        print(f"NATIVE_LINUX_ABI_BASELINE={status} max_glibc={args.max_glibc}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
