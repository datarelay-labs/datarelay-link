#!/usr/bin/env python3
"""Verify target runtime asset hashes and that native sources have not drifted."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin"}
CRATES = (
    "native/drlink-egress/Cargo.toml",
    "native/drlink-egress/Cargo.lock",
    "native/drlink-egress/src",
    "native/drlink-mcp-runtime/Cargo.toml",
    "native/drlink-mcp-runtime/Cargo.lock",
    "native/drlink-mcp-runtime/src",
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, check=False)


LINUX_BUILD_INPUTS = ("scripts/build-native-linux-assets.py",
                      "scripts/native-linux-build-policy.json",
                      "scripts/check-native-linux-abi.py")

def verify_linux_build(record, target, source_head):
    policy = json.loads((ROOT / LINUX_BUILD_INPUTS[1]).read_text())
    host = record.get("linker_host")
    expected = {
        "build_script": digest(ROOT / LINUX_BUILD_INPUTS[0]),
        "build_policy": digest(ROOT / LINUX_BUILD_INPUTS[1]),
        "abi_audit": digest(ROOT / LINUX_BUILD_INPUTS[2]),
        "rustc": policy["rustc"], "linker": "zig cc", "linker_version": policy["zig"],
        "glibc_baseline": policy["glibc"],
        "linker_target": target.split("-")[0] + "-linux-gnu." + policy["glibc"],
    }
    if not isinstance(host, str) or host not in policy["archives"]:
        raise SystemExit(f"ERROR: unrecognized native linker host: {target}")
    expected["linker_archive_sha256"] = policy["archives"][host]["sha256"]
    if any(record.get(key) != value for key, value in expected.items()):
        raise SystemExit(f"ERROR: native Linux linker/build policy provenance mismatch: {target}")
    if git("diff", "--quiet", source_head, "HEAD", "--", *LINUX_BUILD_INPUTS).returncode:
        raise SystemExit(f"ERROR: Linux build recipe changed since build: {target}")
    dirty = git("status", "--porcelain", "--untracked-files=all", "--", *LINUX_BUILD_INPUTS)
    if dirty.returncode or dirty.stdout:
        raise SystemExit(f"ERROR: Linux build recipe has working-tree changes: {target}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--target",
        choices=sorted(REQUIRED),
        help="verify only this freshly built target package (CI matrix use)",
    )
    args = parser.parse_args()
    native_root = ROOT / "lib/native"
    records = ([native_root / args.target / "runtime-build.json"] if args.target
               else sorted(native_root.glob("*/runtime-build.json")))
    records = [path for path in records if path.is_file()]
    if args.target and not records:
        print(f"ERROR: packaged Rust runtime target missing: {args.target}", file=sys.stderr)
        return 1
    targets = {record.parent.name for record in records}
    missing = REQUIRED - targets if not args.target else set()
    if missing:
        print("ERROR: packaged Rust runtime target(s) missing: " + ", ".join(sorted(missing)), file=sys.stderr)
        return 1
    for record_path in records:
        if record_path.is_symlink() or record_path.parent.is_symlink():
            raise SystemExit(f"ERROR: symbolic link in native runtime package: {record_path}")
        record = json.loads(record_path.read_text(encoding="utf-8"))
        target_dir = record_path.parent
        target = target_dir.name
        if (not isinstance(record, dict) or type(record.get("schema")) is not int
                or record["schema"] != 1 or record.get("rustc") != "1.75.0"):
            raise SystemExit(f"ERROR: invalid native runtime schema/toolchain: {record_path}")
        if record.get("target") != target:
            raise SystemExit(f"ERROR: target mismatch in {record_path}")
        source_head = record.get("source_head", "")
        if (not isinstance(source_head, str) or not re.fullmatch(r"[0-9a-f]{40}", source_head)
                or git("cat-file", "-e", f"{source_head}^{{commit}}").returncode != 0):
            raise SystemExit(f"ERROR: source HEAD is unavailable in {record_path}")
        if git("merge-base", "--is-ancestor", source_head, "HEAD").returncode != 0:
            raise SystemExit(f"ERROR: runtime source HEAD is not an ancestor of repository HEAD: {target}")
        if git("diff", "--quiet", source_head, "HEAD", "--", *CRATES).returncode != 0:
            raise SystemExit(f"ERROR: Rust source changed since native runtime build: {target}")
        dirty = git("status", "--porcelain", "--untracked-files=all", "--", *CRATES)
        if dirty.returncode != 0 or dirty.stdout:
            raise SystemExit(
                f"ERROR: native Rust build inputs have working-tree changes: {target}"
            )
        for crate, rel in (("drlink-egress", "native/drlink-egress/Cargo.lock"),
                           ("drlink-mcp-runtime", "native/drlink-mcp-runtime/Cargo.lock")):
            if record.get("cargo_locks", {}).get(crate) != digest(ROOT / rel):
                raise SystemExit(f"ERROR: Cargo.lock provenance mismatch: {target}/{crate}")
        if target.endswith("-linux-gnu"):
            verify_linux_build(record, target, source_head)
        elif record.get("build_script") != digest(ROOT / "scripts/build-native-runtime-assets.sh"):
            raise SystemExit(f"ERROR: native build script provenance mismatch: {target}")
        libraries = record.get("libraries", {})
        expected_ext = ".dylib" if target.endswith("apple-darwin") else ".so"
        required_names = {"libdrlink_egress" + expected_ext,
                          "libdrlink_mcp_runtime" + expected_ext}
        if not isinstance(libraries, dict) or set(libraries) != required_names:
            raise SystemExit(f"ERROR: native library inventory incomplete: {target}")
        executables = record.get("executables", {})
        expected_executables = {"drlink-egress-worker", "drlink-relay"} if target.endswith("-linux-gnu") else set()
        if not isinstance(executables, dict) or set(executables) != expected_executables:
            raise SystemExit(f"ERROR: native executable inventory mismatch: {target}")
        for name, expected in executables.items():
            asset = target_dir / name
            if (not asset.is_file() or asset.is_symlink()
                    or not asset.stat().st_mode & 0o111 or digest(asset) != expected):
                raise SystemExit(f"ERROR: native executable checksum or mode mismatch: {asset}")
        for name, expected in libraries.items():
            asset = target_dir / name
            if not asset.is_file() or asset.is_symlink() or digest(asset) != expected:
                raise SystemExit(f"ERROR: native library checksum mismatch: {asset}")
    mode = "target" if args.target else "all"
    print("NATIVE_RUNTIME_ASSET_PROVENANCE=PASS mode=" + mode + " targets=" + ",".join(sorted(targets)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
