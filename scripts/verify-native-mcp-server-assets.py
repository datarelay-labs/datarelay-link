#!/usr/bin/env python3
"""Verify Linux Rust Native MCP server binary provenance."""
from __future__ import annotations
import argparse, hashlib, json, re, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"}
SOURCES = ("native/drlink-mcp-server/Cargo.toml", "native/drlink-mcp-server/Cargo.lock",
           "native/drlink-mcp-server/src/main.rs", "native/drlink-mcp-server/src/control_transport.rs",
           "native/drlink-mcp-server/src/file_worker.rs", "native/drlink-mcp-runtime/src/file_ops.rs")
SOURCE_TREE = (*SOURCES[:2], "native/drlink-mcp-server/src", "native/drlink-mcp-runtime/src/file_ops.rs")
def digest(path: Path) -> str: return hashlib.sha256(path.read_bytes()).hexdigest()
def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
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
    parser.add_argument("--target", choices=sorted(REQUIRED))
    args = parser.parse_args()
    native = ROOT / "lib/native"
    records = [native / args.target / "mcp-server-build.json"] if args.target else sorted(native.glob("*/mcp-server-build.json"))
    records = [p for p in records if p.is_file()]
    if args.target and not records:
        raise SystemExit(f"ERROR: packaged Rust MCP server target missing: {args.target}")
    targets = {p.parent.name for p in records}
    if not args.target and REQUIRED - targets:
        raise SystemExit("ERROR: packaged Rust MCP server target(s) missing: " + ", ".join(sorted(REQUIRED - targets)))
    for record_path in records:
        if record_path.is_symlink() or record_path.parent.is_symlink():
            raise SystemExit(f"ERROR: symbolic link in native MCP package: {record_path}")
        record = json.loads(record_path.read_text(encoding="utf-8"))
        target = record_path.parent.name
        if (not isinstance(record, dict) or type(record.get("schema")) is not int
                or record["schema"] != 1 or record.get("rustc") != "1.75.0"):
            raise SystemExit(f"ERROR: invalid Rust MCP server schema/toolchain: {record_path}")
        source_head = record.get("source_head", "")
        if (record.get("target") != target or not isinstance(source_head, str)
                or not re.fullmatch(r"[0-9a-f]{40}", source_head)
                or git("cat-file", "-e", f"{source_head}^{{commit}}").returncode):
            raise SystemExit(f"ERROR: invalid Rust MCP server build provenance: {record_path}")
        if git("merge-base", "--is-ancestor", source_head, "HEAD").returncode:
            raise SystemExit(f"ERROR: source HEAD is not an ancestor: {target}")
        if git("diff", "--quiet", source_head, "HEAD", "--", *SOURCE_TREE).returncode:
            raise SystemExit(f"ERROR: Rust MCP server source changed since build: {target}")
        dirty = git("status", "--porcelain", "--untracked-files=all", "--", *SOURCE_TREE)
        if dirty.returncode != 0 or dirty.stdout:
            raise SystemExit(f"ERROR: Rust MCP server build inputs are dirty: {target}")
        verify_linux_build(record, target, source_head)
        if record.get("cargo_lock") != digest(ROOT / SOURCES[1]):
            raise SystemExit(f"ERROR: Rust MCP server build inputs changed: {target}")
        expected_sources = set(SOURCES) | {
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / "native/drlink-mcp-server/src").rglob("*.rs")
        }
        if not set(SOURCES).issubset(expected_sources) or record.get("sources") != {
            path: digest(ROOT / path) for path in expected_sources
        }:
            raise SystemExit(f"ERROR: Rust MCP server source checksums mismatch: {target}")
        binary = record_path.parent / "drlink-mcp-server"
        if (not binary.is_file() or binary.is_symlink()
                or not binary.stat().st_mode & 0o111 or digest(binary) != record.get("binary")):
            raise SystemExit(f"ERROR: Rust MCP server binary checksum/mode mismatch: {binary}")
    print("NATIVE_MCP_SERVER_PROVENANCE=PASS targets=" + ",".join(sorted(targets)))
    return 0
if __name__ == "__main__": raise SystemExit(main())
