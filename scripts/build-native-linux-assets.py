#!/usr/bin/env python3
"""Build the five Linux Rust assets with a pinned GLIBC baseline.
Uses a fresh private build directory on the native host; no host package changes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "scripts/build-native-linux-assets.py"
POLICY = "scripts/native-linux-build-policy.json"
ABI = "scripts/check-native-linux-abi.py"
CRATES = ("drlink-egress", "drlink-mcp-runtime", "drlink-mcp-server")
INPUTS = (SCRIPT, POLICY, ABI, *(f"native/{crate}/{name}"
          for crate in CRATES for name in ("Cargo.toml", "Cargo.lock", "src")))
ASSETS = {"drlink-egress-worker": ("drlink-egress", 0o755),
          "drlink-relay": ("drlink-egress", 0o755),
          "libdrlink_egress.so": ("drlink-egress", 0o644),
          "libdrlink_mcp_runtime.so": ("drlink-mcp-runtime", 0o644),
          "drlink-mcp-server": ("drlink-mcp-server", 0o755)}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*argv, **kwargs):
    return subprocess.run([str(a) for a in argv], cwd=ROOT, check=True, **kwargs)


def git(*argv):
    return run("git", *argv, text=True, stdout=subprocess.PIPE).stdout.strip()


def build(target, archive, offline):
    policy = json.loads((ROOT / POLICY).read_text())
    if git("status", "--porcelain", "--untracked-files=all", "--", *INPUTS):
        raise ValueError("native build inputs must be committed")
    head = git("rev-parse", "HEAD")
    rust = run("rustc", "+" + policy["rustc"], "-vV", text=True,
               stdout=subprocess.PIPE).stdout
    fields = dict(line.split(": ", 1) for line in rust.splitlines() if ": " in line)
    if fields.get("release") != policy["rustc"]:
        raise ValueError("pinned rustc mismatch")
    host = platform.machine()
    if sys.platform != "linux" or host not in policy["archives"]:
        raise ValueError("unsupported Linux build host")
    zig_version = policy["zig"]
    name = f"zig-{host}-linux-{zig_version}"
    expected = policy["archives"][host]["sha256"]
    with tempfile.TemporaryDirectory(prefix="drlink-native-linux-") as tmp:
        work = Path(tmp)
        tarball = work / "zig.tar.xz"
        if archive:
            shutil.copyfile(archive, tarball)
        else:
            run("curl", "--fail", "--silent", "--show-error", "--location",
                "--proto", "=https", "--proto-redir", "=https",
                # A full pinned archive is ~49 MB; transient slow transfer
                # is not an ABI failure. Bound both retries and total wall time.
                "--connect-timeout", "15", "--max-time", "420",
                "--retry", "2", "--retry-delay", "2", "--retry-max-time", "900",
                f"https://ziglang.org/download/{zig_version}/{name}.tar.xz",
                "-o", tarball, timeout=1000)
        if digest(tarball) != expected:
            raise ValueError("Zig archive checksum mismatch")
        run("tar", "-xJf", tarball, "-C", work)
        zig = work / name / "zig"
        if run(zig, "version", text=True, stdout=subprocess.PIPE).stdout.strip() != zig_version:
            raise ValueError("Zig version mismatch")
        arch = target.split("-")[0]
        zig_target = f"{arch}-linux-gnu.{policy['glibc']}"
        linker = work / "linker"
        linker.write_text("#!/bin/sh\nexec " + shlex.quote(str(zig)) +
                          " cc -target " + zig_target + ' "$@"\n')
        linker.chmod(0o700)
        # C and assembly in dependencies get the same compiler and baseline.
        # Their own --target names the Rust triple, which Zig does not know.
        compiler, archiver = work / "cc", work / "ar"
        compiler.write_text("#!/bin/sh\nfor a do shift; case $a in --target=*) ;; *) set -- \"$@\" \"$a\" ;; esac; done\n"
                            "exec " + shlex.quote(str(zig)) + " cc -target " + zig_target + ' "$@"\n')
        archiver.write_text("#!/bin/sh\nexec " + shlex.quote(str(zig)) + ' ar "$@"\n')
        for wrapper in (compiler, archiver):
            wrapper.chmod(0o700)
        env = dict(os.environ)
        # A fresh target dir and explicit Cargo linker prevent reuse of
        # outputs linked on the host's newer libc. Reject compiler wrappers
        # and flags from the ambient environment for this package build.
        for key in list(env):
            if (key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC",
                        "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTFLAGS",
                        "CARGO_BUILD_TARGET", "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER",
                        "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
                    or key.startswith(("CARGO_TARGET_", "CC", "AR", "CFLAGS", "TARGET_", "HOST_"))):
                env.pop(key)
        env.update(CARGO_TARGET_DIR=str(work / "cargo"), CARGO_INCREMENTAL="0",
                   CARGO_BUILD_JOBS="4", ZIG_GLOBAL_CACHE_DIR=str(work / "zig-global"),
                   ZIG_LOCAL_CACHE_DIR=str(work / "zig-local"))
        env["CARGO_TARGET_" + target.upper().replace("-", "_") + "_LINKER"] = str(linker)
        env["CC_" + target.replace("-", "_")] = str(compiler)
        env["AR_" + target.replace("-", "_")] = str(archiver)
        # Explicit encoded Rust flags take precedence over Cargo config
        # rustflags and ensure the target linker is the pinned wrapper.
        env["CARGO_ENCODED_RUSTFLAGS"] = "-Clinker=" + str(linker)
        for crate in CRATES:
            run("cargo", "+" + policy["rustc"], "build", "--release", "--locked",
                *(["--offline"] if offline else []), "--target", target,
                "--manifest-path", f"native/{crate}/Cargo.toml", env=env)
        staged = work / "package" / "lib/native" / target
        staged.mkdir(parents=True)
        for asset, (_, mode) in ASSETS.items():
            src = work / "cargo" / target / "release" / asset
            run(zig, "objcopy", "--strip-all", src, staged / asset)
            (staged / asset).chmod(mode)
        run(sys.executable, ROOT / ABI, "--root", work / "package",
            "--target", target, "--max-glibc", policy["glibc"])
        # Check inputs again before binding the records to the source commit.
        if git("rev-parse", "HEAD") != head or git(
                "status", "--porcelain", "--untracked-files=all", "--", *INPUTS):
            raise ValueError("native build inputs changed during build")
        common = dict(schema=1, source_head=head, target=target, rustc=policy["rustc"],
                      linker="zig cc", linker_version=zig_version,
                      glibc_baseline=policy["glibc"], linker_target=zig_target,
                      linker_archive_sha256=expected, linker_host=host,
                      build_script=digest(ROOT / SCRIPT), build_policy=digest(ROOT / POLICY),
                      abi_audit=digest(ROOT / ABI))
        runtime = dict(common, cargo_locks={c: digest(ROOT / "native" / c / "Cargo.lock")
                       for c in CRATES[:2]},
                       executables={n: digest(staged / n) for n in ("drlink-egress-worker", "drlink-relay")},
                       libraries={n: digest(staged / n) for n in ASSETS if n.endswith(".so")})
        mcp_src = ("native/drlink-mcp-server/Cargo.toml", "native/drlink-mcp-server/Cargo.lock",
                   "native/drlink-mcp-runtime/src/file_ops.rs",
                   *(p.relative_to(ROOT).as_posix() for p in
                     sorted((ROOT / "native/drlink-mcp-server/src").rglob("*.rs"))))
        mcp = dict(common, cargo_lock=digest(ROOT / mcp_src[1]),
                   sources={r: digest(ROOT / r) for r in mcp_src},
                   binary=digest(staged / "drlink-mcp-server"))
        for filename, record in (("runtime-build.json", runtime), ("mcp-server-build.json", mcp)):
            (staged / filename).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
            (staged / filename).chmod(0o644)
        out = ROOT / "lib/native" / target
        out.mkdir(parents=True, exist_ok=True)
        if out.is_symlink() or out.parent.is_symlink():
            raise ValueError("untrusted native output directory")
        for path in staged.iterdir():
            # Replace an existing file, never follow an output symlink.
            replacement = out / (path.name + ".native-build-tmp")
            if replacement.exists() or replacement.is_symlink():
                raise ValueError("stale native build temporary path")
            shutil.copy2(path, replacement)
            os.replace(replacement, out / path.name)
    print("NATIVE_LINUX_ASSETS=PASS target=" + target + " source_head=" + head)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=(
        "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"))
    parser.add_argument("--zig-archive", type=Path, help="local archive; same pinned hash required")
    parser.add_argument("--offline", action="store_true", help="use cached locked Cargo dependencies")
    args = parser.parse_args()
    try:
        build(args.target, args.zig_archive, args.offline)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("NATIVE_LINUX_BUILD_ERROR=" + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
