#!/usr/bin/env python3
"""Bind run-logs evidence to a product candidate without entering its artifacts.

The JSON file is deliberately written under run-logs/ (excluded from the
product checksum/SBOM inventory). Its SHA-256 is the independent evidence
manifest digest; the JSON binds each evidence file to an explicit candidate
commit. The manifest never hashes itself.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--output", default="run-logs/evidence-manifest.json")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F]{40}", args.candidate_sha):
        parser.error("--candidate-sha must be a full 40-character commit SHA")

    root = Path(__file__).resolve().parent.parent
    candidate = args.candidate_sha.lower()
    try:
        subprocess.run(
            ["git", "-C", str(root), "cat-file", "-e", candidate + "^{commit}"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        parser.error("candidate commit is not present in this repository")

    out = Path(args.output)
    if not out.is_absolute():
        out = root / out
    try:
        rel_out = out.resolve(strict=False).relative_to(root).as_posix()
    except ValueError:
        parser.error("output must be inside the repository")
    if not rel_out.startswith("run-logs/"):
        parser.error("output must be under run-logs/ so it stays outside product artifacts")

    evidence_root = root / "run-logs"
    files = []
    if evidence_root.exists():
        for path in sorted(evidence_root.rglob("*")):
            if path == out:
                continue
            if path.is_symlink():
                parser.error("symlinks are not valid evidence files: %s" % path.relative_to(root))
            if path.is_file():
                files.append(
                    {
                        "path": path.relative_to(root).as_posix(),
                        "sha256": sha256(path),
                        "size": path.stat().st_size,
                    }
                )

    payload = {
        "schema": 1,
        "candidate_sha": candidate,
        "evidence": files,
    }
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".evidence-manifest-", dir=out.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, out)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    print("EVIDENCE_MANIFEST_SHA256=" + hashlib.sha256(encoded).hexdigest())
    print("EVIDENCE_CANDIDATE_SHA=" + candidate)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
