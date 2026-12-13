#!/usr/bin/env python3
"""Scan package sources and captured TEST upload output without disclosing secrets."""
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path


SIGNED_QUERY = re.compile(rb"(?i)(?:x-amz-" + rb"signature|x-amz-" +
                          rb"credential|awsaccesskeyid)=")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--extra", action="append", default=[])
    args = parser.parse_args()
    root = Path(args.root).resolve()
    secrets = [os.environ.get(name, "").encode() for name in
               ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY")]
    secrets = [item for item in secrets if item]
    tracked = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                             check=True, stdout=subprocess.PIPE).stdout.split(b"\0")
    paths = [root / item.decode("utf-8", "surrogateescape") for item in tracked if item]
    paths.extend(Path(item).resolve() for item in args.extra)
    findings = 0
    for path in paths:
        try:
            if not path.is_file():
                continue
            content = path.read_bytes()
        except OSError:
            findings += 1
            continue
        if SIGNED_QUERY.search(content) or any(secret in content for secret in secrets):
            findings += 1
    if findings:
        print("R2_SECRET_HYGIENE=FAIL findings=%d" % findings, file=sys.stderr)
        return 1
    print("R2_SECRET_HYGIENE=PASS scanned=%d" % len(paths))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
