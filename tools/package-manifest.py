#!/usr/bin/env python3
"""Create and verify immutable package manifests for TEST distribution."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_package_distribution import (  # noqa: E402
    PackageError, build_manifest, download_verified, load_manifest, verify_file,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("--root", required=True)
    create.add_argument("--source-sha", required=True)
    create.add_argument("--namespace", required=True)
    create.add_argument("--output", required=True)
    create.add_argument("paths", nargs="+")
    verify = sub.add_parser("verify")
    verify.add_argument("--manifest", required=True)
    verify.add_argument("--manifest-sha256", required=True)
    verify.add_argument("--root", required=True)
    fetch = sub.add_parser("download")
    fetch.add_argument("--manifest", required=True)
    fetch.add_argument("--manifest-sha256", required=True)
    fetch.add_argument("--base-url", required=True)
    fetch.add_argument("--path", required=True)
    fetch.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        if args.command == "create":
            value = build_manifest(args.root, args.paths, source_sha=args.source_sha,
                                   namespace=args.namespace)
            raw = json.dumps(value, sort_keys=True, indent=2).encode("utf-8") + b"\n"
            Path(args.output).write_bytes(raw)
            print("MANIFEST_SHA256=" + hashlib.sha256(raw).hexdigest())
            print("MANIFEST_OBJECTS=" + str(len(value["objects"])))
        elif args.command == "verify":
            value = load_manifest(args.manifest, expected_sha256=args.manifest_sha256)
            root = Path(args.root)
            for item in value["objects"]:
                verify_file(root / item["path"], item)
            print("PACKAGE_MANIFEST_VERIFY=PASS objects=%d" % len(value["objects"]))
        else:
            value = load_manifest(args.manifest, expected_sha256=args.manifest_sha256)
            download_verified(args.base_url, value, args.path, args.output)
            item = next(obj for obj in value["objects"] if obj["path"] == args.path)
            print("PACKAGE_DOWNLOAD_VERIFY=PASS path=%s size=%d sha256=%s" %
                  (args.path, item["size"], item["sha256"]))
        return 0
    except (PackageError, OSError) as exc:
        print("ERROR: package verification failed: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
