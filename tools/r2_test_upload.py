#!/usr/bin/env python3
"""Upload only a manifest's objects under its immutable test/ namespace."""
import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_package_distribution import PackageError, load_manifest  # noqa: E402


def upload_manifest_objects(client, bucket: str, root: Path, manifest: dict,
                            manifest_path: Path) -> list[str]:
    namespace = manifest["namespace"].rstrip("/")
    if not namespace.startswith("test/"):
        raise PackageError("refusing upload outside test/ namespace")
    base = root.resolve()
    records = []
    for item in manifest["objects"]:
        path = (base / item["path"]).resolve()
        if base not in path.parents or not path.is_file():
            raise PackageError("refusing package file outside package root")
        records.append((item["path"], path))
    records.append(("manifest.json", manifest_path))
    uploaded = []
    for relative, path in records:
        key = namespace + "/" + relative
        try:
            client.head_object(Bucket=bucket, Key=key)
        except Exception as exc:
            status = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
            if status not in ("404", "NoSuchKey", "NotFound"):
                raise
        else:
            raise PackageError("refusing to overwrite an existing test object")
        with path.open("rb") as stream:
            try:
                # HEAD gives a clear error for existing keys; the atomic
                # condition closes the race between that check and PUT.
                client.put_object(
                    Bucket=bucket, Key=key, Body=stream,
                    ContentType="application/json" if relative == "manifest.json"
                    else "application/octet-stream",
                    CacheControl="public, max-age=31536000, immutable",
                    IfNoneMatch="*",
                )
            except Exception as exc:
                code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
                if code in ("412", "PreconditionFailed", "409", "ConditionalRequestConflict"):
                    raise PackageError("refusing to overwrite an existing test object") from exc
                raise
        uploaded.append(key)
    return uploaded


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--bucket", required=True)
    args = parser.parse_args()
    try:
        endpoint = urlparse(args.endpoint)
        if endpoint.scheme != "https" or not endpoint.netloc or endpoint.username or endpoint.password:
            raise PackageError("R2 endpoint must be HTTPS")
        access_key = os.environ.get("R2_ACCESS_KEY_ID", "")
        secret_key = os.environ.get("R2_SECRET_ACCESS_KEY", "")
        if not access_key or not secret_key or not args.bucket:
            raise PackageError("R2 TEST credentials or bucket are unavailable")
        manifest = load_manifest(args.manifest, expected_sha256=args.manifest_sha256)
        import boto3
        client = boto3.client("s3", endpoint_url=args.endpoint, region_name="auto",
                              aws_access_key_id=access_key,
                              aws_secret_access_key=secret_key)
        root = Path(args.root).resolve()
        uploaded = upload_manifest_objects(client, args.bucket, root, manifest,
                                           Path(args.manifest))
        for key in uploaded:
            print("R2_TEST_OBJECT_UPLOADED=" + key)
        print("R2_TEST_UPLOAD=PASS objects=%d" % len(uploaded))
        return 0
    except (PackageError, OSError) as exc:
        print("ERROR: R2 test upload failed: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
