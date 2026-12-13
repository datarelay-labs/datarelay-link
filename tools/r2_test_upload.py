#!/usr/bin/env python3
"""Upload only a manifest's objects under its immutable test/ namespace."""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
TEST_NAMESPACE = re.compile(r"^test/pr-339/([0-9a-f]{40})/([1-9][0-9]*)$")
sys.path.insert(0, str(ROOT / "lib"))
from drlink_package_distribution import PackageError, load_manifest  # noqa: E402


def _file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def _existing_matches(client, bucket: str, key: str, path: Path) -> bool:
    """Return true only when an existing immutable object has identical bytes."""
    try:
        head = client.head_object(Bucket=bucket, Key=key)
    except Exception as exc:
        code = str(getattr(exc, "response", {}).get("Error", {}).get("Code", ""))
        if code in ("404", "NoSuchKey", "NotFound"):
            return False
        raise
    expected_digest, expected_size = _file_digest(path)
    if int(head.get("ContentLength", -1)) != expected_size:
        raise PackageError("existing test object has different size")
    try:
        response = client.get_object(Bucket=bucket, Key=key)
        body = response["Body"]
        digest = hashlib.sha256()
        actual_size = 0
        while True:
            block = body.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
            actual_size += len(block)
    except Exception as exc:
        raise PackageError("existing test object could not be verified") from exc
    if actual_size != expected_size or digest.hexdigest() != expected_digest:
        raise PackageError("existing test object has different content")
    return True


def validate_upload_identity(manifest: dict, *, source_sha: str | None = None,
                             run_id: str | None = None) -> None:
    """Bind an upload to this PR branch's exact source and workflow run."""
    match = TEST_NAMESPACE.fullmatch(str(manifest.get("namespace", "")))
    if not match:
        raise PackageError("refusing upload outside the exact PR TEST namespace")
    embedded_sha = manifest.get("source_sha", "")
    if match.group(1) != embedded_sha:
        raise PackageError("TEST namespace source SHA does not match manifest")
    if source_sha is not None and (
            not re.fullmatch(r"[0-9a-f]{40}", source_sha) or match.group(1) != source_sha):
        raise PackageError("TEST namespace source SHA does not match GITHUB_SHA")
    if not re.fullmatch(r"[1-9][0-9]*", match.group(2)):
        raise PackageError("TEST namespace run ID is invalid")
    if run_id is not None and (
            not re.fullmatch(r"[0-9]+", run_id) or match.group(2) != run_id):
        raise PackageError("TEST namespace run ID does not match GITHUB_RUN_ID")


def upload_manifest_objects(client, bucket: str, root: Path, manifest: dict,
                            manifest_path: Path) -> dict[str, list[str]]:
    namespace = manifest["namespace"].rstrip("/")
    validate_upload_identity(manifest)
    base = root.resolve()
    records = []
    for item in manifest["objects"]:
        path = (base / item["path"]).resolve()
        if base not in path.parents or not path.is_file():
            raise PackageError("refusing package file outside package root")
        records.append((item["path"], path))
    records.append(("manifest.json", manifest_path))
    verified = {"uploaded": [], "reused": []}
    for relative, path in records:
        key = namespace + "/" + relative
        if _existing_matches(client, bucket, key, path):
            verified["reused"].append(key)
            continue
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
                    # A concurrent identical retry is safe to reuse; differing
                    # bytes remain a hard conflict and are never overwritten.
                    try:
                        if _existing_matches(client, bucket, key, path):
                            verified["reused"].append(key)
                            continue
                    except PackageError:
                        raise
                    raise PackageError("refusing to overwrite an existing test object") from exc
                raise
        verified["uploaded"].append(key)
    return verified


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
        validate_upload_identity(
            manifest,
            source_sha=os.environ.get("GITHUB_SHA", ""),
            run_id=os.environ.get("GITHUB_RUN_ID", ""),
        )
        import boto3
        client = boto3.client("s3", endpoint_url=args.endpoint, region_name="auto",
                              aws_access_key_id=access_key,
                              aws_secret_access_key=secret_key)
        root = Path(args.root).resolve()
        verified = upload_manifest_objects(client, args.bucket, root, manifest,
                                            Path(args.manifest))
        for key in verified["uploaded"]:
            print("R2_TEST_OBJECT_UPLOADED=" + key)
        for key in verified["reused"]:
            print("R2_TEST_OBJECT_REUSED_VERIFIED=" + key)
        print("R2_TEST_UPLOAD=PASS created=%d reused=%d" %
              (len(verified["uploaded"]), len(verified["reused"])))
        return 0
    except (PackageError, OSError) as exc:
        print("ERROR: R2 test upload failed: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
