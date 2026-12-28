#!/usr/bin/env python3
"""Download a pinned TEST manifest subset from the official R2 HTTPS origin."""
import argparse
import hashlib
import json
import os
import platform
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote, urlparse
from urllib.request import Request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_package_distribution import (  # noqa: E402
    PackageError, download_verified, open_https_no_redirect, validate_manifest,
    validate_test_namespace,
)

PROFILE_PATHS = {
    "windows": (
        "dist/bootstrap-client.ps1",
        "windows/install-client.ps1",
        "third_party/frp/v0.72.1/binaries/frp_0.72.1_windows_amd64_client.zip",
    ),
    "macos": (
        "dist/bootstrap-client.sh",
        "third_party/frp/v0.72.1/binaries/frp_0.72.1_darwin_arm64.tar.gz",
        "r2-package-runtime/macos-python-runtime.tar.gz",
    ),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-url", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--receipt", required=True)
    parser.add_argument("--profile", choices=sorted(PROFILE_PATHS), required=True)
    args = parser.parse_args()
    try:
        receipt = download_profile(
            public_url=args.public_url, namespace=args.namespace,
            source_sha=args.source_sha, manifest_sha256=args.manifest_sha256,
            profile=args.profile, output_dir=args.output_dir,
        )
        Path(args.receipt).write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n",
                                      encoding="utf-8")
        receipt_objects = receipt["objects"]
        print("R2_CROSS_PLATFORM_DOWNLOAD_VERIFY=PASS objects=%d" % len(receipt_objects))
        return 0
    except (PackageError, OSError, ValueError, UnicodeError) as exc:
        print("ERROR: R2 TEST consumer download failed: " + str(exc), file=sys.stderr)
        return 1


def download_profile(*, public_url: str, namespace: str, source_sha: str,
                     manifest_sha256: str, profile: str, output_dir: os.PathLike) -> dict:
    if public_url.rstrip("/") != "https://download.datarelay.run":
        raise PackageError("TEST download origin is not the official HTTPS domain")
    expected_os = "Windows" if profile == "windows" else "Darwin"
    if platform.system() != expected_os:
        raise PackageError("consumer profile does not match this runner OS")
    if profile not in PROFILE_PATHS:
        raise PackageError("consumer profile is invalid")
    base = public_url.rstrip("/")
    validate_test_namespace(namespace, source_sha=source_sha)
    manifest_url = base + "/" + quote(namespace + "/manifest.json", safe="/")
    with open_https_no_redirect(
            Request(manifest_url, headers={"User-Agent": "DRLink-R2-TEST/1"}),
            timeout=60) as response:
        final = urlparse(response.geturl())
        if final.scheme != "https" or final.netloc != urlparse(base).netloc:
            raise PackageError("manifest redirected outside official HTTPS origin")
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise PackageError("TEST manifest exceeds size limit")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != manifest_sha256:
        raise PackageError("TEST manifest digest mismatch")
    manifest = validate_manifest(json.loads(raw.decode("utf-8")))
    if manifest["namespace"] != namespace or manifest["source_sha"] != source_sha:
        raise PackageError("TEST manifest source or namespace mismatch")
    selected = set(PROFILE_PATHS[profile])
    known = {item["path"] for item in manifest["objects"]}
    if not selected or not selected.issubset(known):
        raise PackageError("requested TEST package path is absent from manifest")
    output = Path(output_dir)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() or output.is_symlink():
        raise PackageError("TEST consumer output path already exists")
    receipt_objects = []
    # TemporaryDirectory uses mkdtemp mode 0700 on POSIX so a partially
    # downloaded package profile is private until verification completes.
    # On Windows, the runner's inherited directory ACL provides the boundary.
    with tempfile.TemporaryDirectory(prefix=".drlink-r2-download-", dir=output.parent) as work:
        for item in manifest["objects"]:
            if item["path"] not in selected:
                continue
            destination = Path(work) / item["path"]
            verified = download_verified(base, manifest, item["path"], destination)
            digest_actual = hashlib.sha256()
            actual_size = 0
            with verified.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest_actual.update(block)
                    actual_size += len(block)
            if actual_size != item["size"] or digest_actual.hexdigest() != item["sha256"]:
                raise PackageError("downloaded TEST package verification mismatch")
            receipt_objects.append({"key": namespace + "/" + item["path"],
                                    "size": actual_size, "sha256": digest_actual.hexdigest()})
        # Publish the complete verified profile with one same-filesystem rename.
        os.replace(work, output)
    return {"source_sha": source_sha, "namespace": namespace,
            "manifest_sha256": digest, "objects": receipt_objects}


if __name__ == "__main__":
    raise SystemExit(main())
