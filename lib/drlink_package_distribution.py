"""Verified, immutable package manifests for first-party package distribution."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlparse
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener


class PackageError(ValueError):
    pass


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SOURCE_SHA = re.compile(r"^[0-9a-f]{40}$")
_TEST_NAMESPACE = re.compile(r"^test/pr-339/([0-9a-f]{40})/([1-9][0-9]*)$")
_SAFE_PATH = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")


def _safe_relative_path(value: object) -> str:
    if not isinstance(value, str) or not _SAFE_PATH.fullmatch(value):
        raise PackageError("package path is invalid")
    if any(part in (".", "..") for part in value.split("/")):
        raise PackageError("package path is invalid")
    return value


def validate_test_namespace(value: object, *, source_sha: str | None = None) -> str:
    if not isinstance(value, str):
        raise PackageError("package TEST namespace is invalid")
    match = _TEST_NAMESPACE.fullmatch(value)
    if not match:
        raise PackageError("package TEST namespace must bind PR, source SHA, and run ID")
    if source_sha is not None and match.group(1) != source_sha:
        raise PackageError("package TEST namespace source SHA mismatch")
    return value


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def open_https_no_redirect(request: Request, *, timeout: int = 60,
                           ssl_context=None):
    """Open a package URL without sending a second request after any redirect."""
    handlers = [_NoRedirectHandler()]
    if ssl_context is not None:
        handlers.append(HTTPSHandler(context=ssl_context))
    return build_opener(*handlers).open(request, timeout=timeout)


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def build_manifest(root: os.PathLike[str] | str, paths: list[str], *, source_sha: str,
                   namespace: str) -> dict:
    if not _SOURCE_SHA.fullmatch(source_sha):
        raise PackageError("source_sha must be a full lowercase Git SHA")
    validate_test_namespace(namespace, source_sha=source_sha)
    base = Path(root).resolve()
    objects = []
    seen = set()
    for raw in paths:
        rel = _safe_relative_path(raw)
        if rel in seen:
            raise PackageError("duplicate package path")
        seen.add(rel)
        path = (base / rel).resolve()
        if base not in path.parents or not path.is_file():
            raise PackageError("package file is missing or outside the package root")
        digest, size = _sha256_file(path)
        objects.append({"path": rel, "size": size, "sha256": digest})
    if not objects:
        raise PackageError("package manifest must contain at least one object")
    return {"schema_version": 1, "namespace": namespace, "source_sha": source_sha,
            "objects": objects}


def validate_manifest(value: object, *, expected_sha256: str | None = None) -> dict:
    if not isinstance(value, dict) or set(value) != {
        "schema_version", "namespace", "source_sha", "objects"
    }:
        raise PackageError("package manifest schema is invalid")
    if value["schema_version"] != 1:
        raise PackageError("package manifest version is unsupported")
    try:
        validate_test_namespace(value["namespace"])
    except PackageError as exc:
        raise PackageError("package manifest " + str(exc)) from exc
    if not isinstance(value["source_sha"], str) or not _SOURCE_SHA.fullmatch(value["source_sha"]):
        raise PackageError("package manifest source SHA is invalid")
    validate_test_namespace(value["namespace"], source_sha=value["source_sha"])
    if not isinstance(value["objects"], list) or not value["objects"]:
        raise PackageError("package manifest has no objects")
    seen = set()
    for item in value["objects"]:
        if not isinstance(item, dict) or set(item) != {"path", "size", "sha256"}:
            raise PackageError("package object schema is invalid")
        name = _safe_relative_path(item["path"])
        if name in seen:
            raise PackageError("duplicate package path")
        seen.add(name)
        if type(item["size"]) is not int or item["size"] < 0:
            raise PackageError("package size is invalid")
        if not isinstance(item["sha256"], str) or not _SHA256.fullmatch(item["sha256"]):
            raise PackageError("package SHA-256 is invalid")
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if expected_sha256 is not None and hashlib.sha256(canonical).hexdigest() != expected_sha256:
        raise PackageError("package manifest digest mismatch")
    return value


def load_manifest(path: os.PathLike[str] | str, *, expected_sha256: str) -> dict:
    raw = Path(path).read_bytes()
    if not _SHA256.fullmatch(expected_sha256):
        raise PackageError("expected manifest SHA-256 is required")
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise PackageError("package manifest digest mismatch")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackageError("package manifest JSON is invalid") from exc
    return validate_manifest(value)


def verify_file(path: os.PathLike[str] | str, item: dict) -> None:
    digest, size = _sha256_file(Path(path))
    if size != item["size"]:
        raise PackageError("package size mismatch")
    if digest != item["sha256"]:
        raise PackageError("package SHA-256 mismatch")


def download_verified(base_url: str, manifest: dict, package_path: str,
                      destination: os.PathLike[str] | str, *, timeout: int = 60,
                      resume: bool = True, ssl_context=None) -> Path:
    manifest = validate_manifest(manifest)
    rel = _safe_relative_path(package_path)
    item = next((obj for obj in manifest["objects"] if obj["path"] == rel), None)
    if item is None:
        raise PackageError("package path is not present in the pinned manifest")
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise PackageError("package base URL must be HTTPS")
    base = base_url.rstrip("/") + "/"
    url = urljoin(base, quote(manifest["namespace"].strip("/") + "/" + rel, safe="/"))
    dest = Path(destination)
    dest.parent.mkdir(parents=True, exist_ok=True)
    partial = dest.with_name(dest.name + ".part")
    offset = partial.stat().st_size if resume and partial.exists() else 0
    if offset >= item["size"]:
        try:
            verify_file(partial, item)
        except PackageError:
            partial.unlink(missing_ok=True)
            offset = 0
        else:
            os.replace(partial, dest)
            return dest
    headers = {"User-Agent": "DataRelay-Link-package-verifier/1"}
    if offset:
        headers["Range"] = "bytes=%d-" % offset
    request = Request(url, headers=headers)
    try:
        with open_https_no_redirect(request, timeout=timeout,
                                    ssl_context=ssl_context) as response:
            final = urlparse(response.geturl())
            if final.scheme != "https" or final.netloc != parsed.netloc:
                raise PackageError("package download redirected outside its HTTPS origin")
            status = getattr(response, "status", response.getcode())
            append = offset > 0 and status == 206
            if append:
                expected_prefix = "bytes %d-" % offset
                if not response.headers.get("Content-Range", "").startswith(expected_prefix):
                    raise PackageError("package resume range does not match")
            elif status != 200:
                raise PackageError("package server returned an unexpected status")
            mode = "ab" if append else "wb"
            with partial.open(mode) as output:
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    offset = output.tell() + len(block)
                    if offset > item["size"]:
                        raise PackageError("package is larger than the pinned manifest says")
                    output.write(block)
        if offset < item["size"]:
            raise ConnectionError("the connection ended early")
        verify_file(partial, item)
        os.replace(partial, dest)
        return dest
    except HTTPError as exc:
        partial.unlink(missing_ok=True)
        if 300 <= exc.code < 400:
            raise PackageError("package download redirect was refused") from exc
        raise PackageError("package download failed") from exc
    except (URLError, TimeoutError, OSError) as exc:
        # What has arrived stays: the next attempt goes on from there, and the whole is verified.
        raise PackageError("package download failed") from exc
    except PackageError:
        # A failed verification leaves no candidate that could be mistaken for a package.
        partial.unlink(missing_ok=True)
        raise
    except Exception as exc:
        partial.unlink(missing_ok=True)
        raise PackageError("package download failed") from exc
