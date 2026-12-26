#!/usr/bin/env python3
"""Generate a factual SPDX JSON SBOM for Data Relay Link release artifacts.

Includes only repository-owned facts: project version, git commit, pinned FRP
version and known upstream binary hashes, release artifacts, and owned scripts/
modules listed in SHA256SUMS / manifests. Also inventories what the repository
itself declares as dependencies: locked native crates (Cargo.lock), the
OS-provided commands and Python modules the installers require
(lib/frp-common.sh) and the pinned Rust toolchain, each tagged with a
scope= comment. Does not invent third-party Python dependencies for stdlib
imports and carries no third-party advisory data. Writes no host secrets or local absolute paths
beyond relative repository paths.

Ordering contract (see docs/RELEASE_CHECKLIST.md "Release artifact ordering"):
build bundles -> update SHA256SUMS -> generate SBOM -> verify. The SBOM is a
consumer of SHA256SUMS, never an input to it, so METADATA_PATHS below stay out
of both the inventory and SHA256SUMS. That keeps the relation acyclic and lets
a rebuild converge in a single pass.

The document is deterministic for a given source commit: the creation
timestamp comes from SOURCE_DATE_EPOCH or the HEAD commit time, never from
wall-clock now().
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Derived release metadata that must never appear in the SBOM inventory or in
# SHA256SUMS. Keep in sync with scripts/update-sha256sums.sh and
# scripts/verify-sha256sums.sh.
METADATA_PATHS = frozenset(
    {"SHA256SUMS", "SHA256SUMS.sig", "SOURCE_STAMP", "release-manifest.json", "dist/sbom.spdx.json"}
)
EVIDENCE_PREFIXES = ("run-logs/",)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_version(root: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (root / "VERSION").read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip()
    return values


def _git(root: Path, *args: str) -> str | None:
    try:
        return subprocess.check_output(
            ["git", "-C", str(root), *args],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return None


def _git_head(root: Path) -> str:
    return _git(root, "rev-parse", "HEAD") or "UNKNOWN"


def _created_timestamp(root: Path, head: str) -> str:
    """Deterministic creation time: SOURCE_DATE_EPOCH, else HEAD commit time."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not epoch and head != "UNKNOWN":
        epoch = _git(root, "log", "-1", "--format=%ct", head) or ""
    if epoch:
        try:
            when = datetime.fromtimestamp(int(epoch), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            when = None
        if when is not None:
            return when.strftime("%Y-%m-%dT%H:%M:%SZ")
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_sha256sums(path: Path) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Paths may contain spaces; split once after the digest only.
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, rel = parts[0], parts[1].strip()
        if rel.startswith("*"):
            rel = rel[1:]
        if rel in METADATA_PATHS or rel.startswith(EVIDENCE_PREFIXES):
            continue
        rows.append((digest, rel))
    return rows


class SbomInventoryError(Exception):
    """A repository declaration the inventory is derived from is unusable."""


ROOT_SPDXID = "SPDXRef-Package-DataRelayLink"
COMMON_SH = "lib/frp-common.sh"
NATIVE_BUILD_SH = "scripts/build-native-runtime-assets.sh"


def _spdx_token(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9.-]+", "-", text).strip("-")


def _file_id(kind: str, name: str) -> str:
    """An SPDX ID (letters, digits, '.' and '-') that no other name gets, however similar or long it is."""
    token = _spdx_token(name)
    if token != name or len(token) > 120:
        token = "%s-%s" % (token[:100].strip("-"), hashlib.sha256(name.encode("utf-8")).hexdigest()[:12])
    return "SPDXRef-%s-%s" % (kind, token)


def _read_declaration(root: Path, rel: str) -> str:
    try:
        return (root / rel).read_text(encoding="utf-8")
    except OSError as exc:
        raise SbomInventoryError("cannot read %s: %s" % (rel, exc)) from exc


def _shell_function_body(text: str, name: str, rel: str) -> list[str]:
    match = re.search(r"^%s\(\) \{\n(.*?)^\}" % re.escape(name), text, re.M | re.S)
    if not match:
        raise SbomInventoryError("%s: function %s not found" % (rel, name))
    return match.group(1).splitlines()


def _parse_cargo_lock(lock: Path, rel: str) -> list[dict]:
    """Return the locked packages with their resolved dependency edges."""
    try:
        text = lock.read_text(encoding="utf-8")
    except OSError as exc:
        raise SbomInventoryError("cannot read %s: %s" % (rel, exc)) from exc
    crates = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        version = re.search(r'^version = "([^"]+)"', block, re.M)
        if not name or not version:
            raise SbomInventoryError("%s: package without name/version" % rel)
        source = re.search(r'^source = "([^"]+)"', block, re.M)
        checksum = re.search(r'^checksum = "([0-9a-f]{64})"', block, re.M)
        deps = re.search(r"^dependencies = \[(.*?)^\]", block, re.M | re.S)
        crates.append(
            {
                "name": name.group(1),
                "version": version.group(1),
                "source": source.group(1) if source else "",
                "checksum": checksum.group(1) if checksum else "",
                "deps": re.findall(r'"([^"]+)"', deps.group(1)) if deps else [],
            }
        )
    if not crates:
        raise SbomInventoryError("%s: no locked packages" % rel)
    return crates


def _native_crates(root: Path):
    """Collect locked native crates, deduplicated by (name, version)."""
    crates: dict[tuple[str, str], dict] = {}
    edges: set[tuple[tuple[str, str], tuple[str, str]]] = set()
    native = root / "native"
    manifests = sorted(native.glob("*/Cargo.toml")) if native.is_dir() else []
    for manifest in manifests:
        if not (manifest.parent / "Cargo.lock").is_file():
            raise SbomInventoryError(
                "%s has no Cargo.lock; native dependencies would be unpinned"
                % manifest.relative_to(root).as_posix()
            )
    locks = sorted(native.glob("*/Cargo.lock")) if native.is_dir() else []
    for lock in locks:
        rel = lock.relative_to(root).as_posix()
        parsed = _parse_cargo_lock(lock, rel)
        by_name: dict[str, list[dict]] = {}
        for crate in parsed:
            by_name.setdefault(crate["name"], []).append(crate)
        for crate in parsed:
            key = (crate["name"], crate["version"])
            entry = crates.setdefault(
                key,
                {
                    "source": crate["source"],
                    "checksum": crate["checksum"],
                    "lockfiles": set(),
                },
            )
            if entry["checksum"] != crate["checksum"] or entry["source"] != crate["source"]:
                raise SbomInventoryError(
                    "%s %s is locked inconsistently across native lockfiles" % key
                )
            entry["lockfiles"].add(rel)
            for dep in crate["deps"]:
                parts = dep.split()
                candidates = by_name.get(parts[0], [])
                if len(parts) > 1:
                    candidates = [c for c in candidates if c["version"] == parts[1]]
                if len(candidates) != 1:
                    raise SbomInventoryError(
                        "%s: dependency %r of %s does not resolve to one locked package"
                        % (rel, dep, crate["name"])
                    )
                edges.add((key, (candidates[0]["name"], candidates[0]["version"])))
    return crates, edges


def _runtime_requirements(root: Path):
    """OS-provided commands/modules the installers require, from the installer."""
    text = _read_declaration(root, COMMON_SH)
    major = re.search(r"^FRP_PYTHON_MIN_MAJOR=(\d+)", text, re.M)
    minor = re.search(r"^FRP_PYTHON_MIN_MINOR=(\d+)", text, re.M)
    if not major or not minor:
        raise SbomInventoryError("%s: FRP_PYTHON_MIN_MAJOR/MINOR not found" % COMMON_SH)

    def walk(lines, pattern):
        base, server, in_server, not_al2 = [], [], False, False
        for line in lines:
            if "== server" in line:
                in_server = True
            elif "! frp_amazon_linux_2" in line:
                not_al2 = True
            elif line.strip() == "fi":
                in_server = False
                not_al2 = False
            found = re.match(pattern, line)
            if found:
                for item in found.group(1).split():
                    (server if in_server else base).append((item, not_al2))
        return base, server

    commands = walk(
        _shell_function_body(text, "frp_required_commands", COMMON_SH),
        r"\s*printf '%s\\n' (.+)$",
    )
    modules = walk(
        _shell_function_body(text, "frp_collect_missing_python_packages", COMMON_SH),
        r"\s*modules\+?=\((.+)\)\s*$",
    )
    if "python3" not in [name for name, _ in commands[0]] or not commands[1]:
        raise SbomInventoryError("%s: required command list not recognised" % COMMON_SH)
    if not modules[0] or not modules[1]:
        raise SbomInventoryError("%s: required python module list not recognised" % COMMON_SH)
    return (int(major.group(1)), int(minor.group(1))), commands, modules


def _build_toolchain(root: Path) -> str:
    text = _read_declaration(root, NATIVE_BUILD_SH)
    pin = re.search(r"rustc \+(\d+\.\d+\.\d+)", text)
    if not pin:
        raise SbomInventoryError("%s: pinned rustc toolchain not found" % NATIVE_BUILD_SH)
    return pin.group(1)


def dependency_inventory(root: Path):
    """Packages and relationships for everything the repository itself declares
    as a dependency: locked native crates (shipped), OS-provided commands and
    Python modules (runtime) and the pinned Rust toolchain (build).

    Derived from Cargo.lock, lib/frp-common.sh and the native build script, so
    nothing is listed by hand; an unreadable declaration fails closed. Third-
    party advisory data is deliberately out of scope.
    """
    packages: list[dict] = []
    relationships: list[dict] = []

    def rel(src: str, kind: str, dst: str) -> None:
        relationships.append(
            {"spdxElementId": src, "relationshipType": kind, "relatedSpdxElement": dst}
        )

    crates, edges = _native_crates(root)
    ids = {key: "SPDXRef-Package-Cargo-%s-%s" % (_spdx_token(key[0]), _spdx_token(key[1]))
           for key in crates}
    for key in sorted(crates):
        entry = crates[key]
        pkg = {
            "SPDXID": ids[key],
            "name": key[0],
            "versionInfo": key[1],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "comment": "scope=shipped; lockfiles=%s" % ",".join(sorted(entry["lockfiles"])),
        }
        if entry["checksum"]:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": entry["checksum"]}]
        if entry["source"].startswith("registry+"):
            pkg["externalRefs"] = [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:cargo/%s@%s" % key,
                }
            ]
        packages.append(pkg)
        if not entry["source"]:
            rel(ROOT_SPDXID, "CONTAINS", ids[key])
    for src, dst in sorted(edges):
        rel(ids[src], "DEPENDS_ON", ids[dst])

    (py_major, py_minor), commands, modules = _runtime_requirements(root)

    def runtime(items, role, prefix, label):
        for name, not_al2 in sorted(set(items)):
            comment = "scope=runtime-os-provided; role=%s; source=%s" % (role, COMMON_SH)
            if name == "python3":
                comment += "; version=>=%d.%d" % (py_major, py_minor)
            if not_al2:
                comment += "; not-required-on=amazon-linux-2"
            spdxid = "SPDXRef-Package-%s-%s" % (prefix, _spdx_token(name))
            packages.append(
                {
                    "SPDXID": spdxid,
                    "name": label % name,
                    "versionInfo": "NOASSERTION",
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                    "comment": comment,
                }
            )
            rel(spdxid, "RUNTIME_DEPENDENCY_OF", ROOT_SPDXID)

    runtime(commands[0], "client,server", "OS", "%s")
    runtime(commands[1], "server", "OS", "%s")
    runtime(modules[0], "client,server", "PyModule", "python module %s")
    runtime(modules[1], "server", "PyModule", "python module %s")

    packages.append(
        {
            "SPDXID": "SPDXRef-Package-Build-rustc",
            "name": "rustc",
            "versionInfo": _build_toolchain(root),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "comment": "scope=build; source=%s" % NATIVE_BUILD_SH,
        }
    )
    rel("SPDXRef-Package-Build-rustc", "BUILD_DEPENDENCY_OF", ROOT_SPDXID)
    policy_rel = "scripts/native-linux-build-policy.json"
    if (root / "scripts/build-native-linux-assets.py").is_file() or (root / policy_rel).exists():
        try:
            policy = json.loads(_read_declaration(root, policy_rel))
            version = policy["zig"]
            if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
                raise ValueError("invalid Zig version")
            if policy["rustc"] != _build_toolchain(root):
                raise ValueError("Rust toolchain declarations disagree")
            if set(policy["archives"]) != {"x86_64", "aarch64"}:
                raise ValueError("missing Zig build host archive")
            for archive in policy["archives"].values():
                if not re.fullmatch(r"[0-9a-f]{64}", archive["sha256"]):
                    raise ValueError("invalid Zig archive hash")
        except (ValueError, KeyError, TypeError) as exc:
            raise SbomInventoryError("invalid Linux build policy: %s" % exc) from exc
        packages.append({
            "SPDXID": "SPDXRef-Package-Build-zig", "name": "zig",
            "versionInfo": version, "downloadLocation": "https://ziglang.org/download/",
            "filesAnalyzed": False, "comment": "scope=build; source=" + policy_rel,
        })
        rel("SPDXRef-Package-Build-zig", "BUILD_DEPENDENCY_OF", ROOT_SPDXID)
    return packages, relationships


def dependency_inventory_errors(doc: dict, root: Path) -> list[str]:
    """Problems found when comparing a generated SBOM with the declarations."""
    try:
        want_packages, want_relationships = dependency_inventory(root)
    except SbomInventoryError as exc:
        return ["cannot derive the dependency inventory: %s" % exc]
    have = {p.get("SPDXID"): p for p in doc.get("packages") or []}
    have_relationships = {
        (r.get("spdxElementId"), r.get("relationshipType"), r.get("relatedSpdxElement"))
        for r in doc.get("relationships") or []
    }
    errors = []
    for pkg in want_packages:
        got = have.get(pkg["SPDXID"])
        if got is None:
            errors.append("SBOM lacks dependency %s %s (%s)"
                          % (pkg["name"], pkg["versionInfo"], pkg["SPDXID"]))
            continue
        for key in ("name", "versionInfo", "checksums", "comment"):
            if got.get(key) != pkg.get(key):
                errors.append("SBOM dependency %s has %s %r, expected %r"
                              % (pkg["name"], key, got.get(key), pkg.get(key)))
    for rel in want_relationships:
        key = (rel["spdxElementId"], rel["relationshipType"], rel["relatedSpdxElement"])
        if key not in have_relationships:
            errors.append("SBOM lacks relationship %s %s %s" % key)
    return errors



def build_sbom(root: Path, source_commit: str | None = None) -> dict:
    values = _read_version(root)
    project_version = values.get("PROJECT_VERSION", "")
    frp_version = values.get("FRP_VERSION", "")
    head = source_commit or _git_head(root)
    manifest = json.loads((root / "release-manifest.json").read_text(encoding="utf-8"))
    release_ref = str(manifest.get("git_ref") or "")
    created = _created_timestamp(root, head)
    doc_name = "data-relay-link-%s" % project_version
    packages = []
    relationships = []
    root_spid = "SPDXRef-Package-DataRelayLink"
    packages.append(
        {
            "SPDXID": root_spid,
            "name": "Data Relay Link",
            "versionInfo": project_version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "supplier": "Organization: datarelay-labs",
            "sourceInfo": "git commit %s; release ref %s" % (head, release_ref),
            "externalRefs": [
                {
                    "referenceCategory": "OTHER",
                    "referenceType": "gitCommit",
                    "referenceLocator": head,
                },
                {
                    "referenceCategory": "OTHER",
                    "referenceType": "gitRef",
                    "referenceLocator": release_ref,
                },
            ],
            "comment": "Primary product package. FRP is a pinned upstream dependency.",
        }
    )

    # Pinned FRP platform binaries from release-manifest (factual hashes only).
    frp_meta = (manifest.get("supported_frp_versions") or {}).get(frp_version) or {}
    frp_spid = "SPDXRef-Package-FRP-%s" % frp_version.replace(".", "-")
    packages.append(
        {
            "SPDXID": frp_spid,
            "name": "frp",
            "versionInfo": frp_version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "supplier": "Organization: fatedier",
            "checksums": [
                {"algorithm": "SHA256", "checksumValue": v}
                for k, v in sorted(frp_meta.items())
                if k.endswith("_sha256") and isinstance(v, str) and len(v) == 64
            ],
            "comment": "Pinned upstream FRP runtime; hashes from release-manifest.json.",
        }
    )
    relationships.append(
        {
            "spdxElementId": root_spid,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": frp_spid,
        }
    )

    dep_packages, dep_relationships = dependency_inventory(root)
    packages.extend(dep_packages)
    relationships.extend(dep_relationships)

    # Release artifacts + SHA256SUMS inventory as files/packages.
    file_ids = []
    for digest, rel in _parse_sha256sums(root / "SHA256SUMS"):
        fid = _file_id("File", rel)
        # Prefer package-like entries for top-level release artifacts.
        packages.append(
            {
                "SPDXID": fid,
                "name": rel,
                "versionInfo": project_version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
                "comment": "Repository-owned path from SHA256SUMS.",
            }
        )
        relationships.append(
            {
                "spdxElementId": root_spid,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": fid,
            }
        )
        file_ids.append(fid)

    # Top-level release-manifest artifact hashes when present.
    for name, meta in (manifest.get("artifacts") or {}).items():
        if not isinstance(meta, dict):
            continue
        rel = meta.get("path") or ("dist/%s" % name)
        if rel in METADATA_PATHS or rel.startswith(EVIDENCE_PREFIXES):
            continue
        digest = meta.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            # Compute from path when hash stripped/missing.
            path = root / rel
            if path.is_file():
                digest = _sha256_file(path)
            else:
                continue
        spid = _file_id("Artifact", name)
        if any(p.get("SPDXID") == spid for p in packages):
            continue
        packages.append(
            {
                "SPDXID": spid,
                "name": name,
                "versionInfo": project_version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
                "comment": "Release artifact from release-manifest.json.",
            }
        )
        relationships.append(
            {
                "spdxElementId": root_spid,
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": spid,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc_name,
        "documentNamespace": (
            "https://github.com/datarelay-labs/datarelay-link/sbom/%s/%s"
            % (project_version, head[:12])
        ),
        "creationInfo": {
            "created": created,
            "creators": [
                "Tool: data-relay-link-generate-sbom",
                "Organization: datarelay-labs",
            ],
            "licenseListVersion": "3.23",
        },
        "packages": packages,
        "relationships": relationships
        + [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": root_spid,
            }
        ],
        "comment": (
            "Factual SBOM for Data Relay Link. Stdlib-only Python imports are not "
            "listed as packages; locked native crates, runtime OS-provided "
            "commands/modules and the pinned Rust toolchain are inventoried from "
            "the repository declarations (see scope= in each package comment). "
            "Checksums are integrity hashes, not signatures. "
            "Derived release metadata (%s) is excluded from this inventory and "
            "from SHA256SUMS so the integrity relation stays acyclic."
            % ", ".join(sorted(METADATA_PATHS))
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-o",
        "--output",
        default="dist/sbom.spdx.json",
        help="Output path relative to repo root (default: dist/sbom.spdx.json)",
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root (default: .)",
    )
    parser.add_argument(
        "--source-commit",
        default="",
        help=(
            "Bind the SBOM to this release source commit instead of HEAD. "
            "Must match the checked-out HEAD unless --allow-unknown-commit."
        ),
    )
    parser.add_argument(
        "--allow-unknown-commit",
        action="store_true",
        help="Permit an unresolvable source commit (non-release, offline use).",
    )
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    head = _git_head(root)
    wanted = args.source_commit.strip() or head
    if not args.allow_unknown_commit:
        if wanted == "UNKNOWN":
            print(
                "ERROR: cannot resolve the release source commit; "
                "pass --source-commit or --allow-unknown-commit",
                file=sys.stderr,
            )
            return 1
        if head != "UNKNOWN" and wanted != head:
            print(
                "ERROR: --source-commit %s does not match checked-out HEAD %s"
                % (wanted, head),
                file=sys.stderr,
            )
            return 1
    doc = build_sbom(root, source_commit=wanted)
    out = root / args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    tmp.replace(out)
    print("SBOM_WRITTEN", out)
    print("SBOM_PACKAGES", len(doc.get("packages") or []))
    print("SBOM_SOURCE_COMMIT", wanted)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
