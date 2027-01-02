#!/usr/bin/env python3
"""Validate retained PASS1/PASS2 qualification evidence against exact Git HEAD."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
def git_head(root: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise ValueError("unable to resolve repository HEAD")
    return proc.stdout.strip().lower()


def mandatory_pass_gate_names(root: Path) -> tuple[str, ...]:
    common = root / "tests/lib/prod-qual-common.sh"
    proc = subprocess.run(
        ["bash", "-c", 'source "$1"; pq_required_pass_gate_names', "bash", str(common)],
        check=False, capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise ValueError("unable to read mandatory qualification gate list")
    return tuple(line for line in proc.stdout.splitlines() if line)


def canonical_json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def public_mcp_endpoint_error(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return "public_mcp_endpoint must be a non-empty URL"
    if value != value.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return "public_mcp_endpoint must not contain whitespace or control characters"
    parsed = urlsplit(value)
    host = (parsed.hostname or "").rstrip(".").lower()
    if parsed.scheme != "https" or not host:
        return "public_mcp_endpoint must use https with a hostname"
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return "public_mcp_endpoint must not contain credentials, query, or fragment"
    try:
        port = parsed.port
    except ValueError:
        return "public_mcp_endpoint port is invalid"
    if port not in (None, 443):
        return "public_mcp_endpoint must use HTTPS port 443"
    if parsed.path.rstrip("/") != "/mcp":
        return "public_mcp_endpoint path must be /mcp"
    if host == "localhost" or "." not in host:
        return "public_mcp_endpoint must use a public DNS hostname"
    try:
        ipaddress.ip_address(host)
        return "public_mcp_endpoint must not use a raw IP address"
    except ValueError:
        pass
    return None


# Owner scope 2026-11-30: qualify the deployed 2.4 development line, not v2.3.0.
NATIVE_UPGRADE_BASELINE_HEAD = "c97f35eb62d75c2269a18754402a90af0ca0eb97"
NATIVE_UPGRADE_ARTIFACTS = {
    "linux": "bootstrap-client.sh",
    "windows": "bootstrap-client.ps1",
    "macos": "bootstrap-client.sh",
}
NATIVE_UPGRADE_INVARIANTS = (
    "identity", "service_bindings", "port_reservations", "ca_trust", "permissions",
)
NATIVE_UPGRADE_COMMON_CASES = (
    "persistent_upgrade", "real_relay_traffic", "management_sync",
    "network_interruption", "mixed_trust", "reboot_resume",
)
NATIVE_UPGRADE_WINDOWS_CASES = (
    "legacy_rdp_duplicate_objects", "qualified_self_update",
    "execution_block_recovery", "interrupted_engine_recovery", "offline_publication_conflict",
)


def validate_native_upgrade(doc: object, head: str, root: Path, receipt_root: Path | None = None) -> list[str]:
    """Check the retained native cohort ledger; never infer live PASS from CI.

    The local prerequisite verifies receipt bytes. Attestation rechecks the
    embedded ledger against the exact candidate and its artifact manifest.
    Human/operator evidence provenance remains part of protected release review.
    """
    if not isinstance(doc, dict) or type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        return ["native Agent upgrade evidence schema_version must be 1"]
    try:
        manifest = json.loads((root / "release-manifest.json").read_text(encoding="utf-8"))
        prior = json.loads(subprocess.check_output(
            ["git", "-C", str(root), "show", NATIVE_UPGRADE_BASELINE_HEAD + ":release-manifest.json"], text=True
        ))
        prior_head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", NATIVE_UPGRADE_BASELINE_HEAD + "^{commit}"], text=True
        ).strip()
    except (OSError, ValueError, subprocess.CalledProcessError, KeyError) as exc:
        return [f"native Agent upgrade manifest/baseline unavailable: {exc}"]
    errors = []
    source = manifest.get("source_head")
    if not isinstance(source, str) or not SHA_RE.fullmatch(source):
        errors.append("native Agent upgrade candidate manifest source_head invalid")
    for field, want in {
        "candidate_head": head, "end_head": head, "source_head": source,
        "baseline_head": prior_head, "baseline_version": "2.4.0",
        "candidate_version": manifest.get("project_version"),
        "execution_mode": "NATIVE_INSTALLED", "final_status": "PASS",
    }.items():
        if doc.get(field) != want:
            errors.append(f"native Agent upgrade {field} mismatch")
    for flag in ("worktree_clean_start", "worktree_clean_end", "release_target_qualified"):
        if doc.get(flag) is not True:
            errors.append(f"native Agent upgrade {flag} must be true")
    agents = doc.get("agents")
    if not isinstance(agents, dict) or set(agents) != set(NATIVE_UPGRADE_ARTIFACTS):
        return errors + ["native Agent upgrade requires linux, windows, macos receipts"]
    hosts = set()
    for platform, artifact in NATIVE_UPGRADE_ARTIFACTS.items():
        agent = agents[platform]
        label = f"native Agent upgrade {platform}"
        if not isinstance(agent, dict):
            errors.append(f"{label}: missing Agent record")
            continue
        host = agent.get("host_identity_sha256")
        if not isinstance(host, str) or not SHA256_RE.fullmatch(host) or host in hosts:
            errors.append(f"{label}: distinct host identity digest required")
        else:
            hosts.add(host)
        for field, want in {
            "installed_before_version": "2.4.0",
            "installed_before_source_head": prior["source_head"],
            "installed_after_version": manifest.get("project_version"),
            "installed_after_source_head": source,
            "baseline_artifact_sha256": prior["artifacts"][artifact]["sha256"],
            "candidate_artifact_sha256": manifest["artifacts"][artifact]["sha256"],
        }.items():
            if agent.get(field) != want:
                errors.append(f"{label}: {field} mismatch")
        before, after = agent.get("before"), agent.get("after")
        for key in NATIVE_UPGRADE_INVARIANTS:
            value = before.get(key) if isinstance(before, dict) else None
            if (not isinstance(value, str) or not SHA256_RE.fullmatch(value)
                    or not isinstance(after, dict) or after.get(key) != value):
                errors.append(f"{label}: {key} not preserved")
        boots = (agent.get("before_boot_sha256"), agent.get("after_boot_sha256"))
        if any(not isinstance(v, str) or not SHA256_RE.fullmatch(v) for v in boots) or boots[0] == boots[1]:
            errors.append(f"{label}: real reboot evidence required")
        cases = agent.get("cases")
        required = set(NATIVE_UPGRADE_COMMON_CASES)
        if platform == "windows":
            required.update(NATIVE_UPGRADE_WINDOWS_CASES)
        if not isinstance(cases, dict) or set(cases) != required:
            errors.append(f"{label}: incomplete native scenario coverage")
            continue
        for name, receipt in cases.items():
            if not isinstance(receipt, dict) or receipt.get("status") != "PASS":
                errors.append(f"{label}: {name} is not PASS")
                continue
            rel, digest = receipt.get("path"), receipt.get("sha256")
            if (not isinstance(rel, str) or not rel or "\\" in rel
                    or Path(rel).is_absolute() or ".." in Path(rel).parts
                    or not isinstance(digest, str) or not SHA256_RE.fullmatch(digest)):
                errors.append(f"{label}: {name} invalid receipt reference")
                continue
            if receipt_root is not None:
                path = receipt_root / rel
                try:
                    if (not path.resolve().is_relative_to(receipt_root.resolve())
                            or not path.is_file() or path.stat().st_size == 0
                            or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
                        raise ValueError("missing/changed receipt")
                except (OSError, ValueError):
                    errors.append(f"{label}: {name} receipt missing or digest mismatch")
    return errors


def validate_summary(summary: object, pass_name: str, head: str, public_mcp_endpoint: str, root: Path) -> list[str]:
    errors: list[str] = []
    if not isinstance(summary, dict):
        return [f"{pass_name} summary must be an object"]
    if summary.get("schema_version") != 1:
        errors.append(f"{pass_name} summary schema_version must be 1")
    if summary.get("pass_name") != pass_name:
        errors.append(f"{pass_name} summary pass_name mismatch")
    if str(summary.get("git_head") or "").lower() != head:
        errors.append(f"{pass_name} summary git_head must equal exact HEAD {head}")
    if summary.get("final_status") != "PASS":
        errors.append(f"{pass_name} summary final_status must be PASS")
    if summary.get("public_mcp_endpoint") != public_mcp_endpoint:
        errors.append(f"{pass_name} summary public_mcp_endpoint mismatch")
    gates = summary.get("gates")
    if not isinstance(gates, dict):
        errors.append(f"{pass_name} summary gates must be an object")
        return errors
    required = {
        "FROZEN_HEAD": head,
        f"{pass_name}_HEAD": head,
        "END_HEAD": head,
        "HEAD_UNCHANGED": "YES",
        "UPGRADE_NATIVE_AGENT_COHORT": "PASS",
        pass_name: "PASS",
    }
    try:
        required.update({key: "PASS" for key in mandatory_pass_gate_names(root)})
    except (OSError, ValueError) as exc:
        errors.append(str(exc))
    for key, want in required.items():
        got = str(gates.get(key) or "")
        if got.lower() != want.lower():
            errors.append(f"{pass_name} gate {key} must be {want}, got {got or '<missing>'}")
    for key, value in gates.items():
        value_s = str(value)
        if value_s in {"FAIL", "BLOCKED", "NOT_RUN"}:
            errors.append(f"{pass_name} contains terminal blocking gate {key}={value_s}")
            continue
        expected = required.get(key)
        if expected is None and key not in ("FROZEN_HEAD", f"{pass_name}_HEAD", "END_HEAD", "HEAD_UNCHANGED"):
            expected = "PASS"
        if expected is not None and value_s.lower() != expected.lower():
            errors.append(f"{pass_name} gate {key} must be {expected}, got {value}")
    evidence_paths = summary.get("evidence_paths")
    if not isinstance(evidence_paths, dict):
        errors.append(f"{pass_name} summary evidence_paths must be an object")
    else:
        for rel in ("summary.txt", "matrix.log"):
            if evidence_paths.get(rel) is not True:
                errors.append(f"{pass_name} summary must retain {rel}")
    cohort = summary.get("native_agent_upgrade")
    digest = summary.get("native_agent_upgrade_sha256")
    if not isinstance(digest, str) or hashlib.sha256(canonical_json_bytes(cohort)).hexdigest() != digest:
        errors.append(f"{pass_name}: native Agent upgrade ledger digest mismatch")
    errors.extend(f"{pass_name}: {e}" for e in validate_native_upgrade(cohort, head, root))
    return errors


def validate(root: Path, evidence_path: Path) -> tuple[dict, list[str]]:
    errors: list[str] = []
    try:
        raw = evidence_path.read_bytes()
        data = json.loads(raw)
    except Exception as exc:
        return {}, [f"unable to read qualification evidence: {exc}"]
    if not isinstance(data, dict):
        return {}, ["qualification evidence must be a JSON object"]

    try:
        head = git_head(root)
    except ValueError as exc:
        return {}, [str(exc)]

    if data.get("schema_version") != 1:
        errors.append("qualification evidence schema_version must be 1")
    if data.get("status") != "PASS":
        errors.append("qualification evidence status must be PASS")

    public_mcp_endpoint = str(data.get("public_mcp_endpoint") or "")
    endpoint_err = public_mcp_endpoint_error(public_mcp_endpoint)
    if endpoint_err:
        errors.append(endpoint_err)

    heads = {
        "pass1_head": str(data.get("pass1_head") or "").lower(),
        "pass2_head": str(data.get("pass2_head") or "").lower(),
        "final_qualified_head": str(data.get("final_qualified_head") or "").lower(),
    }
    for key, value in heads.items():
        if not SHA_RE.fullmatch(value):
            errors.append(f"{key} must be a 40-character lowercase SHA")
        elif value != head:
            errors.append(f"{key} must equal exact HEAD {head}")

    for pass_name, field, digest_field in (
        ("PASS1", "pass1_summary", "pass1_summary_sha256"),
        ("PASS2", "pass2_summary", "pass2_summary_sha256"),
    ):
        summary = data.get(field)
        digest = str(data.get(digest_field) or "").lower()
        if not SHA256_RE.fullmatch(digest):
            errors.append(f"{digest_field} must be a 64-character SHA256")
        elif isinstance(summary, dict):
            actual = hashlib.sha256(canonical_json_bytes(summary)).hexdigest()
            if actual != digest:
                errors.append(f"{digest_field} does not match embedded {field}")
        errors.extend(validate_summary(summary, pass_name, head, public_mcp_endpoint, root))

    p1, p2 = data.get("pass1_summary"), data.get("pass2_summary")
    if isinstance(p1, dict) and isinstance(p2, dict) and p1.get("native_agent_upgrade_sha256") != p2.get("native_agent_upgrade_sha256"):
        errors.append("PASS1/PASS2 native Agent upgrade cohort must match")
    outputs = {
        "head": head,
        "evidence_sha256": hashlib.sha256(raw).hexdigest(),
        "mcp_endpoint": public_mcp_endpoint,
        **heads,
    }
    return outputs, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--evidence")
    mode.add_argument("--native-upgrade-evidence")
    parser.add_argument("--validated-output")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    if args.native_upgrade_evidence:
        path = Path(args.native_upgrade_evidence).resolve()
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            errors = validate_native_upgrade(doc, git_head(root), root, path.parent)
        except (OSError, ValueError) as exc:
            errors = [f"native Agent upgrade evidence unavailable: {exc}"]
        if errors:
            for error in errors:
                print(f"ERROR: {error}", file=sys.stderr)
            print("NATIVE_AGENT_UPGRADE_EVIDENCE=FAIL", file=sys.stderr)
            return 1
        if args.validated_output:
            Path(args.validated_output).write_bytes(canonical_json_bytes(doc))
        print("NATIVE_AGENT_UPGRADE_EVIDENCE=PASS")
        return 0
    outputs, errors = validate(root, Path(args.evidence).resolve())
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print("QUALIFICATION_EVIDENCE=FAIL", file=sys.stderr)
        return 1

    print("QUALIFICATION_EVIDENCE=PASS")
    print(f"QUALIFICATION_PASS1_HEAD={outputs['pass1_head']}")
    print(f"QUALIFICATION_PASS2_HEAD={outputs['pass2_head']}")
    print(f"QUALIFICATION_FINAL_HEAD={outputs['final_qualified_head']}")
    print(f"QUALIFICATION_EVIDENCE_SHA256={outputs['evidence_sha256']}")
    print(f"QUALIFICATION_MCP_ENDPOINT={outputs['mcp_endpoint']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
