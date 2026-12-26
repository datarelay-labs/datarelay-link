#!/usr/bin/env python3
"""Independent software rollback to the snapshot of the last successful upgrade.

Scope of the first version: only the rollback point written by the immediately
preceding successful project upgrade on this same host. Arbitrary revisions,
external archives and `system restore` semantics are out of scope.

Software rollback is not approval rollback. Only managed software files, units
and the managed configuration are replaced (the same set the upgrade snapshot
covers); the protected control state (control database, AI Access rules, PKI,
registry, enrollments) is never read back from a snapshot. Every check runs
before any file or service changes; an unconfirmed item aborts without change.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import sys
import time
from pathlib import Path

import drlink_qualified_artifacts as packages
import frp_install_txn as txn

MACHINE_ID_PATH = Path("/etc/machine-id")
POINT_NAME = "rollback-point.json"
PENDING_REL = "var/lib/drlink/server-update-pending.json"
POINT_SCHEMA = 1
SNAPSHOT_PREFIX = "project-update-"
VERSION_REL = "etc/drlink/version"
EXIT_OK, EXIT_REFUSED, EXIT_FAILED_RECOVERED, EXIT_RECOVERY_FAILED = 0, 1, 3, 4


class RollbackRefused(Exception):
    """A pre-check could not be confirmed; nothing was changed."""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _machine_id() -> str:
    try:
        return MACHINE_ID_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _read_kv(path: Path) -> dict:
    out = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                out[key.strip()] = value.strip()
    except FileNotFoundError:
        return out
    except OSError as exc:
        raise RollbackRefused("cannot read %s: %s" % (path, exc))
    return out


def _release(version_file: Path) -> dict:
    kv = _read_kv(version_file)
    return {"ref": kv.get("SOURCE_HEAD") or kv.get("SOURCE_REF") or "",
            "version": kv.get("PROJECT_VERSION") or ""}


def _approval(root: Path):
    """Live execution approval identity: generation + withdrawn flag, or None."""
    from frp_server_config import ConfigError, load_server_execution_record
    try:
        record = load_server_execution_record(root)
    except (ConfigError, OSError, ValueError) as exc:
        raise RollbackRefused("approval generation cannot be read: %s" % exc)
    if record is None:
        return None
    return {"generation": record["generation"], "withdrawn": record["profile"] is None}


def _atomic_json(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def record_point(root, snapshot) -> dict:
    """Seal a snapshot as the rollback point of the upgrade that just succeeded.

    Called by the upgrade after the new version is committed. Records the
    integrity hashes, host, both releases and the approval generation that the
    new release runs with, so later changes are detectable.
    """
    root, snapshot = Path(root), Path(snapshot)
    meta_path = snapshot / "metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    files = {}
    for item in meta.get("present") or []:
        rel = str(item.get("path") or "")
        if rel and (snapshot / "files" / rel).is_file():
            files[rel] = _sha256(snapshot / "files" / rel)
    previous = _release(snapshot / "files" / VERSION_REL)
    current = _release(root / VERSION_REL)
    try:
        approval = _approval(root)
    except RollbackRefused:
        approval = None
    point = {
        "schema": POINT_SCHEMA,
        "state": "available",
        "machine_id": _machine_id(),
        "from": previous,
        "to": current,
        "approval": approval,
        "metadata_sha256": _sha256(meta_path),
        "files": files,
        "recorded_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _atomic_json(snapshot / POINT_NAME, point)
    return point


def _rollback_snapshot(root: Path, backups: Path) -> Path:
    """The snapshot of the update that installed the current release.

    A later update that failed and was undone leaves a newer snapshot without a rollback point.
    """
    candidates = sorted(p for p in backups.glob(SNAPSHOT_PREFIX + "*") if p.is_dir()) \
        if backups.is_dir() else []
    if not candidates:
        raise RollbackRefused("no rollback point: no upgrade snapshot exists in %s" % backups)
    if (root / PENDING_REL).exists():
        raise RollbackRefused("an unfinished update has to be recovered first (%s)" % PENDING_REL)
    current = _release(root / VERSION_REL)
    for snapshot in reversed(candidates):
        if (snapshot / POINT_NAME).exists():
            return snapshot
        if _release(snapshot / "files" / VERSION_REL) != current:
            return snapshot  # an update that changed the release and was not completed
    return candidates[-1]


def _load_point(snapshot: Path) -> dict:
    path = snapshot / POINT_NAME
    try:
        point = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise RollbackRefused(
            "no rollback point: the newest upgrade snapshot %s was not sealed by a successful upgrade"
            % snapshot.name)
    if (not isinstance(point, dict) or point.get("schema") != POINT_SCHEMA
            or not isinstance(point.get("files"), dict)
            or not isinstance(point.get("from"), dict) or not isinstance(point.get("to"), dict)):
        raise RollbackRefused("rollback point is malformed")
    if point.get("state") != "available":
        raise RollbackRefused("rollback point is already consumed (state=%s)" % point.get("state"))
    return point


def _verify_integrity(snapshot: Path, point: dict) -> dict:
    meta_path = snapshot / "metadata.json"
    if not meta_path.is_file() or _sha256(meta_path) != point.get("metadata_sha256"):
        raise RollbackRefused("snapshot integrity check failed: metadata does not match the rollback point")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    present = {str(i.get("path")) for i in meta.get("present") or [] if i.get("path")}
    if present != set(point["files"]):
        raise RollbackRefused("snapshot integrity check failed: file list does not match the rollback point")
    files_dir = snapshot / "files"
    for rel, expected in point["files"].items():
        path = files_dir / rel
        if path.is_symlink() or not path.is_file() or _sha256(path) != expected:
            raise RollbackRefused("snapshot integrity check failed: %s" % rel)
    actual = {str(p.relative_to(files_dir)) for p in files_dir.rglob("*") if p.is_file() or p.is_symlink()}
    if actual != present:
        raise RollbackRefused("snapshot integrity check failed: unexpected files in the snapshot")
    return meta


def rollback_plan(root, backups) -> dict:
    """Read-only pre-check. Raises RollbackRefused when anything is unconfirmed."""
    root, backups = Path(root), Path(backups)
    snapshot = _rollback_snapshot(root, backups)
    point = _load_point(snapshot)
    machine = _machine_id()
    if not machine or point.get("machine_id") != machine:
        raise RollbackRefused("host does not match: the rollback point belongs to another host")
    meta = _verify_integrity(snapshot, point)
    current = _release(root / VERSION_REL)
    expected = point["to"]
    if (not current["ref"] or current["ref"] != expected.get("ref")
            or current["version"] != expected.get("version")):
        raise RollbackRefused(
            "installed release %s is not the result of the upgrade that created this rollback point (%s)"
            % (current["ref"] or "unknown", expected.get("ref") or "unknown"))
    target = point["from"]
    if not target.get("ref"):
        raise RollbackRefused("return release is unknown: the snapshot has no version record")
    from frp_server_config import ConfigError
    live_approval = _approval(root)
    if live_approval != point.get("approval"):
        raise RollbackRefused(
            "approval generation or withdrawal state changed since the upgrade; "
            "an older snapshot must not revive or replace it")
    try:
        txn.assert_restore_authority(root, snapshot, meta)
    except (ConfigError, OSError, ValueError) as exc:
        raise RollbackRefused(str(exc))
    units = [name for name in txn.UNIT_NAMES
             if (root / "etc/systemd/system" / name).exists()
             or (snapshot / "files/etc/systemd/system" / name).exists()]
    present = sorted(point["files"])
    return {
        "current_ref": current["ref"],
        "current_version": current["version"],
        "return_ref": target["ref"],
        "return_version": target.get("version", ""),
        "snapshot": str(snapshot),
        "services": units,
        "config_scope": [r for r in present if r.startswith("etc/")],
        "software_scope_files": len([r for r in present if not r.startswith("etc/")]),
        "state_preserved": sorted(txn.PROTECTED_EXACT) + sorted(txn.PROTECTED_PREFIXES),
        "approval": live_approval,
        "point": point,
    }


def _hooks() -> set:
    return {h.strip() for h in os.environ.get("FRP_SOFTWARE_ROLLBACK_HOOK_FAIL", "").split(",") if h.strip()}


def _verify_files(root: Path, meta: dict, snapshot: Path) -> None:
    for item in meta.get("present") or []:
        rel = str(item.get("path") or "")
        if not rel or txn._is_protected(rel):
            continue
        live, src = root / rel, snapshot / "files" / rel
        if not live.is_file() or live.read_bytes() != src.read_bytes():
            raise RuntimeError("file does not match the snapshot after restore: %s" % rel)
    for rel in meta.get("absent") or []:
        if rel and not txn._is_protected(rel) and ((root / rel).is_file() or (root / rel).is_symlink()):
            raise RuntimeError("file that should be absent is still present: %s" % rel)


def _skip_services(explicit):
    if explicit is not None:
        return bool(explicit)
    return bool(os.environ.get("FRP_SERVER_TEST_ROOT")) and not os.environ.get("FRP_INSTALL_TXN_HOOK_SYSTEMCTL")


def _switch(root: Path, snapshot: Path, skip: bool, hook: str, approval) -> None:
    """Restore a snapshot, then verify files, services and the approval record."""
    meta = txn.restore(root, snapshot)
    if meta is None:
        raise RuntimeError("snapshot metadata is missing")
    if hook in _hooks():
        raise RuntimeError("simulated %s failure" % hook)
    _verify_files(root, meta, snapshot)
    if not txn.apply_service_states(meta, skip=skip, root=root):
        raise RuntimeError("service-state restoration failed")
    if not txn.verify_service_states(meta, skip=skip):
        raise RuntimeError("service-state verification failed")
    if _approval(root) != approval:
        raise RuntimeError("execution approval record changed during the rollback")


def _host_lock_path() -> str:
    explicit = os.environ.get("DRLINK_HOST_ROLE_LOCK_FILE")
    if explicit:
        return explicit
    if os.environ.get("FRP_SERVER_TEST_ROOT"):
        return ""  # fixture trees do not take the host-wide lock
    return "/var/run/drlink-host-role-install.lock" if sys.platform == "darwin" \
        else "/run/drlink-host-role-install.lock"


@contextlib.contextmanager
def _exclusive(root: Path):
    """Same exclusion the upgrade takes: the host-role lock and the TLS lock."""
    paths = []
    host = _host_lock_path()
    if host:
        paths.append(Path(host))
    tls = root / "var/lib/drlink/mcp-tls-issuance.lock"
    if tls.is_file():  # never create a state file just to lock it
        paths.append(tls)
    with contextlib.ExitStack() as stack:
        for path in paths:
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
            handle = stack.enter_context(open(path, "a"))
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise RollbackRefused(
                    "another server install or lifecycle operation is already running")
        yield


def rollback_apply(root, backups, approved=False, skip_services=None) -> dict:
    root, backups = Path(root), Path(backups)
    if not approved:
        try:
            return {"status": "CHECK", "plan": rollback_plan(root, backups)}
        except RollbackRefused as exc:
            return {"status": "REFUSED", "reason": str(exc)}
    try:
        rollback_plan(root, backups)  # refuse before touching anything, lock files included
        with _exclusive(root):
            # Re-plan under the lock so nothing changed between question and apply.
            plan = rollback_plan(root, backups)
            return _apply_locked(root, backups, plan, skip_services)
    except RollbackRefused as exc:
        return {"status": "REFUSED", "reason": str(exc)}


def _apply_locked(root: Path, backups: Path, plan: dict, skip_services) -> dict:
    skip = _skip_services(skip_services)
    snapshot = Path(plan["snapshot"])
    safety = backups / ("rollback-pre-%s" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    try:
        safety.mkdir(mode=0o700)
        txn.snapshot(root, safety)
    except Exception as exc:  # nothing changed yet: no recovery is needed
        shutil.rmtree(safety, ignore_errors=True)
        return {"status": "REFUSED", "reason": "cannot snapshot the current release: %s" % exc, "plan": plan}
    approval = plan["approval"]
    try:
        _switch(root, snapshot, skip, "apply", approval)
    except Exception as exc:
        failure = str(exc)
        try:
            _switch(root, safety, skip, "recovery", approval)
        except Exception as rec_exc:
            return {"status": "RECOVERY_FAILED", "plan": plan, "failure": failure,
                    "recovery_failure": str(rec_exc), "safety_snapshot": str(safety),
                    "next_action": ("The host may be in a mixed state. Inspect `systemctl --failed` and "
                                    "`drlink system status`, then restore the current release files from %s "
                                    "or contact the operator; do not retry the rollback." % safety)}
        shutil.rmtree(safety, ignore_errors=True)
        return {"status": "RECOVERED", "plan": plan, "failure": failure}
    try:
        packages_back = packages.restore_previous(
            root / packages.INSTALLED_ARTIFACT_ROOT.lstrip("/"), snapshot)
    except OSError as exc:
        packages_back = False
        failure = " (%s)" % exc
    else:
        failure = ""
    point = dict(plan["point"], state="consumed",
                 consumed_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    result = {"status": "ROLLED_BACK", "plan": plan}
    if not packages_back:
        result["packages_warning"] = (
            "the Agent packages on this Server are still those of the release that was left%s; "
            "install the returned release again before you enroll or update Agents" % failure)
    try:
        _atomic_json(snapshot / POINT_NAME, point)
    except OSError as exc:
        # The rollback itself succeeded and the installed release no longer matches `to`, so the
        # point cannot be reused; still tell the operator the marker was not recorded.
        result["warning"] = "rollback point could not be marked consumed: %s" % exc
    shutil.rmtree(safety, ignore_errors=True)
    return result


def _print_plan(plan: dict) -> None:
    print("SOFTWARE_ROLLBACK_PRECHECK=PASS")
    print("CURRENT_REF=%s" % plan["current_ref"])
    print("CURRENT_VERSION=%s" % plan["current_version"])
    print("RETURN_REF=%s" % plan["return_ref"])
    print("RETURN_VERSION=%s" % plan["return_version"])
    print("SNAPSHOT=%s" % plan["snapshot"])
    print("AFFECTED_SERVICES=%s" % ",".join(plan["services"]))
    print("CONFIG_REPLACED=%s" % ",".join(plan["config_scope"]))
    print("SOFTWARE_FILES_REPLACED=%d" % plan["software_scope_files"])
    print("STATE_PRESERVED=%s" % ",".join(plan["state_preserved"]))
    approval = plan["approval"]
    print("EXECUTION_APPROVAL=%s" % ("none" if approval is None else
          "generation %s %s" % (approval["generation"][:12], "withdrawn" if approval["withdrawn"] else "active")))
    print("EXECUTION_APPROVAL_CHANGED_BY_ROLLBACK=NO")


def _record_point_main(argv) -> int:
    """`record-point`: called by the upgrade after the new version is committed."""
    parser = argparse.ArgumentParser(prog="frp_software_rollback.py record-point")
    parser.add_argument("--root", default=os.environ.get("FRP_SERVER_TEST_ROOT") or "/")
    parser.add_argument("--snapshot", required=True)
    args = parser.parse_args(argv)
    try:
        point = record_point(args.root, args.snapshot)
    except (OSError, ValueError, KeyError, RollbackRefused) as exc:
        print("ROLLBACK_POINT=NOT_RECORDED", file=sys.stdout)
        print("REASON=%s" % exc, file=sys.stdout)
        return EXIT_REFUSED
    print("ROLLBACK_POINT=RECORDED")
    print("RETURN_REF=%s" % point["from"].get("ref", ""))
    return EXIT_OK


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "record-point":
        return _record_point_main(argv[1:])
    parser = argparse.ArgumentParser(
        prog="frp-project-update --rollback",
        description="Return to the release before the last successful upgrade of this host.")
    parser.add_argument("--root", default=os.environ.get("FRP_SERVER_TEST_ROOT") or "/")
    parser.add_argument("--backups", default=None)
    parser.add_argument("--check", action="store_true", help="read-only pre-check; change nothing")
    parser.add_argument("--yes", action="store_true", help="apply without the interactive question")
    args = parser.parse_args(argv)
    root = Path(args.root)
    backups = Path(args.backups) if args.backups else root / "var/lib/drlink/backups"
    result = rollback_apply(root, backups, approved=False)
    if result["status"] == "REFUSED":
        print("SOFTWARE_ROLLBACK=REFUSED")
        print("REASON=%s" % result["reason"])
        print("STATE_MUTATION=NO")
        return EXIT_REFUSED
    plan = result["plan"]
    _print_plan(plan)
    if args.check:
        print("STATE_MUTATION=NO")
        return EXIT_OK
    if not args.yes:
        if not sys.stdin or not sys.stdin.isatty():
            print("ERROR: a software rollback asks in a terminal only. Nothing was changed.", file=sys.stderr)
            print("STATE_MUTATION=NO")
            return EXIT_REFUSED
        sys.stdout.write("Return to %s and restart the affected services? [y/N]: " % plan["return_ref"])
        sys.stdout.flush()
        answer = sys.stdin.readline().strip().lower()
        if answer not in ("y", "yes"):
            print("\nSOFTWARE_ROLLBACK=CANCELLED")
            print("STATE_MUTATION=NO")
            return EXIT_REFUSED
    result = rollback_apply(root, backups, approved=True)
    status = result["status"]
    if status == "ROLLED_BACK":
        print("SOFTWARE_ROLLBACK=PASS")
        print("RETURNED_TO=%s" % plan["return_ref"])
        for key in ("warning", "packages_warning"):
            if result.get(key):
                print("WARNING=%s" % result[key])
        return EXIT_OK
    if status == "REFUSED":
        print("SOFTWARE_ROLLBACK=REFUSED")
        print("REASON=%s" % result["reason"])
        print("STATE_MUTATION=NO")
        return EXIT_REFUSED
    print("SOFTWARE_ROLLBACK=FAIL")
    print("FAILURE=%s" % result.get("failure", ""))
    if status == "RECOVERED":
        print("RECOVERED_TO_CURRENT=YES")
        print("CURRENT_REF=%s" % plan["current_ref"])
        return EXIT_FAILED_RECOVERED
    print("RECOVERED_TO_CURRENT=NO")
    print("RECOVERY_REQUIRED=YES")
    print("RECOVERY_FAILURE=%s" % result.get("recovery_failure", ""))
    print("SAFETY_SNAPSHOT=%s" % result.get("safety_snapshot", ""))
    print("NEXT_ACTION=%s" % result.get("next_action", ""))
    return EXIT_RECOVERY_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
