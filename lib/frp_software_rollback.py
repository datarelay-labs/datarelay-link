#!/usr/bin/env python3
"""Independent software rollback to the snapshot of the last successful upgrade.

Scope of the first version: only the rollback point written by the immediately
preceding successful project upgrade on this same host. Arbitrary revisions,
external archives and `system restore` semantics are out of scope.

Software rollback is not approval rollback. Only managed software files and
units are replaced (the same set the upgrade snapshot covers); the protected
control state (control database, AI Access rules, PKI, registry, enrollments)
is never read back from a snapshot. Every check runs before any file or service
changes; an unconfirmed item aborts without change.

The Server configuration belongs to that state. Settings changed since the
update stay, because the control database that refers to them stays too; only
what the update itself wrote is taken back. The returned release writes the
frontend configuration anew, for the certificates of now.

The change is one transaction. A record on disk names the stored current
release until the end, so a stop at any point returns to it: at once after a
signal, and with the next `system update rollback` after a power failure.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import drlink_qualified_artifacts as packages
import frp_audit
import frp_control_locks as locks
import frp_install_txn as txn

MACHINE_ID_PATH = Path("/etc/machine-id")
POINT_NAME = "rollback-point.json"
PENDING_REL = "var/lib/drlink/server-update-pending.json"
POINT_SCHEMA = 1
SNAPSHOT_PREFIX = "project-update-"
VERSION_REL = "etc/drlink/version"
CONFIG_REL = "etc/drlink/config.json"
IDENTITY = "server_execution_identity"
# Finds and starts the recovery, so it changes last. Until then the installed files may be of two releases.
DRIVER_REL = "usr/local/lib/drlink/frp-project-update"
# The engine and its configuration, and which nginx belongs to the product, are not software of a release.
STATE_RELS = ("etc/frp/frps.toml", "var/lib/drlink/nginx-ownership", txn.FRONTEND_REL, DRIVER_REL)
CONFIG_AFTER_UPDATE = "config-after-update.json"   # beside the snapshot: what the update left
CONFIG_WRITTEN = "config-written.json"             # beside the safety copy: what the rollback wrote
SAFETY_PREFIX = "rollback-pre-"
OPERATION = "software-rollback"
WEB_MANAGER = "drlink-web-manager.service"
RESUME_COMMAND = "drlink system update rollback"
EXIT_OK, EXIT_REFUSED, EXIT_FAILED_RECOVERED, EXIT_RECOVERY_FAILED = 0, 1, 3, 4
_ABSENT = object()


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


def _private_file(path: Path, data: bytes) -> None:
    path.unlink(missing_ok=True)
    path.touch(0o600)
    path.write_bytes(data)


def _load_config(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("%s is not an object" % path)
    return data


def _settled_config(before: dict, after, live: dict) -> dict:
    """``live`` without what changed it from ``before`` to ``after``; later changes stay.

    Without ``after`` nobody can tell the update's changes from the operator's: all stay but the
    execution approval, which the caller has compared with the one of the update.
    """
    result = {}
    for key in set(before) | set(live) | set(after or ()):
        now = live.get(key, _ABSENT)
        taken_back = key == IDENTITY if after is None else now == after.get(key, _ABSENT)
        value = before.get(key, _ABSENT) if taken_back else now
        if value is not _ABSENT:
            result[key] = value
    return result


# -- the record of a running rollback ---------------------------------------
def _journal(root: Path):
    """The record of a rollback that did not end, or None."""
    try:
        record = json.loads((root / PENDING_REL).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) and record.get("operation") == OPERATION else None


def _write_journal(root: Path, record: dict) -> None:
    path = root / PENDING_REL
    tmp = path.with_name(".software-rollback.tmp")
    with open(tmp, "w", encoding="utf-8") as stream:
        json.dump(record, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp, 0o644)
    locks.durable_replace(tmp, path)


def _clear_journal(root: Path) -> None:
    if _journal(root) is not None:
        (root / PENDING_REL).unlink()
        locks.fsync_dir((root / PENDING_REL).parent)


def _audit(root: Path, event: str, **fields) -> None:
    if root == Path("/"):
        frp_audit.try_emit("software_rollback." + event, **fields)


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
    baseline = snapshot / CONFIG_AFTER_UPDATE
    _private_file(baseline, (root / CONFIG_REL).read_bytes())
    point = {
        "schema": POINT_SCHEMA,
        "state": "available",
        "machine_id": _machine_id(),
        "from": previous,
        "to": current,
        "approval": approval,
        "metadata_sha256": _sha256(meta_path),
        "config_after_sha256": _sha256(baseline),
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
    recorded, baseline = point.get("config_after_sha256"), snapshot / CONFIG_AFTER_UPDATE
    if recorded and (baseline.is_symlink() or not baseline.is_file() or _sha256(baseline) != recorded):
        raise RollbackRefused("snapshot integrity check failed: %s" % CONFIG_AFTER_UPDATE)
    return meta


def _config_plan(root: Path, snapshot: Path, point: dict) -> dict:
    """The configuration after the rollback, and the names of the settings that stay or change."""
    try:
        live = _load_config(root / CONFIG_REL)
        stored = snapshot / "files" / CONFIG_REL
        before = _load_config(stored) if CONFIG_REL in point["files"] else live
        after = _load_config(snapshot / CONFIG_AFTER_UPDATE) if point.get("config_after_sha256") else None
    except (OSError, ValueError) as exc:
        raise RollbackRefused("the Server configuration cannot be read: %s" % exc)
    config = _settled_config(before, after, live)
    names = (set(live) | set(before) | set(after or ())) - {IDENTITY}
    return {
        "config": config,
        "settings_kept": sorted(n for n in names if config.get(n, _ABSENT) == live.get(n, _ABSENT)
                                and live.get(n, _ABSENT) != (after or before).get(n, _ABSENT)),
        "settings_returned": sorted(n for n in names if config.get(n, _ABSENT) != live.get(n, _ABSENT)),
    }


def _frontend_plan(root: Path, snapshot: Path, point: dict) -> str:
    stored = snapshot / "files" / txn.FRONTEND_REL
    if (root / txn.FRONTEND_REL).is_file() != (txn.FRONTEND_REL in point["files"]):
        raise RollbackRefused("whether this Server uses the shared port 443 changed since the update; "
                              "the earlier release cannot take over the present layout")
    if txn.FRONTEND_REL not in point["files"]:
        return "none"
    if txn.can_render_frontend(snapshot / "files"):
        return "written anew by the returned release"
    missing = txn.missing_frontend_files(root, stored.read_text(encoding="utf-8", errors="replace"))
    if missing:
        raise RollbackRefused("the frontend of the earlier release needs certificate files that no longer exist: %s"
                              % ", ".join(missing))
    return "the stored file of the returned release"


def _remote_access_after(root: Path, snapshot: Path) -> str:
    """What the stored Remote Access state means to a release that let everybody in without a policy, or "disabled",
    and did not know "bypassed". Empty when nothing changes."""
    import sqlite3

    reader = snapshot / "files" / Path(DRIVER_REL).parent / "drlink_v24.py"
    if reader.is_file() and b"remote_access_denies_by_default" in reader.read_bytes():
        return ""
    try:
        with contextlib.closing(sqlite3.connect("file:%s?mode=ro" % (root / "var/lib/drlink/drlink.db"), uri=True)) as conn:
            row = conn.execute("SELECT mode, enforcement FROM access_policies WHERE plane='remote'").fetchone()
    except sqlite3.Error:
        return ""
    if row is not None and row[1] == "bypassed" and row[0] is not None:
        return "%s: the saved Rules decide again (they are bypassed now, and everybody may connect)" % str(row[0]).upper()
    if row is None or not (row[1] == "disabled" or row[0] is None and row[1] == "enabled"):
        return ""
    return "ALLOW ALL (nobody may connect now; the returned release lets everybody in while there is no Rule or access is disabled)"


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
    settings = _config_plan(root, snapshot, point)
    kept_files = set(STATE_RELS) | {CONFIG_REL}
    return dict(settings, **{
        "frontend": _frontend_plan(root, snapshot, point),
        "current_ref": current["ref"],
        "current_version": current["version"],
        "return_ref": target["ref"],
        "return_version": target.get("version", ""),
        "snapshot": str(snapshot),
        "services": units,
        "config_scope": [r for r in present if r.startswith("etc/") and r not in kept_files],
        "software_scope_files": len([r for r in present if not r.startswith("etc/")]),
        "state_preserved": sorted(txn.PROTECTED_EXACT) + sorted(txn.PROTECTED_PREFIXES),
        "approval": live_approval,
        "remote_access_after": _remote_access_after(root, snapshot),
        "point": point,
    })


def _hooks() -> set:
    return {h.strip() for h in os.environ.get("FRP_SOFTWARE_ROLLBACK_HOOK_FAIL", "").split(",") if h.strip()}


def _verify_files(root: Path, meta: dict, snapshot: Path, settings: dict) -> None:
    for rel, data in settings.items():
        if data is not None and (root / rel).read_bytes() != data:
            raise RuntimeError("file does not have the intended content: %s" % rel)
    for item in meta.get("present") or []:
        rel = str(item.get("path") or "")
        if not rel or txn._is_protected(rel) or rel in settings:
            continue
        live, src = root / rel, snapshot / "files" / rel
        if not live.is_file() or live.read_bytes() != src.read_bytes():
            raise RuntimeError("file does not match the snapshot after restore: %s" % rel)
    for rel in meta.get("absent") or []:
        if (rel and not txn._is_protected(rel) and rel not in settings
                and ((root / rel).is_file() or (root / rel).is_symlink())):
            raise RuntimeError("file that should be absent is still present: %s" % rel)


def _skip_services(explicit):
    if explicit is not None:
        return bool(explicit)
    return bool(os.environ.get("FRP_SERVER_TEST_ROOT")) and not os.environ.get("FRP_INSTALL_TXN_HOOK_SYSTEMCTL")


def _settings(root: Path, config: dict) -> dict:
    """What txn.restore() must not take from the snapshot."""
    data = None
    if config != _load_config(root / CONFIG_REL):
        data = (json.dumps(config, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return {**dict.fromkeys(STATE_RELS), CONFIG_REL: data}


def _switch_files(root: Path, source: Path, config: dict, skip: bool, hook: str, *, recovery=False) -> dict:
    """Bring the files of a stored release back. The caller holds the control locks."""
    if not skip and (root / "etc/systemd/system" / WEB_MANAGER).is_file():
        # It would write the frontend of the release that leaves in between. The service step starts it again.
        if not txn._systemctl(["stop", WEB_MANAGER], timeout=60) and not recovery:
            raise RuntimeError("%s could not be stopped; no file was replaced" % WEB_MANAGER)
    settings = _settings(root, config)
    meta = txn.restore(root, source, settings)
    if meta is None:
        raise RuntimeError("snapshot metadata is missing")
    if hook in _hooks():
        raise RuntimeError("simulated %s failure" % hook)
    _verify_files(root, meta, source, settings)
    _renew_frontend(root, source, meta, recovery)
    return meta


def _renew_frontend(root: Path, source: Path, meta: dict, recovery: bool) -> None:
    if not (root / txn.FRONTEND_REL).is_file():
        return
    if txn.can_render_frontend(root):
        try:
            txn.render_frontend(root)
            return
        except RuntimeError:
            if not recovery:
                raise
    for item in meta.get("present") or []:
        if item.get("path") == txn.FRONTEND_REL:
            txn.put_back(root, source / "files", item)


def _service_states(stored: dict, live: dict) -> dict:
    """Units that both releases have stay as the operator has them now; others follow the stored state."""
    def settle(item, now):
        if not item or not now or not txn._unit_existed(item) or not txn._unit_existed(now):
            return item
        active = now.get("active")
        return dict(item, enabled=now.get("enabled"),
                    active=active if active in ("active", "inactive") else item.get("active"))

    now = {item.get("unit"): item for item in live.get("units") or []}
    states = dict(stored, units=[settle(item, now.get(item.get("unit"))) for item in stored.get("units") or []])
    if stored.get("nginx"):
        states["nginx"] = settle(stored["nginx"], live.get("nginx"))
    return states


def _switch_services(root: Path, services: dict, skip: bool, approval) -> None:
    meta = {"services": services}
    if not txn.apply_service_states(meta, skip=skip, root=root):
        raise RuntimeError("service-state restoration failed")
    if not txn.verify_service_states(meta, skip=skip):
        raise RuntimeError("service-state verification failed")
    manager = root / "usr/local/lib/drlink/drlink_web_manager.py"
    if not skip and manager.is_file():
        done = subprocess.run([sys.executable, "-B", str(manager), "--converge", "--restart-relay"],
                              stdout=subprocess.DEVNULL, check=False, timeout=300)
        if done.returncode:
            raise RuntimeError("web publishing could not be brought up to date")
        if not txn.verify_service_states(meta, skip=skip):  # that step starts services again
            raise RuntimeError("service-state verification failed after web publishing was brought up to date")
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


def rollback_apply(root, backups, approved=False, skip_services=None, reviewed=None) -> dict:
    """``reviewed`` is the plan the operator agreed to: anything else is refused."""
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
            if reviewed is not None and plan != reviewed:
                raise RollbackRefused("the Server changed while the question was open; review the rollback again")
            return _apply_locked(root, backups, plan, skip_services)
    except RollbackRefused as exc:
        return {"status": "REFUSED", "reason": str(exc)}


def _apply_locked(root: Path, backups: Path, plan: dict, skip_services) -> dict:
    skip = _skip_services(skip_services)
    snapshot = Path(plan["snapshot"])
    safety = backups / (SAFETY_PREFIX + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    record = {
        "schema_version": 2, "operation": OPERATION, "phase": "commit", "mutation_started": True,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "previous_version": plan["current_version"], "candidate_version": plan["return_version"],
        "current_ref": plan["current_ref"], "return_ref": plan["return_ref"],
        "snapshot_path": str(safety), "return_snapshot": str(snapshot),
        "packages": packages.previous_dir(
            root / packages.INSTALLED_ARTIFACT_ROOT.lstrip("/"), snapshot).is_dir(),
    }
    interruption = txn.Interruption()
    interruption.start()
    try:
        started = False
        try:
            with locks.acquire_control_locks(root):
                if _config_plan(root, snapshot, plan["point"])["config"] != plan["config"]:
                    raise RollbackRefused("a setting of the Server changed in the meantime")
                for left in backups.glob(SAFETY_PREFIX + "*"):
                    shutil.rmtree(left, ignore_errors=True)  # no record names it any more
                safety.mkdir(mode=0o700)
                live = txn.snapshot(root, safety)
                _private_file(safety / CONFIG_WRITTEN, json.dumps(plan["config"]).encode("utf-8"))
                os.sync()
                started = True
                _write_journal(root, record)
                meta = _switch_files(root, snapshot, plan["config"], skip, "apply")
            _switch_services(root, _service_states(meta.get("services") or {}, live.get("services") or {}), skip,
                             plan["approval"] if IDENTITY in plan["config"] else None)
        except Exception as exc:
            interruption.ignore()
            if not started:
                shutil.rmtree(safety, ignore_errors=True)
                return {"status": "REFUSED", "reason": "cannot snapshot the current release: %s" % exc, "plan": plan}
            return dict(_recover(root, record, skip), plan=plan, failure=str(exc))
        interruption.ignore()
        return dict(_finish(root, record), plan=plan)
    finally:
        interruption.stop()


def resume(root, skip_services=None) -> dict:
    """End a rollback that a power failure or a kill stopped: return to the release that ran before it."""
    root = Path(root)
    skip = _skip_services(skip_services)
    interruption = txn.Interruption()
    try:
        with _exclusive(root):
            record = _journal(root)
            if record is None:
                raise RollbackRefused("no interrupted software rollback was found")
            interruption.start()
            interruption.ignore()
            plan = {"current_ref": record.get("current_ref") or "", "return_ref": record.get("return_ref") or ""}
            if record.get("phase") == "finish":
                return dict(_finish(root, record), plan=plan)
            return dict(_recover(root, record, skip), plan=plan, failure="an earlier rollback was interrupted")
    except RollbackRefused as exc:
        return {"status": "REFUSED", "reason": str(exc)}
    finally:
        interruption.stop()


def _recover(root: Path, record: dict, skip: bool) -> dict:
    safety = Path(record["snapshot_path"])
    try:
        meta = json.loads((safety / "metadata.json").read_text(encoding="utf-8"))
        with locks.acquire_control_locks(root, timeout=120):
            config = _load_config(safety / "files" / CONFIG_REL)
            try:
                live = _load_config(root / CONFIG_REL)
            except (OSError, ValueError):
                live = config
            config = _settled_config(config, _load_config(safety / CONFIG_WRITTEN), live)
            data = _settings(root, config)[CONFIG_REL]
            if data is not None:  # first, because the files below return only to the approval they ran with
                txn.replace_content(root, CONFIG_REL, data)
            _switch_files(root, safety, config, skip, "recovery", recovery=True)
            txn.remove_retired(root, record["return_snapshot"])
        _switch_services(root, meta.get("services") or {}, skip, _approval(root))
    except Exception as exc:
        _audit(root, "failed", result="failure", details={"recovery": "failed"})
        return {"status": "RECOVERY_FAILED", "recovery_failure": str(exc), "safety_snapshot": str(safety),
                "next_action": ("The installed files may be of two releases. Look at `systemctl --failed` and "
                                "`drlink system diagnostics`, remove the cause, then run `%s` again: it repeats "
                                "the recovery from the stored files." % RESUME_COMMAND)}
    os.sync()
    _clear_journal(root)
    shutil.rmtree(safety, ignore_errors=True)
    _audit(root, "failed", result="failure", details={"recovery": "complete"})
    return {"status": "RECOVERED"}


def _finish(root: Path, record: dict) -> dict:
    """The returned release runs. What is left only goes forward, also after another interruption."""
    snapshot, safety = Path(record["return_snapshot"]), Path(record["snapshot_path"])
    result, failure = {"status": "ROLLED_BACK"}, ""
    _write_journal(root, dict(record, phase="finish"))
    try:
        packages_back = packages.restore_previous(
            root / packages.INSTALLED_ARTIFACT_ROOT.lstrip("/"), snapshot) or (
                record.get("phase") == "finish" and bool(record.get("packages")))
    except OSError as exc:
        packages_back = False
        failure = " (%s)" % exc
    if not packages_back:
        result["packages_warning"] = (
            "the Agent packages on this Server are still those of the release that was left%s; "
            "install the returned release again before you enroll or update Agents" % failure)
    try:
        point = json.loads((snapshot / POINT_NAME).read_text(encoding="utf-8"))
        point.update(state="consumed", consumed_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        _atomic_json(snapshot / POINT_NAME, point)
    except (OSError, ValueError) as exc:
        # The rollback itself succeeded and the installed release no longer matches `to`, so the
        # point cannot be reused; still tell the operator the marker was not recorded.
        result["warning"] = "rollback point could not be marked consumed: %s" % exc
    meta = json.loads((snapshot / "metadata.json").read_text(encoding="utf-8"))
    for item in meta.get("present") or []:
        if item.get("path") == DRIVER_REL:
            txn.put_back(root, snapshot / "files", item)
    os.sync()
    _clear_journal(root)
    shutil.rmtree(safety, ignore_errors=True)
    _audit(root, "completed", result="success", details={"to": record.get("return_ref") or ""})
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
    print("SETTINGS_KEPT=%s" % (",".join(plan["settings_kept"]) or "none"))
    print("SETTINGS_RETURNED=%s" % (",".join(plan["settings_returned"]) or "none"))
    print("FRONTEND_CONFIGURATION=%s" % plan["frontend"])
    print("SOFTWARE_FILES_REPLACED=%d" % plan["software_scope_files"])
    print("STATE_PRESERVED=%s" % ",".join(plan["state_preserved"]))
    if plan["remote_access_after"]:
        print("REMOTE_ACCESS_AFTER_ROLLBACK=%s" % plan["remote_access_after"])
    approval = plan["approval"]
    print("EXECUTION_APPROVAL=%s" % ("none" if approval is None else
          "generation %s %s" % (approval["generation"][:12], "withdrawn" if approval["withdrawn"] else "active")))
    # Only the approval that this very update carried over from the earlier release goes back with it.
    print("EXECUTION_APPROVAL_CHANGED_BY_ROLLBACK=%s"
          % ("NO" if approval is None or IDENTITY in plan["config"] else "YES"))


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
    if _journal(root) is not None:
        print("SOFTWARE_ROLLBACK_INTERRUPTED=YES")
        if args.check:
            print("RECOVERY_REQUIRED=YES")
            print("NEXT_ACTION=run `%s`: it returns to the release that ran before the rollback" % RESUME_COMMAND)
            print("STATE_MUTATION=NO")
            return EXIT_REFUSED
        print("An earlier rollback did not end. Returning to the release that ran before it ...")
        sys.stdout.flush()
        return _report(resume(root))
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
        try:
            answer = sys.stdin.readline().strip().lower()
        except KeyboardInterrupt:
            answer = ""
        if answer not in ("y", "yes"):
            print("\nSOFTWARE_ROLLBACK=CANCELLED")
            print("STATE_MUTATION=NO")
            return EXIT_REFUSED
    return _report(rollback_apply(root, backups, approved=True, reviewed=plan))


def _report(result: dict) -> int:
    status, plan = result["status"], result.get("plan") or {}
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
