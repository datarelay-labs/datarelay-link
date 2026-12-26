#!/usr/bin/env python3
"""Restore semantic preflight validation tests."""
from __future__ import annotations

import importlib.util
import contextlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from importlib.machinery import SourceFileLoader
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_restore():
    loader = SourceFileLoader("frp_restore", str(ROOT / "tools" / "frp-restore"))
    spec = importlib.util.spec_from_loader("frp_restore", loader)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def write_min_payload(payload: Path) -> None:
    for rel in (
        "etc/drlink/pki",
        "etc/frp",
        "var/lib/drlink",
    ):
        (payload / rel).mkdir(parents=True, exist_ok=True)
    (payload / "etc/drlink/config.json").write_text(
        json.dumps(
            {
                "port_start": 6000,
                "port_end": 6098,
                "egress_listen_port": 6102,
                "allocator_listen_port": 6099,
                "registry_file": "/var/lib/drlink/registry.json",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (payload / "etc/drlink/version").write_text("PROJECT_VERSION=1.0.0\n", encoding="utf-8")
    (payload / "etc/drlink/pki/ca.key").write_text("key\n", encoding="utf-8")
    (payload / "etc/drlink/pki/ca.crt").write_text("crt\n", encoding="utf-8")
    (payload / "etc/drlink/pki/server.key").write_text("key\n", encoding="utf-8")
    (payload / "etc/drlink/pki/server.crt").write_text("crt\n", encoding="utf-8")
    (payload / "etc/frp/frps.toml").write_text("bindPort = 443\n", encoding="utf-8")
    (payload / "etc/frp/server_token").write_text("token\n", encoding="utf-8")
    # Forensic legacy JSON may be present but is not authority.
    (payload / "var/lib/drlink/registry.json").write_text(
        json.dumps({"schema_version": 2, "clients": {}, "reserved": []}) + "\n",
        encoding="utf-8",
    )
    (payload / "var/lib/drlink/access-control.json").write_text(
        json.dumps({"schema_version": 1, "access_lists": {}, "service_access": {}}) + "\n",
        encoding="utf-8",
    )
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(payload)
    os.environ.setdefault("DRLINK_SKIP_ACTIVATION", "1")
    sys.path.insert(0, str(ROOT / "lib"))
    from drlink_control_plane import ControlPlane
    import drlink_v24 as v24

    plane = ControlPlane(str(payload))
    try:
        v24.ensure_v2_schema(plane.conn)
        plane.conn.commit()
    finally:
        plane.close()
    # ControlPlane opens under FRP_DEPLOY_TEST_ROOT; copy DB into payload path used by archive.
    db_src = payload / "var/lib/drlink/drlink.db"
    if not db_src.is_file():
        raise RuntimeError("failed to seed control DB for preflight fixture")


def build_archive(staging: Path, payload: Path) -> Path:
    archive = staging / "backup.tar.gz"
    manifest = {
        "format": "frp-auto-deploy-server-backup",
        "schema_version": 1,
        "created_at": "2026-01-01T00:00:00Z",
        "project_version": "1.0.0",
        "files": [],
    }
    checksum_lines = []
    for path in sorted(payload.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(payload).as_posix()
        digest = __import__("hashlib").sha256(path.read_bytes()).hexdigest()
        manifest["files"].append({"path": rel, "sha256": digest})
        checksum_lines.append("%s  payload/%s" % (digest, rel))
    (staging / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (staging / "checksums.sha256").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(staging / "manifest.json", arcname="manifest.json")
        tar.add(staging / "checksums.sha256", arcname="checksums.sha256")
        tar.add(payload, arcname="payload")
    return archive


def main() -> int:
    mod = load_restore()
    source = (ROOT / "tools" / "frp-restore").read_text(encoding="utf-8")
    restore_main = source.split("def main() -> int:", 1)[1].split("\nif __name__", 1)[0]
    assert restore_main.index("require_single_server_role(root)") < restore_main.index("_write_txn(root, snapshot")
    assert restore_main.index("require_single_server_role(root)") < restore_main.index("restart_services(root")
    with tempfile.TemporaryDirectory() as tmp:
        staging = Path(tmp)
        lock_path = staging / "host-role.lock"
        previous_lock_path = os.environ.get("DRLINK_HOST_ROLE_LOCK_FILE")
        os.environ["DRLINK_HOST_ROLE_LOCK_FILE"] = str(lock_path)
        first_lock = mod.acquire_host_role_lock("")
        assert first_lock is not None
        try:
            try:
                mod.acquire_host_role_lock("")
            except mod.RestoreError as exc:
                assert "already running" in str(exc)
            else:
                raise AssertionError("restore did not join the shared host-role lock")
        finally:
            mod.release_host_role_lock(first_lock)
            if previous_lock_path is None:
                os.environ.pop("DRLINK_HOST_ROLE_LOCK_FILE", None)
            else:
                os.environ["DRLINK_HOST_ROLE_LOCK_FILE"] = previous_lock_path
        assert mod.acquire_host_role_lock(str(staging)) is None
        print("RESTORE_SHARED_ROLE_LOCK=PASS")

        # Shell Server/Agent helpers select the mkdir protocol when the flock
        # executable is absent. Restore must use that same path and release
        # only the directory it owns.
        fallback_lock_path = staging / "portable-host-role.lock"
        no_flock_bin = staging / "no-flock-bin"
        no_flock_bin.mkdir()
        previous_path = os.environ.get("PATH")
        os.environ["PATH"] = str(no_flock_bin)
        os.environ["DRLINK_HOST_ROLE_LOCK_FILE"] = str(fallback_lock_path)
        fallback_lock = mod.acquire_host_role_lock("")
        assert fallback_lock == ("directory", str(fallback_lock_path) + ".dir")
        try:
            try:
                mod.acquire_host_role_lock("")
            except mod.RestoreError as exc:
                assert "shared host-role directory lock exists" in str(exc)
            else:
                raise AssertionError("restore did not contend on portable role lock")
        finally:
            mod.release_host_role_lock(fallback_lock)
            if previous_path is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = previous_path
            if previous_lock_path is None:
                os.environ.pop("DRLINK_HOST_ROLE_LOCK_FILE", None)
            else:
                os.environ["DRLINK_HOST_ROLE_LOCK_FILE"] = previous_lock_path
        assert not Path(str(fallback_lock_path) + ".dir").exists()
        print("RESTORE_PORTABLE_SHARED_ROLE_LOCK=PASS")

        # Server restore may initialize an empty host or repair one Server.
        # It must never reinterpret an Agent, dual-role, or corrupt host as a
        # Server destination before the restore transaction starts.
        role_empty = staging / "role-empty"
        role_empty.mkdir()
        assert mod.require_single_server_role(role_empty) == "uninstalled"
        role_server = staging / "role-server"
        (role_server / "etc/drlink").mkdir(parents=True)
        (role_server / "etc/drlink/config.json").write_text("{}\n", encoding="utf-8")
        assert mod.require_single_server_role(role_server) == "partial_server"
        role_agent = staging / "role-agent"
        (role_agent / "etc/frp").mkdir(parents=True)
        agent_marker = role_agent / "etc/frp/client-state.json"
        agent_marker.write_text("{}\n", encoding="utf-8")
        role_conflicting = staging / "role-conflicting"
        for name, marker in (
            ("Agent", role_agent),
            ("conflicting", role_conflicting),
            ("inconsistent", None),
            ("corrupt", None),
        ):
            candidate = marker or (staging / ("role-" + name))
            if name == "conflicting":
                (candidate / "etc/drlink").mkdir(parents=True)
                (candidate / "etc/frp").mkdir(parents=True)
                (candidate / "etc/drlink/config.json").write_text("{}\n", encoding="utf-8")
                (candidate / "etc/frp/client-state.json").write_text("{}\n", encoding="utf-8")
            elif name == "inconsistent":
                (candidate / "usr/local/bin").mkdir(parents=True)
                (candidate / "usr/local/bin/frps").touch()
                (candidate / "usr/local/bin/frpc").touch()
            elif name == "corrupt":
                (candidate / "etc/frp").mkdir(parents=True)
                (candidate / "etc/frp/client-state.json").write_text("{bad\n", encoding="utf-8")
            before = {
                str(path.relative_to(candidate)): path.read_bytes()
                for path in candidate.rglob("*") if path.is_file()
            }
            try:
                mod.require_single_server_role(candidate)
            except mod.RestoreError:
                pass
            else:
                raise AssertionError("%s role accepted a Server restore" % name)
            after = {
                str(path.relative_to(candidate)): path.read_bytes()
                for path in candidate.rglob("*") if path.is_file()
            }
            assert after == before, (name, "role guard mutated its destination")
        print("RESTORE_SINGLE_ROLE_GUARD=PASS")

        payload = staging / "payload"
        payload.mkdir()
        write_min_payload(payload)
        archive = build_archive(staging, payload)
        restore_target = staging / "restore-conflict-target"
        (restore_target / "etc/drlink").mkdir(parents=True)
        (restore_target / "etc/frp").mkdir(parents=True)
        (restore_target / "etc/drlink/config.json").write_text("{}\n", encoding="utf-8")
        (restore_target / "etc/frp/client-state.json").write_text("{}\n", encoding="utf-8")
        target_before = {
            str(path.relative_to(restore_target)): path.read_bytes()
            for path in restore_target.rglob("*") if path.is_file()
        }
        old_root = os.environ.get("FRP_DEPLOY_TEST_ROOT")
        old_argv = sys.argv[:]
        os.environ["FRP_DEPLOY_TEST_ROOT"] = str(restore_target)
        sys.argv = ["frp-restore", "--yes", str(archive)]
        stdout, stderr = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                assert mod.main() == 1
        finally:
            sys.argv = old_argv
            if old_root is None:
                os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
            else:
                os.environ["FRP_DEPLOY_TEST_ROOT"] = old_root
        assert "identities conflict" in stderr.getvalue()
        target_after = {
            str(path.relative_to(restore_target)): path.read_bytes()
            for path in restore_target.rglob("*") if path.is_file()
        }
        assert target_after == target_before
        assert not (restore_target / "var/lib/drlink/restore-pending.json").exists()
        print("RESTORE_CONFLICT_BEFORE_MUTATION=PASS")

        mod.validate_to_temp(archive)
        print("RESTORE_PREFLIGHT_VALID=PASS")

        # Missing required control DB must reject before mutation.
        bad = staging / "bad-payload"
        shutil.copytree(payload, bad)
        (bad / "var/lib/drlink/drlink.db").unlink()
        bad_stage = staging / "bad-stage"
        bad_stage.mkdir(exist_ok=True)
        bad_archive = build_archive(bad_stage, bad)
        try:
            mod.validate_to_temp(bad_archive)
        except mod.RestoreError as exc:
            if "drlink.db" not in str(exc).lower() and "missing required" not in str(exc).lower():
                print("unexpected error: %s" % exc, file=sys.stderr)
                return 1
            print("RESTORE_PREFLIGHT_INVALID=PASS")
        else:
            print("RESTORE_PREFLIGHT_INVALID=FAIL", file=sys.stderr)
            return 1

        # Corrupt DB bytes must reject before mutation.
        corrupt = staging / "corrupt-payload"
        shutil.copytree(payload, corrupt)
        (corrupt / "var/lib/drlink/drlink.db").write_bytes(b"not-sqlite")
        corrupt_stage = staging / "corrupt-stage"
        corrupt_stage.mkdir(exist_ok=True)
        corrupt_archive = build_archive(corrupt_stage, corrupt)
        try:
            mod.validate_to_temp(corrupt_archive)
        except mod.RestoreError as exc:
            msg = str(exc).lower()
            if "database" not in msg and "integrity" not in msg and "control" not in msg:
                print("unexpected corrupt database error: %s" % exc, file=sys.stderr)
                return 1
            print("RESTORE_PREFLIGHT_CORRUPT_DB=PASS")
        else:
            print("RESTORE_PREFLIGHT_CORRUPT_DB=FAIL", file=sys.stderr)
            return 1

        # A readable DB whose AI Access rule names an identity that does not exist.
        broken = staging / "broken-reference-payload"
        shutil.copytree(payload, broken)
        with contextlib.closing(sqlite3.connect(str(broken / "var/lib/drlink/drlink.db"))) as conn:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute(
                "INSERT INTO ai_access_rules(id, name, principal_id, position, created_at, updated_at) "
                "VALUES ('rule-1', 'broken-reference', 'missing-identity', 1, "
                "'2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
            )
            conn.commit()
            assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        broken_stage = staging / "broken-reference-stage"
        broken_stage.mkdir(exist_ok=True)
        broken_archive = build_archive(broken_stage, broken)
        try:
            mod.validate_to_temp(broken_archive)
        except mod.RestoreError as exc:
            if "foreign key check failed" not in str(exc).lower():
                print("unexpected broken reference error: %s" % exc, file=sys.stderr)
                return 1
            print("RESTORE_PREFLIGHT_BROKEN_REFERENCE=PASS")
        else:
            print("RESTORE_PREFLIGHT_BROKEN_REFERENCE=FAIL", file=sys.stderr)
            return 1

        # A Remote Access rule whose source is gone: no foreign key covers it. A WHITELIST
        # only gets narrower; a BLACKLIST would let that source through, so it is refused.
        for mode, refused in (("whitelist", False), ("blacklist", True)):
            dangling = staging / ("dangling-%s-payload" % mode)
            shutil.copytree(payload, dangling)
            now = "2026-01-01T00:00:00Z"
            with contextlib.closing(sqlite3.connect(str(dangling / "var/lib/drlink/drlink.db"))) as conn:
                conn.execute("INSERT OR REPLACE INTO access_policies(plane,mode,enforcement,updated_at) "
                             "VALUES ('remote',?,'enabled',?)", (mode, now))
                conn.execute("INSERT INTO policy_rules(id,plane,name,position,action,enabled,created_at,updated_at) "
                             "VALUES ('r1','remote','block-office',1,'deny',1,?,?)", (now, now))
                conn.execute("INSERT INTO rule_sources VALUES ('r1','object','gone')")
                conn.commit()
            stage = staging / ("dangling-%s-stage" % mode)
            stage.mkdir()
            notes = io.StringIO()
            error = ""
            try:
                with contextlib.redirect_stderr(notes):
                    mod.validate_to_temp(build_archive(stage, dangling))
            except mod.RestoreError as exc:
                error = str(exc)
            seen = error if refused else notes.getvalue()
            if bool(error) != refused or "block-office has a source that no longer exists" not in seen:
                print("dangling rule source in a %s: %r %r" % (mode, error, notes.getvalue()), file=sys.stderr)
                return 1
        print("RESTORE_PREFLIGHT_DANGLING_RULE_SOURCE=PASS")

        # Contradictory legacy JSON must not fail validation (non-authoritative).
        legacy = staging / "legacy-payload"
        shutil.copytree(payload, legacy)
        (legacy / "var/lib/drlink/access-control.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "access_lists": {},
                    "service_access": {
                        "missing-machine": {"ssh": {"access_mode": "PUBLIC"}}
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )
        legacy_stage = staging / "legacy-stage"
        legacy_stage.mkdir(exist_ok=True)
        legacy_archive = build_archive(legacy_stage, legacy)
        try:
            mod.validate_to_temp(legacy_archive)
        except mod.RestoreError as exc:
            print("legacy JSON should not block DR validation: %s" % exc, file=sys.stderr)
            return 1
        print("RESTORE_PREFLIGHT_LEGACY_JSON_IGNORED=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
