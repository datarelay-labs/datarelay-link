#!/usr/bin/env python3
"""NEW-001: writers of the state files vs backup under control-state.lock."""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name: str, rel: str):
    path = ROOT / rel
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


LOCKS = load("frp_control_locks", "lib/frp_control_locks.py")


def seed_tree(root: Path) -> None:
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    for rel in (
        "etc/drlink/pki",
        "etc/frp",
        "var/lib/drlink/enrollments",
        "var/lib/drlink/bootstrap",
        "var/log/drlink",
        "usr/local/lib/drlink",
    ):
        (root / rel).mkdir(parents=True, exist_ok=True)
    cfg = {
        "deployment_mode": "direct",
        "registry_file": "/var/lib/drlink/registry.json",
        "access_control_file": "/var/lib/drlink/access-control.json",
        "egress_control_file": "/var/lib/drlink/egress-control.json",
        "service_profiles_file": "/var/lib/drlink/service-profiles.json",
        "public_hostname": "frp-backup.example.com",
        "bootstrap_hostname": "bootstrap-backup.example.com",
        "public_ip": "203.0.113.10",
    }
    (root / "etc/drlink/config.json").write_text(json.dumps(cfg) + "\n", encoding="utf-8")
    (root / "etc/drlink/version").write_text(
        "PROJECT_VERSION=2.4.0\nFRP_VERSION=0.71.0\nRELEASE_CHANNEL=dev\nSOURCE_REF=test\n",
        encoding="utf-8",
    )
    (root / "etc/frp/frps.toml").write_text("bindPort = 443\n", encoding="utf-8")
    (root / "etc/frp/server_token").write_text("token-secret\n", encoding="utf-8")
    (root / "etc/drlink/pki/ca.key").write_text("ca-key\n", encoding="utf-8")
    (root / "etc/drlink/pki/ca.crt").write_text("ca-crt\n", encoding="utf-8")
    (root / "etc/drlink/pki/server.key").write_text("srv-key\n", encoding="utf-8")
    (root / "etc/drlink/pki/server.crt").write_text("srv-crt\n", encoding="utf-8")
    registry = {
        "schema_version": 2,
        "clients": {
            "machine-aaa": {
                "label": "alpha",
                "hostname": "alpha-host",
                "services": {
                    "ssh": {"remote_port": 6001, "enabled": True},
                    "web": {"remote_port": 6002, "enabled": True},
                },
            }
        },
        "reserved": [6001, 6002],
    }
    (root / "var/lib/drlink/registry.json").write_text(
        json.dumps(registry, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (root / "var/lib/drlink/access-control.json").write_text(
        json.dumps({"schema_version": 1, "access_lists": {}, "service_access": {}}) + "\n", encoding="utf-8"
    )
    (root / "var/lib/drlink/egress-control.json").write_text(
        json.dumps({"schema_version": 2, "egress_profiles": {}}) + "\n", encoding="utf-8"
    )
    (root / "var/lib/drlink/service-profiles.json").write_text(
        json.dumps({"schema_version": 1, "profiles": {}}) + "\n", encoding="utf-8"
    )
    os.environ.setdefault("DRLINK_SKIP_ACTIVATION", "1")
    sys.path.insert(0, str(ROOT / "lib"))
    from drlink_control_plane import ControlPlane
    import drlink_v24 as v24

    plane = ControlPlane(str(root))
    try:
        v24.ensure_v2_schema(plane.conn)
        plane.conn.commit()
    finally:
        plane.close()


def lock_nb(path: Path):
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None


def unlock(fd) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    os.close(fd)


def run(root: Path, argv: list[str], extra_env=None, timeout=20, start=subprocess.run, **options):
    env = {**os.environ, "FRP_DEPLOY_TEST_ROOT": str(root), "PYTHONDONTWRITEBYTECODE": "1",
           "DRLINK_LIB": str(ROOT / "lib"), **(extra_env or {})}
    if start is subprocess.run:
        options.update(capture_output=True, timeout=timeout)
    else:
        options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return start([sys.executable, *argv], cwd=str(ROOT), env=env, text=True, stdin=subprocess.DEVNULL, **options)


def writer(root: Path, rel: str) -> list[str]:
    return ["-c", _STATE_WRITER, str(root / rel), STATE_FILES[rel]]


# The section of each state file that a writer adds an entry to.
STATE_FILES = {
    "var/lib/drlink/egress-control.json": "egress_profiles",
    "var/lib/drlink/service-profiles.json": "profiles",
    "var/lib/drlink/access-control.json": "access_lists",
}

_STATE_WRITER = r"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, os.environ["DRLINK_LIB"])
import frp_control_locks as locks

path = Path(sys.argv[1])
try:
    with locks.mutation_lock(state_path=path):
        state = json.loads(path.read_text(encoding="utf-8"))
        state[sys.argv[2]]["added"] = {}
        path.write_text(json.dumps(state) + "\n", encoding="utf-8")
except Exception as exc:
    sys.stderr.write("%s\n" % exc)
    raise SystemExit(1)
"""


def archive_payload_json(archive: Path, rel: str) -> dict:
    import tarfile

    with tarfile.open(archive, "r:gz") as tar:
        member = tar.extractfile("payload/" + rel)
        assert member is not None, rel
        return json.loads(member.read().decode("utf-8"))


def test_writers_block_on_control_state_lock(tmp: Path) -> None:
    root = tmp / "writer-block"
    seed_tree(root)
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    for rel in STATE_FILES:
        before = (root / rel).read_text(encoding="utf-8")
        with LOCKS.acquire_control_state_lock(root, timeout=5):
            result = run(root, writer(root, rel), {"FRP_CONTROL_STATE_LOCK_TIMEOUT": "1"}, timeout=8)
            assert result.returncode != 0, "%s was changed while control-state.lock was held" % rel
            assert (root / rel).read_text(encoding="utf-8") == before, rel
            assert "timed out waiting for" in result.stderr and "control-state.lock" in result.stderr, result.stderr
        result = run(root, writer(root, rel), {"FRP_CONTROL_STATE_LOCK_TIMEOUT": "5"})
        assert result.returncode == 0, "%s failed after the lock was released: %s" % (rel, result.stderr)
    print("NEW_001_WRITERS_BLOCK_ON_CONTROL_STATE=PASS")


def test_backup_vs_real_mutations(tmp: Path) -> None:
    root = tmp / "backup-vs"
    seed_tree(root)
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    ready, go, archive = tmp / "backup.ready", tmp / "backup.go", tmp / "backup.tar.gz"
    backup = run(root, [str(ROOT / "tools/frp-backup"), str(archive)], {
        "FRP_BACKUP_HOOK_READY": str(ready), "FRP_BACKUP_HOOK_GO": str(go), "FRP_BACKUP_HOOK_WAIT": "20",
    }, start=subprocess.Popen)
    writers = {}
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not ready.is_file():
            assert backup.poll() is None, "backup exited before hook: %s %s" % backup.communicate()
            time.sleep(0.05)
        assert ready.is_file(), "backup lock hook never became ready"
        # Resource locks must remain free: writers wait on control-state, not reverse order.
        resource = lock_nb(root / "var/lib/drlink/egress-control.json.lock")
        assert resource is not None, "backup held the egress resource lock without writers"
        unlock(resource)
        for rel in STATE_FILES:
            writers[rel] = run(root, writer(root, rel), {"FRP_CONTROL_STATE_LOCK_TIMEOUT": "30"}, start=subprocess.Popen)
        time.sleep(0.5)
        for rel, proc in writers.items():
            assert not json.loads((root / rel).read_text(encoding="utf-8"))[STATE_FILES[rel]], \
                "%s was changed while backup held control-state.lock" % rel
            assert proc.poll() is None, "%s: the writer finished while backup held the lock" % rel
        go.write_text("go\n", encoding="utf-8")
        out, err = backup.communicate(timeout=20)
        assert backup.returncode == 0, "backup failed: %s %s" % (out, err)
        for rel, proc in writers.items():
            out, err = proc.communicate(timeout=30)
            assert proc.returncode == 0, "%s failed after backup release: %s %s" % (rel, out, err)
    finally:
        for proc in (backup, *writers.values()):
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    fd = lock_nb(root / "var/lib/drlink/control-state.lock")
    assert fd is not None, "control-state.lock is still held after backup and writers exited"
    unlock(fd)
    for rel, section in STATE_FILES.items():
        assert not archive_payload_json(archive, rel)[section], "%s: backup captured an in-flight change" % rel
        assert json.loads((root / rel).read_text(encoding="utf-8"))[section], "%s: the change was lost" % rel
    print("NEW_001_BACKUP_VS_MUTATION=PASS")


def test_lock_order_control_before_resource(tmp: Path) -> None:
    root = tmp / "order"
    seed_tree(root)
    os.environ["FRP_DEPLOY_TEST_ROOT"] = str(root)
    with LOCKS.acquire_control_state_lock(root, timeout=5):
        fd = lock_nb(root / "var/lib/drlink/egress-control.json.lock")
        if fd is None:
            raise AssertionError("holding control-state.lock inverted onto the resource lock")
        unlock(fd)
    print("LOCK_ORDER_PROOF=PASS")


def test_backup_refuses_active_tls_issuance(tmp: Path) -> None:
    root = tmp / "tls-backup"
    seed_tree(root)
    archive = tmp / "tls-active.tar.gz"
    # Real flock held across the actual backup subprocess, just as an
    # issuer holds it while the external ACME server is responding.
    with LOCKS.ExclusiveFileLock(root / "var/lib/drlink/mcp-tls-issuance.lock", timeout=0):
        result = run(root, [str(ROOT / "tools/frp-backup"), str(archive)], timeout=10)
        assert result.returncode != 0, result.stdout
        assert "TLS issuance" in result.stderr, result.stderr
        assert not archive.exists()
        # No long lifecycle lock is acquired while waiting for issuance.
        with LOCKS.acquire_lifecycle_lock(root, timeout=0):
            pass
    result = run(root, [str(ROOT / "tools/frp-backup"), str(archive)], timeout=10)
    assert result.returncode == 0 and archive.is_file(), result.stderr
    print("BACKUP_TLS_ISSUANCE_EXCLUSION=PASS")


def test_shell_tls_maintenance_interoperates(tmp: Path) -> None:
    root = tmp / "tls-shell"
    lock = root / LOCKS.TLS_ISSUANCE_LOCK_REL
    lock.parent.mkdir(parents=True)
    common = ROOT / "lib/frp-common.sh"
    script = ('source "$1"; frp_acquire_tls_maintenance_lock "$2" || exit 42; '
              'printf "READY\n"; read -r reply; frp_release_tls_maintenance_lock')
    argv = ["bash", "-c", script, "tls-lock", str(common), str(lock)]
    with LOCKS.acquire_tls_issuance_lock(root):
        denied = subprocess.run(argv, input="done\n", capture_output=True, text=True, timeout=10)
        assert denied.returncode == 42, denied
        assert "TLS issuance" in denied.stderr
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    try:
        import select
        assert select.select([proc.stdout], [], [], 10)[0], "shell lock readiness timeout"
        assert proc.stdout.readline().strip() == "READY"
        try:
            with LOCKS.acquire_tls_issuance_lock(root):
                raise AssertionError("Python acquired the shell-owned issuance lock")
        except LOCKS.LockTimeout:
            pass
        out, err = proc.communicate("done\n", timeout=10)
        assert proc.returncode == 0, (out, err)
        with LOCKS.acquire_tls_issuance_lock(root):
            pass
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    assert lock.stat().st_mode & 0o777 == 0o600
    with LOCKS.acquire_lifecycle_lock(root):
        try:
            with LOCKS.acquire_tls_issuance_lock(root):
                raise AssertionError("reverse lock order accepted")
        except LOCKS.LockTimeout as exc:
            assert "must precede" in str(exc)
    print("SHELL_TLS_MAINTENANCE_EXCLUSION=PASS")


def main() -> int:
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        try:
            test_writers_block_on_control_state_lock(tmp)
            test_backup_vs_real_mutations(tmp)
            test_lock_order_control_before_resource(tmp)
            test_backup_refuses_active_tls_issuance(tmp)
            test_shell_tls_maintenance_interoperates(tmp)
        finally:
            os.environ.pop("FRP_DEPLOY_TEST_ROOT", None)
            os.environ.pop("FRP_CONTROL_STATE_LOCK_TIMEOUT", None)
    print("NEW_001_CONTROL_STATE_GLOBAL_LOCK=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
