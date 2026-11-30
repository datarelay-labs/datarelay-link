#!/usr/bin/env python3
"""CORE-003 enrollment atomicity failure-injection regressions."""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_mod():
    spec = importlib.util.spec_from_file_location(
        "frp_port_allocator", ROOT / "server" / "frp-port-allocator.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load_mod()


def hmac_hex(secret, message):
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


class Env:
    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.registry = self.root / "registry.json"
        self.token = self.root / "server_token"
        self.enrollments = self.root / "enrollments"
        self.enrollments.mkdir()
        self.bootstrap = self.root / "bootstrap"
        self.token.write_text("test-frp-token-do-not-use\n")
        self.cfg = self.root / "config.json"
        cfg = {
            "public_ip": "203.0.113.10",
            "control_port": 443,
            "port_start": 18000,
            "port_end": 18020,
            "listen_host": "127.0.0.1",
            "listen_port": 6099,
            "egress_listen_port": 6102,
            "registry_file": str(self.registry),
            "enrollments_dir": str(self.enrollments),
            "bootstrap_dir": str(self.bootstrap),
            "token_file": str(self.token),
            "control_plane_root": str(self.root),
        }
        self.cfg.write_text(json.dumps(cfg, indent=2) + "\n")
        MOD.atomic_write_json(self.registry, MOD.empty_registry())
        self.allocator = MOD.Allocator(str(self.cfg))
        MOD.port_is_available = lambda port: True

    def cleanup(self):
        self.tmp.cleanup()

    def add_enrollment(self, enrollment_id, secret):
        now = int(time.time())
        record = {
            "id": enrollment_id,
            "secret": secret,
            "created_at": MOD.utc_now_iso(),
            "expires_at": now + 600,
            "bound_machine_id": None,
            "used_at": None,
        }
        path = self.enrollments / f"{enrollment_id}.json"
        MOD.atomic_write_json(path, record)
        return enrollment_id, secret

    def enroll(self, machine_id, enrollment_id, secret, *, pubkey=None, operation_id=None):
        payload = {
                "machine_id": machine_id,
                "hostname": "host-a",
                "services": [],
            }
        if pubkey:
            payload["mgmt_pubkey"] = pubkey
            payload["mgmt_alg"] = MOD.MGMT.MGMT_ALG
        if operation_id:
            payload["operation_id"] = operation_id
        body = json.dumps(payload, separators=(",", ":")).encode()
        ts = str(int(time.time()))
        sig = hmac_hex(secret, ts + "\n" + body.decode())
        return self.allocator.enroll(enrollment_id, ts, sig, body, headers={}, peer_host=None)

    def add_bootstrap_ticket(self, enrollment_id):
        ticket_id = enrollment_id
        path = MOD.bootstrap_file_path(self.allocator.bootstrap_dir, ticket_id)
        MOD.atomic_write_json(path, {
            "schema": 1,
            "id": ticket_id,
            "enrollment_id": enrollment_id,
            "completed_at": None,
            "bound_machine_id": None,
        }, mode=0o600)
        return path

    def load_registry(self):
        return json.loads(self.registry.read_text(encoding="utf-8"))

    def load_enrollment(self, eid):
        return json.loads((self.enrollments / f"{eid}.json").read_text(encoding="utf-8"))


def inject(point_name):
    def boom(point):
        if point == point_name:
            raise OSError("injected %s" % point_name)

    return boom


def main():
    # Hard process exits at each cross-store commit boundary must leave a
    # journal that a fresh allocator process can reconcile. Exceptions are not
    # equivalent to process loss because they still run Python cleanup/finally.
    if hasattr(os, "fork"):
        for suffix, point, exit_code in (
                ("c", "AFTER_SQLITE_COMMIT", 86),
                ("8", "AFTER_ENROLLMENT_RECORD_COMMIT", 87),
                ("9", "AFTER_BOOTSTRAP_CONSUME", 88)):
            env = Env()
            try:
                eid, secret = env.add_enrollment(
                    suffix * 16, "secret-" + suffix * 16
                )
                ticket_path = env.add_bootstrap_ticket(eid)
                key = env.root / "identity.key"
                pub = env.root / "identity.pub"
                MOD.MGMT.generate_keypair(key, pub)
                pub_pem = pub.read_text(encoding="utf-8")
                machine_id = "machine-process-loss"
                operation_id = (suffix + "0123456789abcde") * 2
                child = os.fork()
                if child == 0:
                    def hard_exit_at_commit(point_seen):
                        if point_seen == point:
                            os._exit(exit_code)
                    MOD._test_enrollment_failure_point = hard_exit_at_commit
                    env.enroll(machine_id, eid, secret, pubkey=pub_pem,
                               operation_id=operation_id)
                    os._exit(89)
                _, status = os.waitpid(child, 0)
                assert (os.WIFEXITED(status)
                        and os.WEXITSTATUS(status) == exit_code), status
                env.allocator = MOD.Allocator(str(env.cfg))
                code, result = env.enroll(
                    machine_id, eid, secret, pubkey=pub_pem,
                    operation_id=operation_id
                )
                assert code == 200, result
                assert json.loads(ticket_path.read_text())["completed_at"]
                assert not env.allocator.enrollment_transaction_path(eid).exists()
                assert machine_id in (env.load_registry().get("clients") or {})
                print("ENROLLMENT_HARD_PROCESS_EXIT_%s_RECOVERS=PASS" % point)
            finally:
                env.cleanup()

    # AFTER_REGISTRY_COMMIT → full rollback (unused enrollment, no client)
    env = Env()
    try:
        eid, secret = env.add_enrollment("a" * 16, "secret-" + "a" * 16)
        orig = MOD._test_enrollment_failure_point
        MOD._test_enrollment_failure_point = inject("AFTER_REGISTRY_COMMIT")
        try:
            code, result = env.enroll("machine-split", eid, secret)
        finally:
            MOD._test_enrollment_failure_point = orig
        reg = env.load_registry()
        enr = env.load_enrollment(eid)
        assert code != 200, result
        assert "machine-split" not in (reg.get("clients") or {}), reg
        assert not enr.get("used_at") and not enr.get("bound_machine_id"), enr
        plane = MOD.RP.open_plane(env.allocator.cfg)
        try:
            assert plane.conn.execute(
                "SELECT 1 FROM managed_endpoints WHERE client_id=?", ("machine-split",)
            ).fetchone() is None, "SQLite retained an endpoint after enrollment rollback"
        finally:
            plane.close()
        print("ENROLLMENT_FAIL_AFTER_REGISTRY_COMMIT=PASS")
    finally:
        env.cleanup()

    # AFTER_ENROLLMENT_RECORD_COMMIT → recoverable committed (both bound) or full rollback.
    # Never: registry enrolled + enrollment unused.
    env = Env()
    try:
        eid, secret = env.add_enrollment("b" * 16, "secret-" + "b" * 16)
        orig = MOD._test_enrollment_failure_point
        MOD._test_enrollment_failure_point = inject("AFTER_ENROLLMENT_RECORD_COMMIT")
        try:
            code, result = env.enroll("machine-rec", eid, secret)
        finally:
            MOD._test_enrollment_failure_point = orig
        reg = env.load_registry()
        enr = env.load_enrollment(eid)
        enrolled = "machine-rec" in (reg.get("clients") or {})
        unused = not enr.get("used_at") and not enr.get("bound_machine_id")
        assert not (enrolled and unused), (reg, enr)
        print("ENROLLMENT_FAIL_AFTER_RECORD_COMMIT=PASS")
    finally:
        env.cleanup()

    # AFTER_BOOTSTRAP_CONSUME → must not resurrect unused enrollment.
    env = Env()
    try:
        eid, secret = env.add_enrollment("c" * 16, "secret-" + "c" * 16)
        orig = MOD._test_enrollment_failure_point
        MOD._test_enrollment_failure_point = inject("AFTER_BOOTSTRAP_CONSUME")
        try:
            code, result = env.enroll("machine-boot", eid, secret)
        finally:
            MOD._test_enrollment_failure_point = orig
        reg = env.load_registry()
        enr = env.load_enrollment(eid)
        enrolled = "machine-boot" in (reg.get("clients") or {})
        unused = not enr.get("used_at") and not enr.get("bound_machine_id")
        assert not (enrolled and unused), (reg, enr)
        print("ENROLLMENT_FAIL_AFTER_BOOTSTRAP_CONSUME=PASS")
    finally:
        env.cleanup()

    # A committed SQLite projection with an unused ticket must be tied to the
    # original machine before another valid ticket holder can claim it.
    env = Env()
    try:
        eid, secret = env.add_enrollment("d" * 16, "secret-" + "d" * 16)
        ticket_path = env.add_bootstrap_ticket(eid)
        key = env.root / "identity.key"
        pub = env.root / "identity.pub"
        MOD.MGMT.generate_keypair(key, pub)
        pub_pem = pub.read_text(encoding="utf-8")
        operation_id = "0123456789abcdef0123456789abcdef"
        original_sync = MOD.sync_enrollment_to_control_plane
        def interrupt_after_sqlite(*args, **kwargs):
            assert original_sync(*args, **kwargs)
            raise OSError("simulated interruption after SQLite commit")
        MOD.sync_enrollment_to_control_plane = interrupt_after_sqlite
        try:
            code, _ = env.enroll("machine-original", eid, secret,
                                 pubkey=pub_pem, operation_id=operation_id)
        finally:
            MOD.sync_enrollment_to_control_plane = original_sync
        assert code != 200
        code, result = env.enroll("machine-attacker", eid, secret,
                                 pubkey=pub_pem, operation_id=operation_id)
        assert code != 200, result
        assert "machine-attacker" not in (env.load_registry().get("clients") or {})
        code, result = env.enroll("machine-original", eid, secret,
                                 pubkey=pub_pem, operation_id=operation_id)
        assert code == 200, result
        assert json.loads(ticket_path.read_text())["completed_at"]
        assert not env.allocator.enrollment_transaction_path(eid).exists()
        print("INTERRUPTED_ENROLLMENT_CANNOT_BE_CLAIMED_BY_OTHER_MACHINE=PASS")
    finally:
        env.cleanup()

    # A crash after the durable registry half but before SQLite must safely
    # roll back that exact registry generation on the original credential's
    # retry, while preventing a different machine from claiming the ticket.
    env = Env()
    try:
        eid, secret = env.add_enrollment("e" * 16, "secret-" + "e" * 16)
        env.add_bootstrap_ticket(eid)
        key = env.root / "identity.key"
        pub = env.root / "identity.pub"
        MOD.MGMT.generate_keypair(key, pub)
        pub_pem = pub.read_text(encoding="utf-8")
        operation_id = "fedcba9876543210fedcba9876543210"
        orig = MOD._test_enrollment_failure_point
        MOD._test_enrollment_failure_point = inject("AFTER_REGISTRY_DURABLE")
        try:
            code, result = env.enroll("machine-registry-only", eid, secret,
                                      pubkey=pub_pem, operation_id=operation_id)
        finally:
            MOD._test_enrollment_failure_point = orig
        assert code == 409 and result.get("error_class") == "RECOVERY_REQUIRED", result
        code, result = env.enroll("machine-other", eid, secret,
                                  pubkey=pub_pem, operation_id=operation_id)
        assert code == 409 and result.get("error_class") == "RECOVERY_REQUIRED", result
        code, result = env.enroll("machine-registry-only", eid, secret,
                                  pubkey=pub_pem, operation_id=operation_id)
        assert code == 200, result
        assert "machine-other" not in (env.load_registry().get("clients") or {})
        assert not env.allocator.enrollment_transaction_path(eid).exists()
        print("REGISTRY_ONLY_ENROLLMENT_RECOVERS_WITHOUT_TICKET_TAKEOVER=PASS")
    finally:
        env.cleanup()

    for offset, point in (("f", "AFTER_ENROLLMENT_RECORD_COMMIT"),
                          ("0", "AFTER_BOOTSTRAP_CONSUME")):
        env = Env()
        try:
            eid, secret = env.add_enrollment(offset * 16, "secret-" + offset * 16)
            ticket_path = env.add_bootstrap_ticket(eid)
            key = env.root / "identity.key"
            pub = env.root / "identity.pub"
            MOD.MGMT.generate_keypair(key, pub)
            pub_pem = pub.read_text(encoding="utf-8")
            operation_id = ("1234567890abcdef" if offset == "f" else "abcdef1234567890") * 2
            orig = MOD._test_enrollment_failure_point
            MOD._test_enrollment_failure_point = inject(point)
            try:
                code, _ = env.enroll("machine-finalize", eid, secret,
                                     pubkey=pub_pem, operation_id=operation_id)
            finally:
                MOD._test_enrollment_failure_point = orig
            assert code != 200
            code, result = env.enroll("machine-finalize", eid, secret,
                                      pubkey=pub_pem, operation_id=operation_id)
            assert code == 200, result
            assert json.loads(ticket_path.read_text())["completed_at"]
            assert not env.allocator.enrollment_transaction_path(eid).exists()
            print("ENROLLMENT_JOURNAL_RECOVERS_%s=PASS" % point)
        finally:
            env.cleanup()

    print("CORE_003_ENROLLMENT_ATOMICITY=PASS")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print("FAIL", exc, file=sys.stderr)
        raise SystemExit(1)
