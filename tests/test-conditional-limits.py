#!/usr/bin/env python3
"""Limits that must not hide a fault, lose a record or blame the wrong thing. Local, no root."""
import errno
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for part in ("lib", "server"):
    sys.path.insert(0, str(ROOT / part))
import frp_access_control as acl
import frp_doctor
import frp_support_bundle as bundle
from drlink_control_plane import ControlPlane, ControlPlaneError
import drlink_v24 as v24
import drlink_v24_bundle as v24_bundle
import drlink_mgmt_sync as sync


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class Tmp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def plane(self):
        plane = ControlPlane(str(self.root))
        self.addCleanup(plane.close)
        return plane


class AccessLogTest(Tmp):
    @classmethod
    def setUpClass(cls):
        cls.plugin = load("frp_access_plugin_limits", ROOT / "server/frp-access-plugin.py")

    def wait(self, check, seconds=20):
        end = time.monotonic() + seconds
        while not check() and time.monotonic() < end:
            time.sleep(0.02)
        self.assertTrue(check())

    def test_a_disk_that_refuses_for_a_moment_loses_nothing(self):
        full, path, real = threading.Event(), self.root / "log", acl._append_conn_log
        full.set()

        def append(events, _path):
            if full.is_set():
                raise OSError(errno.ENOSPC, "no space")
            real(events, path)
        with mock.patch.multiple(self.plugin.ACL, _append_conn_log=append, conn_log_path=lambda cfg: path), \
                mock.patch.object(self.plugin.DecidedLog, "AGAIN_SECONDS", 0.05):
            log = self.plugin.DecidedLog()
            log.add([{"decision": "ALLOW", "public_port": n} for n in range(3)], {})
            self.wait(lambda: log.status()["failing"])
            log.add([{"decision": "ALLOW", "public_port": 3}], {})
            full.clear()
            self.wait(lambda: path.exists() and len(path.read_text().splitlines()) == 4)
            self.assertEqual([json.loads(line)["public_port"] for line in path.read_text().splitlines()], [0, 1, 2, 3])
            self.wait(lambda: log.status() == {"waiting": 0, "lost": 0, "failing": False})
            log.close()

    def test_a_disk_that_stays_full_is_bounded_and_told(self):
        def refuse(events, _path):
            raise OSError(errno.ENOSPC, "no space")
        with mock.patch.multiple(self.plugin.ACL, _append_conn_log=refuse, conn_log_path=lambda cfg: self.root / "log"), \
                mock.patch.multiple(self.plugin.DecidedLog, AGAIN_SECONDS=0.05, LIMIT=10):
            log = self.plugin.DecidedLog()
            log.add([{"decision": "DENY"}] * 25, {})
            self.wait(lambda: log.status()["lost"] >= 15 and log.status()["failing"])
            began = time.monotonic()
            log.close()
            self.assertLess(time.monotonic() - began, 3)
        state = lambda **k: json.dumps({"access_log": dict({"waiting": 0, "lost": 0, "failing": False}, **k)}).encode()
        self.assertEqual(frp_doctor.access_log_check(state())[0], frp_doctor.PASS)
        for body in (state(lost=1), state(failing=True), b"{}", b"x"):
            self.assertEqual(frp_doctor.access_log_check(body)[0], frp_doctor.WARN)

    def test_half_a_line_does_not_stay(self):
        path, real = self.root / "log", os.write
        acl.emit_conn_logs([{"decision": "ALLOW"}], path)
        before, calls = path.read_bytes(), []

        def write(fd, data):
            calls.append(len(data))
            if len(calls) == 1:
                return real(fd, bytes(data)[:5])
            raise OSError(errno.ENOSPC, "no space")
        with mock.patch.object(acl.os, "write", write):
            self.assertIs(acl.emit_conn_logs([{"decision": "DENY"}], path), False)
        self.assertEqual(path.read_bytes(), before)
        self.assertIs(acl.emit_conn_logs([{"decision": "DENY"}], path), True)


class ConfigurationSizeTest(Tmp):
    def test_the_server_can_return_to_a_configuration_larger_than_an_input(self):
        plane = self.plane()
        for number in range(12):
            v24.set_network_object(plane, "office-%02d" % number, type="ip", value="192.0.2.%d" % (number + 1))
        revision = plane.current_revision()
        v24.set_network_object(plane, "later", type="ip", value="192.0.2.99")
        text = plane.revision_configuration(revision)
        limit = len(text) // 2
        import drlink_configuration_bundle as limits
        with mock.patch.object(limits, "MAX_BUNDLE_BYTES", limit):
            with self.assertRaisesRegex(ControlPlaneError, "too large"):
                v24_bundle.prepare_v24_plan(plane, text)
            plan = v24_bundle.prepare_v24_rollback(plane, text)
        self.assertIn("later", str(plan.__dict__))


class PortRangeTest(Tmp):
    def test_a_port_that_nobody_named_is_of_the_configured_range(self):
        config = self.root / "etc/drlink/config.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps({"port_start": 21000, "port_end": 21002, "listen_port": 21000}))
        plane = self.plane()
        with plane.batch():
            self.assertEqual([plane._allocate_port("c", "a"), plane._allocate_port("c", "b")], [21001, 21002])
            with self.assertRaisesRegex(ControlPlaneError, "no public ports remaining in 21000-21002"):
                plane._allocate_port("c", "d")


class SupportBundleTest(Tmp):
    def test_the_lane_that_fails_is_among_those_collected(self):
        units = self.root / "etc/systemd/system"
        units.mkdir(parents=True)
        (units / "drlink-web-lane@.service").write_text("")
        rows = ["drlink-web-lane@%03d.service loaded active running Lane" % n for n in range(100)]
        rows[77] = "\u25cf drlink-web-lane@077.service loaded failed failed Lane"
        rows[91] = "  drlink-web-lane@091.service loaded activating auto-restart Lane"
        maker = object.__new__(next(v for v in vars(bundle).values() if isinstance(v, type) and hasattr(v, "_installed_units")))
        skipped = []
        maker.path = lambda name: self.root / name.lstrip("/")
        maker.skip = lambda *a: skipped.append(a)
        with mock.patch.object(bundle.shutil, "which", return_value="/bin/systemctl"), \
                mock.patch.object(bundle, "run_cmd", return_value=(0, "\n".join(rows), "")):
            got = maker._installed_units()
        self.assertEqual(got[:2], ["drlink-web-lane@077", "drlink-web-lane@091"])
        self.assertEqual(len(got), bundle.MAX_TEMPLATE_INSTANCES)
        self.assertIn("20 of 100 instances collected, those that do not run first (2)", skipped[0][1])
        self.assertIn("099", skipped[0][1])


class RepositoryTest(unittest.TestCase):
    def test_a_missing_repository_list_names_the_setting(self):
        text = sync.no_install_repositories("rocky")
        for word in ("rocky", "install_repository_allowlist", "/etc/drlink/config.json"):
            self.assertIn(word, text)
        source = (ROOT / "server/frp-port-allocator.py").read_text()
        part = source[source.index("def open_bootstrap_install_grant"):]
        part = part[:part.index("now = int(time.time())")]
        self.assertEqual(part.count("INSTALL_REPOSITORIES_NOT_ALLOWED"), 2)


if __name__ == "__main__":
    unittest.main()
