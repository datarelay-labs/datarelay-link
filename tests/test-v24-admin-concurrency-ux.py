#!/usr/bin/env python3
"""Regression for public admin object concurrency and stale Bundle review UX."""
from __future__ import annotations

import contextlib
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from drlink_control_plane import ConcurrencyError, ControlPlane
import drlink_v24 as v24
from drlink_v24_bundle import export_configuration_v24, format_v24_plan, prepare_v24_plan


class AdminConcurrencyUxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-admin-concurrency-")
        root = Path(self.tmp.name)
        (root / "etc/drlink").mkdir(parents=True)
        (root / "etc/drlink/config.json").write_text('{"role":"server"}\n', encoding="utf-8")
        self.plane = ControlPlane(self.tmp.name)
        v24.ensure_v2_schema(self.plane.conn)
        v24.set_network_object(self.plane, "e2e-race", type="ip", value="192.0.2.10", oneshot=True)

    def tearDown(self):
        self.plane.close()
        self.tmp.cleanup()

    def test_two_prepared_concurrent_edits_cannot_both_succeed(self):
        before = self.plane.current_revision()
        barrier = threading.Barrier(2)
        original = ControlPlane._mutate

        def synchronized(plane, command, *args, **kwargs):
            if str(command).startswith("set object e2e-race value "):
                barrier.wait(timeout=10)
            return original(plane, command, *args, **kwargs)

        def edit(value):
            plane = ControlPlane(self.tmp.name)
            try:
                return v24.set_network_object(plane, "e2e-race", value=value, oneshot=True)
            except Exception as exc:
                return exc
            finally:
                plane.close()

        with mock.patch.object(ControlPlane, "_mutate", synchronized), ThreadPoolExecutor(max_workers=2) as workers:
            results = list(workers.map(edit, ("192.0.2.11", "192.0.2.12")))

        self.assertEqual(sum(isinstance(r, dict) for r in results), 1, results)
        failures = [r for r in results if isinstance(r, Exception)]
        self.assertEqual(len(failures), 1, results)
        self.assertIsInstance(failures[0], ConcurrencyError)
        self.assertEqual(self.plane.current_revision(), before + 1)
        values = self.plane._object_values(self.plane.require_object("e2e-race")["id"])
        self.assertIn(values, (["192.0.2.11"], ["192.0.2.12"]))

    def test_stale_noop_with_explicit_object_version_rejects(self):
        previous = int(self.plane.require_object("e2e-race")["row_version"])
        v24.set_network_object(self.plane, "e2e-race", value="192.0.2.11", oneshot=True)
        before = self.plane.current_revision()
        with self.assertRaises(ConcurrencyError):
            self.plane.replace_object_value(
                "e2e-race", "192.0.2.11", expected_row_version=previous
            )
        self.assertEqual(self.plane.current_revision(), before)

    def test_public_object_detail_exposes_current_revision(self):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        import drlink_control_cli as cli
        stdout, stderr = io.StringIO(), io.StringIO()
        revision = self.plane.current_revision()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            rc = cli.dispatch(
                ["show", "network-object", "e2e-race"], root=self.tmp.name,
                plane=self.plane,
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertIn("Configuration revision: %d" % revision, stdout.getvalue())

    def test_stale_configuration_review_explicitly_warns(self):
        snapshot = export_configuration_v24(self.plane)
        fresh = format_v24_plan(prepare_v24_plan(self.plane, snapshot, role="server"))
        self.assertNotIn("STALE_CONFIGURATION_REVISION", fresh)
        prior = self.plane.current_revision()
        v24.set_network_object(self.plane, "e2e-race", value="192.0.2.20", oneshot=True)
        current = self.plane.current_revision()
        stale = format_v24_plan(prepare_v24_plan(self.plane, snapshot, role="server"))
        self.assertIn("STALE_CONFIGURATION_REVISION", stale)
        self.assertIn("Base revision: %d" % prior, stale)
        self.assertIn("Current revision: %d" % current, stale)
        self.assertIn("No changes were applied", stale)

    def test_a_new_definition_never_replaces_one_that_exists(self):
        plane = self.plane
        v24.set_service_object(plane, "web", type="tcp", port=80, oneshot=True)
        v24.set_permission_object(plane, "ro", permissions=["file-read"], oneshot=True)
        cases = (
            (v24.set_network_object, "e2e-race", {"type": "ip", "value": "192.0.2.99"}),
            (v24.set_network_group, "ng", {"members": ["e2e-race"]}),
            (v24.set_service_object, "web", {"type": "tcp", "port": 8080}),
            (v24.set_service_group, "sg", {"members": ["web"]}),
            (v24.set_permission_object, "ro", {"permissions": ["command-exec"]}),
            (v24.set_permission_group, "pg", {"members": ["ro"]}),
        )
        for setter, name, fields in cases:
            with self.subTest(name=name):
                if name.endswith("g"):
                    setter(plane, name, oneshot=True, create_only=True, **fields)
                before = plane.current_revision()
                for scope in (plane.batch, contextlib.nullcontext):
                    with self.assertRaisesRegex(ConcurrencyError, "somebody else created it"), scope():
                        setter(plane, name.upper(), oneshot=True, create_only=True, **fields)
                self.assertEqual(plane.current_revision(), before)

    def test_new_objects_and_the_change_that_needs_them_are_one_transaction(self):
        plane, before = self.plane, self.plane.current_revision()
        drafts = [{"kind": "network-object", "name": "lan", "type": "ip", "value": "192.0.2.50"},
                  {"kind": "network-group", "name": "lans", "members": ["lan", "e2e-race"]},
                  {"kind": "network-object", "name": "e2e-race", "type": "ip", "value": "192.0.2.10", "reuse": True}]

        def together(objects, fail=False):
            with plane.batch():
                v24.create_new_objects(plane, objects)
                if fail:
                    raise RuntimeError("the primary change was refused")
            return {"operation": "create"}
        with self.assertRaisesRegex(Exception, "the primary change was refused"):
            plane._mutate("test", "test", lambda: together(drafts, fail=True))
        with self.assertRaises(ConcurrencyError):
            plane._mutate("test", "test", lambda: together([dict(drafts[2], value="192.0.2.11")]))
        self.assertEqual((plane.current_revision(), plane.get_object("lan"), plane.get_object_group("lans")), (before, None, None))
        plane._mutate("test", "test", lambda: together(drafts))
        self.assertEqual(plane.current_revision(), before + 1)
        self.assertIsNotNone(plane.get_object_group("lans"))
        with self.assertRaisesRegex(Exception, "only together"):
            v24.create_new_objects(plane, drafts)

    def test_what_a_review_showed_is_what_its_selectors_still_mean(self):
        plane = self.plane
        v24.set_network_group(plane, "ng", members=["e2e-race"], oneshot=True)
        v24.set_service_object(plane, "web", type="tcp", port=80, oneshot=True)
        v24.set_permission_object(plane, "ro", permissions=["file-read"], oneshot=True)
        v24.set_permission_group(plane, "team", members=["ro"], oneshot=True)
        reviewed = v24.review_definitions(plane, [("network", "ng"), ("service", "web"), ("permission", "team"),
                                                  ("network", "a-draft"), ("network", v24.SERVER_SELF_TARGET), ("service", None)])
        v24.refuse_changed_definitions(plane, reviewed)
        for change in (lambda: v24.set_network_object(plane, "e2e-race", value="192.0.2.99", oneshot=True),
                       lambda: v24.set_service_object(plane, "web", port=8080, oneshot=True),
                       lambda: v24.set_permission_object(plane, "ro", permissions=["file-read", "file-write"], oneshot=True),
                       lambda: v24.set_network_object(plane, "a-draft", type="ip", value="192.0.2.7", oneshot=True)):
            fresh = v24.review_definitions(plane, reviewed)
            change()
            with self.assertRaisesRegex(ConcurrencyError, "since you reviewed it"):
                v24.refuse_changed_definitions(plane, fresh)

    def test_an_object_and_a_group_of_one_name_cannot_be_created_at_once(self):
        """The other one is stored after the first look and before the write."""
        original = ControlPlane._mutate

        def late(plane, command, *args, **kwargs):
            other = ControlPlane(self.tmp.name)
            with mock.patch.object(ControlPlane, "_mutate", original):
                if command.startswith("set network-object dup"):
                    v24.set_network_group(other, "dup", members=["e2e-race"], oneshot=True)
                else:
                    v24.set_service_group(other, "dup", members=["web"], oneshot=True)
            other.close()
            return original(plane, command, *args, **kwargs)
        v24.set_service_object(self.plane, "web", type="tcp", port=80, oneshot=True)
        with mock.patch.object(ControlPlane, "_mutate", late):
            with self.assertRaisesRegex(Exception, "already used by a Network Group"):
                v24.set_network_object(self.plane, "dup", type="ip", value="192.0.2.5", oneshot=True)
            with self.assertRaisesRegex(Exception, "already used by a Service Group"):
                v24.set_service_object(self.plane, "dup", type="tcp", port=81, oneshot=True)
        self.assertIsNone(self.plane.get_object("dup"))

    def test_an_empty_list_empties_nothing(self):
        plane = self.plane
        v24.set_service_object(plane, "web", type="tcp", port=80, oneshot=True)
        v24.set_permission_object(plane, "ro", permissions=["file-read"], oneshot=True)
        for setter, name, field, members in ((v24.set_network_group, "ng", "members", ["e2e-race"]), (v24.set_service_group, "sg", "members", ["web"]),
                                             (v24.set_permission_group, "pg", "members", ["ro"]), (v24.set_permission_object, "ro", "permissions", ["file-read"])):
            setter(plane, name, oneshot=True, **{field: members})
            before = plane.current_revision()
            with self.assertRaisesRegex(Exception, "The value of %s is empty" % field):
                setter(plane, name, oneshot=True, **{field: []})
            self.assertEqual(plane.current_revision(), before)

    def test_a_name_that_means_the_host_itself_is_no_network_object(self):
        for name in ("this-host", "Self", "this_host"):
            with self.assertRaisesRegex(Exception, "means the Managed Host itself"):
                v24.set_network_object(self.plane, name, type="ip", value="203.0.113.50", oneshot=True)
            with self.assertRaisesRegex(Exception, "means the Managed Host itself"):
                v24.set_network_group(self.plane, name, members=["e2e-race"], oneshot=True)
        self.assertEqual(v24.shadowed_network_names(self.plane), [])
        self.plane.conn.execute("UPDATE objects SET name='self' WHERE name='e2e-race'")
        self.plane.conn.commit()
        self.assertEqual(v24.shadowed_network_names(self.plane), ["self"])
        v24.unset_network_object(self.plane, "self", confirm=True)     # one of an earlier release can go


if __name__ == "__main__":
    unittest.main()
