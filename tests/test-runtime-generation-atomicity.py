#!/usr/bin/env python3
"""Healthy policy updates must never publish a half-activated generation."""
import os
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from drlink_control_plane import ControlPlane
from drlink_control_db import ControlPlaneError
import drlink_v24 as v24
import drlink_transitions as transitions
import drlink_runtime_policy as policy
from drlink_v24_bundle import prepare_v24_plan, apply_v24_plan


class GenerationAtomicity(unittest.TestCase):
    def test_unreadable_runtime_artifact_blocks_activation_snapshot(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.compile_runtime()
                protected = next(path for path in plane.runtime.iterdir() if path.is_file())
                read_bytes = Path.read_bytes

                def fail_one_runtime_read(path):
                    if path == protected:
                        raise PermissionError("fixture read denial")
                    return read_bytes(path)

                with patch.object(Path, "read_bytes", fail_one_runtime_read):
                    with self.assertRaisesRegex(ControlPlaneError, "runtime activation snapshot"):
                        plane._runtime_activation_snapshot()
            finally:
                plane.close()

    def test_runtime_snapshot_rejects_uninspectable_artifact_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.compile_runtime()
                protected = next(path for path in plane.runtime.iterdir() if path.is_file())
                lstat = Path.lstat

                def fail_one_stat(path, *args, **kwargs):
                    if path == protected:
                        raise PermissionError("fixture metadata denial")
                    return lstat(path, *args, **kwargs)

                with patch.object(Path, "is_file", return_value=False), \
                        patch.object(Path, "lstat", fail_one_stat):
                    with self.assertRaisesRegex(ControlPlaneError, "runtime activation snapshot"):
                        plane._runtime_activation_snapshot()
            finally:
                plane.close()

    def test_runtime_snapshot_rejects_symlink_artifact(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.runtime.mkdir(parents=True, exist_ok=True)
                outside = Path(root) / "outside-runtime-secret"
                outside.write_text("outside", encoding="utf-8")
                link = plane.runtime / "linked-runtime-artifact"
                link.symlink_to(outside)
                with self.assertRaisesRegex(ControlPlaneError, "runtime activation snapshot"):
                    plane._runtime_activation_snapshot()
            finally:
                plane.close()

    def test_runtime_snapshot_rejects_unavailable_runtime_directory(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.runtime.mkdir(parents=True, exist_ok=True)
                lstat = Path.lstat

                def fail_runtime_stat(path, *args, **kwargs):
                    if path == plane.runtime:
                        raise PermissionError("fixture directory metadata denial")
                    return lstat(path, *args, **kwargs)

                with patch.object(Path, "exists", return_value=False), \
                        patch.object(Path, "lstat", fail_runtime_stat):
                    with self.assertRaisesRegex(ControlPlaneError, "runtime activation directory"):
                        plane._runtime_activation_snapshot()
            finally:
                plane.close()

    def test_runtime_snapshot_rejects_symlink_runtime_directory(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                outside = Path(root) / "outside-runtime"
                outside.mkdir()
                (outside / "outside-artifact").write_text("outside", encoding="utf-8")
                plane.runtime.mkdir(parents=True, exist_ok=True)
                plane.runtime.rmdir()
                plane.runtime.symlink_to(outside, target_is_directory=True)
                with self.assertRaisesRegex(ControlPlaneError, "runtime activation directory"):
                    plane._runtime_activation_snapshot()
            finally:
                plane.close()

    def test_runtime_rollback_rejects_symlink_artifact(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.runtime.mkdir(parents=True, exist_ok=True)
                outside = Path(root) / "outside-runtime-secret"
                outside.write_text("outside", encoding="utf-8")
                (plane.runtime / "linked-runtime-artifact").symlink_to(outside)
                with self.assertRaisesRegex(ControlPlaneError, "runtime rollback"):
                    plane._restore_runtime_activation_snapshot({})
            finally:
                plane.close()

    def test_runtime_rollback_rejects_symlink_runtime_directory(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                outside = Path(root) / "outside-runtime"
                outside.mkdir()
                marker = outside / "outside-artifact"
                marker.write_text("outside", encoding="utf-8")
                plane.runtime.mkdir(parents=True, exist_ok=True)
                plane.runtime.rmdir()
                plane.runtime.symlink_to(outside, target_is_directory=True)
                with self.assertRaisesRegex(ControlPlaneError, "runtime rollback directory"):
                    plane._restore_runtime_activation_snapshot({})
                self.assertEqual(marker.read_text(encoding="utf-8"), "outside")
            finally:
                plane.close()

    def test_failed_runtime_artifact_removal_is_not_reported_as_rollback_success(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.compile_runtime()
                plane.runtime.mkdir(parents=True, exist_ok=True)
                artifact = plane.runtime / "unexpected-runtime.json"
                artifact.write_text("stale", encoding="utf-8")
                original_unlink = Path.unlink

                def fail_one_remove(path, *args, **kwargs):
                    if path == artifact:
                        raise PermissionError("fixture remove denial")
                    return original_unlink(path, *args, **kwargs)

                with patch.object(Path, "unlink", fail_one_remove):
                    with self.assertRaisesRegex(ControlPlaneError, "automatic rollback was not fully successful"):
                        plane._rollback_precommit_runtime({})
                self.assertTrue(plane.status()["mismatch"])
            finally:
                plane.close()

    def test_failed_runtime_permission_restore_is_not_reported_as_rollback_success(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.compile_runtime()
                plane.runtime.mkdir(parents=True, exist_ok=True)
                artifact = plane.runtime / "existing-runtime.json"
                artifact.write_text("original", encoding="utf-8")
                original_chmod = os.chmod

                def fail_one_chmod(path, mode, *args, **kwargs):
                    if Path(path) == artifact:
                        raise PermissionError("fixture chmod denial")
                    return original_chmod(path, mode, *args, **kwargs)

                with patch("os.chmod", fail_one_chmod):
                    with self.assertRaisesRegex(ControlPlaneError, "automatic rollback was not fully successful"):
                        plane._rollback_precommit_runtime({artifact.name: b"original"})
                self.assertTrue(plane.status()["mismatch"])
            finally:
                plane.close()

    def test_runtime_generation_transition_enforces_edge_and_expected_state(self):
        with tempfile.TemporaryDirectory() as root:
            plane = ControlPlane(root)
            try:
                plane.compile_runtime()
                with plane.batch():
                    with self.assertRaises(transitions.TransitionLost):
                        transitions.transition(
                            plane.conn,
                            "runtime_generations",
                            "internet",
                            frm="not_configured",
                            to="mismatch",
                            updates={"error": "stale state"},
                        )
                self.assertEqual(
                    plane.conn.execute(
                        "SELECT status FROM runtime_generations WHERE plane='internet'"
                    ).fetchone()["status"],
                    "active",
                )
                with plane.batch():
                    with self.assertRaises(transitions.IllegalTransition):
                        transitions.transition(
                            plane.conn,
                            "runtime_generations",
                            "internet",
                            frm="active",
                            to="unknown",
                        )
                plane._mark_generation_failed("controlled activation failure")
                self.assertEqual(
                    plane.conn.execute(
                        "SELECT status,error FROM runtime_generations WHERE plane='internet'"
                    ).fetchone()["status"],
                    "mismatch",
                )
                self.assertEqual(
                    plane.conn.execute(
                        "SELECT error FROM runtime_generations WHERE plane='internet'"
                    ).fetchone()["error"],
                    "controlled activation failure",
                )
            finally:
                plane.close()

    def test_failed_bundle_compile_restores_runtime_without_publishing_revision(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'DRLINK_SKIP_ACTIVATION': '0'}):
            plane = ControlPlane(root)
            observer = ControlPlane(root, read_only=True)
            try:
                plane.compile_runtime()
                revision = plane.current_revision()
                artifacts = plane._runtime_activation_snapshot()
                plan = prepare_v24_plan(plane, '''configurationBundle:
  context: server
  networkObjects:
    - name: failed-bundle-object
      type: ip
      value: 192.0.2.81
''')
                def fail_after_partial_artifact():
                    self.assertFalse(observer.status()['mismatch'])
                    (plane.runtime / 'remote-access.json').write_bytes(b'partial failed compile')
                    raise RuntimeError('controlled compile failure')
                with patch.object(plane, 'compile_runtime', side_effect=fail_after_partial_artifact):
                    with self.assertRaisesRegex(Exception, 'Previous configuration was restored'):
                        apply_v24_plan(plane, plan, confirm=True)
                self.assertEqual(revision, plane.current_revision())
                self.assertIsNone(plane.get_object('failed-bundle-object'))
                self.assertEqual(artifacts, plane._runtime_activation_snapshot())
                self.assertFalse(observer.status()['mismatch'])
            finally:
                observer.close()
                plane.close()

    def test_bundle_commit_keeps_generation_coherent_for_live_readers(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'DRLINK_SKIP_ACTIVATION': '0'}):
            plane = ControlPlane(root)
            observer = ControlPlane(root, read_only=True)
            try:
                plane.compile_runtime()
                plan = prepare_v24_plan(plane, '''configurationBundle:
  context: server
  networkObjects:
    - name: unrelated-catalog-object
      type: ip
      value: 192.0.2.80
''')
                states = []
                original = plane._commit_open_transaction
                def observe_commit():
                    original()
                    states.append(observer.status())
                plane._commit_open_transaction = observe_commit
                apply_v24_plan(plane, plan, confirm=True)
                self.assertTrue(states)
                self.assertTrue(all(s['db_healthy'] and not s['mismatch'] for s in states), states)
            finally:
                observer.close()
                plane.close()

    def test_managed_remote_service_request_queue_and_ack_keep_generation_coherent(self):
        # Queueing and acknowledging a Server-managed Remote Service request
        # advance the Server revision.  Live traffic fails closed with
        # GENERATION_MISMATCH unless the runtime generation advances with it.
        machine = 'aabbccddeeff00112233445566778899'
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'DRLINK_SKIP_ACTIVATION': '0'}):
            plane = ControlPlane(root)
            try:
                v24.ensure_v2_schema(plane.conn)
                v24.set_service_object(plane, 'https', type='tcp', port=443, oneshot=True)
                plane.upsert_client(machine, label='gen-host', hostname='gen-host')
                plane.compile_runtime()
                self.assertFalse(plane.status()['mismatch'])
                queued = v24.queue_managed_remote_service(
                    plane, machine, 'gen-check', destination='this-host', service='https', enabled=True)
                after_queue = plane.status()
                self.assertFalse(after_queue['mismatch'], after_queue)
                v24.acknowledge_managed_remote_service_requests(
                    plane, machine, [{'id': queued['id'], 'status': 'FAILED', 'reason': 'CONFLICT'}])
                after_ack = plane.status()
                self.assertFalse(after_ack['mismatch'], after_ack)
                self.assertEqual(after_ack['revision'], plane.current_revision())
            finally:
                plane.close()

    def test_status_is_pinned_across_a_concurrent_healthy_commit(self):
        with tempfile.TemporaryDirectory() as root:
            writer = ControlPlane(root)
            writer.compile_runtime()
            reader = ControlPlane(root, read_only=True)
            original = reader.current_revision
            raced = []
            def concurrent_commit():
                revision = original()
                if not raced:
                    raced.append(True)
                    v24.set_network_object(writer, 'racing-source', type='ip', value='192.0.2.9', oneshot=True)
                return revision
            reader.current_revision = concurrent_commit
            try:
                status = reader.status()
                self.assertFalse(status['mismatch'], status)
                self.assertFalse(reader.conn.in_transaction)
                self.assertLess(status['revision'], writer.current_revision())
            finally:
                reader.close()
                writer.close()

    def test_isolated_request_validates_commit_after_cache_reload(self):
        with tempfile.TemporaryDirectory() as root:
            writer = ControlPlane(root)
            writer.compile_runtime()
            cfg = Path(root, 'etc/drlink/config.json')
            cfg.parent.mkdir(parents=True, exist_ok=True)
            cfg.write_text(json.dumps({'control_plane_root': root}))
            cache = policy.ControlPlaneCache(cfg)
            original = cache.reload
            def commit_after_reload(*args, **kwargs):
                original(*args, **kwargs)
                v24.set_network_object(writer, 'fresh-source', type='ip', value='192.0.2.10', oneshot=True)
            cache.reload = commit_after_reload
            isolated = None
            try:
                isolated, error, _cfg = cache.open_isolated()
                self.assertIsNone(error)
                self.assertEqual(isolated._validated_revision, writer.current_revision())
                self.assertTrue(policy.generation_status(
                    isolated, 'internet', validated_revision=isolated._validated_revision)['healthy'])
                # An actual failed generation is still rejected on a fresh read.
                isolated.close()
                isolated = None
                cache.reload = original
                writer.force_generation_mismatch('internet')
                isolated, error, _cfg = cache.open_isolated()
                self.assertIsNone(isolated)
                self.assertIsNotNone(error)
            finally:
                if isolated:
                    isolated.close()
                cache._close_cached_plane()
                writer.close()

    def test_mutation_commits_policy_and_generation_together(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {'FRP_DEPLOY_TEST_ROOT': ''}):
            plane = ControlPlane(root)
            observer = ControlPlane(root, read_only=True)
            try:
                plane.compile_runtime()
                states = []
                original = plane._commit_open_transaction
                def observe_commit():
                    original()
                    states.append(observer.status())
                plane._commit_open_transaction = observe_commit
                v24.set_network_object(plane, 'new-source', type='ip', value='192.0.2.8', oneshot=True)
                self.assertTrue(states)
                self.assertTrue(all(s['db_healthy'] and not s['mismatch'] for s in states), states)
            finally:
                observer.close()
                plane.close()


if __name__ == '__main__':
    unittest.main()
