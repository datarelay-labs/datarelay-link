#!/usr/bin/env python3
"""Fail-closed package manifest, HTTPS download, and resume regressions."""
import hashlib
import http.server
import io
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_package_distribution as pkg  # noqa: E402
sys.path.insert(0, str(ROOT / "tools"))
import r2_test_upload  # noqa: E402
import r2_test_consumer_smoke as r2_consumer  # noqa: E402


class PackageDistributionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="drlink-pkg-")
        self.root = Path(self.tmp.name)
        self.payload = b"immutable-package-content" * 100
        (self.root / "dist").mkdir()
        (self.root / "dist" / "client.bin").write_bytes(self.payload)
        self.manifest = pkg.build_manifest(
            self.root, ["dist/client.bin"], source_sha="a" * 40,
            namespace="test/pr-339/" + "a" * 40 + "/123",
        )
        self.cert = self.root / "cert.pem"
        self.key = self.root / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(self.key), "-out", str(self.cert), "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        payload = self.payload
        mode = {"truncate": False, "redirect_target_hits": 0}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(inner):
                if inner.path == "/served.bin":
                    mode["redirect_target_hits"] += 1
                    inner.send_response(200)
                    inner.send_header("Content-Length", str(len(payload)))
                    inner.end_headers()
                    inner.wfile.write(payload)
                    return
                if inner.path.endswith("/dist/redirect.bin"):
                    inner.send_response(302)
                    inner.send_header("Location", "/served.bin")
                    inner.end_headers()
                    return
                if not inner.path.endswith("dist/client.bin"):
                    inner.send_error(404)
                    return
                body = payload
                start = 0
                range_header = inner.headers.get("Range", "")
                if range_header.startswith("bytes="):
                    start = int(range_header[6:].split("-", 1)[0])
                    body = payload[start:]
                    inner.send_response(206)
                    inner.send_header("Content-Range", "bytes %d-%d/%d" %
                                      (start, len(payload) - 1, len(payload)))
                else:
                    inner.send_response(200)
                declared = len(body)
                if mode["truncate"]:
                    body = body[:17]
                    inner.close_connection = True
                inner.send_header("Content-Length", str(declared))
                inner.end_headers()
                inner.wfile.write(body)

            def log_message(inner, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.cert, self.key)
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "https://127.0.0.1:%d" % self.server.server_address[1]
        self.test_tls = ssl._create_unverified_context()
        self.mode = mode

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def test_manifest_binds_source_size_sha_and_test_namespace(self):
        item = self.manifest["objects"][0]
        self.assertEqual(len(self.payload), item["size"])
        self.assertEqual(hashlib.sha256(self.payload).hexdigest(), item["sha256"])
        with self.assertRaisesRegex(pkg.PackageError, "namespace"):
            pkg.build_manifest(self.root, ["dist/client.bin"], source_sha="a" * 40,
                               namespace="releases/stable")
        with self.assertRaisesRegex(pkg.PackageError, "namespace"):
            pkg.validate_manifest(dict(self.manifest, namespace="test/../stable"))
        with self.assertRaisesRegex(pkg.PackageError, "source SHA"):
            pkg.build_manifest(
                self.root, ["dist/client.bin"], source_sha="b" * 40,
                namespace="test/pr-339/" + "a" * 40 + "/123",
            )

    def test_r2_upload_namespace_is_bound_to_source_and_run(self):
        identity = r2_test_upload.validate_upload_identity
        identity(self.manifest, source_sha="a" * 40, run_id="123")
        for namespace in (
            "test/pr-339/" + "A" * 40 + "/123",
            "test/pr-339/" + "a" * 40 + "/123/attempt-2",
            "test/other/" + "a" * 40 + "/123",
        ):
            with self.subTest(namespace=namespace):
                with self.assertRaisesRegex(pkg.PackageError, "namespace"):
                    identity(dict(self.manifest, namespace=namespace),
                             source_sha="a" * 40, run_id="123")
        with self.assertRaisesRegex(pkg.PackageError, "source SHA"):
            identity(self.manifest, source_sha="b" * 40, run_id="123")
        with self.assertRaisesRegex(pkg.PackageError, "run ID"):
            identity(self.manifest, source_sha="a" * 40, run_id="124")
        with self.assertRaisesRegex(pkg.PackageError, "run ID"):
            identity(self.manifest, source_sha="a" * 40, run_id="12x")
        with self.assertRaisesRegex(pkg.PackageError, "namespace"):
            identity(dict(self.manifest, namespace="test/pr-339/" + "a" * 40 + "/0"),
                     source_sha="a" * 40, run_id="0")

    def test_r2_manifest_includes_every_online_bootstrap_download(self):
        # Compare independent generated download records against the exact
        # package manifest command, not a list copied from its input.
        import re
        workflow = (ROOT / ".github/workflows/package-r2-test.yml").read_text()
        command = workflow.split("python3 tools/package-manifest.py create", 1)[1].split(
            'digest="$(sha256sum', 1)[0]
        online = (ROOT / "dist/bootstrap-server-online.sh").read_text()
        rows = re.findall(r'^\s*"([^"|]+)\|[0-9a-f]{64}\|[0-9]+"\s*$', online, re.M)
        self.assertEqual(len(rows), 12)
        expected = ["dist/bootstrap-server-core.tar", *rows]
        for rel in expected:
            with self.subTest(path=rel):
                self.assertIn(rel, command.split())
                self.assertTrue((ROOT / rel).is_file())

    def test_r2_workflow_scans_before_upload_and_after_upload_log(self):
        workflow = (ROOT / ".github/workflows/package-r2-test.yml").read_text()
        before = workflow.index("Check package and manifest for credential leaks before upload")
        upload = workflow.index("Upload only immutable TEST namespace objects")
        after = workflow.index("Check upload output for credential leaks")
        self.assertLess(before, upload)
        self.assertLess(upload, after)
        self.assertIn("--extra \"$upload_log\"", workflow)

    def test_windows_r2_consumer_executes_downloaded_bootstrap_on_both_powershells(self):
        workflow = (ROOT / ".github/workflows/package-r2-test.yml").read_text()
        self.assertIn("$bootstrap = Join-Path $out 'dist/bootstrap-client.ps1'", workflow)
        self.assertIn(
            "& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $bootstrap -Help",
            workflow,
        )
        self.assertIn("& pwsh -NoProfile -File $bootstrap -Help", workflow)
        self.assertIn("Windows PowerShell 5.1 R2 bootstrap help failed", workflow)
        self.assertIn("PowerShell 7 R2 bootstrap help failed", workflow)

    def test_r2_workflow_runs_by_hand_only(self):
        workflow = (ROOT / ".github/workflows/package-r2-test.yml").read_text()
        triggers = workflow.split("\non:\n", 1)[1].split("\n\npermissions:", 1)[0]
        self.assertEqual(triggers.strip(), "workflow_dispatch:")

    def test_r2_server_consumer_performs_isolated_install_from_test_namespace(self):
        workflow = (ROOT / ".github/workflows/package-r2-test.yml").read_text()
        self.assertIn("Install Server from this TEST namespace into isolated runner state", workflow)
        self.assertIn('FRP_SERVER_TEST_ROOT="$test_root"', workflow)
        self.assertIn('"$RUNNER_TEMP/r2-packages/dist/bootstrap-server-online.sh" "$GITHUB_SHA"', workflow)
        self.assertIn('grep -Fx "SOURCE_HEAD=$GITHUB_SHA" "$version_file"', workflow)
        self.assertIn("R2_SERVER_ONLINE_BOOTSTRAP_TEST_NAMESPACE_INSTALL=PASS", workflow)
        self.assertNotIn('bootstrap-server-online.sh" "$GITHUB_SHA" --help', workflow)

    def test_download_verifies_tls_manifest_hash_size_and_content(self):
        dest = self.root / "downloaded.bin"
        result = pkg.download_verified(self.base, self.manifest, "dist/client.bin", dest,
                                       ssl_context=self.test_tls)
        self.assertEqual(self.payload, result.read_bytes())
        wrong = dict(self.manifest)
        wrong["objects"] = [dict(self.manifest["objects"][0], size=len(self.payload) + 1)]
        with self.assertRaisesRegex(pkg.PackageError, "size mismatch|download failed"):
            pkg.download_verified(self.base, wrong, "dist/client.bin", self.root / "bad.bin",
                                  ssl_context=self.test_tls)
        with self.assertRaisesRegex(pkg.PackageError, "HTTPS"):
            pkg.download_verified(self.base.replace("https:", "http:"), self.manifest,
                                  "dist/client.bin", self.root / "http.bin")

    def test_download_rejects_redirect_before_following_it(self):
        redirected_package = self.root / "dist" / "redirect.bin"
        redirected_package.write_bytes(self.payload)
        manifest = pkg.build_manifest(
            self.root, ["dist/redirect.bin"], source_sha="a" * 40,
            namespace="test/pr-339/" + "a" * 40 + "/123",
        )
        with self.assertRaisesRegex(pkg.PackageError, "redirect"):
            pkg.download_verified(
                self.base, manifest, "dist/redirect.bin", self.root / "redirected.bin",
                ssl_context=self.test_tls,
            )
        self.assertEqual(0, self.mode["redirect_target_hits"])
        self.assertFalse((self.root / "redirected.bin").exists())

    def test_resume_uses_range_and_verifies_complete_object(self):
        dest = self.root / "resumed.bin"
        dest.with_name(dest.name + ".part").write_bytes(self.payload[:17])
        pkg.download_verified(self.base, self.manifest, "dist/client.bin", dest,
                              ssl_context=self.test_tls)
        self.assertEqual(self.payload, dest.read_bytes())
        self.assertFalse(dest.with_name(dest.name + ".part").exists())

    def test_truncation_and_unavailable_origin_fail_closed(self):
        truncated = self.root / "truncated.bin"
        self.mode["truncate"] = True
        try:
            with self.assertRaisesRegex(pkg.PackageError, "size mismatch|download failed"):
                pkg.download_verified(self.base, self.manifest, "dist/client.bin", truncated,
                                      ssl_context=self.test_tls)
        finally:
            self.mode["truncate"] = False
        self.assertFalse(truncated.exists())
        # Only the part that arrived stays, under its own name, for the next attempt to go on from.
        self.assertLess(truncated.with_name(truncated.name + ".part").stat().st_size, len(self.payload))
        with self.assertRaisesRegex(pkg.PackageError, "download failed"):
            pkg.download_verified("https://127.0.0.1:1", self.manifest,
                                  "dist/client.bin", self.root / "offline.bin",
                                  timeout=2, ssl_context=self.test_tls)
        self.assertFalse((self.root / "offline.bin").exists())

    def test_manifest_pin_and_tamper_fail_closed(self):
        path = self.root / "manifest.json"
        raw = json.dumps(self.manifest, sort_keys=True, indent=2).encode() + b"\n"
        path.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(self.manifest, pkg.load_manifest(path, expected_sha256=digest))
        with self.assertRaisesRegex(pkg.PackageError, "digest mismatch"):
            pkg.load_manifest(path, expected_sha256="0" * 64)
        tampered = self.root / "tampered.bin"
        tampered.write_bytes(self.payload + b"x")
        with self.assertRaisesRegex(pkg.PackageError, "size mismatch"):
            pkg.verify_file(tampered, self.manifest["objects"][0])
        # The same size with one other byte: only the digest can tell.
        tampered.write_bytes(self.payload[:-1] + bytes([self.payload[-1] ^ 1]))
        with self.assertRaisesRegex(pkg.PackageError, "SHA-256 mismatch"):
            pkg.verify_file(tampered, self.manifest["objects"][0])

    def test_a_download_of_the_right_size_with_another_content_is_refused(self):
        other = hashlib.sha256(self.payload[:-1] + b"?").hexdigest()
        pinned = dict(self.manifest, objects=[dict(self.manifest["objects"][0], sha256=other)])
        dest = self.root / "same-size.bin"
        with self.assertRaisesRegex(pkg.PackageError, "SHA-256 mismatch"):
            pkg.download_verified(self.base, pinned, "dist/client.bin", dest, ssl_context=self.test_tls)
        self.assertFalse(dest.exists())
        self.assertFalse(dest.with_name(dest.name + ".part").exists())

    def test_uploader_writes_only_test_prefix_and_refuses_overwrite(self):
        class MissingKey(Exception):
            response = {"Error": {"Code": "404"}}

        class PreconditionFailed(Exception):
            response = {"Error": {"Code": "412"}}

        class FakeS3:
            def __init__(inner):
                inner.objects = {}
                inner.race_value = None

            def head_object(inner, *, Bucket, Key):
                if Key not in inner.objects:
                    if inner.race_value is not None:
                        inner.objects[Key] = inner.race_value
                        inner.race_value = None
                    raise MissingKey()
                return {"ContentLength": len(inner.objects[Key])}

            def get_object(inner, *, Bucket, Key):
                return {"Body": io.BytesIO(inner.objects[Key])}

            def put_object(inner, *, Bucket, Key, Body, ContentType, CacheControl,
                           IfNoneMatch):
                assert CacheControl.endswith("immutable")
                assert IfNoneMatch == "*"
                if Key in inner.objects:
                    raise PreconditionFailed()
                inner.objects[Key] = Body.read()

        fake = FakeS3()
        manifest_path = self.root / "manifest.json"
        manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        written = r2_test_upload.upload_manifest_objects(
            fake, "datarelay-link", self.root, self.manifest, manifest_path)
        self.assertEqual(2, len(written["uploaded"]))
        self.assertEqual([], written["reused"])
        self.assertTrue(all(key.startswith("test/") for key in fake.objects))
        replayed = r2_test_upload.upload_manifest_objects(
            fake, "datarelay-link", self.root, self.manifest, manifest_path)
        self.assertEqual([], replayed["uploaded"])
        self.assertEqual(written["uploaded"], replayed["reused"])
        self.assertEqual(2, len(fake.objects))
        fake.objects[next(iter(fake.objects))] = b"different immutable bytes"
        with self.assertRaisesRegex(pkg.PackageError, "different"):
            r2_test_upload.upload_manifest_objects(
                fake, "datarelay-link", self.root, self.manifest, manifest_path)

        racing = FakeS3()
        racing.race_value = b"concurrent writer's object"
        with self.assertRaisesRegex(pkg.PackageError, "different"):
            r2_test_upload.upload_manifest_objects(
                racing, "datarelay-link", self.root, self.manifest, manifest_path)
        self.assertEqual(b"concurrent writer's object", next(iter(racing.objects.values())))

        identical_race = FakeS3()
        identical_race.race_value = self.payload
        race_result = r2_test_upload.upload_manifest_objects(
            identical_race, "datarelay-link", self.root, self.manifest, manifest_path)
        self.assertEqual(1, len(race_result["uploaded"]))
        self.assertEqual(1, len(race_result["reused"]))

    def test_cross_platform_consumer_pins_manifest_and_records_verified_download(self):
        namespace = "test/pr-339/" + "a" * 40 + "/123"
        manifest = pkg.build_manifest(self.root, ["dist/client.bin"],
                                      source_sha="a" * 40, namespace=namespace)
        raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        expected_digest = hashlib.sha256(raw).hexdigest()

        class Response(io.BytesIO):
            def geturl(inner):
                return "https://download.datarelay.run/" + namespace + "/manifest.json"

        def fake_download(_base, _manifest, _path, destination):
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(self.payload)
            return destination

        with mock.patch.dict(r2_consumer.PROFILE_PATHS, {"macos": ("dist/client.bin",)}):
            with mock.patch.object(r2_consumer.platform, "system", return_value="Darwin"):
                with mock.patch.object(r2_consumer, "open_https_no_redirect",
                                       return_value=Response(raw)):
                    with mock.patch.object(r2_consumer, "download_verified",
                                           side_effect=fake_download):
                        receipt = r2_consumer.download_profile(
                            public_url="https://download.datarelay.run",
                            namespace=namespace, source_sha="a" * 40,
                            manifest_sha256=expected_digest, profile="macos",
                            output_dir=self.root / "verified",
                        )
        downloaded = self.root / "verified/dist/client.bin"
        self.assertEqual(self.payload, downloaded.read_bytes())
        if os.name == "posix":
            self.assertEqual(0o700, downloaded.parents[1].stat().st_mode & 0o777)
        self.assertEqual(expected_digest, receipt["manifest_sha256"])
        self.assertEqual(namespace + "/dist/client.bin", receipt["objects"][0]["key"])
        self.assertEqual(hashlib.sha256(self.payload).hexdigest(),
                         receipt["objects"][0]["sha256"])

    def test_cross_platform_consumer_rejects_source_sha_mismatch_before_network(self):
        namespace = "test/pr-339/" + "a" * 40 + "/123"
        with mock.patch.dict(r2_consumer.PROFILE_PATHS, {"macos": ("dist/client.bin",)}):
            with mock.patch.object(r2_consumer.platform, "system", return_value="Darwin"):
                with mock.patch.object(r2_consumer, "open_https_no_redirect") as open_url:
                    with self.assertRaisesRegex(pkg.PackageError, "source SHA"):
                        r2_consumer.download_profile(
                            public_url="https://download.datarelay.run",
                            namespace=namespace, source_sha="b" * 40,
                            manifest_sha256="0" * 64, profile="macos",
                            output_dir=self.root / "mismatched-source",
                        )
        open_url.assert_not_called()

    def test_cross_platform_consumer_failure_does_not_publish_partial_profile(self):
        namespace = "test/pr-339/" + "a" * 40 + "/123"
        second = self.root / "dist" / "second.bin"
        second.write_bytes(self.payload + b"second")
        manifest = pkg.build_manifest(
            self.root, ["dist/client.bin", "dist/second.bin"],
            source_sha="a" * 40, namespace=namespace,
        )
        raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        expected_digest = hashlib.sha256(raw).hexdigest()

        class Response(io.BytesIO):
            def geturl(inner):
                return "https://download.datarelay.run/" + namespace + "/manifest.json"

        calls = []

        def fail_on_second(_base, _manifest, path, destination):
            calls.append(path)
            if path == "dist/second.bin":
                raise pkg.PackageError("simulated second object failure")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(self.payload)
            return destination

        output = self.root / "failed-profile"
        with mock.patch.dict(r2_consumer.PROFILE_PATHS, {
            "macos": ("dist/client.bin", "dist/second.bin"),
        }), mock.patch.object(r2_consumer.platform, "system", return_value="Darwin"), \
                mock.patch.object(r2_consumer, "open_https_no_redirect",
                                  return_value=Response(raw)), \
                mock.patch.object(r2_consumer, "download_verified", side_effect=fail_on_second):
            with self.assertRaisesRegex(pkg.PackageError, "simulated second object failure"):
                r2_consumer.download_profile(
                    public_url="https://download.datarelay.run", namespace=namespace,
                    source_sha="a" * 40, manifest_sha256=expected_digest,
                    profile="macos", output_dir=output,
                )
        self.assertEqual(calls, ["dist/client.bin", "dist/second.bin"])
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
