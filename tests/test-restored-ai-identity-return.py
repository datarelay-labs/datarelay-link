#!/usr/bin/env python3
"""After a restore that withdrew execution, an operator can take an AI Identity back into use."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_control_cli as cli  # noqa: E402
import drlink_v24_cli as v24cli  # noqa: E402
from drlink_control_plane import ControlPlane, ControlPlaneError  # noqa: E402
import product_fixtures  # noqa: E402,F401
from drlink_v24_ai_identity import DEFAULT_RESOURCE  # noqa: E402

_loader = SourceFileLoader("frp_restore_return", str(ROOT / "tools/frp-restore"))
restore = module_from_spec(spec_from_loader("frp_restore_return", _loader))
_loader.exec_module(restore)


class RestoredIdentity(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="drlink-ai-return-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.addCleanup(os.environ.pop, "DRLINK_CONFIRM", None)
        source = self.tmp / "backup/payload"
        (source / "etc/drlink").mkdir(parents=True)
        (source / "etc/drlink/config.json").write_text(json.dumps({"role": "server"}))
        plane = ControlPlane(str(source))
        plane.set_ai_principal("bot", enabled=True)
        self.old = plane.rotate_ai_credential("bot")["token"]
        self.assertIsNotNone(plane.authenticate_static_bearer(self.old))
        plane.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        plane.close()
        restored = self.tmp / "restored"
        restore._prepare_withdrawn_execution_payload(self.tmp / "backup", restored, "e" * 32)
        self.plane = ControlPlane(str(restored))
        self.addCleanup(self.plane.close)

    def word(self, name="bot"):
        return v24cli.credential_word(self.plane.get_principal(name))

    def ask(self):
        """An AI client that signs in with OAuth connects again."""
        back = "https://client.example.test/callback"
        client = self.plane.register_oauth_client({"redirect_uris": [back]})["client_id"]
        return self.plane.create_oauth_pending(client_id=client, redirect_uri=back, code_challenge="c" * 43,
                                               resource=DEFAULT_RESOURCE)["id"]

    def test_nothing_returns_by_itself_and_a_new_credential_returns_the_identity(self):
        self.assertIsNone(self.plane.authenticate_static_bearer(self.old))
        self.assertEqual(self.word(), "revoked")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._ai_identity_action(self.plane, "bot", ["rotate"])
        token = [line.split(": ", 1)[1] for line in out.getvalue().splitlines() if line.startswith("Token: ")][0]
        self.assertIsNotNone(self.plane.authenticate_static_bearer(token))
        self.assertIsNone(self.plane.authenticate_static_bearer(self.old))
        self.assertEqual(self.word(), "VERIFIED")

    def test_an_approval_does_not_return_it_and_names_the_command_that_does(self):
        pending = self.ask()
        with self.assertRaisesRegex(ControlPlaneError, "set ai-identity bot rotate"):
            self.plane.approve_oauth_pending(pending, "bot")
        self.assertFalse(self.plane.get_principal("bot")["enabled"])
        self.plane.rotate_ai_credential("bot")
        pending = self.ask()
        self.assertEqual(self.plane.approve_oauth_pending(pending, "bot")["status"], "approved")

    def test_a_new_credential_does_not_enable_what_the_configuration_disabled(self):
        self.plane.rotate_ai_credential("bot")
        self.plane.set_ai_principal("bot", enabled=False)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli._ai_identity_action(self.plane, "bot", ["rotate"])
        self.assertIn("disabled by configuration", out.getvalue())
        self.assertFalse(self.plane.get_principal("bot")["enabled"])
        self.assertEqual(self.word(), "DISABLED")


if __name__ == "__main__":
    unittest.main()
