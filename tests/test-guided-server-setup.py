#!/usr/bin/env python3
"""The guided ways of a Server: enrollment with Port and hostname, one Managed Host, certificates, Server names."""
import json
import base64
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_dns as dns  # noqa: E402
import drlink_mcp_tls as tls  # noqa: E402
import drlink_server_setup as setup  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_cli as cli  # noqa: E402
import drlink_v24_wizard as wizard  # noqa: E402
import drlink_web_enrollment as enrollment  # noqa: E402
from drlink_control_db import ControlPlaneError  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

HERE, DOMAIN, MACHINE = "192.0.2.8", "web.example.com", "aabbccddeeff00112233445566778899"


def zone(name):
    return {"exists": name.endswith("." + DOMAIN), "aliases": [], "addresses": [HERE] if name.endswith("." + DOMAIN) else []}


def private_ca(path):
    """A real CA certificate: the store takes nothing else."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, path.stem)])
    path.write_bytes(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                     .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                     .not_valid_after(now + timedelta(days=30))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                     .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    return path


class Guided(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="drlink-guided-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.config_file = self.tmp / "etc/drlink/config.json"
        self.config_file.parent.mkdir(parents=True)
        registry = self.tmp / "var/lib/drlink/registry.json"
        registry.parent.mkdir(parents=True)
        registry.write_text(json.dumps({"schema_version": 2, "reserved": [], "clients": {}}))
        self.configure(publication_domain=DOMAIN, web_publishing=True)
        patches = [mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": str(self.tmp), "DRLINK_TEST_ROOT": str(self.tmp),
                                                "DRLINK_SKIP_ACTIVATION": "1"}),
                   mock.patch("drlink_dns.for_server", side_effect=lambda *_a, **_k: dns.Lookup({HERE}, resolver=zone)),
                   mock.patch.object(setup, "_tool", self.tool)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("DRLINK_CONFIRM", None)
        self.calls, self.files, self.refuse = [], {}, ()
        self.plane = ControlPlane(str(self.tmp))
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        # Who may connect is settled here; class WhoMayConnect has the question.
        v24.set_policy_enforcement(self.plane, "remote", "bypassed", confirm=True)

    def configure(self, **values):
        self.config_file.write_text(json.dumps({
            "role": "server", "public_ip": HERE, "enrollments_dir": "/var/lib/drlink/enrollments",
            "registry_file": str(self.tmp / "var/lib/drlink/registry.json"), "port_start": 6000, "port_end": 6098, **values}))

    def tool(self, _plane, name, *args, **_kw):
        self.calls.append((name, *args))
        for flag, value in zip(args, args[1:]):
            if flag.endswith("-file"):
                self.files[flag] = json.loads(Path(value).read_text())
        if name == "frp-server-set":
            data = json.loads(self.config_file.read_text())
            key = {"hostname": "public_hostname", "publication-domain": "publication_domain",
                   "web-publishing": "web_publishing"}.get(args[0], args[0].replace("-", "_"))
            data[key] = {"enabled": True, "disabled": False, "--unset": None}.get(args[1], args[1])
            self.config_file.write_text(json.dumps({k: v for k, v in data.items() if v is not None}))
        return 1 if (name, *args)[:2] in self.refuse else 0

    def go(self, run, answers):
        """Run with these answers. Returns the exit code and everything that was shown."""
        shown, io = StringIO(), wizard.ScriptedIO(list(answers), out=[])
        io.out = _Joined(shown)
        with redirect_stdout(shown):
            code = run(io)
        self.assertEqual(io._idx, len(io.answers), "answers left over after:\n" + shown.getvalue()[-1500:])
        return code, shown.getvalue()

    def host(self, label="test01", machine=MACHINE):
        self.plane.upsert_client(machine, label=label, hostname=label, connected=True)
        self.plane.refresh_agent_lifecycle(machine)  # the first authenticated heartbeat
        registry = self.tmp / "var/lib/drlink/registry.json"
        data = json.loads(registry.read_text())
        data["clients"][machine] = {"label": label, "services": {}}
        registry.write_text(json.dumps(data))
        return self.plane.require_client(machine)

    def test_managed_host_menu_cancel_names_publication_settings_already_applied(self):
        self.configure()
        def setup_then_cancel(io):
            setup.prepare_publishing(self.plane, io)
            raise wizard.WizardCancelled()
        code, text = self.go(lambda io: setup._menu(self.plane, io, "Host", [("Add", setup_then_cancel)]),
                             ["1", DOMAIN, "", "0"])
        self.assertEqual(code, 0, text)
        self.assertIn("Server settings already changed before this Review", text)
        self.assertIn("Back to the menu. Server settings already changed", text)

    def test_nothing_of_the_server_changes_before_it_was_confirmed(self):
        self.configure()
        def setup_only(io):
            setup.prepare_publishing(self.plane, io)
        code, text = self.go(lambda io: setup._menu(self.plane, io, "Host", [("Add", setup_only)]), ["1", DOMAIN, "n", "0"])
        self.assertEqual((code, self.calls), (0, []), text)
        self.assertIn("applied now, before the Review", text)
        self.assertIn("That step changed nothing", text)
        code, text = self.go(lambda io: setup._menu(self.plane, io, "Host", [("Add", setup_only)]), ["1", DOMAIN, "y", "0"])
        self.assertEqual([c[1:] for c in self.calls], [("publication-domain", DOMAIN), ("web-publishing", "enabled")], text)

    def test_unknown_remote_service_request_is_not_reported_as_applied(self):
        client = self.host()
        shown, io = StringIO(), wizard.ScriptedIO([], out=[])
        io.out = _Joined(shown)
        with redirect_stdout(shown):
            setup._await_request(self.plane, io, client, {"id": "request-was-removed"})
        self.assertIn("result is unknown", shown.getvalue())
        self.assertNotIn("Applied by the Agent", shown.getvalue())

    def test_activation_pending_explains_agent_saved_and_is_retrying(self):
        client = self.host()
        self.plane.conn.execute(
            "INSERT INTO managed_remote_service_requests(id,client_id,name,operation,desired_json,expected_json,status,reason,created_at) "
            "VALUES ('request-pending',?,'ssh','set','{}','{}','FAILED','ACTIVATION_PENDING','now')", (client["id"],))
        self.plane.conn.commit()
        shown, io = StringIO(), wizard.ScriptedIO([], out=[])
        io.out = _Joined(shown)
        with redirect_stdout(shown):
            setup._await_request(self.plane, io, client, {"id": "request-pending"})
        self.assertIn("saved this request but could not activate it yet", shown.getvalue())
        self.assertIn("keeps retrying", shown.getvalue())
        self.assertNotIn("did not apply it", shown.getvalue())

    def test_existing_proxy_and_description_prompts_explain_keep_and_clear(self):
        shown = StringIO()
        io = wizard.ScriptedIO(["", "none"], out=[])
        io.out = _Joined(shown)
        self.assertEqual(setup._proxy_step(io, "http://proxy.example:8080"), "http://proxy.example:8080")
        self.assertEqual(setup._note_step(io, "old note"), "")
        self.assertIn("Enter keeps it; none = direct connection", shown.getvalue())
        self.assertIn("none clears it", shown.getvalue())

    def test_managed_service_dependencies_stay_drafts_until_review_apply(self):
        client = self.host()
        revision = self.plane.current_revision()
        io = wizard.ScriptedIO(["5", "app", "2222", "app", "2", "1", "192.0.2.50", "3"], out=[])
        shown = StringIO()
        io.out = _Joined(shown)
        with self.assertRaises(wizard.WizardCancelled):
            setup._add_service(self.plane, io, client, {})
        self.assertIsNone(v24.get_service_object(self.plane, "app"))
        self.assertIsNone(self.plane.get_object("enrolled-target-" + __import__("hashlib").sha256(b"192.0.2.50").hexdigest()[:24]))
        self.assertEqual(self.plane.current_revision(), revision)

    def test_managed_service_apply_failure_leaves_no_dependency_objects(self):
        client = self.host()
        io = wizard.ScriptedIO(["5", "app", "2222", "app", "2", "1", "192.0.2.50", "1"], out=[])
        io.out = _Joined(StringIO())
        revision = self.plane.current_revision()
        with mock.patch.object(v24, "_managed_remote_service_duplicate", side_effect=ControlPlaneError("injected request failure")) as last:
            with self.assertRaisesRegex(ControlPlaneError, "injected request failure"):
                setup._add_service(self.plane, io, client, {})
        self.assertIsNone(v24.get_service_object(self.plane, "app"))
        self.assertIsNone(self.plane.get_object("enrolled-target-" + __import__("hashlib").sha256(b"192.0.2.50").hexdigest()[:24]))
        last.assert_called_once()     # it failed after both objects were written
        self.assertEqual(self.plane.current_revision(), revision)


class _Joined:
    def __init__(self, target):
        self.append = target.write


class Enrollment(Guided):
    START = ["1", "test01", "lab machine", "", ""]     # Linux, name, description, direct, 1h

    def issue(self):
        return next(c for c in self.calls if c[0] == "frp-create-client" and "--one-line" in c)

    def test_shared_zero_touch_answers_run_through_public_wizard_in_order(self):
        helper = ROOT / "tests/lib/zero_touch_input.sh"
        encoded = subprocess.check_output(
            ["bash", "-c", 'source "$1"; zero_touch_wizard_payload 1 test01 short-url-e2e',
             "bash", str(helper)], text=True).strip()
        answers = base64.b64decode(encoded).decode("utf-8").splitlines()
        self.assertEqual(answers, ["1", "test01", "short-url-e2e", "", "", "1", "22", "1"])

        code, text = self.go(
            lambda io: setup.run_enrollment_wizard(self.plane, io), answers)
        self.assertEqual(code, 0, text)
        prompts = (
            "Platform", "Managed Host name", "Description (optional)",
            "Customer proxy URL", "The command stays valid for",
            "Remote Services of test01", "Apply",
        )
        positions = [text.index(prompt) for prompt in prompts]
        self.assertEqual(positions, sorted(positions), text)
        self.assertEqual(len(answers), 8)
        self.assertEqual(self.files["--services-file"][0]["preset"], "ssh")
        command = self.issue()
        self.assertIn("--one-line", command)

    def test_ssh_on_a_port_and_https_by_hostname_as_the_review_says(self):
        # SSH and HTTPS, their ports, TLS of the application passed through, Apply
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["1,3", "", "", "2", "1"])
        self.assertEqual(code, 0, text)
        self.assertIn("https://test01-https." + DOMAIN, text)
        self.assertIn("ssh -p <port> <username>@", text)
        command = self.issue()
        self.assertEqual([command[command.index(f) + 1] for f in ("--platform", "--ttl", "--client-name", "--note")],
                         ["linux", "1h", "test01", "lab machine"])
        self.assertNotIn("--proxy", command)
        self.assertIn("show managed-host <HOST ID> remote-services", text)
        self.assertNotIn('show managed-host "test01" remote-services', text)
        self.assertEqual([(s["id"], s["local_port"]) for s in self.files["--services-file"]], [("ssh", 22)])
        web, = self.files["--web-services-file"]
        self.assertEqual((web["name"], web["hostname"], web["hostname_intent"], web["tls_mode"], web["local_port"]),
                         ("https", "test01-https." + DOMAIN, "auto", "passthrough", 443))
        enrollment.normalize(self.files["--web-services-file"], self.files["--services-file"])
        self.assertLess(self.calls.index(("frp-create-client", "--preflight-zero-touch", "--platform", "linux")),
                        self.calls.index(command))

    def test_edit_a_custom_name_and_an_error_keeps_everything_that_was_entered(self):
        answers = self.START + ["2", "8080", "2", "6", "1", "5", "portal", "1"]
        _code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), answers)
        web, = self.files["--web-services-file"]
        self.assertEqual((web["hostname"], web["hostname_intent"], web["local_port"]), ("portal." + DOMAIN, "explicit", 8080))
        self.assertIn("http://portal." + DOMAIN, text)
        self.assertIn("lab machine", self.issue())

    def test_back_returns_one_step_and_keeps_the_earlier_answers(self):
        answers = ["1", "wrong", "0", "test01", "", "", "", "9", "1", "22x", "2222", "1"]
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), answers)
        self.assertEqual(code, 0, text)
        self.assertIn("test01", self.issue())
        self.assertNotIn("wrong", self.issue())
        self.assertEqual(self.files["--services-file"][0]["local_port"], 2222)
        self.assertEqual(sum(c[1] == "--preflight-zero-touch" for c in self.calls), 1)

    def test_publishing_not_ready_is_shown_and_the_operator_chooses(self):
        self.configure()
        # HTTPS on 443 -> use a Port instead
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["3", "", "2", "1"])
        self.assertEqual(code, 0, text)
        self.assertIn("No publication domain is set", text)
        self.assertNotIn("--web-services-file", self.files)
        self.assertEqual(self.files["--services-file"][0]["preset"], "https")
        # HTTP on 80 -> set it up now: domain, switch
        self.calls, self.files = [], {}
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["2", "", "1", DOMAIN, "", "1"])
        self.assertEqual(code, 0, text)
        self.assertIn(("frp-server-set", "publication-domain", DOMAIN), self.calls)
        self.assertIn(("frp-server-set", "web-publishing", "enabled"), self.calls)
        self.assertEqual(self.files["--web-services-file"][0]["hostname"], "test01-http." + DOMAIN)

    def test_two_services_for_one_application_are_named_before_anything_is_issued(self):
        # HTTPS and Custom TCP on the same port; Apply is refused, the port of the second one is changed
        answers = self.START + ["3,4", "", "app", "443", "2", "1", "2", "7", "1", "2", "444", "1"]
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), answers)
        self.assertEqual(code, 0, text)
        self.assertIn("https and app lead to the same port", text)
        self.assertEqual(self.files["--services-file"][0]["local_port"], 444)

    def test_what_was_set_up_on_the_way_keeps_the_steps_before_it(self):
        self.configure()
        ca, junk = private_ca(self.tmp / "ca.pem"), self.tmp / "junk.pem"
        junk.write_text("x")
        with mock.patch("drlink_mcp_tls.stage_remote_service_origin_trust", wraps=tls.stage_remote_service_origin_trust) as stage, \
                mock.patch("drlink_v24_cli._sync_web"):
            # HTTPS on 443; domain and switch now; a file that is no CA is asked for again; the CA, its name here and the
            # name in its certificates. At "who may connect" 0 goes back to the certificate and once more to the port,
            # which leads on without any of the setup being done again.
            answers = self.START + ["3", "", "1", DOMAIN, "", "1", str(junk), str(ca), "", "app.internal", "0", "0", "8443", "1"]
            code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), answers)
        self.assertEqual(code, 0, text)
        self.assertIn("This file cannot be used", text)
        stage.assert_called_once()
        self.assertEqual(sum(c[0] == "frp-server-set" for c in self.calls), 2)
        web, = self.files["--web-services-file"]
        self.assertEqual((web["local_port"], web["origin_trust_ref"], web["origin_tls_name"]), (8443, "app-ca", "app.internal"))
        self.assertIn("test01", self.issue())

    def store_ca(self, *answers, name="ca.pem"):
        """Import one through the menu of the Server: its name here, the name in its certificates."""
        with mock.patch("drlink_v24_cli._sync_web"):
            code, text = self.go(lambda io: setup._trust_menu(self.plane, io), ["1", str(private_ca(self.tmp / name)), *answers])
        self.assertEqual(code, 0, text)
        return text

    def test_a_ca_is_stored_once_and_every_later_service_uses_it_without_a_question(self):
        self.store_ca("", "app.internal", "9", "4")
        for number in (1, 2):
            code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["3", "8443", "1"])
            self.assertEqual(code, 0, text)
            self.assertNotIn("Certificate of the https application", text)
            self.assertIn("with the stored CA app-ca (name: app.internal)", text)
            web, = self.files["--web-services-file"]
            self.assertEqual((web["tls_mode"], web["origin_trust_ref"], web["origin_tls_name"]), ("server", "app-ca", "app.internal"))
        # the same file once more is no second CA
        text = self.go(lambda io: setup._trust_menu(self.plane, io), ["1", str(self.tmp / "ca.pem"), "4"])[1]
        self.assertIn("This CA is stored already, as app-ca", text)
        self.assertEqual(setup._trusts(self.plane), ["app-ca"])

    def test_with_two_cas_the_chosen_one_is_used_and_it_is_asked_only_when_none_is_chosen(self):
        self.store_ca("", "", "3")
        self.store_ca("other", "other.internal", "", "4", name="other.pem")     # Enter: the first one stays
        self.assertEqual(tls.default_origin(self.plane.root), {"origin_trust_ref": "app-ca"})
        code, text = self.go(lambda io: setup._trust_menu(self.plane, io), ["3", "2", "4"])
        self.assertIn("other: name in the certificates: other.internal; used for new HTTPS services", text)
        self.assertEqual(tls.default_origin(self.plane.root), {"origin_trust_ref": "other", "origin_tls_name": "other.internal"})
        (tls._origin_trust_store(self.plane.root) / "settings.json").unlink()
        self.assertEqual(tls.default_origin(self.plane.root), {})
        # a CA from before the settings existed: its name is asked for once
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["3", "", "1", "app.internal", "1"])
        self.assertEqual((code, tls.origin_trust_settings(self.plane.root)["names"]), (0, {"app-ca": "app.internal"}), text)
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["3", "", "1", "1"])
        self.assertEqual(self.files["--web-services-file"][0]["origin_tls_name"], "app.internal", text)

    def test_unreadable_trust_settings_are_reported_and_can_be_chosen_again(self):
        self.store_ca("", "app.internal", "3")
        path = tls._origin_trust_store(self.plane.root) / "settings.json"
        path.write_text("{")
        with self.assertRaisesRegex(v24.ControlPlaneError, "sudo drlink system certificate"):
            setup._new_service_trust(self.plane)
        tls.set_origin_trust(self.plane.root, "app-ca", tls_name="same", default=True)
        self.assertEqual(tls.default_origin(self.plane.root), {"origin_trust_ref": "app-ca"})
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_the_three_kinds_of_certificates_are_told_apart(self):
        for run, back in ((setup.run_certificate_wizard, ["0"]), (setup.run_server_settings_wizard, ["0"])):
            text = self.go(lambda io, run=run: run(self.plane, io), back)[1]
            for word in ("Server certificate :", "Enrollment trust   :", "Origin Trust       :"):
                self.assertIn(word, text)

    def earlier(self, identity="e" * 16, label="test01", hostname="test01-https." + DOMAIN, **more):
        tickets = enrollment.tickets_dir(str(self.tmp), json.loads(self.config_file.read_text()))
        tickets.mkdir(parents=True, exist_ok=True)
        path = tickets / (identity + ".json")
        path.write_text(json.dumps({"id": identity, "enrollment_id": identity[::-1][:8] + "0" * 8, "label": label, "expires_at": 4102444800,
                                    "web_services": [{"hostname": hostname}], **more}))
        return path

    def revoking(self):
        """The tool that cancels a command, as far as the Wizard sees it."""
        run = setup._tool

        def tool(plane, name, *args, **options):
            if name == "frp-enrollment-revoke":
                self.earlier(args[0], revoked_at="now")
            return run(plane, name, *args, **options)
        return mock.patch.object(setup, "_tool", side_effect=tool)

    def test_a_host_with_an_unused_command_can_get_a_new_one_in_its_place(self):
        self.earlier()
        rest = ["", "", "", "3", "", "2"]
        with self.revoking():
            code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), ["1", "test01", "1", *rest, "3"])
            self.assertIn("No enrollment was issued", text)
            self.assertNotIn("frp-enrollment-revoke", [c[0] for c in self.calls], "cancelled: the earlier command still works")
            code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), ["1", "test01", "1", *rest, "1"])
        self.assertEqual(code, 0, text)
        self.assertIn("Replaces         : the earlier command " + "e" * 16, text)
        self.assertEqual(self.files["--web-services-file"][0]["hostname"], "test01-https." + DOMAIN, "it keeps the name")
        names = [c[0] for c in self.calls]
        self.assertLess(names.index("frp-enrollment-revoke"), self.calls.index(self.issue()))

    def test_the_unused_command_can_only_be_cancelled_or_the_host_gets_another_name(self):
        self.earlier()
        with self.revoking():
            code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), ["1", "test01", "3", "test02", "", "", "", "", "", "1"])
            self.assertEqual(code, 0, text)
            self.assertIn("test02", self.issue())
            self.assertNotIn("frp-enrollment-revoke", [c[0] for c in self.calls])
            self.calls = []
            code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), ["1", "test01", "2"])
        self.assertEqual(code, 0, text)
        self.assertIn("does not work any more. No new enrollment was issued", text)
        self.assertEqual([c for c in self.calls if "--one-line" in c], [])
        self.assertIn(("frp-enrollment-revoke", "e" * 16), self.calls)

    def test_a_hostname_held_by_the_unused_command_of_another_host_can_be_freed_in_the_review(self):
        self.earlier(label="other", hostname="portal." + DOMAIN)
        # HTTP; Edit, the service, change it, its hostname portal: held. Edit, cancel that command, Apply.
        answers = self.START + ["2", "", "2", "6", "1", "5", "portal", "2", "6", "1"]
        with self.revoking():
            code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), answers)
        self.assertEqual(code, 0, text)
        self.assertIn("Cancel the unused command that holds portal." + DOMAIN + " (other)", text)
        self.assertIn("sudo drlink unset enrollment " + "e" * 16, text)
        self.assertIn(("frp-enrollment-revoke", "e" * 16), self.calls)
        self.assertEqual(self.files["--web-services-file"][0]["hostname"], "portal." + DOMAIN)

    def test_a_port_that_was_chosen_stays_chosen_when_a_later_step_goes_back(self):
        self.configure()
        # HTTPS -> Port; Edit, name, 0: the draft is still there and nothing is asked again
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["3", "", "2", "2", "1", "0", "2", "note", "1"])
        self.assertEqual(code, 0, text)
        self.assertEqual(text.count("No publication domain is set"), 1)
        self.assertEqual(self.files["--services-file"][0]["preset"], "https")
        self.assertIn("note", self.issue())

    def test_cancel_and_a_refused_preflight_issue_nothing(self):
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["1", "", "4"])
        self.assertEqual(code, 0)
        self.assertIn("No enrollment was issued", text)
        self.refuse = (("frp-create-client", "--preflight-zero-touch"),)
        code, _text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), ["1"])
        self.assertEqual(code, 1)
        self.assertFalse([c for c in self.calls if "--one-line" in c])

    def test_a_name_promised_to_an_open_enrollment_is_not_offered_again(self):
        tickets = enrollment.tickets_dir(str(self.tmp), json.loads(self.config_file.read_text()))
        tickets.mkdir(parents=True)
        record = {"enrollment_id": "e1", "expires_at": 4102444800, "web_services": [{"hostname": "test01-https." + DOMAIN}]}
        (tickets / "a.json").write_text(json.dumps(record))
        _code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["3", "", "2", "1"])
        self.assertEqual(self.files["--web-services-file"][0]["hostname"], "test01-https-2." + DOMAIN, text)
        (tickets / "a.json").write_text(json.dumps({**record, "completed_at": 1}))
        self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["3", "", "2", "1"])
        self.assertEqual(self.files["--web-services-file"][0]["hostname"], "test01-https." + DOMAIN)

    def test_windows_offers_rdp_and_management_only_is_supported(self):
        code, _text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), ["2", "win", "", "", "", "", "", "1"])
        self.assertEqual((code, self.files["--services-file"][0]["local_port"]), (0, 3389))
        self.assertIn("windows", self.issue())
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["n", "1"])
        self.assertEqual(code, 0, text)
        self.assertIn("No Remote Service (management and AI only)", text)
        self.assertEqual(self.files["--services-file"], [])

    def test_cancel_reports_server_publication_settings_already_changed(self):
        self.configure()
        code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io),
                             self.START + ["3", "", "1", DOMAIN, "", "3"])
        self.assertEqual(code, 0, text)
        self.assertIn("No enrollment was issued", text)
        self.assertIn("Server settings already changed", text)
        self.assertIn("publication domain: " + DOMAIN, text)
        self.assertIn("web publishing: True", text)
        self.assertFalse([c for c in self.calls if c[0] == "frp-create-client" and "--one-line" in c])


class WhoMayConnect(Enrollment):
    """While nobody can connect, the first publication asks; the answer counts with Apply and not before."""

    def setUp(self):
        super().setUp()
        v24.set_policy_enforcement(self.plane, "remote", True, confirm=True)

    def state(self):
        return v24.get_access_policy(self.plane, "remote")["enforcement"]

    def enroll(self, *answers):
        return self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["1", "", *answers])

    def test_the_default_lets_nobody_in_and_says_how_to_allow_a_source(self):
        code, text = self.enroll("", "1")
        self.assertEqual(code, 0, text)
        self.assertIn("nobody until an Access Rule allows it: sudo drlink set remote-access <RULE>", text)
        self.assertIn("You can change it at any time in the Remote Access menu: sudo drlink set remote-access", text)
        self.assertLess(text.index("You can change it at any time"), text.index("Who may connect to Remote Services?"))
        self.assertIn("Applies to     : all Remote Services of this Server (none exists yet)", text)
        self.assertIn("With Apply     : Remote Access stays as it is", text)
        self.assertEqual(self.state(), "enabled")

    def test_everyone_is_chosen_shown_and_stored_with_apply(self):
        code, text = self.enroll("2", "3")
        self.assertIn("everyone who reaches the address, for all Remote Services of this Server", text)
        self.assertIn("With Apply     : Remote Access changes from nobody to everyone", text)
        self.assertEqual(self.state(), "enabled", "cancelled in the Review")
        code, text = self.enroll("2", "1")
        self.assertEqual((code, self.state()), (0, "bypassed"), text)
        code, text = self.enroll("1")
        self.assertEqual(code, 0, "it is not asked again")
        self.assertIn("the Remote Access Rules are bypassed", text)

    def test_an_existing_policy_is_never_changed_by_a_publication(self):
        v24.ensure_policy_mode(self.plane, "remote", "whitelist", oneshot=True)
        code, text = self.enroll("1")
        self.assertEqual((code, self.state()), (0, "enabled"), text)
        self.assertIn("as the Remote Access policy says (WHITELIST)", text)

    def test_a_new_hostname_service_opens_access_only_when_it_is_applied(self):
        self.host()
        # Add, HTTPS on 8443, name, on the host itself, by hostname, everyone, the origin check; then the Review
        start = ["1", "3", "8443", "", "", "", "2", "2"]
        code, text = self.go(lambda io: setup.run_managed_host_wizard(self.plane, MACHINE, io), start + ["3", "8"])
        self.assertIsNone(v24.pending_web_managed_record(self.plane, MACHINE, "https"))
        self.assertEqual(self.state(), "enabled", "cancelled in the Review:\n" + text[-900:])
        self.assertIn("Who may connect  : everyone who reaches the address, for all Remote Services of this Server", text)
        code, text = self.go(lambda io: setup.run_managed_host_wizard(self.plane, MACHINE, io), start + ["1", "8"])
        self.assertIsNotNone(v24.pending_web_managed_record(self.plane, MACHINE, "https"), text)
        self.assertEqual((code, self.state()), (0, "bypassed"), text)

    def test_adding_a_service_to_a_host_asks_as_well(self):
        self.host()
        code, text = self.go(lambda io: setup.run_managed_host_wizard(self.plane, MACHINE, io), ["1", "1", "2222", "", "", "2", "1", "8"])
        self.assertEqual((code, self.state()), (0, "bypassed"), text)


for _name in [n for n in vars(Enrollment) if n.startswith("test_")] + [n for n in vars(Guided) if n.startswith("test_")]:
    if _name not in vars(WhoMayConnect):
        setattr(WhoMayConnect, _name, None)  # these run once, in their own class


class PublishOnEnrollment(Guided):
    WEB = {"name": "https", "application": "https", "local_ip": "127.0.0.1", "local_port": 443, "public_scheme": "https",
           "tls_mode": "passthrough", "hostname": "test01-https." + DOMAIN, "hostname_intent": "auto"}

    def publish(self, *services):
        return enrollment.publish(self.plane, MACHINE, enrollment.normalize(list(services)),
                                  config=json.loads(self.config_file.read_text()), enrollment_id="e1")

    def test_published_once_and_a_repeated_answer_changes_nothing(self):
        self.host()
        first, again = self.publish(self.WEB), self.publish(self.WEB)
        self.assertEqual([first[0]["hostname"], again[0]["hostname"]], ["test01-https." + DOMAIN] * 2)
        rows = self.plane.conn.execute("SELECT public_port,publication_mode FROM published_services WHERE client_id=? AND released=0", (MACHINE,)).fetchall()
        self.assertEqual([tuple(r) for r in rows], [(None, "fqdn")])
        self.assertIsNone(v24.get_access_policy(self.plane, "remote")["mode"])

    def test_a_name_that_is_gone_is_chosen_again_or_reported(self):
        self.host("other", "b" * 32)
        other = {**self.WEB, "hostname": "portal." + DOMAIN, "hostname_intent": "explicit", "name": "site", "local_port": 8443}
        first = enrollment.publish(self.plane, "b" * 32, enrollment.normalize([other, self.WEB]),
                           config=json.loads(self.config_file.read_text()), enrollment_id="e0")
        self.assertNotIn("error", first[1], first)
        self.host()
        auto, explicit = self.publish(self.WEB, {**other, "name": "site2"})
        self.assertEqual(auto["hostname"], "test01-https-2." + DOMAIN)
        self.assertIn("error", explicit)
        self.assertIn("set managed-host test01 remote-service site2", "\n".join(enrollment.result_lines([explicit], "test01")))


class ManagedHost(Guided):
    def run_host(self, answers, host=MACHINE):
        return self.go(lambda io: setup.run_managed_host_wizard(self.plane, host, io), answers)

    def test_add_a_port_service_with_its_service_object_in_one_review(self):
        self.host()
        # Add, SSH on 2222, name, Apply; Done
        code, text = self.run_host(["1", "1", "2222", "", "", "1", "8"])
        self.assertEqual(code, 0, text)
        request = self.plane.conn.execute("SELECT name,desired_json FROM managed_remote_service_requests").fetchone()
        desired = json.loads(request["desired_json"])
        self.assertEqual((request["name"], desired["service"]), ("ssh", "ssh-2222"))
        self.assertIn("Who may connect  : everyone", text)

    def test_web_service_gets_a_hostname_and_cancel_leaves_nothing_behind(self):
        self.host()
        before = [r[0] for r in self.plane.conn.execute("SELECT name FROM service_objects")]
        code, text = self.run_host(["1", "3", "8443", "", "", "", "2", "4", "8"])
        self.assertIn("test01-https." + DOMAIN, text)
        self.assertEqual([r[0] for r in self.plane.conn.execute("SELECT name FROM service_objects")], before)
        code, text = self.run_host(["1", "3", "8443", "", "", "", "2", "1", "8"])
        record = v24.pending_web_managed_record(self.plane, MACHINE, "https")
        self.assertIsNotNone(record, text)
        self.assertEqual(record["public_hostname"], "test01-https." + DOMAIN)
        # Delete it again; the menu shows it and asks
        code, text = self.run_host(["4", "1", "y", "8"])
        self.assertIsNone(v24.pending_web_managed_record(self.plane, MACHINE, "https"), text)

    def test_a_web_service_on_a_port_is_an_explicit_choice(self):
        self.host()
        # Add, HTTP on 8080, name, on the host itself; on a Port; Apply; Done
        code, text = self.run_host(["1", "2", "8080", "", "", "2", "1", "8"])
        self.assertEqual(code, 0, text)
        request = self.plane.conn.execute("SELECT name,desired_json FROM managed_remote_service_requests").fetchone()
        self.assertEqual((request["name"], json.loads(request["desired_json"])["service"]), ("http", "http-8080"))
        self.assertIsNone(v24.pending_web_managed_record(self.plane, MACHINE, "http"))

    def test_every_way_to_create_an_https_service_uses_the_ca_for_new_services(self):
        import drlink_mgmt_sync as mgmt
        import drlink_web_publication as web

        self.host()
        root = self.plane.root
        tls.stage_remote_service_origin_trust(root, reference="app-ca", ca_path=private_ca(self.tmp / "ca.pem"))
        tls.set_origin_trust(root, "app-ca", tls_name="app.internal")
        for port in range(8441, 8447):
            v24.ensure_enrolled_service_object(self.plane, "https", port)
        self.plane.conn.commit()
        names = [r[0] for r in self.plane.conn.execute("SELECT name FROM service_objects WHERE port BETWEEN 8441 AND 8446 ORDER BY port")]
        kept = {"origin_trust_ref": "app-ca", "origin_tls_name": "app.internal"}

        def origin(name):
            record = v24.pending_web_managed_record(self.plane, MACHINE, name)
            return {k: record[k] for k in ("origin_trust_ref", "origin_tls_name", "origin_host") if k in record}
        # the command on the Server; one that names no trust on purpose; TLS passed through
        for name, service, fields, expected in (
                ("a", names[0], {}, kept), ("b", names[1], {"origin-trust": "none"}, {}), ("c", names[2], {"tls": "passthrough"}, {})):
            v24.change_pending_web_managed(self.plane, MACHINE, name, {"service": service, "enabled": "yes", "publication": "fqdn", **fields})
            self.assertEqual(origin(name), expected, name)
        # a request of the Managed Host; an Agent that does not know these settings gets none that it would not understand
        auth = SimpleNamespace(machine_id=MACHINE, allocator=None)
        body = {"protocol_version": 1, "destination": "this-host", "enabled": True, "expected_server_epoch": v24.current_server_epoch(self.plane),
                "expected_publication_version": {"id": None, "generation": None}}
        mgmt.server_reserve_pending_web(self.plane, auth, {**body, "name": "d", "service": names[3], "origin_contract": 1})
        mgmt.server_reserve_pending_web(self.plane, auth, {**body, "name": "e", "service": names[4]})
        self.assertEqual((origin("d"), origin("e")), (kept, {}))
        shown = mgmt.server_preview_web_name(self.plane, auth, {"protocol_version": 1, "preview": {"name": "f"}})
        self.assertEqual(shown["origin_default"], kept)
        # an existing service keeps what it has
        tls.set_origin_trust(root, "app-ca", tls_name="same")
        v24.change_pending_web_managed(self.plane, MACHINE, "a", {"enabled": "no"})
        v24.change_pending_web_managed(self.plane, MACHINE, "b", {"enabled": "no"})
        self.assertEqual((origin("a"), origin("b")), (kept, {}))
        # a move from a Port to a hostname
        self.port_service("moved", 8081, "p9")
        self.plane.conn.execute("UPDATE service_objects SET application='https' WHERE id='p9o'")
        self.plane.conn.commit()
        self.assertEqual(web.start_move(self.plane, MACHINE, "moved")["intent"].get("origin_trust_ref"), "app-ca")

    def port_service(self, name, port, sid):
        from web_publishing_fixture import Publications

        rows = SimpleNamespace(conn=self.plane.conn)
        Publications.insert(rows, "service_objects", id=sid + "o", name=name + "-app", type="tcp", port=port, application="http")
        Publications.insert(rows, "published_services", id=sid, client_id=MACHINE, name=name, service_type="tcp", target_mode="self",
                            target_host="127.0.0.1", target_port=port, public_port=port - 2000, enabled=1, released=0, publication_mode="port")
        Publications.insert(rows, "remote_service_meta", service_id=sid, service_object_id=sid + "o", destination_name="test01",
                            destination_client_id=MACHINE, pending_allocation=0, delete_pending=0, runtime_verified=1)
        self.plane.conn.commit()

    def test_a_move_from_a_hostname_to_a_port_does_what_the_menu_says(self):
        import drlink_web_check
        import drlink_web_publication as web

        # The Agent has opened the Port. The name is served over HTTP.
        def opened():
            self.plane.conn.execute("INSERT OR REPLACE INTO system_meta(key,value) VALUES(?,?)", (web.MIGRATION_KEY + "p1", json.dumps({
                "state": "BOTH", "to": "port", "hostname": "portal." + DOMAIN, "since": 1, "opened_by": "r1",
                "intent": {"application": "http", "public_scheme": "http", "tls_mode": "server", "desired_enabled": True}})))
            self.plane.conn.commit()

        self.host()
        self.port_service("web", 8081, "p1")
        opened()
        url = "http://portal." + DOMAIN
        # Look and leave both.
        code, text = self.run_host(["3", "1", "3", "8"])
        self.assertEqual(code, 0, text)
        self.assertIn("also %s (move not finished)" % url, text)
        self.assertIn("withdraw the hostname", next(line for line in text.splitlines() if "1) Finish" in line))
        self.assertIn("keep the hostname", next(line for line in text.splitlines() if "2) Cancel" in line))
        self.assertNotIn("https://portal", text)
        # Cancel: the question and the answer name what goes and what stays, and that is what happens.
        code, text = self.run_host(["3", "1", "2", "y", "8"])
        self.assertIn("Close Port 6081 again? %s stays" % url, text)
        self.assertIn("web keeps %s." % url, text)
        self.assertNotIn("published on Port 6081 only", text)
        self.assertEqual(web.moving(self.plane)["p1"]["state"], "FINISHING", "the Agent is asked to remove the Port")
        # Finish: the hostname goes, the Port stays.
        self.plane.conn.execute("DELETE FROM managed_remote_service_requests")
        opened()
        with mock.patch.object(web, "verify_port", return_value={"state": drlink_web_check.VERIFIED, "detail": "ok"}):
            code, text = self.run_host(["3", "1", "1", "8"])
        self.assertIn("web keeps Port 6081. portal.%s is withdrawn." % DOMAIN, text)
        self.assertNotIn("is released", text)
        self.assertNotIn("p1", web.moving(self.plane))

    def test_a_move_that_changed_while_the_menu_was_open_is_reviewed_again(self):
        import drlink_server_setup
        import drlink_web_publication as web

        def record(to):
            self.plane.conn.execute("INSERT OR REPLACE INTO system_meta(key,value) VALUES(?,?)", (web.MIGRATION_KEY + "p1", json.dumps({
                "state": "BOTH", "to": to, "hostname": "portal." + DOMAIN, "since": 1, "opened_by": "r1",
                "intent": {"application": "http", "public_scheme": "https", "tls_mode": "server", "desired_enabled": True}}, sort_keys=True)))
            self.plane.conn.commit()

        self.host()
        self.port_service("web", 8081, "p1")
        ask = drlink_server_setup._ask_choice
        for shown, now in (("port", "hostname"), ("hostname", "port")):
            for answers in (["3", "1", "1", "8"], ["3", "1", "2", "y", "8"]):
                with self.subTest(shown=shown, answers=answers):
                    record(shown)

                    def another_administrator(io, title, options, *args, **kwargs):
                        choice = ask(io, title, options, *args, **kwargs)
                        if title.startswith("Move of"):
                            record(now)
                        return choice

                    with mock.patch.object(drlink_server_setup, "_ask_choice", another_administrator):
                        code, text = self.run_host(answers)
                    self.assertIn("changed", text.split("Move of")[-1])
                    self.assertEqual((web.moving(self.plane)["p1"]["to"], web.moving(self.plane)["p1"]["state"]), (now, "BOTH"), text)

    def test_a_service_that_is_being_moved_is_named_with_the_reason_it_cannot_be_deleted(self):
        import drlink_web_publication as web

        self.host()
        self.port_service("web", 8080, "p1")
        hostname = web.start_move(self.plane, MACHINE, "web")["hostname"]
        # Nothing can be deleted now. The answer says why, not only that.
        code, text = self.run_host(["4", "8"])
        self.assertEqual(code, 0, text)
        self.assertIn("web: being moved from its Port to %s" % hostname, text)
        self.assertIn("Finish or cancel the move first", text)
        self.assertIn("set managed-host test01 remote-service web move cancel", text)
        # Beside another service it is still named, and cannot be chosen.
        self.port_service("other", 8081, "p2")
        code, text = self.run_host(["4", "2", "0", "8"])
        self.assertIn("web: being moved from its Port to %s" % hostname, text)
        self.assertIn("Invalid selection", text)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM managed_remote_service_requests").fetchone()[0], 0)
        self.assertIn("p1", web.moving(self.plane))
        # Without a move the list says nothing about one, and offers both.
        web.cancel_move(self.plane, MACHINE, "web")
        code, text = self.run_host(["4", "0", "8"])
        self.assertNotIn("being moved", text)
        self.assertRegex(text, r"2\) web")

    def test_choose_the_host_from_a_list_and_leave(self):
        self.host()
        self.host("test02", "c" * 32)
        code, text = self.run_host(["2", "8"], host=None)
        self.assertEqual(code, 0)
        self.assertIn("Managed Host: test02", text)


class Names(Guided):
    def test_server_settings_validate_and_store(self):
        self.configure()
        answers = ["3", "not a name", DOMAIN, "4", "", "1", "link.example.com", "7"]
        code, text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), answers)
        self.assertEqual(code, 0, text)
        data = json.loads(self.config_file.read_text())
        self.assertEqual((data["publication_domain"], data["web_publishing"], data["public_hostname"]), (DOMAIN, True, "link.example.com"))
        self.assertIn("Publication domain : " + DOMAIN, text)

    def test_certificates_show_every_kind_and_change_nothing_by_looking(self):
        code, text = self.go(lambda io: setup.run_certificate_wizard(self.plane, io), ["2", "3", "3", "6", "4", "2", "6"])
        self.assertEqual(code, 0, text)
        for word in ("MCP Server", "Wildcard", "Published names", "Origin Trust", "*." + DOMAIN):
            self.assertIn(word, text)

    def test_without_a_terminal_the_usage_is_named(self):
        for words, hint in ((["server"], "publication-domain"), (["managed-host"], "remote-service")):
            with self.assertRaisesRegex(ControlPlaneError, hint):
                cli.handle_set(self.plane, words)


class ChooseByList(Guided):
    def test_set_and_unset_without_a_name_choose_from_what_exists(self):
        v24.set_service_object(self.plane, "wiki", type="tcp", port=8080, oneshot=True)
        names = wizard._stored_names(self.plane, "service-object")
        with mock.patch.object(wizard, "_WIZARD_IO", wizard.ScriptedIO([str(names.index("wiki") + 1)])), redirect_stdout(StringIO()):
            self.assertEqual(wizard.choose_existing(self.plane, "service-object"), "wiki")
        io = wizard.ScriptedIO([str(len(names) + 1), "wiki", "wiki2"])
        self.assertEqual(wizard._name_step(self.plane, io, "service-object"), "wiki2")


if __name__ == "__main__":
    unittest.main()
