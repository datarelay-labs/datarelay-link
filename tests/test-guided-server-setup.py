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
        self.assertIn("on this Server: sudo drlink set managed-host test01\n", text)
        # A name that two hosts have leads to neither: the list is opened instead.
        self.host()
        _code, text = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["1", "", "1"])
        self.assertNotIn("set managed-host test01", text)
        self.assertIn("sudo drlink set managed-host   (choose the new host; another one has the same name)", text)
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
            # name in its certificates. In the Review 0 goes back to the certificate and once more to the port,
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


class EveryoneWhereAsked(wizard.ScriptedIO):
    """Gives the answers in order, and "everyone" wherever a question about the whole Server appears in between."""
    read = 0

    def ask(self, prompt=""):
        shown, self.read = "\n".join(map(str, self.out[self.read:])), len(self.out)
        return "2" if "Who may connect to Remote Services?" in shown else super().ask(prompt)


class WhoMayConnect(Enrollment):
    """An enrollment and a new service say who reaches them, and never change that. The policy has places of its own."""

    def state(self):
        policy = v24.get_access_policy(self.plane, "remote")
        return policy["mode"], policy["enforcement"]

    def enroll(self, *answers):
        return self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), self.START + ["1", "", *answers])

    def manage(self, *answers):
        return self.go(lambda io: setup.run_managed_host_wizard(self.plane, MACHINE, io), [*answers, "10"])

    def evaluate(self, source, destination="test01", port=2222):
        return self.plane.evaluate_remote_access(source, destination, "tcp", port)["action"]

    def test_an_enrollment_asks_nothing_about_the_whole_server_and_says_that_nobody_gets_in(self):
        before = self.state()
        code, text = self.enroll("1")
        self.assertIn("This is the name of the machine on this Server. Its OS hostname, and names in your .ssh/config, can be others.", text)
        self.assertEqual((code, self.state()), (0, before), text)
        self.assertNotIn("Who may connect to Remote Services?", text)
        self.assertIn("Who may connect  : nobody yet; there is no access rule", text)
        self.assertIn("This host      : BLOCKED until an access rule allows a source", text)
        self.assertIn("Policy         : stays as it is", text)
        self.assertIn("after it has connected: sudo drlink set managed-host test01, then Who may connect to this host", text)
        self.assertIn('Choose "Who may connect to this host" to allow a source; until then nobody can connect', text)

    def test_a_cancelled_review_opens_nothing_whatever_was_answered_before(self):
        self.host()
        before = self.state()
        # Add, HTTPS on 8443, name, on the host itself, by hostname, the origin check; Cancel in the Review; Done
        io = EveryoneWhereAsked(["1", "3", "8443", "", "", "", "2", "3", "10"])
        with redirect_stdout(StringIO()):
            setup.run_managed_host_wizard(self.plane, MACHINE, io)
        self.assertIsNone(v24.pending_web_managed_record(self.plane, MACHINE, "https"))
        self.assertEqual(self.state(), before, "cancelled in the Review")

    def test_the_review_of_an_enrollment_says_what_becomes_of_the_policy(self):
        io = EveryoneWhereAsked(self.START + ["1", "", "3"])
        with redirect_stdout(StringIO()):
            setup.run_enrollment_wizard(self.plane, io)
        self.assertRegex("\n".join(map(str, io.out)), r"Policy +: stays as it is|With Apply +: ")

    def test_the_review_tells_the_truth_for_every_policy(self):
        v24.ensure_policy_mode(self.plane, "remote", "whitelist", oneshot=True)
        text = self.enroll("1")[1]
        self.assertIn("only what an access rule allows; everything else is blocked (WHITELIST)", text)
        self.assertIn("BLOCKED until an access rule allows a source. Existing rules cover it only if they name it", text)
        for state, said in (("bypassed", "EVERYONE who reaches an address"), (False, "nobody; all remote connections are blocked")):
            v24.set_policy_enforcement(self.plane, "remote", state, confirm=True)
            before = self.state()
            text = self.enroll("1")[1]
            self.assertIn(said, text)
            self.assertNotIn("This host      : BLOCKED until", text)
            self.assertEqual(self.state(), before)
        with tempfile.TemporaryDirectory() as other:
            plane = ControlPlane(other)
            self.addCleanup(plane.close)
            v24.ensure_v2_schema(plane.conn)
            v24.ensure_policy_mode(plane, "remote", "blacklist", oneshot=True)
            lines = "\n".join(setup._who_lines(plane))
            self.assertIn("everyone who reaches an address, except what an access rule blocks (BLACKLIST)", lines)
            self.assertNotIn("BLOCKED until", lines)

    def test_a_rule_for_one_service_of_one_host_opens_exactly_that(self):
        self.host()
        self.host("test02", "c" * 32)
        ManagedHost.port_service(self, "ssh", 2222, "p1")
        ManagedHost.port_service(self, "db", 5555, "p2")
        self.assertEqual(self.evaluate("198.51.100.7"), "DENY")
        # Who may connect; allow a source; ssh is the second of db and ssh; name; a new Network Object; enabled; Apply; Done
        source = str(len(v24.list_network_objects(self.plane)) + 1)
        code, text = self.manage("3", "1", "2", "", source, "my-pc", "1", "198.51.100.7", "", "1", "1", "2")
        self.assertEqual(code, 0, text)
        self.assertEqual(self.state(), ("whitelist", "enabled"), text)
        self.assertEqual(self.evaluate("198.51.100.7"), "ALLOW", text)
        self.assertEqual([self.evaluate("198.51.100.8"), self.evaluate("198.51.100.7", port=5555), self.evaluate("198.51.100.7", "test02")],
                         ["DENY"] * 3, text)
        self.assertIn("Name        : test01-ssh", text)
        self.assertRegex(text, r"ssh +only 198\.51\.100\.7/32")
        self.assertRegex(text, r"db +nobody")

    def test_a_service_on_another_machine_gets_a_rule_about_that_machine(self):
        self.host()
        self.host("test02", "c" * 32)
        v24.set_network_object(self.plane, "db-server", type="ip", value="10.0.0.5", oneshot=True)
        v24.set_network_object(self.plane, "my-pc", type="ip", value="198.51.100.7", oneshot=True)
        ManagedHost.port_service(self, "db", 5432, "p1")
        self.plane.conn.execute("UPDATE published_services SET target_mode='routed', target_host='10.0.0.5' WHERE id='p1'")
        self.plane.conn.execute("UPDATE remote_service_meta SET destination_name='db-server', destination_client_id=NULL WHERE service_id='p1'")
        self.plane.conn.commit()
        names = [r["name"] for r in v24.list_network_objects(self.plane)]
        _code, text = self.manage("3", "1", "1", "", str(names.index("my-pc") + 1), "", "1", "1", "2")
        self.assertIn("Destination : db-server", text)
        self.assertIn("db runs on another machine, db-server", text)
        self.assertEqual([self.evaluate(s, "10.0.0.5", 5432) for s in ("198.51.100.7", "198.51.100.8")], ["ALLOW", "DENY"], text)
        self.assertRegex(text, r"db +only 198\.51\.100\.7/32")

    def test_other_services_on_the_same_port_are_named(self):
        self.host()
        ManagedHost.port_service(self, "a", 8080, "p1")
        ManagedHost.port_service(self, "b", 8080, "p2")
        text = self.manage("3", "1", "1", "0", "0", "2")[1]
        self.assertIn("port 8080 of this host, so it covers b as well", text)

    def test_while_rules_are_ignored_a_first_rule_promises_nothing(self):
        v24.set_policy_enforcement(self.plane, "remote", "bypassed", confirm=True)
        self.host()
        ManagedHost.port_service(self, "ssh", 2222, "p1")
        source = str(len(v24.list_network_objects(self.plane)) + 1)
        text = self.manage("3", "1", "1", "", source, "my-pc", "1", "198.51.100.7", "", "1", "3", "2")[1]
        self.assertNotIn("With this first Rule the Server applies access rules", text)
        self.assertIn("the access rules are ignored; effective access is ALLOW", text)

    def test_cancelling_the_rule_allows_nothing(self):
        self.host()
        ManagedHost.port_service(self, "ssh", 2222, "p1")
        source = str(len(v24.list_network_objects(self.plane)) + 1)
        before = self.state()
        _code, text = self.manage("3", "1", "1", "", source, "my-pc", "1", "198.51.100.7", "", "1", "3", "2")
        self.assertEqual((self.state(), self.evaluate("198.51.100.7")), (before, "DENY"), text)
        self.assertIsNone(self.plane.get_object("my-pc"))

    def test_a_rule_stays_with_the_host_and_not_with_its_name(self):
        """A host that is enrolled later under the same name gets nothing of it."""
        self.host()
        ManagedHost.port_service(self, "ssh", 2222, "p1")
        source = str(len(v24.list_network_objects(self.plane)) + 1)
        self.manage("3", "1", "1", "", source, "my-pc", "1", "198.51.100.7", "", "1", "1", "2")
        self.host("test01", "d" * 32)
        row = {"client_id": "d" * 32, "target_mode": "self", "target_host": "127.0.0.1", "target_port": 2222}
        self.assertEqual(setup._service_access(self.plane, row)[1], "nobody")

    def test_adding_a_service_says_who_reaches_it_and_changes_no_policy(self):
        self.host()
        before = self.state()
        code, text = self.manage("1", "1", "2222", "", "", "1")
        self.assertEqual((code, self.state()), (0, before), text)
        self.assertIn("after Apply: sudo drlink set managed-host test01, then Who may connect to this host", text)
        code, text = self.manage("1", "3", "8443", "", "", "", "2", "3")
        self.assertIsNone(v24.pending_web_managed_record(self.plane, MACHINE, "https"))
        self.assertEqual(self.state(), before, text)
        code, text = self.manage("1", "3", "8443", "", "", "", "2", "1")
        self.assertEqual(self.state(), before, text)
        self.assertIn("Who may connect to https: nobody", text)

    def test_the_policy_of_the_whole_server_has_plain_names_and_a_way_back(self):
        def change(*answers):
            with mock.patch("drlink_v24_cli.policy_change_result", return_value=0), mock.patch.dict(os.environ, {"DRLINK_CONFIRM": "y"}):
                return self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), ["6", *answers, "5", "8"])[1]
        choices = ("Apply access rules", "Block all remote connections", "Allow all connections (ignore access rules)")
        # A number means the same in every state; the present one is marked, and choosing it changes nothing.
        for number, state in (("3", "bypassed"), ("2", "disabled"), ("1", "enabled"), ("2", "disabled"), ("3", "bypassed"), ("1", "enabled")):
            before = self.state()[1]
            text = change(number)
            self.assertEqual(self.state()[1], state, text)
            for place, label in enumerate(choices, 1):
                self.assertIn("\n%d) %s" % (place, label), text)
            self.assertIn("\n4) Add or edit an access rule\n5) Done\n0) Back", text)
            marked = [line for line in text.splitlines() if line.endswith("[current]")]
            self.assertEqual([line[0] for line in marked], [str(("enabled", "disabled", "bypassed").index(s) + 1) for s in (before, state)], text)
            self.assertRegex(text, r"Before +: .+\nNow +: .+")
            revision = self.plane.current_revision()
            text = change(number)
            self.assertIn("No change", text)
            self.assertEqual((self.state()[1], self.plane.current_revision()), (state, revision))

    def test_a_service_with_a_rule_offers_that_rule_before_a_new_one(self):
        """Every visit made another Rule, test01-ssh-2, test01-ssh-3, for the same service."""
        self.host()
        self.host("test02", "c" * 32)
        ManagedHost.port_service(self, "ssh", 2222, "p1")
        for name, value in (("my-pc", "198.51.100.7"), ("new-pc", "198.51.100.9")):
            v24.set_network_object(self.plane, name, type="ip", value=value, oneshot=True)
        names = [r["name"] for r in v24.list_network_objects(self.plane)]
        pick = lambda name: str(names.index(name) + 1)
        self.manage("3", "1", "1", "", pick("my-pc"), "", "1", "1", "2")
        rules = lambda: [r["name"] for r in self.plane.conn.execute("SELECT name FROM policy_rules ORDER BY name")]
        self.assertEqual(rules(), ["test01-ssh"])
        # the service, its Rule, another source, the rest as it is, Apply
        code, text = self.manage("3", "1", "1", "1", pick("new-pc"), "", "", "", "", "1", "y", "2")
        self.assertEqual((code, rules()), (0, ["test01-ssh"]), text)
        self.assertRegex(text, r"1\) Edit test01-ssh \u2014 from my-pc to test01, service ssh-app, enabled\n2\) Add a new rule")
        self.assertEqual([self.evaluate(s) for s in ("198.51.100.7", "198.51.100.9")], ["DENY", "ALLOW"], text)
        # a new one is still possible, and the Rule of another host is not offered here
        code, text = self.manage("3", "1", "1", "2", "", pick("my-pc"), "", "1", "1", "2")
        self.assertEqual(rules(), ["test01-ssh", "test01-ssh-2"], text)
        row = {"client_id": "c" * 32, "target_mode": "self", "target_host": "127.0.0.1", "target_port": 2222, "destination_name": "test02"}
        self.assertEqual(setup._rules_about(self.plane, row, "test02"), [])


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
        code, text = self.run_host(["1", "1", "2222", "", "", "1", "10"])
        self.assertEqual(code, 0, text)
        request = self.plane.conn.execute("SELECT name,desired_json FROM managed_remote_service_requests").fetchone()
        desired = json.loads(request["desired_json"])
        self.assertEqual((request["name"], desired["service"]), ("ssh", "ssh-2222"))
        self.assertIn("Who may connect  : nobody yet; there is no access rule", text)

    def test_web_service_gets_a_hostname_and_cancel_leaves_nothing_behind(self):
        self.host()
        before = [r[0] for r in self.plane.conn.execute("SELECT name FROM service_objects")]
        code, text = self.run_host(["1", "3", "8443", "", "", "", "2", "4", "10"])
        self.assertIn("test01-https." + DOMAIN, text)
        self.assertEqual([r[0] for r in self.plane.conn.execute("SELECT name FROM service_objects")], before)
        code, text = self.run_host(["1", "3", "8443", "", "", "", "2", "1", "10"])
        record = v24.pending_web_managed_record(self.plane, MACHINE, "https")
        self.assertIsNotNone(record, text)
        self.assertEqual(record["public_hostname"], "test01-https." + DOMAIN)
        # Delete it again; the menu shows it and asks
        code, text = self.run_host(["5", "1", "y", "10"])
        self.assertIsNone(v24.pending_web_managed_record(self.plane, MACHINE, "https"), text)

    def test_the_lists_of_the_server_say_who_refuses_an_ssh_login(self):
        """That is where an operator looks after a refused login; without an SSH service nothing is said about it."""
        self.host()

        def shown(*words):
            out = StringIO()
            with redirect_stdout(out):
                cli.handle_show(self.plane, list(words))
            return out.getvalue()
        lists = (("managed-services",), ("managed-host", "test01", "remote-services"))
        self.port_service("db", 5432, "p1")
        for words in lists:
            self.assertNotIn("SSH:", shown(*words))
        self.port_service("ssh", 2222, "p2")
        self.plane.conn.execute("UPDATE published_services SET service_type='ssh' WHERE id='p2'")
        self.plane.conn.execute("UPDATE service_objects SET application=NULL WHERE name='ssh-app'")
        for words in lists:
            self.assertIn("which checks the login itself (key or password)", shown(*words))
            self.assertIn('"Permission denied" is its answer', shown(*words))
            self.assertIn("was refused by Remote Access", shown(*words))

    def test_a_service_that_exists_is_named_with_a_command_that_can_be_pasted(self):
        """The refusal gave the id of the host and left out "sudo drlink"."""
        self.host()
        self.port_service("web", 8080, "p1")
        service = self.plane.conn.execute("SELECT name FROM service_objects WHERE name LIKE 'web%'").fetchone()["name"]
        with self.assertRaises(Exception) as refused:
            v24.queue_managed_remote_service(self.plane, MACHINE, "health", service=service, enabled=True)
        self.assertIn("sudo drlink unset managed-host test01 remote-service web", str(refused.exception))
        self.assertNotIn(MACHINE, str(refused.exception))

    def test_a_web_service_on_a_port_is_an_explicit_choice(self):
        self.host()
        # Add, HTTP on 8080, name, on the host itself; on a Port; Apply; Done
        code, text = self.run_host(["1", "2", "8080", "", "", "2", "1", "10"])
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
        code, text = self.run_host(["4", "3", "10"])
        self.assertEqual(code, 0, text)
        self.assertIn("also %s (move not finished)" % url, text)
        self.assertIn("withdraw the hostname", next(line for line in text.splitlines() if "1) Finish" in line))
        self.assertIn("keep the hostname", next(line for line in text.splitlines() if "2) Cancel" in line))
        self.assertNotIn("https://portal", text)
        # Cancel: the question and the answer name what goes and what stays, and that is what happens.
        code, text = self.run_host(["4", "2", "y", "10"])
        self.assertIn("Close Port 6081 again? %s stays" % url, text)
        self.assertIn("web keeps %s." % url, text)
        self.assertNotIn("published on Port 6081 only", text)
        self.assertEqual(web.moving(self.plane)["p1"]["state"], "FINISHING", "the Agent is asked to remove the Port")
        # Finish: the hostname goes, the Port stays.
        self.plane.conn.execute("DELETE FROM managed_remote_service_requests")
        opened()
        with mock.patch.object(web, "verify_port", return_value={"state": drlink_web_check.VERIFIED, "detail": "ok"}):
            code, text = self.run_host(["4", "1", "10"])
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
            for answers in (["4", "1", "10"], ["4", "2", "y", "10"]):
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
        code, text = self.run_host(["5", "10"])
        self.assertEqual(code, 0, text)
        self.assertIn("web: being moved from its Port to %s" % hostname, text)
        self.assertIn("Finish or cancel the move first", text)
        self.assertIn("set managed-host test01 remote-service web move cancel", text)
        # Beside another service it is still named, and cannot be chosen.
        self.port_service("other", 8081, "p2")
        code, text = self.run_host(["5", "2", "0", "10"])
        self.assertIn("web: being moved from its Port to %s" % hostname, text)
        self.assertIn("Invalid selection", text)
        self.assertEqual(self.plane.conn.execute("SELECT COUNT(*) FROM managed_remote_service_requests").fetchone()[0], 0)
        self.assertIn("p1", web.moving(self.plane))
        # Without a move the list says nothing about one, and offers both.
        web.cancel_move(self.plane, MACHINE, "web")
        code, text = self.run_host(["5", "0", "10"])
        self.assertNotIn("being moved", text)
        self.assertRegex(text, r"2\) web")

    def test_a_finished_move_is_not_asked_for_again(self):
        """After the Port was released the same entry still asked to choose a service and answered with an ERROR."""
        import drlink_web_publication as web

        self.host()
        self.port_service("web", 8081, "p1")
        begin, finish = "4) Move a web service from its Port to a hostname", "4) Finish or cancel the move of web"
        code, text = self.run_host(["10"])
        self.assertIn(begin, text)
        hostname = web.start_move(self.plane, MACHINE, "web")["hostname"]
        # Only a move that was begun is there to finish, and it is named.
        code, text = self.run_host(["4", "3", "10"])
        self.assertIn(finish, text)
        self.assertNotIn(begin, text)
        self.assertIn("web answers on its Port and as https://" + hostname, text)
        # Another one can be begun meanwhile.
        self.port_service("other", 8082, "p2")
        code, text = self.run_host(["4", "2", "0", "10"])
        self.assertIn("2) Move another web service from its Port to a hostname", text)
        self.assertIn("Which web service with a Port?", text)
        self.plane.conn.execute("UPDATE published_services SET released=1 WHERE id='p2'")
        # Decided, and the Agent is still at it: nothing to choose.
        record = json.loads(self.plane.conn.execute("SELECT value FROM system_meta WHERE key=?", (web.MIGRATION_KEY + "p1",)).fetchone()[0])
        self.plane.conn.execute("UPDATE system_meta SET value=? WHERE key=?", (json.dumps({**record, "state": "FINISHING"}), web.MIGRATION_KEY + "p1"))
        self.plane.conn.commit()
        code, text = self.run_host(["4", "10"])
        self.assertIn("there is nothing left to do here", text)
        # Done: the entry says what is there, and it is no error.
        self.plane.conn.execute("DELETE FROM system_meta WHERE key=?", (web.MIGRATION_KEY + "p1",))
        self.plane.conn.execute("UPDATE published_services SET publication_mode='fqdn',public_port=NULL,enabled=0,public_hostname=? WHERE id='p1'", (hostname,))
        self.plane.conn.commit()
        code, text = self.run_host(["4", "10"])
        self.assertEqual(code, 0, text)
        self.assertIn(begin, text)
        self.assertIn("Nothing to move.", text)
        self.assertRegex(text, r"web .*published by hostname already; it has no Port")
        self.assertNotIn("ERROR", text)

    def test_the_groups_step_ends_in_the_menu_of_the_host(self):
        """After a group was made and the host added, only "0) Back" led out of the groups."""
        self.host()
        with mock.patch("drlink_ai_access_setup._group_tool") as tool, \
                mock.patch.object(v24, "list_ai_managed_host_groups", side_effect=[{}, {"grp_00000001": "lab"}]):
            code, text = self.run_host(["6", "1", "1", "lab", "10"])
        self.assertEqual(code, 0, text)
        self.assertEqual([call.args[1] for call in tool.call_args_list], ["create", "add-member"])
        after = text.split("is in group lab.")[1]
        self.assertIn("Manage test01", after)
        self.assertNotIn("Groups of test01", after)
        # Nothing chosen: Done leads back as well.
        code, text = self.run_host(["6", "3", "10"])
        self.assertIn("3) Done", text)

    def test_choose_the_host_from_a_list_and_leave(self):
        self.host()
        self.host("test02", "c" * 32)
        code, text = self.run_host(["2", "10"], host=None)
        self.assertEqual(code, 0)
        self.assertIn("Managed Host: test02", text)


class Names(Guided):
    def test_server_settings_validate_and_store(self):
        self.configure()
        answers = ["2", "not a name", "web", DOMAIN, "3", "", "1", "link.example.com", "8"]
        code, text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), answers)
        self.assertEqual(code, 0, text)
        data = json.loads(self.config_file.read_text())
        self.assertEqual((data["publication_domain"], data["web_publishing"], data["public_hostname"]), (DOMAIN, True, "link.example.com"))
        self.assertIn("Publication domain : " + DOMAIN, text)
        self.assertIn("ERROR: Publication domain must be a fully qualified DNS name", text)
        self.assertNotIn("ERROR: public hostname", text)
        self.assertNotIn("ERROR: Public hostname", text)

    def test_the_settings_name_the_next_step_and_web_names_are_optional(self):
        self.configure()
        seen = []
        for change in ({}, {"publication_domain": DOMAIN}, {"publication_domain": DOMAIN, "web_publishing": True}):
            self.configure(**change)
            text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), ["8"])[1]
            seen.append(next(line for line in text.splitlines() if line.startswith("Next: ")))
        self.assertIn("Hosts with SSH, RDP or AI only need none", seen[0])
        self.assertIn("Web publishing on or off", seen[1])
        self.assertIn("HTTPS names need a certificate before they answer", seen[2])

    def test_a_menu_names_its_own_items_and_no_long_command(self):
        """With the real tool for the domain: what it prints is meant for the command line, where there is no menu."""
        self.configure()

        def tool(plane, name, *args, capture=False, extra=None):
            if args[0] != "publication-domain":
                return self.tool(plane, name, *args)  # the real one starts services of this machine
            done = subprocess.run([sys.executable, str(ROOT / "tools" / name), *args], env={**os.environ, **(extra or {})},
                                  capture_output=True, text=True, timeout=120)
            print(done.stdout + done.stderr)
            return done.returncode
        with mock.patch.object(setup, "_tool", tool):
            code, text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), ["2", DOMAIN, "3", "", "8"])
        self.assertEqual(code, 0, text)
        self.assertIn("Publication domain set: " + DOMAIN, text)
        self.assertIn("Web publishing     : on", text)
        self.assertEqual(text.count("DNS         : *." + DOMAIN), 2, text)
        self.assertIn("To do       : obtain one that is renewed automatically and that browsers trust: Certificates, then Wildcard certificate", text)
        for command in ("wildcard set cloudflare", "Next: set server", "remote-service wildcard"):
            self.assertNotIn(command, text)

    def test_a_menu_names_its_own_items_and_says_plainly_what_there_is(self):
        """Inside a menu no command is given for the next step; outside of it the command comes first."""
        self.configure(publication_domain=DOMAIN, web_publishing=True)
        code, text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), ["4", "5", "5", "1", "3", "6", "8"])
        self.assertEqual(code, 0, text)
        self.assertNotIn("sudo drlink system certificate", text)
        self.assertIn("browsers trust: Certificates, then Wildcard certificate\n", text)
        self.assertIn("browsers trust: Wildcard certificate, in this menu\n", text)
        self.assertIn("Certificate : *.%s: none yet; no DNS provider is set" % DOMAIN, text)
        self.assertIn("State  : none yet; no DNS provider is set", text)
        self.assertIn("sudo drlink system certificate, then", setup.WILDCARD_COMMAND)
        line = setup._certificate_line({"sans": ["*." + DOMAIN], "state": "STAGED", "not_after": "2027-02-24T16:57:53Z"})
        self.assertEqual(line, "*.%s \u2014 stored, until 2027-02-24T16:57:53Z" % DOMAIN)

    def test_a_setting_that_was_stored_is_not_reported_as_an_error(self):
        """The look at DNS and certificates comes after the change; when it fails, the change stands."""
        self.configure()
        with mock.patch("drlink_web_check.outside", side_effect=tls.McpTlsError("the certificate store cannot be read")):
            code, text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), ["2", DOMAIN, "3", "", "8"])
        self.assertEqual(code, 0, text)
        self.assertNotIn("ERROR", text)
        self.assertIn("DNS and certificates were not checked: the certificate store cannot be read", text)
        self.assertIn("Web publishing     : on", text)

    def test_each_port_is_named_with_what_needs_it(self):
        self.configure(publication_domain=DOMAIN)
        text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), ["3", "n", "8"])[1]
        for line in ("HTTPS names                          : TCP/443", "HTTP names                           : TCP/80, when nothing else",
                     "HTTP-01", "Wildcard certificate by DNS provider : none"):
            self.assertIn(line, text)

    def test_certificates_show_every_use_and_change_nothing_by_looking(self):
        code, text = self.go(lambda io: setup.run_certificate_wizard(self.plane, io), ["1", "3", "2", "6", "4", "2", "6"])
        self.assertEqual(code, 0, text)
        for word in ("Published web names", "AI connections (MCP)", "Agent connections", "HTTPS applications", "*." + DOMAIN):
            self.assertIn(word, text)
        self.assertNotIn("Three certificates", text)
        self.assertIn("The first download of the one-line command (curl -k) is not checked", text)

    def test_without_a_terminal_the_usage_is_named(self):
        for words, hint in ((["server"], "publication-domain"), (["managed-host"], "remote-service")):
            with self.assertRaisesRegex(ControlPlaneError, hint):
                cli.handle_set(self.plane, words)


class CertificateFiles(Guided):
    """Import of certificates from files: what is asked, what is refused, and what stays in use."""

    def setUp(self):
        super().setUp()
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        now = datetime.now(timezone.utc)

        def issue(name, issuer=None, ca=False, days=30, sans=()):
            key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
            builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(days=60)).not_valid_after(now + timedelta(days=days))
                       .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
            if sans:
                builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]), critical=False)
            return builder.sign(issuer[1] if issuer else key, hashes.SHA256()), key

        def pem(path, *parts):
            data = b"".join(p.public_bytes(serialization.Encoding.PEM) if hasattr(p, "public_bytes") and not hasattr(p, "private_bytes") else
                            p.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                            for p in parts)
            (self.tmp / path).write_bytes(data)
            (self.tmp / path).chmod(0o600)
            return str(self.tmp / path)
        self.root = issue("Test Root", ca=True)
        middle = issue("Test Middle", self.root, ca=True)
        self.issue, self.pem, self.middle_pair = issue, pem, middle
        leaf = issue("site", middle, sans=["*." + DOMAIN])
        newer = issue("site", middle, sans=["*." + DOMAIN])
        self.leaf, self.key = pem("cert.pem", leaf[0]), pem("key.pem", leaf[1])
        self.middle, self.rootfile = pem("middle.pem", middle[0]), pem("root.pem", self.root[0])
        self.chain = pem("chain.pem", middle[0], self.root[0])
        self.full = pem("fullchain.pem", leaf[0], middle[0])
        self.backwards = pem("backwards.pem", middle[0], leaf[0])
        self.other_key = pem("other.key", issue("x")[1])
        self.old = pem("old.pem", issue("site", middle, days=-1, sans=["*." + DOMAIN])[0])
        self.newer, self.newer_key = pem("newer.pem", newer[0], middle[0]), pem("newer.key", newer[1])
        self.env = mock.patch.dict(os.environ)
        self.env.start()
        self.addCleanup(self.env.stop)
        tls._PUBLIC_TRUST.clear()

    def public(self, yes=True):
        """Make the root of these files one that this system trusts, as it trusts the public authorities."""
        tls._PUBLIC_TRUST.clear()
        os.environ["SSL_CERT_FILE"] = self.rootfile if yes else "/dev/null"
        os.environ["SSL_CERT_DIR"] = "/nonexistent"

    def load(self, *answers):
        with mock.patch("drlink_control_cli._serve_certificates", return_value=0):
            return self.go(lambda io: setup._menu(self.plane, io, "M", [("Import", lambda io: setup._import_names(self.plane, io))]),
                           ["1", *answers, "2"])[1]

    def stored(self):
        return [(r["state"], r["fingerprint_sha256"]) for r in tls.remote_service_certificate_status(self.plane.root)]

    def test_a_fullchain_asks_for_no_other_file(self):
        self.public()
        text = self.load(self.full, self.key, "y")
        self.assertNotIn("Intermediate CA chain (optional", text)
        self.assertIn("holds its intermediate CA chain already (2 certificates)", text)
        self.assertIn("Visitors    : browsers trust it", text)
        self.assertEqual(len(self.stored()), 1, text)

    def test_a_certificate_alone_asks_for_its_chain_and_says_whose(self):
        self.public()
        text = self.load(self.leaf, self.key, "", self.rootfile, self.middle, "y")
        self.assertIn("Certificate file (PEM or fullchain.pem)", text)
        self.assertIn("Private key file (PEM)", text)
        self.assertIn("Intermediate CA chain (optional; press Enter if already included in the certificate file)", text)
        self.assertIn("Enter the file with the CA that signed it: Test Middle", text)
        self.assertIn("This file does not fit", text)
        self.assertEqual(len(self.stored()), 1, text)
        # a chain with the root behind it is fine as well
        self.load(self.leaf, self.key, self.chain, "y")
        self.assertEqual(len(self.stored()), 1)

    def test_wrong_files_are_named_at_once_and_what_is_in_use_stays(self):
        self.public()
        self.load(self.full, self.key, "y")
        before = self.stored()
        text = self.load(self.backwards, self.old, self.rootfile, self.newer, self.other_key, self.newer_key, "n")
        self.assertIn("The certificate of the server has to come first", text)
        self.assertIn("This certificate is expired", text)
        self.assertRegex(text, r"This file cannot be used: .*key")
        self.assertEqual(self.stored(), before)
        broken = self.tmp / "broken.pem"
        broken.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
        with self.assertRaises((tls.McpTlsError, SystemExit)):
            tls.stage_remote_service_certificate(self.plane.root, cert_path=str(broken), key_path=self.key)
        self.assertEqual(self.stored(), before)

    def test_a_private_certificate_is_served_but_never_called_trusted(self):
        import drlink_web_check
        self.public(False)
        text = self.load(self.full, self.key, "y")
        self.assertIn("Visitors    : browsers show a warning: it is not from a public authority", text)
        self.assertEqual(len(self.stored()), 1)
        found = {topic: (level, line) for topic, level, line, _todo in drlink_web_check.outside(
            self.plane.root, json.loads(self.config_file.read_text()))}
        self.assertEqual(found["certificate"][0], "hint", "valid until some day is not the same as ready for browsers")
        self.assertIn("browsers show a warning", found["certificate"][1])
        review = self.go(lambda io: setup.run_enrollment_wizard(self.plane, io), Enrollment.START + ["2", "", "2", "6", "1", "6", "1", "1"])[1]
        self.assertIn("covers this name, but browsers show a warning", review)
        self.public()
        self.assertEqual({t: l for t, l, *_ in drlink_web_check.outside(self.plane.root, json.loads(self.config_file.read_text()))}["certificate"], "ok")

    def test_every_review_and_the_diagnostics_say_the_same_about_it(self):
        import frp_doctor as doctor
        self.public(False)
        self.load(self.full, self.key, "y")
        values = {"public_scheme": "https", "tls_mode": "server", "application": "http"}
        line, = wizard._web_readiness_lines(self.plane, "web", values, "shop." + DOMAIN, True)
        self.assertIn("covers this name, but browsers show a warning", line)
        import drlink_web_check
        found = drlink_web_check.outside(self.plane.root, json.loads(self.config_file.read_text()))
        added = {}
        report = SimpleNamespace(add=lambda name, state, text, *rest: added.update({name: (state, text)}))
        with mock.patch.object(drlink_web_check, "outside", return_value=found):
            doctor.report_web_outside(report, {})
        self.assertEqual(added["web_certificate"][0], doctor.INFO)
        self.assertIn("browsers show a warning", added["web_certificate"][1], "in the line itself, not only with --verbose")
        self.assertEqual(added["web_dns"][0], doctor.PASS)

    def test_a_check_that_fails_is_no_verdict(self):
        self.public()
        chain = Path(self.full).read_bytes()
        self.assertEqual(tls.public_trust_problem(chain), "")
        tls._PUBLIC_TRUST.clear()
        with mock.patch.object(tls.subprocess, "run", side_effect=FileNotFoundError("openssl")):
            text = tls.trust_text(tls.public_trust_problem(chain))
        self.assertIn("whether browsers trust it could not be checked", text)
        self.assertNotIn("public authority", text)
        self.assertEqual(tls.public_trust_problem(chain), "", "the failure is not remembered")
        self.assertNotIn("public authority", tls.trust_text("certificate has expired"))

    def test_a_damaged_store_leaves_the_menus_usable(self):
        self.public()
        self.load(self.full, self.key, "y")
        store = tls._remote_service_store(self.plane.root)
        (store / "stray.json").write_text("{}")
        for run, done in ((setup.run_server_settings_wizard, ["1", "link.example.com", "8"]), (setup.run_certificate_wizard, ["6"])):
            code, text = self.go(lambda io, run=run: run(self.plane, io), done)
            self.assertEqual(code, 0, text)
            self.assertIn("CANNOT BE READ", text)
        self.assertEqual(json.loads(self.config_file.read_text())["public_hostname"], "link.example.com")
        (store / "stray.json").unlink()
        record = next(store.glob("*.json"))
        record.write_text("{}")
        text = self.go(lambda io: setup.run_server_settings_wizard(self.plane, io), ["8"])[1]
        self.assertIn("1 stored certificate(s) DAMAGED", text)

    def test_one_name_is_compared_with_the_wildcard_that_serves_it(self):
        self.public()
        self.load(self.full, self.key, "y")
        private = self.issue("x", sans=["shop." + DOMAIN])
        cert, key = self.pem("shop.pem", private[0]), self.pem("shop.key", private[1])
        before = self.stored()
        text = self.load(cert, key, "")
        self.assertIn("In use now  : *." + DOMAIN, text)
        self.assertIn("Attention   : browsers trust the certificate in use", text)
        self.assertEqual(self.stored(), before)

    def test_the_mcp_import_checks_the_chain_and_says_what_changes(self):
        other = self.issue("Other CA", ca=True)
        leaf = self.issue("mcp", self.middle_pair, sans=["mcp.example.com", "mcpserver"])
        cert, key = self.pem("mcp.pem", leaf[0]), self.pem("mcp.key", leaf[1])
        wrong, full = self.pem("mcp-wrong.pem", leaf[0], other[0]), self.pem("mcp-full.pem", leaf[0], self.middle_pair[0])
        noted = self.tmp / "noted.pem"
        noted.write_bytes(b"Bag Attributes\n    friendlyName: mcp\n" + Path(cert).read_bytes())
        ask = lambda *answers: self.go(lambda io: self.files_asked.append(setup._certificate_files(io, issuer_needed=False)) or 0, list(answers))[1]
        self.files_asked = []
        text = ask(wrong, str(noted), key, self.rootfile, self.middle)
        self.assertIn("certificate 2 in the chain is not the CA that signed the one before it", text)
        self.assertIn("This file does not fit", text)
        self.assertEqual(self.files_asked[-1], [str(noted), key, self.middle], "a name that only MCP allows and text in the file are no reason")
        ask(full, key)
        self.assertEqual(self.files_asked[-1], [full, key])
        with self.assertRaisesRegex(tls.McpTlsError, "certificate 2 in the chain"):
            tls.review_mcp_certificate_import("mcp.example.com", wrong, key)
        self.public()
        good = tls.review_mcp_certificate_import("mcp.example.com", full, key)
        self.assertEqual((good["trust_problem"], good["certificates"]), ("", 2))
        lines = "\n".join(setup.mcp_import_lines({**good, "trust_problem": "self-signed certificate"}, {
            "active_cert_path": full, "issuer": "Test Middle", "expires": "later"}))
        self.assertIn("Claude and ChatGPT refuse the new one", lines)
        # the one-line command refuses it as well, and keeps what is active
        tls.configure_intent(self.plane, hostname="mcp.example.com", mode="user-certificate")
        with self.assertRaisesRegex(tls.McpTlsError, "certificate chain cannot be used"):
            tls.import_user_certificate(self.plane, self.plane.root, cert_path=wrong, key_path=key, reload=False)
        self.assertFalse(tls.read_active_material(self.plane.root))

    def test_replacing_a_trusted_certificate_with_a_private_one_is_no_default(self):
        self.public()
        self.load(self.full, self.key, "y")
        before = self.stored()
        real = tls.public_trust_problem
        fresh = tls._pem_first_cert(Path(self.newer).read_bytes())
        with mock.patch.object(tls, "public_trust_problem", lambda chain: "self-signed certificate" if fresh.strip() in (
                chain if isinstance(chain, bytes) else chain.encode()) else real(chain)):
            text = self.load(self.newer, self.newer_key, "")
        self.assertIn("Attention   : browsers trust the certificate in use. With the new one they show a warning.", text)
        self.assertEqual(self.stored(), before, "Enter alone keeps the trusted one")


class ServiceOfADraft(Guided):
    """The entries of one service in an enrollment: what they are called, what they show and what they leave alone."""

    def edit(self, service, *answers):
        service = {"local_ip": "127.0.0.1", "local_port": 8080, **service}
        draft = {"name": "test01", "services": [service]}
        text = self.go(lambda io: setup._service_change_step(self.plane, io, draft, service, {}) or 0, list(answers))[1]
        return service, text
    WEB = {"name": "http", "kind": "http", "application": "http", "public_scheme": "http", "tls_mode": None, "publication": "fqdn"}

    def test_each_entry_shows_its_value_and_only_what_applies(self):
        _service, text = self.edit(self.WEB, "5", "portal")
        for line in ("4) Publication method (DNS name or public TCP port)  [now: DNS name]", "5) Public DNS name  [now: automatic]",
                     "6) Public URL scheme (HTTP or HTTPS)  [now: HTTP]"):
            self.assertIn(line, text)
        self.assertIn("Public DNS name (auto, a name such as portal", text)  # the question is called what the entry is called
        self.assertNotIn("Origin TLS certificate verification", text)
        self.assertIn("no application certificate to check", text)

    def test_a_dns_name_is_not_offered_for_a_port_and_never_changes_the_method(self):
        service, text = self.edit({**self.WEB, "publication": "port"}, "4", "")
        self.assertEqual(service["publication"], "port", "Enter keeps the method")
        self.assertNotIn("5)", text)
        self.assertIn("With a public TCP port the Server passes the connection on as it is", text)
        service, _text = self.edit(self.WEB, "5", "portal")
        self.assertEqual((service["asked_hostname"], service["publication"]), ("portal", "fqdn"))

    def test_the_check_of_an_https_application_is_named_for_what_it_is(self):
        https = {**self.WEB, "name": "https", "kind": "https", "application": "https", "public_scheme": "https", "tls_mode": "passthrough"}
        _service, text = self.edit(https, "7", "3")
        self.assertIn("7) Origin TLS certificate verification  [now: TLS passes through", text)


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
