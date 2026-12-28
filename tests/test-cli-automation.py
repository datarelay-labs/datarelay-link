#!/usr/bin/env python3
"""drlink for programs: one process, --json for what only reads, --yes for what asks."""
import json
import os
import pty
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_cli_json as output  # noqa: E402
import frp_cli_catalog as catalog  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from web_publishing_fixture import Publications  # noqa: E402

GROUP = "grp_" + "a" * 8
VALUES = {  # an existing item for every command that wants one
    "show managed-host-group": "edge", "show enrollment": "b" * 16, "show network-object": "src",
    "show network-group": "nets", "show service-object": "web", "show service-group": "webs",
    "show permission-object": "read", "show permission-group": "reads", "show managed-host": "agent1",
    "show ai-identity": "claude", "show ai-access-log identity": "claude",
    "show ai-access-log destination": "agent1", "show ai-access-log permission": "host-info",
}


class Server(Publications, unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "root"
        self.root.mkdir()
        self.populate()
        state = self.root / "var/lib/drlink"
        (state / "enrollments").mkdir(parents=True)
        (state / "enrollments" / ("b" * 16 + ".json")).write_text(json.dumps(
            {"id": "b" * 16, "secret": "must-not-appear", "label": "new", "created_at": "2026-12-01T00:00:00Z", "expires_at": 1}))
        (state / "registry.json").write_text(json.dumps({"schema_version": 2, "clients": {
            "agent1": {"label": "agent1", "hostname": "agent1", "group_ids": [GROUP], "services": {}}},
            "groups": {GROUP: {"name": "edge", "description": "at the edge"}}}))
        self.config.write_text(json.dumps({
            "control_plane_root": str(self.root), "public_ip": "192.0.2.1", "public_host": "192.0.2.1",
            "registry_file": "/var/lib/drlink/registry.json", "enrollments_dir": "/var/lib/drlink/enrollments"}))
        (self.root / "etc/drlink/version").write_text("PROJECT_VERSION=2.4.0\nFRP_VERSION=0.72.1\n")
        with self.change():
            self.insert("object_groups", id="g", name="nets")
            self.insert("object_group_members", group_id="g", member_kind="object", member_id="src")
            self.insert("service_groups", id="sg", name="webs")
            self.insert("service_group_members", group_id="sg", service_object_id="web")
            self.insert("permission_objects", id="po", name="read")
            self.insert("permission_object_members", permission_object_id="po", permission="host-info")
            self.insert("permission_groups", id="pg", name="reads")
            self.insert("permission_group_members", group_id="pg", permission_object_id="po")
            self.insert("ai_principals", id="p", name="claude", enabled=1, credential_status="verified")

    def run_cli(self, *words, env=None, stdin=subprocess.DEVNULL):
        env = {**os.environ, "FRP_CTL_TEST_ROOT": str(self.root), "FRP_DEPLOY_TEST_ROOT": str(self.root),
               "FRP_SKIP_SYSTEMD": "1", "FRP_CTL_BIN_DIR": str(ROOT / "tools"), **(env or {})}
        return subprocess.run([str(ROOT / "tools/drlink"), *words], env=env, stdin=stdin, text=True,
                              capture_output=True, timeout=120)

    def in_json(self, *words):
        done = self.run_cli(*words, "--json")
        self.assertEqual(done.stderr, "", words)
        reply = json.loads(done.stdout)
        self.assertEqual(list(reply), ["schema", "command", "role", "ok", "exit_code", "generated_at", "data", "error"])
        self.assertEqual((reply["schema"], reply["command"], reply["exit_code"]), ("drlink.cli/v1", " ".join(words), done.returncode))
        self.assertEqual(reply["ok"], done.returncode == 0)
        return reply

    def test_every_show_command_of_a_server_answers_in_json(self):
        for command in catalog.COMMANDS:
            words = " ".join(command["path"])
            if command["path"][0] != "show" or command.get("hidden") or command["roles"] == "client":
                continue
            with self.subTest(command=words):
                reply = self.in_json(*words.split(), *([VALUES[words]] if words in VALUES else []))
                self.assertTrue(reply["ok"], reply)
                self.assertNotIn("must-not-appear", json.dumps(reply))

    def in_terminal(self, words, answers):
        """The command in a real terminal: each answer goes in once its prompt shows."""
        env = {**os.environ, "FRP_CTL_TEST_ROOT": str(self.root), "FRP_DEPLOY_TEST_ROOT": str(self.root), "TERM": "dumb",
               "FRP_SKIP_SYSTEMD": "1", "FRP_CTL_BIN_DIR": str(ROOT / "tools")}
        master, slave = pty.openpty()
        proc = subprocess.Popen([str(ROOT / "tools/drlink"), *words], env=env, stdin=slave, stdout=slave, stderr=slave,
                                start_new_session=True)
        os.close(slave)
        said, seen, waiting, stop = "", 0, list(answers), time.time() + 25
        try:
            while time.time() < stop:
                if select.select([master], [], [], 0.2)[0]:
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    said += data.decode("utf-8", "replace")
                if waiting and waiting[0][0] in said[seen:]:
                    seen = len(said)
                    os.write(master, (waiting.pop(0)[1] + "\n").encode())
        finally:
            if proc.poll() is None and time.time() >= stop:
                proc.kill()
            code = proc.wait(timeout=30)
            os.close(master)
        self.assertEqual(waiting, [], said)
        return code, said

    def test_unset_without_a_selector_chooses_from_the_list(self):
        enrollment = self.root / "var/lib/drlink/enrollments" / ("b" * 16 + ".json")
        for kind, row in (("enrollment", "b" * 16), ("managed-host-group", "edge ("), ("managed-host", "agent1 (")):
            with self.subTest(kind=kind):
                code, said = self.in_terminal(["unset", kind], [("Select: ", "0")])
                self.assertIn(row, said)
                self.assertNotIn("must-not-appear", said)
                self.assertNotIn("Traceback", said)
                self.assertEqual(code, 0, said)
                # Remote Access still names the host: what was chosen is named, and nothing is asked.
                question = [] if kind == "managed-host" else [("[y/N]", "n")]
                code, said = self.in_terminal(["unset", kind], [("Select: ", "1"), *question])
                self.assertTrue(question or "Managed Host 'agent1' is still referenced." in said, said)
                self.assertNotIn("Traceback", said)
                self.assertNotIn("Usage:", said)
                self.assertNotEqual(code, 0, said)
                self.assertIn("No changes were applied", said)
                self.assertTrue(enrollment.exists())
        code, said = self.in_terminal([], [("drlink> ", "unset enrollment"), ("Select: ", "1"), ("[y/N]", "y"), ("drlink> ", "exit")])
        self.assertFalse(enrollment.exists(), said)
        code, said = self.in_terminal(["unset", "enrollment"], [])
        self.assertIn("There is no enrollment to delete.", said)
        done = self.run_cli("unset", "enrollment")
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn("show enrollments", done.stdout + done.stderr)

    def test_what_the_objects_say(self):
        data = {name: self.in_json("show", *name.split())["data"] for name in (
            "network-object src", "network-group nets", "service-groups", "permission-object read", "managed-host-group edge",
            "managed-host agent1 remote-services", "remote-access allow", "ai-identities", "enrollments", "network-object src references")}
        self.assertEqual(data["network-object src"]["values"], ["10.0.0.0/24"])
        self.assertEqual(data["network-group nets"], {"name": "nets", "members": ["src"]})
        self.assertEqual(data["service-groups"], [{"name": "webs", "members": ["web"]}])
        self.assertEqual(data["permission-object read"]["permissions"], ["host-info"])
        self.assertEqual([m["name"] for m in data["managed-host-group edge"]["members"]], ["agent1"])
        self.assertEqual([(s["name"], s["public_hostname"]) for s in data["managed-host agent1 remote-services"]], [("s1", "one.example.com")])
        self.assertEqual((data["remote-access allow"]["sources"], data["remote-access allow"]["enabled"]), (["src"], True))
        self.assertEqual(data["ai-identities"], [{"name": "claude", "status": "VERIFIED", "enabled": True, "rules": []}])
        self.assertEqual(data["enrollments"][0]["state"], "expired")
        self.assertTrue(data["network-object src references"])

    def test_the_table_and_the_json_name_the_same_services(self):
        table = self.run_cli("show", "managed-services").stdout
        for row in self.in_json("show", "managed-services")["data"]:
            self.assertRegex(table, r"(?m)^%s .*\b%s\b.*%s" % (row["public_hostname"] and ".*" + row["public_hostname"], row["name"], row["status"]))

    def test_a_refusal_is_json_too(self):
        for words, kind, code in ((("show", "network-object", "nobody"), "NOT_FOUND", 1), (("show", "network-object"), "USAGE", 2),
                                  (("show", "nothing"), "USAGE", 2), (("show", "remote-services"), "ROLE", 1),
                                  (("unset", "network-object", "src"), "NO_JSON", 2), (("show", "status", "--bogus"), "USAGE", 2)):
            with self.subTest(words=words):
                reply = self.in_json(*words)
                self.assertEqual((reply["error"]["code"], reply["exit_code"], reply["data"]), (kind, code, None))
        self.assertIsNotNone(self.plane.get_object("src"))

    def test_json_rejects_trailing_operands_the_text_command_rejects(self):
        for words in (("show", "remote-access", "allow", "bogus"),
                      ("show", "network-object", "src", "bogus"),
                      ("show", "service-object", "web", "bogus")):
            with self.subTest(words=words):
                reply = self.in_json(*words)
                self.assertEqual((reply["error"]["code"], reply["exit_code"]), ("USAGE", 2))

    def test_yes_answers_the_question_and_nothing_else_does(self):
        with self.change():
            self.insert("objects", id="old", name="old", type="network")
            self.insert("object_values", object_id="old", value="10.9.0.0/24", normalized="10.9.0.0/24")
        for env in (None, {"DRLINK_CONFIRM": "yes"}):
            done = self.run_cli("unset", "network-object", "old", env=env)
            self.assertIsNotNone(self.plane.get_object("old"), done.stdout + done.stderr)
        done = self.run_cli("unset", "network-object", "old", "--yes")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Approved with --yes.", done.stdout)
        self.assertIsNone(self.plane.get_object("old"))

    def test_yes_reaches_the_commands_that_other_tools_run(self):
        done = self.run_cli("unset", "managed-host-group", "edge")
        self.assertNotEqual(done.returncode, 0)
        done = self.run_cli("unset", "enrollment", "b" * 16, "--yes")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Approved with --yes.", done.stdout, done.stderr)
        self.assertFalse((self.root / "var/lib/drlink/enrollments" / ("b" * 16 + ".json")).exists())

    def test_yes_is_refused_where_only_a_person_may_answer(self):
        for words in (("system", "uninstall"), ("system", "restore", "/nowhere"), ("show", "status")):
            done = self.run_cli(*words, "--yes")
            self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
            self.assertIn("--yes answers the question", done.stderr)

    def test_words_errors_and_exit_codes_are_the_same_everywhere(self):
        self.assertIn("web", self.run_cli("SHOW", "Service-Objects").stdout)
        self.assertIn("2.4.0", self.run_cli("--version").stdout)
        for words, code in ((("show", "network-objects", "extra"), 2), (("show", "managed-host", "agent1", "bogus"), 2),
                            (("system", "revision"), 2), (("bogus",), 2), (("system", "revision", "9999"), 1),
                            (("system", "audit", "managed-host", "nobody"), 1)):
            done = self.run_cli(*words)
            self.assertEqual(done.returncode, code, (words, done.stdout, done.stderr))
        for words in (("show", "network-object"), ("unset", "network-object"), ("unset", "ai-identity"), ("show", "ai-identity"),
                      ("unset", "remote-access"), ("show", "remote-access"), ("show", "managed-host"), ("unset", "ai-access")):
            done = self.run_cli(*words, "nobody")
            self.assertEqual(done.returncode, 1, words)
            self.assertRegex(done.stderr, r"\AERROR:\n[A-Z][\w ]+ 'nobody' was not found\.\n\nNo changes were applied\.", words)

    def test_help_names_both(self):
        self.assertIn("--json", self.run_cli("show", "network-objects", "?").stdout)
        self.assertIn("--yes", self.run_cli("unset", "network-object", "?").stdout)
        self.assertNotIn("--yes", self.run_cli("system", "restore", "?").stdout)
        self.assertIn("Confirmation: none", self.run_cli("system", "update", "product", "?").stdout)

    def test_one_command_starts_one_interpreter(self):
        shims, log = self.root.parent / "bin", self.root.parent / "started"
        shims.mkdir()
        (shims / "python3").write_text("#!/bin/sh\necho >> %s\nexec %s \"$@\"\n" % (shlex.quote(str(log)), shlex.quote(sys.executable)))
        (shims / "python3").chmod(0o755)
        for words, most in ((("show", "network-objects"), 1), (("show", "network-object", "?"), 1), (("show", "nothing"), 1),
                            (("show", "status", "--json"), 1), (("show", "managed-host-groups"), 4)):
            log.write_text("")
            self.run_cli(*words, env={"PATH": "%s:%s" % (shims, os.environ["PATH"])})
            self.assertLessEqual(len(log.read_text().splitlines()), most, words)


class Agent(Publications, unittest.TestCase):
    run_cli, in_json = Server.run_cli, Server.in_json

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "root"
        (self.root / "etc/frp").mkdir(parents=True)
        (self.root / "etc/frp/client-state.json").write_text(json.dumps(
            {"machine_id": "m1", "hostname": "agent1", "label": "agent1", "server_host": "192.0.2.1", "services": {}}))
        self.plane = ControlPlane(self.root)
        self.addCleanup(self.plane.close)
        self.conn = self.plane.conn
        with self.change():
            self.insert("agent_remote_services", name="portal", destination="self", service_object="ssh",
                        enabled=1, delete_pending=0)

    def test_every_show_command_of_an_agent_answers_in_json(self):
        for command in catalog.COMMANDS:
            path = tuple(command["path"])
            if path[0] != "show" or command["roles"] not in ("client", "any"):
                continue
            with self.subTest(command=path):
                self.assertIn(path, output.BUILDERS)
                reply = self.in_json(*path, *(["portal"] if path == ("show", "remote-service") else []))
                self.assertTrue(reply["ok"], reply)
                self.assertEqual(reply["role"], "agent")
        rows = self.in_json("show", "remote-services")["data"]
        self.assertEqual([(row["name"], row["service"]) for row in rows], [("portal", "ssh")])
        self.assertEqual(self.in_json("show", "remote-service", "portal")["data"], rows[0])
        self.assertEqual(self.in_json("show", "remote-service", "nobody")["error"]["code"], "NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
