#!/usr/bin/env python3
"""The SELinux policy of the Server: what nginx may reach, and how a relay it cannot reach is noticed."""
import http.server
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_web_manager as manager_module  # noqa: E402
import drlink_web_publication as publication  # noqa: E402

POLICY = ROOT / "server/drlink-frontend.cil"


def parse(text):
    """CIL as nested lists."""
    tokens = re.findall(r'"[^"]*"|[()]|[^\s()"]+', re.sub(r";.*", "", text))
    stack = [[]]
    for token in tokens:
        if token == "(":
            stack.append([])
        elif token == ")":
            done = stack.pop()
            stack[-1].append(done)
        else:
            stack[-1].append(token)
    assert len(stack) == 1, "unbalanced"
    return stack[0]


def flat(statements):
    for s in statements:
        if s and s[0] == "optional":
            yield from flat(s[2:])
        else:
            yield s


class Policy(unittest.TestCase):
    def setUp(self):
        self.statements = list(flat(parse(POLICY.read_text())))
        self.allows = [s for s in self.statements if s[0] == "allow"]

    def test_nginx_may_connect_to_the_web_relay_and_to_no_other_program(self):
        sockets = [s for s in self.allows if s[1] == "httpd_t" and s[3][0] == "unix_stream_socket"]
        self.assertEqual(sockets, [["allow", "httpd_t", "drlink_relay_t", ["unix_stream_socket", ["connectto"]]]])
        # Everything nginx gets. A new line here is a decision, not a detail.
        self.assertEqual(sorted((s[2], s[3][0], tuple(s[3][1])) for s in self.allows if s[1] == "httpd_t"), [
            ("drlink_relay_t", "unix_stream_socket", ("connectto",)),
            ("gatekeeper_port_t", "tcp_socket", ("name_connect",)),
            ("unreserved_port_t", "tcp_socket", ("name_connect",))])

    def test_nothing_is_made_permissive_and_no_shared_domain_is_opened(self):
        words = POLICY.read_text().split("\n")
        code = "\n".join(line.split(";")[0] for line in words)
        for forbidden in ("typepermissive", "unconfined_service_t", "setenforce", "boolean", "handleunknown"):
            self.assertNotIn(forbidden, code)
        for s in self.statements:
            if s[0] in ("typeattributeset", "typeattribute"):
                self.assertNotIn("httpd_t", json.dumps(s), "nginx stays in the domain of the distribution")

    def test_the_relay_has_a_label_of_its_own_from_its_launcher(self):
        self.assertIn(["typetransition", "init_t", "drlink_relay_exec_t", "process", "drlink_relay_t"], self.statements)
        labels = {s[1].strip('"'): s[3][2] for s in self.statements if s[0] == "filecon"}
        self.assertEqual(labels["/usr/local/lib/drlink/drlink-relay-launch"], "drlink_relay_exec_t")
        # systemd opens the sockets with the label of the program that will get them.
        ours = {s[3][0]: s[3][1] for s in self.allows if s[1:3] == ["init_t", "drlink_relay_t"]}
        self.assertIn("nnp_transition", ours["process2"], "the unit sets NoNewPrivileges")
        self.assertTrue({"create", "bind", "listen"} <= set(ours["unix_stream_socket"]))

    def test_the_relay_gets_no_right_over_the_security_of_the_host(self):
        got = {s[1] for s in self.statements if s[0] == "typeattributeset" and "drlink_relay_t" in s[2]}
        self.assertTrue(got)
        for attribute in got:
            self.assertNotRegex(attribute, r"^can_|selinux|storage|devices|kernmodule|shadow")

    @unittest.skipUnless(shutil.which("secilc"), "secilc is not installed")
    def test_syntax(self):
        done = subprocess.run(["secilc", "-N", "-o", "/dev/null", "-f", "/dev/null", str(POLICY)], capture_output=True, text=True)
        self.assertNotIn("Invalid syntax", done.stderr + done.stdout)


class SocketsAfterAnUpdate(unittest.TestCase):
    """The sockets outlive the relay, and with it the label from before the policy was loaded."""

    def converge(self, label):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root, steps = Path(tmp.name), []
        (root / "etc/drlink").mkdir(parents=True)
        (root / "etc/drlink/config.json").write_text(json.dumps({"web_publishing": True}))
        manager = manager_module.Manager(root, systemctl=lambda *a: steps.append(a), authority=lambda op: {"ok": True})
        with mock.patch.object(manager, "reconcile", return_value={"problems": {}}), \
                mock.patch.object(manager_module, "relay_socket_label", return_value=label):
            manager_module.converge(root, manager=manager)
        return steps

    RENEW = [("stop", "drlink-relay.service"), ("restart", "drlink-relay.socket"), ("start", "drlink-relay.service")]

    def test_sockets_with_the_old_label_are_opened_again(self):
        steps = self.converge("system_u:system_r:unconfined_service_t:s0")
        at = steps.index(self.RENEW[0])
        self.assertEqual(steps[at:at + 3], self.RENEW)
        self.assertLess(at, steps.index(("restart", "drlink-web-authority.service")), "the authority connects to the new one")

    def test_a_right_label_or_a_host_without_selinux_keeps_every_connection(self):
        for label in ("system_u:system_r:drlink_relay_t:s0", None):
            steps = self.converge(label)
            self.assertNotIn(("restart", "drlink-relay.socket"), steps)
            self.assertNotIn(("stop", "drlink-relay.service"), steps)

    def test_a_host_with_another_security_module_has_no_label_here(self):
        with mock.patch.object(manager_module, "SELINUX", Path("/nonexistent/enforce")):
            self.assertIsNone(manager_module.relay_socket_label())


class Frontend(http.server.BaseHTTPRequestHandler):
    code, seen = 404, []

    def do_GET(self):
        Frontend.seen.append(self.headers["Host"])
        self.send_response(Frontend.code)
        self.end_headers()

    def log_message(self, *args):
        pass


class Noticed(unittest.TestCase):
    def setUp(self):
        self.server = http.server.HTTPServer(("127.0.0.1", 0), Frontend)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enforce = Path(tmp.name) / "enforce"

    def ask(self, code, enforcing="0"):
        Frontend.code, Frontend.seen = code, []
        self.enforce.write_text(enforcing)
        with mock.patch.object(publication, "SELINUX", self.enforce):
            return publication.relay_unreachable(port=self.server.server_port)

    def test_an_answer_of_the_relay_is_no_problem(self):
        for code in (404, 403, 301):
            self.assertIsNone(self.ask(code))
        self.assertEqual(Frontend.seen, ["drlink-check.invalid"], "a name that nobody can publish")

    def test_a_frontend_that_cannot_reach_the_relay_is_named_as_the_cause(self):
        text = self.ask(502)
        self.assertIn("cannot reach its web relay", text)
        self.assertNotIn("SELinux", text)
        self.assertIn("SELinux is enforcing", self.ask(502, "1"))

    def test_no_frontend_on_the_port_is_not_this_problem(self):
        self.server.shutdown()
        self.server.server_close()
        self.assertIsNone(publication.relay_unreachable(port=self.server.server_port, timeout=1))

    def test_diagnostics_fail_and_the_list_of_services_says_the_same(self):
        import frp_doctor

        report, found = mock.Mock(), []
        report.add = lambda *a: found.append(a)
        with mock.patch.object(publication, "relay_unreachable", return_value="the frontend cannot reach its web relay"):
            frp_doctor.check_web_relay_path(report, {"http": True})
        self.assertEqual((found[0][0], found[0][1]), ("web_relay_path", frp_doctor.FAIL))
        found.clear()
        with mock.patch.object(publication, "relay_unreachable", return_value=None):
            frp_doctor.check_web_relay_path(report, {"http": True})
        self.assertEqual(found[0][1], frp_doctor.PASS)
        found.clear()
        frp_doctor.check_web_relay_path(report, {"http": False})
        self.assertEqual(found[0][1], frp_doctor.NOT_TESTED, "another program has port 80: not tested is not PASS")


if __name__ == "__main__":
    unittest.main()
