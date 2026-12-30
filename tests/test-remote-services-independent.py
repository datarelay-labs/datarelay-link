#!/usr/bin/env python3
"""WP1: a change of one Remote Service leaves the others alone: same process, same open connection, same status.

The real supervisor runs with a stand-in for frpc that listens on the public port itself, so that a connection
through a service is a real TCP connection that would break if the service were started again.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_frpc_supervisor as supervisor  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_v24_runtime as runtime  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402

FRPC = r'''#!/usr/bin/env python3
import re, socket, sys, threading, time
from pathlib import Path
text = Path(sys.argv[2]).read_text()
say = lambda line: print(line, flush=True)
if 'serverAddr = "good' not in text:
    say('login to server failed: dial tcp: connection refused'); time.sleep(.2); sys.exit(1)
say('login to server success')
busy = Path(sys.argv[0]).with_name('busy')
def echo(c):
    while True:
        data = c.recv(100)
        if not data: return
        c.sendall(data)
for block in text.split('[[proxies]]')[1:]:
    name = re.search(r'name = "(.+)"', block)[1]; port = int(re.search(r'remotePort = (\d+)', block)[1])
    if busy.exists() and str(port) in busy.read_text().split():
        say('[%s] start proxy error: port already used' % name); continue
    l = socket.create_server(('127.0.0.1', port)); say('[%s] start proxy success' % name)
    def serve(l=l):
        while True: threading.Thread(target=echo, args=(l.accept()[0],), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
time.sleep(600)
'''


def free_ports(count):
    found = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [s.getsockname()[1] for s in found]
    for s in found:
        s.close()
    return ports


class Independent(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="drl-indep-")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.frpc = self.dir / "frpc"
        self.frpc.write_text(FRPC)
        self.frpc.chmod(0o755)
        self.toml, self.state = self.dir / "frpc.toml", self.dir / "client-state.json"
        self.ports = dict(zip("abc", free_ports(3)))
        self.toml.write_text('serverAddr = "good"\nserverPort = 7000\n\nauth.method = "token"\nauth.token = "t"\n')
        self.state.write_text(json.dumps({"host_id": "h", "frp_server": "good", "frp_server_port": 7000,
                                          "machine_id": "m" * 32, "services": {}}))
        self.plane = ControlPlane(str(self.dir / "cp"))
        self.addCleanup(self.plane.close)
        v24.ensure_v2_schema(self.plane.conn)
        self.wanted, self.process = {}, None
        self.addCleanup(self.stop)
        for target in (mock.patch.object(runtime, "_frpc_toml_path", lambda root=None: self.toml),
                       mock.patch.object(runtime, "_client_state_path", lambda root=None: self.state),
                       mock.patch.object(runtime, "_agent_service_instance", self.instance),
                       mock.patch.object(runtime, "_restart_frpc", self.start),
                       mock.patch.object(runtime, "_stop_frpc_for_recovery", self.stop),
                       mock.patch.object(runtime, "build_desired_runtime_services", self.desired),
                       mock.patch.object(runtime, "_load_customer_proxy", lambda root: (None, "")),
                       mock.patch.object(runtime, "_agent_binary", lambda root=None: str(self.frpc)),
                       mock.patch.object(runtime, "_REFUSED_SECONDS", 1.0),
                       mock.patch.object(runtime, "runtime_should_apply", lambda: True),
                       mock.patch.object(self.plane, "root", "/"),
                       mock.patch.dict(os.environ, {"FRP_DEPLOY_TEST_ROOT": ""})):
            target.start()
            self.addCleanup(target.stop)

    # -- the service manager ------------------------------------------------
    def start(self, root=None):
        self.stop()
        env = dict(os.environ, INVOCATION_ID="a" * 32)
        with open(self.dir / "agent.log", "ab") as log:
            self.process = subprocess.Popen([sys.executable, supervisor.__file__, str(self.toml), str(self.frpc)],
                                            env=env, stdout=log)

    def stop(self, root=None):
        if self.process is not None:
            self.process.terminate()
            self.process.wait(timeout=20)
            self.process = None

    def instance(self):
        return (self.process.pid, "a" * 32) if self.process is not None and self.process.poll() is None else (0, "")

    # -- what is wanted -----------------------------------------------------
    def desired(self, plane, state, root=None, only_name=None):
        return {runtime.remote_service_proxy_id(name): {
            "id": runtime.remote_service_proxy_id(name), "name": name, "enabled": True, "local_ip": "127.0.0.1",
            "local_port": local, "remote_port": port, "v24_remote_service": True}
            for name, (local, port) in self.wanted.items()}

    def want(self, **services):
        self.wanted = services
        now = v24.utc_now_iso()
        with self.plane.batch():
            for name, (_local, port) in services.items():
                if not self.plane.conn.execute("SELECT 1 FROM agent_remote_services WHERE name=?", (name,)).fetchone():
                    self.plane.conn.execute(
                        "INSERT INTO agent_remote_services(name, destination, service_object, enabled, endpoint_port, "
                        "pending_allocation, status, reason, runtime_verified, delete_pending, updated_at) "
                        "VALUES (?, 'this-host', 'ssh', 1, ?, 0, 'DEGRADED', 'Runtime activation pending.', 0, 0, ?)",
                        (name, port, now))
                self.plane.conn.execute("UPDATE agent_remote_services SET endpoint_port=? WHERE name=?", (port, name))
            marks = ",".join("?" * len(services))
            self.plane.conn.execute("DELETE FROM agent_remote_services WHERE name NOT IN (%s)" % marks, tuple(services))

    def apply(self, **services):
        self.want(**services)
        return runtime.apply_agent_runtime(self.plane, root="/")

    def status(self, name):
        return tuple(self.plane.conn.execute(
            "SELECT status, reason, runtime_verified FROM agent_remote_services WHERE name=?", (name,)).fetchone())

    def pids(self):
        found = json.loads(supervisor.status_file(self.toml).read_text())["children"]
        return {name.rpartition("-")[2]: child["pid"] for name, child in found.items()}

    def connect(self, name):
        link = socket.create_connection(("127.0.0.1", self.ports[name]), 5)
        self.addCleanup(link.close)
        return link

    def works(self, link):
        link.settimeout(5)
        link.sendall(b"ping")
        try:
            return link.recv(10) == b"ping"
        except TimeoutError:
            # Seen once in the CI and never reproduced: say what both ends did.
            logs = {name: (self.dir / name).read_text(errors="replace")[-3000:] for name in ("frps.log", "agent.log") if (self.dir / name).exists()}
            self.fail("no answer within 5 seconds; children %s\n%s" % (supervisor.status_file(self.toml).read_text(), "\n".join(
                "== %s\n%s" % item for item in logs.items())))

    def closed(self, name):
        try:
            socket.create_connection(("127.0.0.1", self.ports[name]), 1).close()
            return False
        except OSError:
            return True

    def test_others_keep_their_process_connection_and_status(self):
        a, b, c = (self.ports[x] for x in "abc")
        first = self.apply(b=(1, b))
        self.assertTrue(first["ok"], first)
        self.assertEqual(self.status("b"), ("HEALTHY", "", 1))
        link, kept = self.connect("b"), self.pids()["b"]

        def unchanged(what):
            self.assertTrue(self.works(link), what)
            self.assertEqual(self.pids()["b"], kept, what)
            self.assertEqual(self.status("b"), ("HEALTHY", "", 1), what)

        added = self.apply(a=(1, a), b=(1, b))
        self.assertEqual((added["ok"], added["failed"]), (True, {}))
        self.assertEqual(self.status("a")[0], "HEALTHY")
        unchanged("add")
        old = self.pids()["a"]
        self.assertTrue(self.apply(a=(2, a), b=(1, b))["ok"])
        self.assertNotEqual(self.pids()["a"], old)
        unchanged("change")
        self.assertTrue(self.apply(b=(1, b))["ok"])
        self.assertTrue(self.closed("a"))
        unchanged("delete")

        # The Server refuses c: c alone says so, and it comes up by itself when the port is free again.
        busy = self.dir / "busy"
        busy.write_text(str(c))
        refused = self.apply(b=(1, b), c=(1, c))
        self.assertTrue(refused["ok"], refused)
        self.assertIn("port already used", refused["failed"]["c"])
        status, reason, verified = self.status("c")
        self.assertEqual((status, verified), ("DEGRADED", 0))
        self.assertIn("port already used", reason)
        unchanged("failure")
        busy.unlink()
        until = time.monotonic() + 20
        while self.closed("c") and time.monotonic() < until:
            time.sleep(.2)
        self.assertFalse(self.closed("c"), "a refused service is asked for again without another command")
        unchanged("recovery")

    def test_settings_that_do_not_work_are_not_used(self):
        a, b, _c = (self.ports[x] for x in "abc")
        self.assertTrue(self.apply(a=(1, a), b=(1, b))["ok"])
        link, before = self.connect("b"), self.pids()
        state = json.loads(self.state.read_text())
        self.state.write_text(json.dumps(dict(state, frp_server="wrong")))
        result = self.apply(a=(1, a), b=(1, b))
        self.assertFalse(result["ok"])
        self.assertIn("present ones stay in use", result["error"])
        self.assertIn("connection refused", result["error"])
        self.assertTrue(self.works(link))
        self.assertEqual(self.pids(), before)
        runtime.mark_runtime_status(self.plane, ok=False, reason=result["error"])
        self.assertEqual(self.status("b"), ("HEALTHY", "", 1), "it still runs as configured")
        self.state.write_text(json.dumps(dict(state, frp_server="good-2")))
        self.assertTrue(self.apply(a=(1, a), b=(1, b))["ok"])
        self.assertNotEqual(self.pids(), before)
        self.assertTrue(self.works(self.connect("b")))

    def test_only_an_unproven_withdrawal_stops_the_agent(self):
        a, b, _c = (self.ports[x] for x in "abc")
        self.assertTrue(self.apply(a=(1, a), b=(1, b))["ok"])
        with mock.patch.object(runtime, "_atomic_write_text", side_effect=OSError(28, "No space left on device")):
            added = self.apply(a=(1, a), b=(1, b), c=(1, self.ports["c"]))
            self.assertFalse(added["ok"])
            self.assertNotIn("RECOVERY_REQUIRED", added["error"])
            self.assertFalse(self.closed("a"), "nothing was withdrawn: everything goes on")
            withdrawn = self.apply(b=(1, b))
        self.assertIn("RECOVERY_REQUIRED", withdrawn["error"])
        self.assertTrue(self.closed("a"))


class WithPinnedFrp(Independent):
    """The shipped FRP programs on loopback: what they print is what the supervisor has to understand."""

    def setUp(self):
        super().setUp()
        archive = ROOT / "third_party/frp/v0.72.1/binaries/frp_0.72.1_linux_amd64.tar.gz"
        with tarfile.open(archive) as package:
            for name in ("frpc", "frps"):
                member = next(m for m in package.getmembers() if m.name.endswith("/" + name))
                (self.dir / name).write_bytes(package.extractfile(member).read())
                (self.dir / name).chmod(0o755)
        control, target = free_ports(1)[0], socket.create_server(("127.0.0.1", 0))
        self.addCleanup(target.close)
        self.target = target.getsockname()[1]

        def echo(link):
            with link:
                while data := link.recv(100):
                    link.sendall(data)

        def serve():
            while True:
                try:
                    link = target.accept()[0]
                except OSError:
                    return
                threading.Thread(target=echo, args=(link,), daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()
        (self.dir / "frps.toml").write_text(
            'bindAddr = "127.0.0.1"\nbindPort = %d\nproxyBindAddr = "127.0.0.1"\nauth.token = "t"\n' % control)
        with open(self.dir / "frps.log", "ab") as log:
            frps = subprocess.Popen([str(self.dir / "frps"), "-c", str(self.dir / "frps.toml")], stdout=log)
        self.addCleanup(frps.wait)
        self.addCleanup(frps.terminate)
        for path in (self.toml, self.state):
            path.write_text(path.read_text().replace('"good"', '"127.0.0.1"').replace("7000", str(control)))
        self.first = self.target

    def test_others_keep_their_process_connection_and_status(self):
        a, b, c = (self.ports[x] for x in "abc")
        self.assertTrue(self.apply(b=(self.target, b))["ok"])
        link, kept = self.connect("b"), self.pids()["b"]
        self.assertTrue(self.works(link))
        self.assertTrue(self.apply(a=(self.target, a), b=(self.target, b))["ok"])
        self.assertTrue(self.works(self.connect("a")))
        holder = socket.create_server(("127.0.0.1", c))
        refused = self.apply(a=(self.target, a), b=(self.target, b), c=(self.target, c))
        self.assertTrue(refused["ok"], refused)
        self.assertRegex(self.status("c")[1], "port")
        self.assertEqual((self.status("a")[0], self.status("b")[0], self.status("c")[0]), ("HEALTHY", "HEALTHY", "DEGRADED"))
        holder.close()
        until = time.monotonic() + 25
        while time.monotonic() < until and not (runtime.live_services("/") or {}).get("h-rs-c", {}).get("ready"):
            time.sleep(.2)
        self.assertTrue(self.works(self.connect("c")))
        self.assertTrue(self.apply(b=(self.target, b))["ok"])
        self.assertTrue(self.closed("a") and self.closed("c"))
        self.assertTrue(self.works(link), "the connection from before all changes")
        self.assertEqual(self.pids(), {"b": kept})

    def test_settings_that_do_not_work_are_not_used(self):
        b = self.ports["b"]
        self.assertTrue(self.apply(b=(self.target, b))["ok"])
        link, before = self.connect("b"), self.pids()
        self.toml.write_text(self.toml.read_text())
        state = json.loads(self.state.read_text())
        self.state.write_text(json.dumps(dict(state, frp_server_port=free_ports(1)[0])))
        result = self.apply(b=(self.target, b))
        self.assertIn("present ones stay in use", result["error"])
        self.assertTrue(self.works(link))
        self.assertEqual(self.pids(), before)

    test_only_an_unproven_withdrawal_stops_the_agent = None  # does not depend on FRP


if __name__ == "__main__":
    unittest.main()
