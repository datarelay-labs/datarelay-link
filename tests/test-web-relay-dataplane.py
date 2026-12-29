#!/usr/bin/env python3
"""Public web data plane with real nginx, FRPS, FRPC and drlink-relay.

Two Agents with private lanes serve web origins while one of them joins,
leaves, crashes and changes its services. The other must not notice.

Needs DRLINK_TEST_RELAY, DRLINK_TEST_FRPS, DRLINK_TEST_FRPC and nginx with the
stream module. Without them nothing is executed and the test says so.
"""
import json
import os
import queue
import random
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BIN = {n: os.environ.get("DRLINK_TEST_" + n.upper()) for n in ("relay", "frps", "frpc")}
NGINX = shutil.which("nginx") or "/usr/sbin/nginx"
MODULE = next((p for p in ("/usr/lib/nginx/modules/ngx_stream_module.so", "/usr/lib64/nginx/modules/ngx_stream_module.so")
               if Path(p).exists()), "")
MISSING = [n for n, p in BIN.items() if not p or not Path(p).exists()] + ([] if Path(NGINX).exists() else ["nginx"])


_PORTS = iter(random.sample(range(20000, 32000), 12000))


def port():
    """A free port below the range the kernel hands to outgoing connections (32768 and up).

    Programs are stopped and started again on it here, under load. A port of that range can
    belong to a client connection in between, and then the program ends at its start.
    """
    for number in _PORTS:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", number))
            except OSError:
                continue
            return number
    raise AssertionError("no free port")


class Origin:
    """HTTP, WebSocket-like and slow large responses, tagged with the service name."""

    def __init__(self, tag, tls=None):
        self.tag, self.tls = tag, tls
        self.sock = socket.create_server(("127.0.0.1", 0), backlog=512)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.one, args=(conn,), daemon=True).start()

    def one(self, conn):
        try:
            if self.tls:
                conn = self.tls.wrap_socket(conn, server_side=True)
            head = b""
            while b"\r\n\r\n" not in head:
                data = conn.recv(65536)
                if not data:
                    return
                head += data
            if b"upgrade: websocket" in head.lower():
                conn.sendall(b"HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                while True:
                    data = conn.recv(65536)
                    if not data:
                        return
                    conn.sendall(data)
            if head.startswith(b"GET /large"):
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 20971520\r\nConnection: close\r\n\r\n")
                for _ in range(320):
                    conn.sendall(b"z" * 65536)
                    time.sleep(0.02)
                return
            if head.startswith(b"GET /login"):
                seen = b"&".join(l for l in head.split(b"\r\n") if l.lower().startswith((b"host:", b"cookie:")))
                conn.sendall(b"HTTP/1.1 200 OK\r\nSet-Cookie: session=%s; Path=/; Secure; HttpOnly\r\n"
                             b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (self.tag.encode(), len(seen), seen))
                return
            body = self.tag.encode() + b"|" + b"&".join(l for l in head.split(b"\r\n") if l.lower().startswith(b"x-drlink"))
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        except OSError:
            pass
        finally:
            conn.close()


class Authority:
    """The relay's publisher: sends views and answers "is this still current?"."""

    def __init__(self, path, epoch):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(20)
        self.sock.connect(str(path))
        self.current, self.asked, self.replies, self.closed = True, 0, queue.Queue(), False
        self.lock, self.calls = threading.Lock(), threading.Lock()
        threading.Thread(target=self.read, daemon=True).start()
        assert self.call({"op": "begin", "epoch": epoch})["ok"]

    def send(self, message):
        with self.lock:
            self.sock.sendall(json.dumps(message).encode() + b"\n")

    def read(self):
        self.sock.settimeout(None)
        try:
            for line in self.sock.makefile("rb"):
                message = json.loads(line)
                if "verify" in message:
                    self.asked += 1
                    if self.current is not None:
                        self.send({"op": "verified", "id": message["verify"], "ok": self.current})
                else:
                    self.replies.put(message)
        except OSError:
            pass
        self.closed = True

    def call(self, command):
        with self.calls:
            self.send(command)
            return self.replies.get(timeout=20)

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()


@unittest.skipIf(MISSING, "NOT_RUN: missing " + ", ".join(MISSING))
class WebRelayDataPlane(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix="drlink-dp-"))
        cls.procs, cls.lanes = [], {}
        cls.cert("web", "*.apps.test")
        cls.cert("pass", "secret.pass.test")
        cls.front, cls.plain, cls.gate = port(), port(), port()
        cls.relay_sockets()
        cls.start_relay()
        cls.start_nginx()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.dir / "pass.pem", cls.dir / "pass.key")
        cls.origins = {n: Origin(n) for n in ("a1", "a2", "an", "b1", "b2")}
        cls.origins["ap"] = Origin("ap", ctx)
        cls.cert("ca-origin", "ca-origin")
        cls.cert("inside", "inside.corp.test", "ca-origin")
        inside = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        inside.load_cert_chain(cls.dir / "inside.pem", cls.dir / "inside.key")
        cls.origins["as"] = Origin("as", inside)
        cls.add_lane("a", {"a1": "a1.apps.test", "a2": "a2.apps.test", "ap": "secret.pass.test", "as": "as.apps.test", "an": "an.plain.test"})
        cls.add_lane("b", {"b1": "b1.apps.test"})
        cls.client = ssl.create_default_context()
        cls.client.check_hostname, cls.client.verify_mode = False, ssl.CERT_NONE
        try:
            for host in ("a1", "a2", "as", "b1"):
                cls.wait(host + ".apps.test")
        except AssertionError:
            for name in ("log", "nginx.log", "connections.jsonl"):
                print("---", name, "\n".join((cls.dir / name).read_text().splitlines()[-25:]), file=sys.stderr)
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls):
        for proc in cls.procs:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        subprocess.run([NGINX, "-p", str(cls.dir), "-c", str(cls.dir / "n.conf"), "-s", "stop"], capture_output=True)
        for listener in cls.listeners:
            listener.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    # -- fixture ---------------------------------------------------------
    @classmethod
    def openssl(cls, *args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, cwd=cls.dir)

    @classmethod
    def cert(cls, name, cn, ca=None):
        key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name + ".key", "-subj", "/CN=" + cn)
        if ca is None:
            cls.openssl("req", "-x509", *key, "-out", name + ".pem", "-days", 3, "-addext", "subjectAltName=DNS:" + cn)
            return
        cls.openssl("req", *key, "-out", name + ".csr")
        (cls.dir / "ext").write_text("subjectAltName=DNS:" + cn)
        cls.openssl("x509", "-req", "-in", name + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key",
                    "-CAcreateserial", "-days", 3, "-extfile", "ext", "-out", name + ".new")
        os.replace(cls.dir / (name + ".new"), cls.dir / (name + ".pem"))

    @classmethod
    def spawn(cls, *argv, **options):
        with open(cls.dir / "log", "a") as log:
            proc = subprocess.Popen([str(a) for a in argv], cwd=cls.dir, stdout=log, stderr=subprocess.STDOUT, **options)
        cls.procs.append(proc)
        return proc

    @classmethod
    def relay_sockets(cls):
        cls.listeners = []
        for name in ("tls", "http", "control"):
            s = socket.socket(socket.AF_UNIX)
            s.bind(str(cls.dir / (name + ".sock")))
            s.listen(1024)
            cls.listeners.append(s)
        cls.listeners.append(socket.create_server(("127.0.0.1", cls.gate), backlog=1024))

    @classmethod
    def start_relay(cls, epoch="one"):
        """As the service manager does: the listeners outlive the process."""
        fds = [s.fileno() for s in cls.listeners]
        code = ("import os,sys\nfds=%r\ntmp=[os.dup(f) for f in fds]\n"
                "tmp=[__import__('fcntl').fcntl(f,0,20) for f in tmp]\n"
                "[os.dup2(f,3+i,inheritable=True) for i,f in enumerate(tmp)]\n"
                "os.environ.update(LISTEN_PID=str(os.getpid()),LISTEN_FDS='4')\n"
                "os.execv(sys.argv[1],sys.argv[1:])" % fds)
        uid = str(os.getuid())
        cls.relay = cls.spawn(sys.executable, "-c", code, BIN["relay"], "--inner-tls", cls.dir / "inner.sock",
                              "--publisher-uids", uid, "--frontend-uids", uid,
                              "--access-log", cls.dir / "connections.jsonl", pass_fds=fds)
        cls.start_authority(epoch)

    @classmethod
    def start_authority(cls, epoch="one"):
        cls.authority = Authority(cls.dir / "control.sock", epoch)
        for name in cls.lanes:
            cls.publish(name)
        reply = cls.authority.call({"op": "sync", "lanes": sorted(cls.lanes)})
        assert reply["ok"], reply

    @classmethod
    def control(cls, command):
        return cls.authority.call(command)

    @classmethod
    def start_nginx(cls):
        d = cls.dir
        # The relay accepts its frontend by UID, and nginx started by root gives its workers another one.
        (d / "n.conf").write_text(("load_module %s;\n" % MODULE if MODULE else "")
                                  + ("user root;" if os.getuid() == 0 else "") + """
worker_processes 2; pid %(d)s/n.pid; error_log %(d)s/nginx.log warn; daemon on;
events { worker_connections 4096; }
stream { map $ssl_preread_server_name $to { default unix:%(d)s/tls.sock; }
  server { listen 127.0.0.1:%(p)d backlog=1024; ssl_preread on; proxy_pass $to; proxy_protocol on; proxy_timeout 1h; } }
http { access_log off; client_body_temp_path %(d)s/t1; proxy_temp_path %(d)s/t2; fastcgi_temp_path %(d)s/t3;
  uwsgi_temp_path %(d)s/t4; scgi_temp_path %(d)s/t5; map $http_upgrade $up { default upgrade; "" close; }
  server { listen unix:%(d)s/inner.sock ssl proxy_protocol backlog=1024; server_name *.apps.test;
    ssl_certificate %(d)s/web.pem; ssl_certificate_key %(d)s/web.key;
    location / { proxy_pass http://unix:%(d)s/http.sock:; proxy_http_version 1.1; proxy_buffering off;
      proxy_set_header Host $host; proxy_set_header X-DRLink-Source $proxy_protocol_addr;
      proxy_set_header X-DRLink-Scheme https;
      proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $up; proxy_read_timeout 1h; } }
  server { listen 127.0.0.1:%(plain)d;
    location / { proxy_pass http://unix:%(d)s/http.sock:; proxy_http_version 1.1;
      proxy_set_header Host $host; proxy_set_header X-DRLink-Source $remote_addr; proxy_set_header X-DRLink-Scheme http; } } }
""" % {"d": d, "p": cls.front, "plain": cls.plain})
        subprocess.run([NGINX, "-p", str(d), "-c", str(d / "n.conf")], check=True, capture_output=True)

    @classmethod
    def add_lane(cls, name, services):
        cls.cert("ca-" + name, "ca-" + name)
        lane = {"name": name, "address": "127.80.0.%d" % (len(cls.lanes) + 2), "control": port(), "admin": port(), "ports": {}, "services": dict(services),
                "gate": name + "-" + os.urandom(24).hex(), "sources": ["127.0.0.0/8"]}
        cls.cert("srv-" + name, name + ".lane.test", "ca-" + name)
        cls.cert("cli-" + name, "agent-" + name, "ca-" + name)
        (cls.dir / ("tok-" + name)).write_text(os.urandom(24).hex())
        # A fixed pool: adding a service must not touch the FRPS process.
        lane["pool"] = [port() for _ in range(8)]
        (cls.dir / ("frps-%s.toml" % name)).write_text("""bindAddr="%(address)s"
bindPort=%(control)d
proxyBindAddr="%(address)s"
allowPorts=[%(allow)s]
%(auth)s
transport.tls.force=true
[[httpPlugins]]
name="relay"
addr="127.0.0.1:%(gp)d"
path="/%(gate)s"
ops=["Login","NewProxy","NewUserConn"]
""" % {**lane, "gp": cls.gate, "allow": ",".join("{single=%d}" % p for p in lane["pool"]), "auth": cls.auth("srv", name)})
        cls.lanes[name] = lane
        lane["frps"] = cls.spawn(BIN["frps"], "-c", "frps-%s.toml" % name)
        cls.publish(name)
        assert cls.control({"op": "sync", "lanes": sorted(cls.lanes)})["ok"]
        lane["frpc"] = cls.spawn(BIN["frpc"], "-c", "frpc-%s.toml" % name)
        return lane

    @classmethod
    def auth(cls, side, name):
        return """auth.method="token"
auth.tokenSource.type="file"
auth.tokenSource.file.path="%(d)s/tok-%(n)s"
transport.tls.certFile="%(d)s/%(s)s-%(n)s.pem"
transport.tls.keyFile="%(d)s/%(s)s-%(n)s.key"
transport.tls.trustedCaFile="%(d)s/ca-%(n)s.pem" """ % {"d": cls.dir, "n": name, "s": side}

    @classmethod
    def publish(cls, name, **override):
        """Server approval first, Agent configuration second."""
        lane = cls.lanes[name]
        for service in lane["services"]:
            lane["ports"].setdefault(service, next(p for p in lane["pool"] if p not in lane["ports"].values()))
        routes = [{"id": s, "host": h, "serve": "passthrough" if h.endswith("pass.test") else "http", "proxy": s,
                   "scheme": "http" if h.endswith("plain.test") else "https",
                   "port": lane["ports"][s], "idle": 600, "policy": "whitelist",
                   "sources": [{"net": n} for n in lane["sources"]],
                   **({"origin_tls": {"tls_name": lane.get("tls_name", "inside.corp.test"),
                                      "trust_pem": (cls.dir / "ca-origin.pem").read_text()}} if s == "as" else {})}
                  for s, h in lane["services"].items()]
        reply = cls.control({"op": "publish", "lane": name, "view": {
            "owner": "agent-" + name, "address": lane["address"],
            "control_name": name + ".lane.test", "control_port": lane["control"], "identity": lane.get("identity", "one"),
            "gate": lane["gate"], "routes": routes}})
        assert reply["ok"], reply
        text = """serverAddr="127.0.0.1"
serverPort=%d
loginFailExit=false
%s
transport.tls.serverName="%s.lane.test"
webServer.addr="127.0.0.1"
webServer.port=%d
webServer.user="u"
webServer.password="local-only-admin"
""" % (cls.front, cls.auth("cli", name), name, lane["admin"])
        for s in lane["services"]:
            text += '[[proxies]]\nname="%s"\ntype="tcp"\nlocalIP="127.0.0.1"\nlocalPort=%d\nremotePort=%d\n' % (
                s, cls.origins[s].port, lane["ports"][s])
        (cls.dir / ("frpc-%s.toml" % name)).write_text(text)
        return reply

    @classmethod
    def reload(cls, name):
        subprocess.run([BIN["frpc"], "reload", "-c", "frpc-%s.toml" % name], cwd=cls.dir, check=True, capture_output=True)

    @classmethod
    def connect(cls, host, source="127.0.0.1"):
        raw = socket.create_connection(("127.0.0.1", cls.front), 15, source_address=(source, 0))
        return cls.client.wrap_socket(raw, server_hostname=host)

    @classmethod
    def get(cls, host, path="/", source="127.0.0.1", extra=b""):
        with cls.connect(host, source) as s:
            s.sendall(b"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n%s\r\n" % (path.encode(), host.encode(), extra))
            data = bytearray()
            while True:
                part = s.recv(65536)
                if not part:
                    break
                data += part
        head, _, body = bytes(data).partition(b"\r\n\r\n")
        return int(head.split(b" ")[1]), body

    @classmethod
    def wait(cls, host, status=200, seconds=30):
        began = time.monotonic()
        while time.monotonic() - began < seconds:
            try:
                if cls.get(host)[0] == status:
                    return time.monotonic() - began
            except (OSError, IndexError, ValueError):
                if status is None:
                    return time.monotonic() - began
            time.sleep(0.05)
        raise AssertionError("%s did not reach %s" % (host, status))

    def websocket(self, host):
        s = self.connect(host)
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" % host.encode())
        self.addCleanup(s.close)
        self.assertIn(b"101", s.recv(4096))
        return s

    def undisturbed(self, change, hosts=("a1.apps.test", "secret.pass.test")):
        """Run ``change`` under constant use of Agent A; every request and stream must survive."""
        stop, failures, count = threading.Event(), [], [0]
        streams = [self.websocket("a1.apps.test")]

        def ask(host):
            while not stop.is_set():
                try:
                    status, _ = self.get(host)
                    if status != 200:
                        failures.append((host, status))
                    count[0] += 1
                except (OSError, IndexError, ValueError) as exc:
                    failures.append((host, repr(exc)))
                time.sleep(0.01)

        def talk(s):
            try:
                while not stop.is_set():
                    s.sendall(b"ping")
                    if s.recv(16) != b"ping":
                        raise OSError("stream ended")
                    time.sleep(0.02)
            except OSError as exc:
                failures.append(("websocket", repr(exc)))

        large = []
        threads = [threading.Thread(target=ask, args=(h,)) for h in hosts] + \
                  [threading.Thread(target=talk, args=(s,)) for s in streams] + \
                  [threading.Thread(target=lambda: large.append(len(self.get("a1.apps.test", "/large")[1])))]
        for t in threads:
            t.start()
        try:
            time.sleep(0.3)
            change()
            time.sleep(0.5)
        finally:
            threads[-1].join(60)
            stop.set()
            for t in threads:
                t.join(30)
        self.assertEqual(failures, [])
        self.assertEqual(large, [20971520], "a running download must complete")
        self.assertGreater(count[0], 50)
        return count[0]

    # -- behaviour -------------------------------------------------------
    def test_1_routes_and_policy(self):
        status, body = self.get("a1.apps.test", extra=b"X-DRLink-Source: 192.0.2.1\r\n")
        self.assertEqual((status, body), (200, b"a1|"), "a visitor cannot supply or see the internal source field")
        self.assertEqual(self.get("secret.pass.test")[1], b"ap|")
        with self.connect("secret.pass.test") as s:
            self.assertEqual(ssl.DER_cert_to_PEM_cert(s.getpeercert(True)).strip(),
                             (self.dir / "pass.pem").read_text().strip(), "passthrough is not opened on the way")
        with self.assertRaises((OSError, IndexError)):
            self.get("none.apps.test")
        self.lanes["a"]["sources"] = ["127.0.0.2/32"]
        try:
            self.publish("a")
            self.assertEqual(self.get("a1.apps.test")[0], 403)
            self.assertEqual(self.get("a1.apps.test", source="127.0.0.2")[0], 200)
        finally:
            self.lanes["a"]["sources"] = ["127.0.0.0/8"]
            self.publish("a")

    def test_2_local_account_cannot_bypass_policy(self):
        with socket.create_connection((self.lanes["a"]["address"], self.lanes["a"]["ports"]["a1"]), 5) as s:
            s.settimeout(5)
            try:
                s.sendall(b"GET / HTTP/1.1\r\nHost: a1.apps.test\r\n\r\n")
                self.assertEqual(s.recv(100), b"")
            except ConnectionError:
                pass

    def test_3_another_agents_life_goes_unnoticed(self):
        b = self.lanes["b"]

        def life():
            b["frpc"].terminate()
            b["frpc"].wait()
            time.sleep(0.5)
            b["frpc"] = self.spawn(BIN["frpc"], "-c", "frpc-b.toml")
            self.wait("b1.apps.test")
            b["frpc"].kill()
            b["frpc"].wait()
            b["frps"].kill()
            b["frps"].wait()
            b["frps"] = self.spawn(BIN["frps"], "-c", "frps-b.toml")
            b["frpc"] = self.spawn(BIN["frpc"], "-c", "frpc-b.toml")
            self.wait("b1.apps.test")

        self.undisturbed(life)

    def test_4_service_changes_touch_only_that_service(self):
        def changes():
            b = self.lanes["b"]
            for _ in range(3):
                b["services"]["b2"] = "b2.apps.test"
                self.publish("b")
                self.reload("b")
                self.wait("b2.apps.test")
                held = self.websocket("b2.apps.test")
                del b["services"]["b2"]
                self.assertEqual(self.publish("b")["ended"], 2, "the stream and its visitor TLS end before the reply")
                held.settimeout(1)
                self.assertEqual(held.recv(10), b"")
                self.reload("b")

        self.undisturbed(changes)

    def test_5_same_agent_other_service(self):
        def changes():
            a = self.lanes["a"]
            for _ in range(3):
                host = a["services"].pop("a2")
                self.publish("a")
                self.reload("a")
                with self.assertRaises((OSError, IndexError)):
                    self.get(host)
                a["services"]["a2"] = host
                self.publish("a")
                self.reload("a")
                self.wait(host)

        self.undisturbed(changes)

    def test_6_credential_renewal_keeps_connections(self):
        def renew():
            for _ in range(3):
                self.cert("cli-a", "agent-a", "ca-a")
                time.sleep(0.3)

        self.undisturbed(renew)

    def test_7_revocation_ends_the_tunnel(self):
        held = self.websocket("b1.apps.test")
        reply = self.control({"op": "withdraw", "lane": "b"})
        self.assertTrue(reply["ok"], reply)
        self.assertGreaterEqual(reply["ended"], 3, "tunnel, visitor TLS and stream")
        held.settimeout(1)
        self.assertEqual(held.recv(10), b"")
        self.publish("b")
        self.wait("b1.apps.test")

    def test_8_relay_crash_recovers(self):
        self.relay.kill()
        self.relay.wait()
        began = time.monotonic()
        self.start_relay()
        for host in ("a1.apps.test", "b1.apps.test"):
            self.wait(host)
        print("\nrecovery after relay SIGKILL: %.1f s" % (time.monotonic() - began))

    def plain_get(self, host):
        with socket.create_connection(("127.0.0.1", self.plain), 10) as s:
            s.sendall(b"GET /x?y=1 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host.encode())
            return b"".join(iter(lambda: s.recv(65536), b""))

    def test_81_schemes_and_tls_origin(self):
        self.assertEqual(self.get("as.apps.test")[1], b"as|")
        self.lanes["a"]["tls_name"] = "other.corp.test"
        try:
            self.publish("a")
            self.assertEqual(self.get("as.apps.test")[0], 502, "a different origin name is not accepted")
        finally:
            del self.lanes["a"]["tls_name"]
            self.publish("a")
        self.assertIn(b"200 OK", self.plain_get("an.plain.test").split(b"\r\n")[0])
        self.assertEqual(self.get("a1.apps.test", extra=b"X-DRLink-Scheme: http\r\n")[1], b"a1|")
        redirect = self.plain_get("as.apps.test")
        self.assertIn(b"308", redirect.split(b"\r\n")[0])
        self.assertIn(b"location: https://as.apps.test/x?y=1\r\n", redirect.lower())

    def test_811_each_service_keeps_its_own_host_and_cookie(self):
        """What a browser needs to keep two logins apart: the names arrive and leave as they are."""
        for host, tag in (("a1.apps.test", b"a1"), ("b1.apps.test", b"b1")):
            with self.subTest(host=host), self.connect(host) as s:
                s.sendall(b"GET /login HTTP/1.1\r\nHost: %s\r\nCookie: session=mine-%s\r\nConnection: close\r\n\r\n"
                          % (host.encode(), tag))
                data = bytearray()
                while True:
                    part = s.recv(65536)
                    if not part:
                        break
                    data += part
                head, _, body = bytes(data).partition(b"\r\n\r\n")
                cookies = [line for line in head.split(b"\r\n") if line.lower().startswith(b"set-cookie:")]
                self.assertEqual([c.split(b":", 1)[1].strip() for c in cookies],
                                 [b"session=" + tag + b"; Path=/; Secure; HttpOnly"])
                seen = sorted(line.split(b":", 1)[1].strip() for line in body.split(b"&"))
                self.assertEqual(seen, sorted([host.encode(), b"session=mine-" + tag]))

    def test_82_no_admission_without_current_authority(self):
        """Existing streams stay; nothing new is admitted, whatever way the authority fails."""
        held = self.websocket("a1.apps.test")
        opaque = self.connect("secret.pass.test")
        self.addCleanup(opaque.close)

        def refused(limit):
            began = time.monotonic()
            self.assertEqual(self.get("a1.apps.test")[0], 503)
            with self.assertRaises((OSError, IndexError)):
                self.get("secret.pass.test")
            self.assertLess(time.monotonic() - began, limit)
            held.sendall(b"still")
            self.assertEqual(held.recv(16), b"still")

        self.authority.current = False
        refused(1)
        self.authority.current = True
        self.assertEqual(self.get("a1.apps.test")[0], 200)
        self.authority.current = None
        refused(9)
        time.sleep(0.2)
        self.assertTrue(self.authority.closed, "an authority that does not answer is dropped")
        refused(1)
        self.start_authority()
        self.assertEqual(self.get("a1.apps.test")[0], 200)
        self.authority.close()
        refused(1)
        self.start_authority()
        self.assertEqual(self.get("a1.apps.test")[0], 200)
        held.sendall(b"same stream")
        self.assertEqual(held.recv(16), b"same stream")
        opaque.sendall(b"GET / HTTP/1.1\r\nHost: secret.pass.test\r\n\r\n")
        self.assertIn(b"200 OK", opaque.recv(4096), "a passthrough connection survived too")

    def test_83_withdrawal_races_with_arrivals(self):
        """Once a withdrawal is acknowledged, no request may reach the origin and no stream may live."""
        for _ in range(15):
            stop, late, acknowledged = threading.Event(), [], [None]

            def arrive():
                while not stop.is_set():
                    try:
                        s = self.connect("b1.apps.test")
                    except OSError:
                        continue
                    try:
                        s.sendall(b"GET /ws HTTP/1.1\r\nHost: b1.apps.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                        if b"101" not in s.recv(4096):
                            continue
                        while True:
                            began = time.monotonic()
                            s.sendall(b"x")
                            if not s.recv(16):
                                break
                            if acknowledged[0] and began > acknowledged[0]:
                                late.append(began - acknowledged[0])
                                break
                    except OSError:
                        pass
                    finally:
                        s.close()

            threads = [threading.Thread(target=arrive) for _ in range(12)]
            for t in threads:
                t.start()
            time.sleep(0.15)
            sources, self.lanes["b"]["sources"] = self.lanes["b"]["sources"], ["192.0.2.0/24"]
            self.publish("b")
            acknowledged[0] = time.monotonic()
            time.sleep(0.1)
            stop.set()
            for t in threads:
                t.join(20)
            self.assertEqual(late, [])
            self.lanes["b"]["sources"] = sources
            self.publish("b")
        self.wait("b1.apps.test")

    def test_84_access_log(self):
        self.lanes["a"]["sources"] = ["127.0.0.3/32"]
        try:
            self.publish("a")
            self.get("a1.apps.test")
            self.get("a1.apps.test", source="127.0.0.3")
        finally:
            self.lanes["a"]["sources"] = ["127.0.0.0/8"]
            self.publish("a")
        time.sleep(0.3)
        path = self.dir / "connections.jsonl"
        self.assertEqual(path.stat().st_mode & 0o027, 0)
        rows = [json.loads(l) for l in path.read_text().splitlines()]
        last = [(r["client_id"], r["service_id"], r["hostname"], r["source_ip"], r["decision"], r["reason"]) for r in rows[-2:]]
        self.assertEqual(last, [("agent-a", "a1", "a1.apps.test", "127.0.0.1", "DENY", "SOURCE_NOT_ALLOWED"),
                                ("agent-a", "a1", "a1.apps.test", "127.0.0.3", "ALLOW", "POLICY_ALLOWED")])
        self.assertIn("AUTHORIZATION_UNVERIFIED", {r["reason"] for r in rows})

    def test_9_concurrency(self):
        for users in (1, 30, 100, 300):
            took = []

            def one(_):
                began = time.monotonic()
                status, _ = self.get("a1.apps.test")
                took.append((time.monotonic() - began) * 1000)
                return status

            with ThreadPoolExecutor(users) as pool:
                statuses = list(pool.map(one, range(max(users * 5, 50))))
            self.assertEqual(set(statuses), {200})
            took.sort()
            print("\n%3d at once: median %.0f ms, p95 %.0f ms, max %.0f ms" % (
                users, statistics.median(took), took[int(len(took) * 0.95) - 1], took[-1]), end="", flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
