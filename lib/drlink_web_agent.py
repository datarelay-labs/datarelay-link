#!/usr/bin/env python3
"""This Agent's private web connection to its Server.

Names published by hostname do not use the ordinary connection. They have an
frpc of their own, run without root, that reaches the Server's shared HTTPS
port with a certificate only this Agent holds. The private key is made here and
never leaves this host; the Server signs it on an authenticated request.

A certificate is renewed by replacing one file: frpc reads it when it next
connects, so a renewal neither reloads nor reconnects anything.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

LOG = logging.getLogger("drlink.web.agent")
UNIT = "drlink-web-client.service"
GROUP = "drlink-web"
RENEW_BEFORE_SECONDS = 20 * 86400


class WebConnectionError(Exception):
    pass


def supported() -> bool:
    return os.name == "posix" and Path("/run/systemd/system").is_dir()


class Connection:
    def __init__(self, root=None, systemctl=None, request=None, admin=None):
        self.root = Path(root or "/")
        self.installed = self.root == Path("/")
        self.dir = self.root / "var/lib/drlink-web"
        self.systemctl = systemctl or self._systemctl
        self.request = request or self._request
        self.admin = admin or self._admin

    # -- system ------------------------------------------------------------
    @staticmethod
    def _systemctl(*args, check=True):
        done = subprocess.run(["systemctl", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False)
        if check and done.returncode:
            raise WebConnectionError("systemctl %s: %s" % (" ".join(args), done.stdout.decode("utf-8", "replace").strip()[-300:]))
        return done.returncode == 0

    def _request(self, body):
        import drlink_mgmt_sync as mgmt

        base = mgmt.resolve_mgmt_base_url(None if self.installed else str(self.root))
        if not base:
            raise WebConnectionError("no Server management URL is configured")
        return mgmt._request_json("POST", base + "/v1/web-connection", body,
                                  root=None if self.installed else str(self.root), timeout=60.0)

    def _admin(self, state, path):
        conn = http.client.HTTPConnection("127.0.0.1", state["admin_port"], timeout=10)
        try:
            token = base64.b64encode(("drlink:" + state["admin_password"]).encode()).decode()
            conn.request("GET", path, headers={"Authorization": "Basic " + token})
            reply = conn.getresponse()
            body = reply.read(1 << 20)
            if reply.status != 200:
                raise WebConnectionError("frpc refused %s (%d): %s" % (path, reply.status, body[:200].decode("utf-8", "replace")))
            return body
        finally:
            conn.close()

    def _gid(self):
        if not self.installed:
            return None
        import grp

        try:
            return grp.getgrnam(GROUP).gr_gid
        except KeyError as exc:
            raise WebConnectionError("system group %s is missing; run the Agent update again" % GROUP) from exc

    def _write(self, name, data, mode=0o640):
        from drlink_web_files import write_file

        return write_file(self.dir / name, data, mode, self._gid() if mode != 0o600 else None)

    # -- state -------------------------------------------------------------
    def state(self):
        try:
            return json.loads((self.dir / "state.json").read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    def _directory(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        if self.installed:
            os.chown(self.dir, 0, self._gid())
        os.chmod(self.dir, 0o750)

    @staticmethod
    def _openssl(*args):
        done = subprocess.run(["openssl", *map(str, args)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False)
        if done.returncode:
            raise WebConnectionError("openssl %s failed: %s" % (args[0], done.stderr.decode("utf-8", "replace").strip()[-300:]))
        return done.stdout.decode()

    def certificate_ends(self):
        """Seconds until the certificate ends; None when there is none."""
        path = self.dir / "client.pem"
        if not path.is_file():
            return None
        text = self._openssl("x509", "-in", path, "-noout", "-enddate").strip().split("=", 1)[1]
        end = datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        return (end - datetime.now(timezone.utc)).total_seconds()

    def _new_key(self):
        with tempfile.TemporaryDirectory(dir=str(self.dir)) as work:
            conf = Path(work) / "c"
            conf.write_text("[req]\ndistinguished_name=dn\n[dn]\n")
            self._openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-sha256",
                          "-config", conf, "-subj", "/CN=drlink-agent", "-keyout", Path(work) / "k", "-out", Path(work) / "r")
            return (Path(work) / "k").read_text(), (Path(work) / "r").read_text()

    def _route(self) -> str:
        """The customer's proxy is the only way out of its network, here too."""
        import drlink_agent_proxy

        return "".join(line + "\n" for line in drlink_agent_proxy.frpc_transport_lines(
            drlink_agent_proxy.load_proxy(None if self.installed else str(self.root))))

    # -- applying ----------------------------------------------------------
    def config(self, connection, state) -> str:
        path = "/var/lib/drlink-web" if self.installed else str(self.dir)
        text = """# Generated. This Agent's private web connection.
serverAddr = %s
serverPort = %d
loginFailExit = false
log.to = "console"
log.level = "warn"
transport.tls.enable = true
transport.tls.serverName = %s
transport.tls.certFile = "%s/client.pem"
transport.tls.keyFile = "%s/client.pem"
transport.tls.trustedCaFile = "%s/ca.pem"
webServer.addr = "127.0.0.1"
webServer.port = %d
webServer.user = "drlink"
webServer.password = %s
""" % (json.dumps(connection["server_host"]), connection["server_port"], json.dumps(connection["tls_name"]),
            path, path, path, state["admin_port"], json.dumps(state["admin_password"]))
        text += self._route()
        for service in connection["services"]:
            text += "\n[[proxies]]\nname = %s\ntype = \"tcp\"\nlocalIP = %s\nlocalPort = %d\nremotePort = %d\n" % (
                json.dumps(service["name"]), json.dumps(service["host"]), service["port"], service["remote_port"])
        return text

    @staticmethod
    def _free_port():
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    def remove(self):
        if self.dir.exists():
            self.systemctl("disable", "--now", UNIT, check=False)
            shutil.rmtree(self.dir)
            return True
        return False

    def bring_up_to_date(self, digest) -> str:
        """Follow the Server. ``digest`` is what the Server last reported; None means no web names."""
        from frp_control_locks import ExclusiveFileLock

        if digest is None and not self.dir.exists():
            return "NONE"
        (self.root / "var/lib/drlink").mkdir(parents=True, exist_ok=True)
        with ExclusiveFileLock(self.root / "var/lib/drlink/web-agent.lock", timeout=60):
            if digest is None:
                self.remove()
                return "REMOVED"
            state, left = self.state(), self.certificate_ends()
            renew = left is None or left < RENEW_BEFORE_SECONDS
            running = self.systemctl("is-active", "--quiet", UNIT, check=False)
            route = hashlib.sha256(self._route().encode()).hexdigest()
            moved = not state or state.get("route") != route
            if state and state["digest"] == digest and not renew and not moved and running:
                return "CURRENT"
            self._directory()
            key = csr = None
            if renew:
                key, csr = self._new_key()
            answer = self.request({"csr": csr} if csr else {})
            connection = answer.get("connection")
            if connection is None:
                self.remove()
                return "REMOVED"
            changed_identity = not state or state["identity"] != connection["identity"]
            if changed_identity and csr is None:
                key, csr = self._new_key()
                answer = self.request({"csr": csr})
                connection = answer.get("connection")
                if connection is None:
                    self.remove()
                    return "REMOVED"
            if csr:
                if "certificate" not in answer:
                    raise WebConnectionError("the Server returned no certificate")
                # One file, one rename: never a certificate beside another's key.
                self._write("client.pem", answer["certificate"].rstrip("\n") + "\n" + key)
            self._write("ca.pem", connection["ca_pem"])
            restart = changed_identity or moved or not running or any(
                state[k] != connection[k] for k in ("server_host", "server_port", "tls_name"))
            previous = state
            state = {"admin_port": state["admin_port"] if state and not restart else self._free_port(),
                     "admin_password": state["admin_password"] if state else secrets.token_hex(24), "route": route,
                     **{k: connection[k] for k in ("identity", "server_host", "server_port", "tls_name")}}
            # An empty digest marks an update that frpc may not have been told of.
            unfinished = bool(previous) and previous["digest"] == ""
            if previous and not restart:
                self._write("state.json", json.dumps({**previous, "digest": ""}), 0o600)
            reload = self._write("frpc.toml", self.config(connection, state)) or unfinished
            if restart:
                self.systemctl("enable", UNIT)
                self.systemctl("restart", UNIT)
            elif reload:
                self.admin(state, "/api/reload")
            self._write("state.json", json.dumps({**state, "digest": connection["digest"]}), 0o600)
            return "UPDATED"

    def running(self) -> dict:
        """Published runtime names whose tunnel is up now."""
        state = self.state()
        if state is None:
            return {}
        try:
            status = json.loads(self.admin(state, "/api/status"))
        except (OSError, ValueError, WebConnectionError):
            return {}
        return {p["name"]: p.get("status") == "running" for p in status.get("tcp") or []}


def follow(digest, root=None) -> str:
    if not supported():
        return "UNSUPPORTED"
    return Connection(root).bring_up_to_date(digest)


def publish_now(suffix=None, seconds=20.0) -> bool:
    """After a change made on this Agent: follow the Server at once.

    With ``suffix``, wait until the runtime name that ends with it is up. There
    is nothing to wait for while the Server does not publish hostnames.
    """
    if not supported():
        return False
    connection, until = Connection(), time.monotonic() + seconds
    while True:
        answer = connection.request({})
        current = answer.get("connection")
        connection.bring_up_to_date(current["digest"] if current else None)
        if suffix is None or any(up and name.endswith(suffix) for name, up in connection.running().items()):
            return True
        if not answer.get("publishing") or time.monotonic() >= until:
            return False
        time.sleep(1)


if __name__ == "__main__":  # the Agent's way to its Server has changed
    publish_now()
