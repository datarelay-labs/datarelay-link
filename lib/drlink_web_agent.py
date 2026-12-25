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
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

LOG = logging.getLogger("drlink.web.agent")
RENEW_BEFORE_SECONDS = 20 * 86400


class WebConnectionError(Exception):
    pass


def supported() -> bool:
    return sys.platform == "darwin" or os.name == "posix" and Path("/run/systemd/system").is_dir()


def _run(*command, check=True):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False)
    if check and done.returncode:
        raise WebConnectionError("%s: %s" % (" ".join(command[:3]), done.stdout.decode("utf-8", "replace").strip()[-300:]))
    return done.returncode == 0


class Systemd:
    """Runs frpc as a unit. The unit file and the account come with the Agent."""

    unit, account = "drlink-web-client.service", "drlink-web"
    logging = 'log.to = "console"\n'

    def __init__(self, root, systemctl=None):
        self.dir, self.lock = root / "var/lib/drlink-web", root / "var/lib/drlink/web-agent.lock"
        self.frpc = root / "usr/local/bin/frpc"
        self.systemctl = systemctl or (lambda *args, check=True: _run("systemctl", *args, check=check))

    def gid(self):
        import grp

        try:
            return grp.getgrnam(self.account).gr_gid
        except KeyError as exc:
            raise WebConnectionError("system group %s is missing; run the Agent update again" % self.account) from exc

    def running(self):
        return self.systemctl("is-active", "--quiet", self.unit, check=False)

    def start(self):
        self.systemctl("enable", self.unit)
        self.systemctl("restart", self.unit)

    def stop(self):
        self.systemctl("disable", "--now", self.unit, check=False)


class Launchd:
    """The same on macOS, where this module also makes the job and its account."""

    label, account = "com.datarelay.drlink.web", "_drlinkweb"

    def __init__(self, root, run=_run, daemons="Library/LaunchDaemons"):
        from drlink_control_db import macos_agent_state_root

        base = macos_agent_state_root(root)
        # Beside the Agent's own directory: that one is closed to every account but root.
        self.dir, self.lock, self.frpc = base.with_name(base.name + "-web"), base / "state/web-agent.lock", base / "bin/frpc"
        self.plist, self.run = root / daemons / (self.label + ".plist"), run
        # launchd neither keeps nor rotates output; frpc does that itself.
        self.logging = "log.to = %s\nlog.maxDays = 3\n" % json.dumps(str(self.dir / "log/frpc.log"))

    def gid(self):
        import grp

        for _ in range(20):
            try:
                return grp.getgrnam(self.account).gr_gid
            except KeyError:
                self._make_account()
                time.sleep(0.5)     # the directory service takes a moment to know it
        raise WebConnectionError("the account %s cannot be created" % self.account)

    def _make_account(self):
        import grp
        import pwd

        taken = {p.pw_uid for p in pwd.getpwall()} | {g.gr_gid for g in grp.getgrall()}
        number = next((n for n in range(499, 400, -1) if n not in taken), None)
        if number is None:
            raise WebConnectionError("no system account number is free")
        group, user = "/Groups/" + self.account, "/Users/" + self.account
        # The group comes last: it is what tells that the account is complete.
        for record, values in ((user, {"UniqueID": number, "PrimaryGroupID": number, "UserShell": "/usr/bin/false",
                                       "NFSHomeDirectory": "/var/empty", "RealName": "Data Relay Link web connection",
                                       "IsHidden": 1, "Password": "*"}),
                               (group, {"RealName": "Data Relay Link web connection", "Password": "*",
                                        "PrimaryGroupID": number})):
            if not self.run("dscl", ".", "-read", record, "RecordName", check=False):
                self.run("dscl", ".", "-create", record)
            for key, value in values.items():
                self.run("dscl", ".", "-create", record, key, str(value))

    def running(self):
        shown = subprocess.run(["launchctl", "print", "system/" + self.label], capture_output=True, text=True, check=False)
        # A job that ends again and again is loaded as well; only its state tells that it runs.
        return shown.returncode == 0 and re.search(r"^\s*state = running\s*$", shown.stdout, re.M) is not None

    def start(self):
        import plistlib

        from drlink_web_files import write_file

        program = self.dir / "frpc"
        if not (program.exists() and program.samefile(self.frpc)):
            program.unlink(missing_ok=True)
            os.link(self.frpc, program)
        log = self.dir / "log"
        log.mkdir(exist_ok=True)
        os.chown(log, -1, self.gid())
        os.chmod(log, 0o770)
        write_file(self.plist, plistlib.dumps({
            "Label": self.label, "ProgramArguments": [str(program), "-c", str(self.dir / "frpc.toml")],
            "UserName": self.account, "GroupName": self.account, "InitGroups": False, "RunAtLoad": True, "KeepAlive": True,
            "ThrottleInterval": 5, "ProcessType": "Background", "WorkingDirectory": "/",
            "SoftResourceLimits": {"NumberOfFiles": 65536}, "HardResourceLimits": {"NumberOfFiles": 65536}}), 0o644)
        self._unload()
        self.run("launchctl", "enable", "system/" + self.label)
        for attempt in range(10):       # launchd may still be ending the previous one
            if self.run("launchctl", "bootstrap", "system", str(self.plist), check=attempt == 9):
                return
            time.sleep(1)

    def _unload(self):
        self.run("launchctl", "bootout", "system/" + self.label, check=False)
        for _ in range(20):
            if not self.running():
                return
            time.sleep(0.5)

    def stop(self):
        self._unload()
        self.plist.unlink(missing_ok=True)


class Connection:
    def __init__(self, root=None, systemctl=None, request=None, admin=None, service=None):
        self.root = Path(root or "/")
        self.installed = self.root == Path("/")
        self.service = service or (Launchd(self.root) if sys.platform == "darwin" and not systemctl else Systemd(self.root, systemctl))
        self.dir = self.service.dir
        self.request = request or self._request
        self.admin = admin or self._admin

    # -- system ------------------------------------------------------------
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
        return self.service.gid() if self.installed else None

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
            # These forms mean the same to every OpenSSL and to the LibreSSL of macOS.
            self._openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", Path(work) / "k")
            self._openssl("req", "-new", "-key", Path(work) / "k", "-sha256", "-config", conf, "-subj", "/CN=drlink-agent",
                          "-out", Path(work) / "r")
            return (Path(work) / "k").read_text(), (Path(work) / "r").read_text()

    def _route(self) -> str:
        """The customer's proxy is the only way out of its network, here too."""
        import drlink_agent_proxy

        return "".join(line + "\n" for line in drlink_agent_proxy.frpc_transport_lines(
            drlink_agent_proxy.load_proxy(None if self.installed else str(self.root))))

    def _program(self) -> str:
        """Changes with the frpc binary that the Agent has installed."""
        try:
            info = self.service.frpc.stat()
        except FileNotFoundError:
            return ""
        return "%d-%d-%d" % (info.st_ino, info.st_size, info.st_mtime_ns)

    # -- applying ----------------------------------------------------------
    def config(self, connection, state) -> str:
        path = str(self.dir)
        text = """# Generated. This Agent's private web connection.
serverAddr = %s
serverPort = %d
loginFailExit = false
%slog.level = "warn"
transport.tls.enable = true
transport.tls.serverName = %s
transport.tls.certFile = "%s/client.pem"
transport.tls.keyFile = "%s/client.pem"
transport.tls.trustedCaFile = "%s/ca.pem"
webServer.addr = "127.0.0.1"
webServer.port = %d
webServer.user = "drlink"
webServer.password = %s
""" % (json.dumps(connection["server_host"]), connection["server_port"], self.service.logging, json.dumps(connection["tls_name"]),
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
            self.service.stop()
            shutil.rmtree(self.dir)
            return True
        return False

    def bring_up_to_date(self, digest) -> str:
        """Follow the Server. ``digest`` is what the Server last reported; None means no web names."""
        from frp_control_locks import ExclusiveFileLock

        if digest is None and not self.dir.exists():
            return "NONE"
        self.service.lock.parent.mkdir(parents=True, exist_ok=True)
        with ExclusiveFileLock(self.service.lock, timeout=60):
            if digest is None:
                self.remove()
                return "REMOVED"
            from drlink_agent_lifecycle import load_lifecycle_intent

            if load_lifecycle_intent(None if self.installed else str(self.root)) != "running":
                return "PAUSED"
            state, left = self.state(), self.certificate_ends()
            renew = left is None or left < RENEW_BEFORE_SECONDS
            running = self.service.running()
            route = hashlib.sha256(self._route().encode()).hexdigest()
            program = self._program()
            moved = not state or (state.get("route"), state.get("program")) != (route, program)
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
                     "admin_password": state["admin_password"] if state else secrets.token_hex(24), "route": route, "program": program,
                     **{k: connection[k] for k in ("identity", "server_host", "server_port", "tls_name")}}
            # An empty digest marks an update that frpc may not have been told of.
            unfinished = bool(previous) and previous["digest"] == ""
            # A restart gets a new admin port: it is on record before frpc uses it.
            self._write("state.json", json.dumps({**(previous if previous and not restart else state), "digest": ""}), 0o600)
            reload = self._write("frpc.toml", self.config(connection, state)) or unfinished
            if restart:
                self.service.start()
            elif reload:
                try:
                    self.admin(state, "/api/reload")
                except OSError:
                    # Nothing, or another program, answers at the recorded port.
                    state["admin_port"] = self._free_port()
                    self._write("state.json", json.dumps({**state, "digest": ""}), 0o600)
                    self._write("frpc.toml", self.config(connection, state))
                    self.service.start()
            self._write("state.json", json.dumps({**state, "digest": connection["digest"]}), 0o600)
            return "UPDATED"

    def paused(self, pause) -> bool:
        """Stop with the Agent, or start again with what is stored; the Server need not answer for that."""
        from frp_control_locks import ExclusiveFileLock

        if self.state() is None:
            return False
        with ExclusiveFileLock(self.service.lock, timeout=60):
            if pause:
                self.service.stop()
            elif not self.service.running():
                self.service.start()
        return True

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

    With ``suffix``, wait until the runtime names that end with it are up. There
    is nothing to wait for while the Server does not publish hostnames.
    """
    if not supported():
        return False
    connection, until = Connection(), time.monotonic() + seconds
    while True:
        answer = connection.request({})
        current = answer.get("connection")
        connection.bring_up_to_date(current["digest"] if current else None)
        # A name that replaces another has a runtime name of its own beside the old one.
        wanted = [s["name"] for s in (current or {}).get("services", ()) if suffix and s["name"].endswith(suffix)]
        coming = [name for name in answer.get("preparing") or () if suffix and name.endswith(suffix)]
        up = connection.running()
        if suffix is None or wanted and not coming and all(up.get(name) for name in wanted):
            return True
        if not answer.get("publishing") or time.monotonic() >= until:
            return False
        time.sleep(1)


if __name__ == "__main__":
    if sys.argv[1:] in (["pause"], ["resume"]):
        if supported():
            Connection().paused(sys.argv[1] == "pause")
    else:       # the Agent's way to its Server has changed
        publish_now()
