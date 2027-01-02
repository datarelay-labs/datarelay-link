#!/usr/bin/env python3
"""Keeps the Server's web publishing resources in line with the Control DB.

Each Agent with a published name gets its own private connection: a loopback
address, a certificate authority of its own and an FRPS process that serves
nobody else. This process creates and removes those, signs the Agents'
connection certificates, and hands nginx its public certificates.

It is the only privileged part of web publishing. It has no network access and
takes requests only over its local socket. Nothing that is already serving
depends on it: with this process stopped, connections and new admissions
continue, and only changes wait.
"""
from __future__ import annotations

import argparse
import errno
import grp
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from drlink_web_files import write_file

LOG = logging.getLogger("drlink.web.manager")
SOCKET = "/run/drlink-web-manager.sock"
UNIT = "drlink-web-lane@%s.service"
UNITS = ("drlink-relay.socket", "drlink-relay.service", "drlink-web-authority.socket", "drlink-web-authority.service")
MANAGER_UNITS = ("drlink-web-manager.socket", "drlink-web-manager.service")
LANE_GROUP = "drlink-web-lane"
AUTHORITY_GROUP = "drlink-web-authority"
GATE = ("127.80.255.254", 64999)
LANE_NETWORK = ipaddress.ip_network("127.80.0.0/16")
FRPS = "/usr/local/bin/frps"
SELINUX = Path("/sys/fs/selinux/enforce")      # only where SELinux is enabled
AGENT_CERT_DAYS = 30
# The lane's own identity is seen by one Agent over a private authority. It
# lives as long as the lane, so renewing it never has to end a connection.
LANE_CERT_DAYS = 7300
CHECK_SECONDS = 1.0
FULL_SECONDS = 60.0


class WebManagerError(Exception):
    pass


def _openssl(*args, stdin=None):
    try:
        done = subprocess.run(["openssl", *map(str, args)], input=stdin, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WebManagerError("openssl is unavailable: %s" % exc) from exc
    if done.returncode:
        raise WebManagerError("openssl %s failed: %s" % (args[0], done.stderr.decode("utf-8", "replace").strip()[-300:]))
    return done.stdout


def _config(extensions):
    return "[req]\ndistinguished_name=dn\n[dn]\n[ext]\n" + "\n".join(extensions) + "\n"


def make_authority(directory: Path, key: Path, name: str):
    with tempfile.TemporaryDirectory(dir=str(key.parent)) as work:
        conf = Path(work) / "c"
        conf.write_text(_config(["basicConstraints=critical,CA:TRUE,pathlen:0", "keyUsage=critical,keyCertSign,cRLSign",
                                 "subjectKeyIdentifier=hash"]))
        _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-sha256",
                 "-days", LANE_CERT_DAYS, "-subj", "/CN=" + name, "-config", conf, "-extensions", "ext",
                 "-keyout", Path(work) / "k", "-out", Path(work) / "p")
        return (Path(work) / "k").read_bytes(), (Path(work) / "p").read_bytes()


def sign(csr: bytes, ca_pem: Path, ca_key: Path, days: int, extensions) -> bytes:
    with tempfile.TemporaryDirectory(dir=str(ca_key.parent)) as work:
        conf = Path(work) / "c"
        conf.write_text(_config(["basicConstraints=critical,CA:FALSE", *extensions]))
        (Path(work) / "r").write_bytes(csr)
        # Only the public key is taken from the request.
        return _openssl("x509", "-req", "-sha256", "-in", Path(work) / "r", "-CA", ca_pem, "-CAkey", ca_key,
                        "-set_serial", "0x" + secrets.token_hex(16), "-days", days, "-extfile", conf, "-extensions", "ext")


class Manager:
    def __init__(self, root=None, systemctl=None, authority=None):
        from drlink_web_publication import BASE

        self.root = Path(root or "/")
        self.installed = self.root == Path("/")
        self.base = self.root / BASE
        self.systemctl = systemctl or self._systemctl
        self.authority = authority or self._authority
        self.problems = {}
        self.stamp = None

    # -- system ------------------------------------------------------------
    def _systemctl(self, *args):
        done = subprocess.run(["systemctl", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False)
        if done.returncode:
            raise WebManagerError("systemctl %s: %s" % (" ".join(args), done.stdout.decode("utf-8", "replace").strip()[-300:]))
        return done.stdout.decode("utf-8", "replace")

    def keep_running(self, units):
        """Enable and start what is not. ``enable`` makes systemd read all of its
        units again, so it is not repeated for units that already run."""
        states = (self.systemctl("show", "--property=ActiveState,UnitFileState", *units) or "").strip().split("\n\n")
        wanted = {"ActiveState=active", "UnitFileState=enabled"}
        if len(states) == len(units):
            units = [unit for unit, state in zip(units, states) if set(state.split("\n")) != wanted]
        if units:
            self.systemctl("enable", "--now", *units)

    @staticmethod
    def _authority(op):
        import drlink_web_authority

        return drlink_web_authority.request(op)

    def _gid(self, name):
        if not self.installed:
            return None
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError as exc:
            raise WebManagerError("system group %s is missing; run the Server update again" % name) from exc

    def config(self) -> dict:
        return json.loads((self.root / "etc/drlink/config.json").read_text(encoding="utf-8"))

    def directories(self):
        lane, authority = self._gid(LANE_GROUP), self._gid(AUTHORITY_GROUP)
        for path, mode, gid in (
                (self.base, 0o711, 0), (self.base / "ca", 0o700, 0), (self.base / "certs", 0o700, 0),
                (self.base / "agents", 0o700, 0), (self.base / "lanes", 0o710, lane),
                (self.base / "views", 0o750, authority), (self.base / "views/trust", 0o750, authority)):
            path.mkdir(parents=True, exist_ok=True)
            if self.installed:
                os.chown(path, 0, gid)
            os.chmod(path, mode)

    # -- lanes -------------------------------------------------------------
    def lanes(self) -> dict:
        """Existing lanes by Agent. A record that cannot be read is an error, not an absence."""
        from drlink_web_publication import read_lane

        found = {}
        for path in sorted((self.base / "views").glob("*.json")):
            lane = read_lane(path)
            found[lane["owner"]] = lane
        return found

    def _address(self, lanes):
        used = {lane["address"] for lane in lanes.values()} | {GATE[0]}
        for offset in range(257, LANE_NETWORK.num_addresses - 256):
            address = str(LANE_NETWORK[offset])
            if address not in used:
                return address
        raise WebManagerError("no private address is left for another Agent")

    def ensure_lane(self, owner, publications, epoch, lanes):
        from drlink_web_publication import CONTROL_PORT, SERVICE_PORTS, lane_id

        lane = lanes.get(owner)
        name = lane_id(owner)
        if lane is None:
            lane = {"schema": 1, "lane": name, "owner": owner, "server_epoch": epoch, "address": self._address(lanes),
                    "control_name": name + ".drlink-agent.invalid", "control_port": CONTROL_PORT,
                    "identity": secrets.token_hex(16), "gate": secrets.token_hex(24), "ports": {}}
            # A complete lane exists before its record does.
            self._lane_files(lane)
        kept = {sid: port for sid, port in lane["ports"].items() if sid in publications}
        for sid in sorted(publications):
            if sid not in kept:
                port = next((p for p in SERVICE_PORTS if p not in kept.values() and p not in lane["ports"].values()), None)
                port = port or next((p for p in SERVICE_PORTS if p not in kept.values()), None)
                if port is None:
                    self.problems[sid] = "this Agent already publishes the maximum of %d names" % len(SERVICE_PORTS)
                    continue
                kept[sid] = port
        lanes[owner] = {**lane, "ports": kept}
        write_file(self.base / "views" / (name + ".json"), json.dumps(lanes[owner], sort_keys=True),
                   0o640, self._gid(AUTHORITY_GROUP))
        return lanes[owner]

    def _lane_files(self, lane):
        name, gid = lane["lane"], self._gid(LANE_GROUP)
        directory = self.base / "lanes" / name
        directory.mkdir(exist_ok=True)
        if self.installed:
            os.chown(directory, 0, gid)
        os.chmod(directory, 0o750)
        key, pem = make_authority(directory, self.base / "ca" / name, "Data Relay Link Agent connection " + name)
        write_file(self.base / "ca" / (name + ".key"), key)
        write_file(directory / "ca.pem", pem, 0o640, gid)
        with tempfile.TemporaryDirectory(dir=str(self.base / "ca")) as work:
            conf = Path(work) / "c"
            conf.write_text(_config([]))
            _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-sha256", "-config", conf,
                     "-subj", "/CN=" + name, "-keyout", Path(work) / "k", "-out", Path(work) / "r")
            leaf = sign((Path(work) / "r").read_bytes(), directory / "ca.pem", self.base / "ca" / (name + ".key"), LANE_CERT_DAYS,
                        ["extendedKeyUsage=serverAuth", "subjectAltName=DNS:" + lane["control_name"]])
            write_file(directory / "server.key", (Path(work) / "k").read_bytes(), 0o640, gid)
        write_file(directory / "server.pem", leaf, 0o640, gid)
        path = "/var/lib/drlink/web/lanes/" + name if self.installed else str(directory)
        write_file(directory / "frps.toml", """# Generated. One Agent's private web connection.
bindAddr = "%(address)s"
bindPort = %(control_port)d
proxyBindAddr = "%(address)s"
allowPorts = [{ start = 65000, end = 65535 }]
log.to = "console"
log.level = "warn"
transport.tls.force = true
transport.tls.certFile = "%(path)s/server.pem"
transport.tls.keyFile = "%(path)s/server.key"
transport.tls.trustedCaFile = "%(path)s/ca.pem"

[[httpPlugins]]
name = "drlink-relay"
addr = "%(gate_host)s:%(gate_port)d"
path = "/%(gate)s"
ops = ["Login", "NewProxy", "NewUserConn"]
""" % {**lane, "path": path, "gate_host": GATE[0], "gate_port": GATE[1]}, 0o640, gid)

    def remove_lanes(self, names):
        if names:
            self.systemctl("disable", "--now", *(UNIT % name for name in names))
        for name in names:
            for path in (self.base / "agents" / (name + ".json"), self.base / "ca" / (name + ".key"),
                         self.base / "ca" / (name + ".agent.pem")):
                path.unlink(missing_ok=True)
            shutil.rmtree(self.base / "lanes" / name, ignore_errors=True)

    # -- public certificates -----------------------------------------------
    def certificates(self, names, enabled):
        """Files for nginx, and names it must refuse. A file name carries its content, so a change is a new name."""
        import drlink_mcp_tls as tls

        store = self.base / "certs"
        scopes, wanted, refused = [], set(), []
        if enabled and names:
            records = tls.remote_service_certificate_status(self.root)
            served, refused = tls.remote_service_certificate_names(records)
            for host in sorted(names):
                try:
                    chosen = tls._select_remote_service_certificate_from_records(host, records)
                except tls.McpTlsError as exc:
                    self.problems[names[host]] = str(exc)
                    continue
                if chosen is None:
                    self.problems[names[host]] = "no certificate covers this hostname"
                    continue
                scope = chosen["scope_id"]
                if scope in wanted:
                    continue
                wanted.add(scope)
                material = tls._read_remote_service_record(tls._remote_service_store(self.root) / (scope + ".json"))["current"]
                data = material["fullchain_pem"].encode() + material["key_pem"].encode()
                path = store / ("%s-%s.pem" % (scope[:16], hashlib.sha256(data).hexdigest()[:16]))
                write_file(path, data)
                scopes.append({"names": served[scope], "file": str(path)})
        # Only a wildcard could answer for a refused name.
        below = {n[2:] for s in scopes for n in s["names"] if n.startswith("*.")}
        return sorted(scopes, key=lambda s: s["file"]), [
            n for n in refused if not n.startswith("*.") and n.partition(".")[2] in below]

    def _can_listen(self, family, port):
        with socket.socket(family) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                probe.bind(("::" if family == socket.AF_INET6 else "0.0.0.0", port))
                probe.listen(1)
                return True
            except OSError:
                return False

    def _frontend_settings(self, cfg, enabled, scopes, refused):
        """What the ordinary frontend renderer has to serve for web publishing. Returns the current configuration."""
        path, conf = self.base / "frontend.json", self.root / "etc/drlink/frontend.conf"
        current = conf.read_text(encoding="utf-8") if conf.is_file() else ""
        if enabled:
            port = int(cfg.get("frp_control_public_port") or 443)
            serving = lambda listen: re.search(r"^\s*listen %s(\s|;)" % re.escape(listen), current, re.M) is not None
            wanted = {
                "schema": 1, "scopes": scopes, "refused": list(refused),
                "http": not self.installed or serving("80 default_server") or self._can_listen(socket.AF_INET, 80),
                "ipv6": self.installed and Path("/proc/net/if_inet6").exists()
                and (serving("[::]:%d" % port) or self._can_listen(socket.AF_INET6, port)),
            }
            wanted["http6"] = wanted["http"] and wanted["ipv6"] and (
                serving("[::]:80") or self._can_listen(socket.AF_INET6, 80))
            if not wanted["http"]:
                self.problems["http"] = "another program uses TCP port 80, so plain HTTP names are not served"
            write_file(path, json.dumps(wanted, sort_keys=True))
        else:
            path.unlink(missing_ok=True)
        return current

    def _served_names(self, entries):
        return {e["hostname"]: e["key"] for e in entries if e["tls_mode"] == "server"}

    def prepare_frontend(self):
        """Certificate files and settings for a frontend that starts from restored state. Nothing is restarted."""
        from drlink_control_plane import ControlPlane
        from drlink_web_publication import publications, servable
        from frp_control_locks import ExclusiveFileLock

        cfg = self.config()
        if cfg.get("web_publishing") is not True:
            return
        self.base.mkdir(parents=True, exist_ok=True)
        with ExclusiveFileLock(self.base / ".manager.lock", timeout=60):
            self.problems = {}
            self.directories()
            plane = ControlPlane(str(self.root), read_only=True)
            try:
                entries = [e for e in publications(plane) if e["owner_active"] and servable(e)]
            finally:
                plane.close()
            self._frontend_settings(cfg, True, *self.certificates(self._served_names(entries), True))

    def frontend(self, cfg, enabled, scopes, refused=()):
        """Bring the running frontend up to date with what web publishing needs from it."""
        import drlink_mcp_tls as tls
        import frp_frontend as frontend
        from drlink_web_publication import frontend_marker

        conf, current = self.root / "etc/drlink/frontend.conf", self._frontend_settings(cfg, enabled, scopes, refused)
        marker = frontend_marker(self.root, cfg)
        if conf.is_file() and marker != next(
                (line for line in current.splitlines() if line.startswith("# DRLINK_WEB_PUBLISHING=")), ""):
            if self.installed:
                frontend.prepare_runtime()
            tls.converge_frontend(self.root)
        used = {s["file"] for s in scopes}
        for old in (self.base / "certs").glob("*.pem"):
            if str(old) not in used:
                old.unlink(missing_ok=True)

    # -- one pass ----------------------------------------------------------
    def reconcile(self) -> dict:
        from drlink_control_plane import ControlPlane
        from drlink_web_publication import publications, servable, server_epoch
        from frp_control_locks import ExclusiveFileLock

        self.base.mkdir(parents=True, exist_ok=True)
        with ExclusiveFileLock(self.base / ".manager.lock", timeout=60):
            self.problems = {}
            self.directories()
            cfg = self.config()
            enabled = cfg.get("web_publishing") is True
            plane = ControlPlane(str(self.root), read_only=True)
            try:
                epoch = server_epoch(plane)
                known = [e for e in publications(plane) if e["owner_active"]] if enabled else []
            finally:
                plane.close()
            entries = [e for e in known if servable(e)]
            # An Agent keeps its connection while its names are switched off or
            # need attention, so that switching one on again is immediate.
            lanes, owners = self.lanes(), {e["owner_id"]: set() for e in known}
            for entry in entries:
                owners[entry["owner_id"]].add(entry["key"])
            if enabled:
                self.keep_running(UNITS)
            # A lane made for other Server state is somebody else's. Whatever is
            # not wanted ends completely before an Agent gets a new one.
            for owner in [o for o, lane in lanes.items() if o not in owners or lane["server_epoch"] != epoch]:
                (self.base / "views" / (lanes.pop(owner)["lane"] + ".json")).unlink()
            gone = sorted({p.name for p in (self.base / "lanes").iterdir() if p.is_dir()}
                          - {lane["lane"] for lane in lanes.values()})
            ended = self.apply(bool(gone)).get("ended", 0)
            self.remove_lanes(gone)
            self.trust(entries)
            scopes, refused = self.certificates(self._served_names(entries), enabled)
            for owner, ids in owners.items():
                self.ensure_lane(owner, ids, epoch, lanes)
            if lanes:
                self.keep_running([UNIT % lane["lane"] for lane in lanes.values()])
            applied = self.apply(enabled)
            self.frontend(cfg, enabled, scopes, refused)
            # Only now may the Agents connect: the relay already expects them.
            self.agents(cfg, entries, lanes)
            if not enabled:
                self.systemctl("disable", "--now", *UNITS)
            write_file(self.base / "problems.json", json.dumps({**applied.get("problems", {}), **self.problems}, sort_keys=True))
            return {"ok": True, "enabled": enabled, "agents": len(lanes), "ended": ended + applied.get("ended", 0),
                    "problems": {**applied.get("problems", {}), **self.problems}}

    def apply(self, needed):
        if not needed:
            return {}
        reply = self.authority("apply")
        if not reply.get("ok"):
            raise WebManagerError("the change is stored, but ending existing connections is not confirmed: %s"
                                  % reply.get("error"))
        return reply

    def trust(self, entries):
        import drlink_mcp_tls as tls

        directory, wanted = self.base / "views/trust", {e["origin_trust_ref"] for e in entries if e.get("origin_trust_ref")}
        for name in wanted:
            try:
                pem, _ = tls._read_reviewed_origin_trust(self.root, name)
                write_file(directory / (name + ".pem"), pem, 0o640, self._gid(AUTHORITY_GROUP))
            except (tls.McpTlsError, OSError) as exc:
                (directory / (name + ".pem")).unlink(missing_ok=True)
                self.problems["origin-trust:" + name] = str(exc)
        for path in directory.glob("*.pem"):
            if path.stem not in wanted:
                path.unlink(missing_ok=True)

    def agents(self, cfg, entries, lanes):
        """What the management API may tell each Agent about its own connection."""
        import frp_server_config

        wanted = set()
        for owner, lane in lanes.items():
            services = [{"name": e["proxy_name"], "host": e["target_host"], "port": e["target_port"],
                         "remote_port": lane["ports"][e["key"]]}
                        for e in entries if e["owner_id"] == owner and e["key"] in lane["ports"]]
            record = {"lane": lane["lane"], "identity": lane["identity"], "tls_name": lane["control_name"],
                      "server_host": frp_server_config.control_host(cfg),
                      "server_port": int(cfg.get("frp_control_public_port") or 443),
                      "ca_pem": (self.base / "lanes" / lane["lane"] / "ca.pem").read_text(),
                      "services": sorted(services, key=lambda s: s["name"])}
            record["digest"] = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()
            path = self.base / "agents" / (lane["lane"] + ".json")
            write_file(path, json.dumps({"owner": owner, "connection": record}, sort_keys=True))
            wanted.add(path)
        for path in (self.base / "agents").glob("*.json"):
            if path not in wanted:
                path.unlink(missing_ok=True)

    def certificate(self, owner, csr) -> dict:
        """Sign an authenticated Agent's own key for its own lane."""
        from drlink_web_publication import lane_id

        name = lane_id(str(owner))
        key, ca = self.base / "ca" / (name + ".key"), self.base / "lanes" / name / "ca.pem"
        if not isinstance(csr, str) or len(csr) > 8192:
            raise WebManagerError("certificate request is invalid")
        if not key.is_file() or not (self.base / "agents" / (name + ".json")).is_file():
            raise WebManagerError("this Agent has no web connection")
        described = _openssl("req", "-verify", "-noout", "-text", stdin=csr.encode()).decode("utf-8", "replace")
        if "prime256v1" not in described:
            raise WebManagerError("certificate request must use a P-256 key")
        return {"ok": True, "certificate": sign(csr.encode(), ca, key, AGENT_CERT_DAYS,
                                                ["extendedKeyUsage=clientAuth"]).decode()}

    # -- service -----------------------------------------------------------
    def handle(self, message) -> dict:
        op = message.get("op")
        if op == "sync":
            stamp = self._stamp()  # as in tick(): from before, so that a change stored meanwhile is seen
            result = self.reconcile()
            self.stamp = stamp
            return result
        if op == "certificate":
            return self.certificate(message.get("owner"), message.get("csr"))
        if op == "status":
            return {"ok": True, "problems": self.problems}
        return {"ok": False, "error": "unknown request"}

    def _stamp(self):
        """Everything ``reconcile`` depends on, cheaply enough to look every second."""
        import drlink_mcp_tls as tls
        from drlink_control_plane import ControlPlane
        from drlink_web_publication import publications, server_epoch

        cfg = self.config()
        if cfg.get("web_publishing") is not True:
            return ("off",)
        files = []
        for directory in (tls._remote_service_store(self.root), tls._origin_trust_store(self.root)):
            try:
                files += sorted((e.name, e.stat().st_mtime_ns, e.stat().st_ino) for e in os.scandir(directory))
            except FileNotFoundError:
                files.append(str(directory))
        conf = self.root / "etc/drlink/frontend.conf"
        files.append(conf.stat().st_mtime_ns if conf.is_file() else 0)
        plane = ControlPlane(str(self.root), read_only=True)
        try:
            return (json.dumps(cfg, sort_keys=True), server_epoch(plane), json.dumps(publications(plane), sort_keys=True), files)
        finally:
            plane.close()

    def tick(self, force=False):
        stamp = self._stamp()
        if force or stamp != self.stamp:
            self.reconcile()
            # The state from before: a change that was stored meanwhile must still be seen as one.
            self.stamp = stamp


def prerequisites(root, cfg):
    import frp_frontend as frontend

    if frontend.normalize_deployment_mode(cfg.get("deployment_mode")) != "single443":
        raise WebManagerError("web publishing requires the single443 deployment mode")
    port = str(cfg.get("frp_control_public_port") or "443")
    if port != "443":
        raise WebManagerError("web publishing requires the public port 443; this Server uses %s. Browsers open a "
                              "published name on 443" % port)
    if not frontend.find_stream_module_path():
        raise WebManagerError("no nginx stream module that reads TLS server names is installed "
                              "(Debian/Ubuntu: libnginx-mod-stream; RHEL family: nginx-mod-stream, "
                              "on Enterprise Linux 8 from the nginx:1.24 module stream)")
    version = re.match(r"systemd (\d+)", subprocess.run(["systemctl", "--version"], stdout=subprocess.PIPE, timeout=20,
                                                        check=False).stdout.decode("utf-8", "replace"))
    if not version or int(version[1]) < 239:
        raise WebManagerError("web publishing needs systemd 239 or newer on the Server")
    for name in (LANE_GROUP, AUTHORITY_GROUP, "drlink-relay", frontend.WEB_FRONTEND_ACCOUNT):
        try:
            grp.getgrnam(name)
        except KeyError as exc:
            raise WebManagerError("system group %s is missing; run the Server update again" % name) from exc


def switch(root, enabled, *, review=False, manager=None) -> dict:
    """``set server web-publishing``. A failed switch leaves the previous setting in force."""
    import frp_server_config
    from frp_control_locks import ExclusiveFileLock, lifecycle_lock_path

    root = Path(root)
    path = root / "etc/drlink/config.json"
    cfg = frp_server_config.load_config(path)
    before = cfg.get("web_publishing") is True
    if enabled and root == Path("/"):
        prerequisites(root, cfg)
    if review:
        return {"state": "REVIEWED_ONLY", "applied": False, "current": "enabled" if before else "disabled",
                "proposed": "enabled" if enabled else "disabled"}
    manager = manager or Manager(root)

    def store(value):
        with ExclusiveFileLock(lifecycle_lock_path(root)):
            current = frp_server_config.load_config(path)
            current.pop("web_publishing", None)
            if value:
                current["web_publishing"] = True
            frp_server_config.atomic_write_config(path, current)

    if enabled != before:
        store(enabled)
    try:
        if enabled and root == Path("/"):
            manager.systemctl("enable", "--now", *MANAGER_UNITS)
        result = manager.reconcile()
    except Exception:
        if enabled and not before:
            store(False)
            try:
                manager.reconcile()
                manager.systemctl("disable", "--now", *MANAGER_UNITS)
            except Exception as exc:
                LOG.error("the previous setting is stored, but clean-up is incomplete: %s", exc)
        raise
    if not enabled and root == Path("/"):
        manager.systemctl("disable", "--now", *MANAGER_UNITS)
    settings = json.loads((manager.base / "frontend.json").read_text()) if enabled else {}
    return {"changed": enabled != before, "http": settings.get("http", False),
            "problems": sorted({str(p) for p in result["problems"].values()}),
            "publication_domain": cfg.get("publication_domain")}


def relay_socket_label():
    """SELinux label of the sockets that the web relay listens on; None without SELinux or without the relay."""
    if not SELINUX.exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(5)
            probe.connect("/run/drlink-relay/http.sock")
            return probe.getsockopt(socket.SOL_SOCKET, 31, 1024).rstrip(b"\0").decode("ascii", "replace")   # SO_PEERSEC
    except OSError:
        return None


def converge(root=None, *, relay=False, manager=None) -> dict:
    """Follow the stored setting after the software, configuration or DB was replaced.

    The relay carries the connections, so it is restarted only when asked to:
    when its program changed.
    """
    manager = manager or Manager(root)
    enabled = manager.config().get("web_publishing") is True
    if not enabled and not manager.base.exists():
        return {"enabled": False}
    if enabled:
        manager.systemctl("enable", *MANAGER_UNITS)
        manager.systemctl("stop", "drlink-web-manager.service")
        for unit in ("drlink-relay", "drlink-web-authority", "drlink-web-manager"):
            manager.systemctl("start", unit + ".socket")
        label = relay_socket_label()
        if label is not None and "drlink_relay_t" not in label.split(":"):
            # They outlive the relay, and with it a label from before the policy was loaded.
            # nginx may not connect to that one. systemd opens a socket again only without its service.
            manager.systemctl("stop", "drlink-relay.service")
            manager.systemctl("restart", "drlink-relay.socket")
            manager.systemctl("start", "drlink-relay.service")
        elif relay:
            manager.systemctl("restart", "drlink-relay.service")
        manager.systemctl("restart", "drlink-web-authority.service")
    until = time.monotonic() + 30
    while True:
        try:
            result = manager.reconcile()
            break
        except (OSError, WebManagerError):
            # The authority needs a moment after its restart.
            if time.monotonic() >= until:
                raise
            time.sleep(0.5)
    if enabled:
        manager.systemctl("start", "drlink-web-manager.service")
    else:
        manager.systemctl("disable", "--now", *MANAGER_UNITS)
    return result


def sync(root=None) -> dict:
    """Bring web publishing up to date now, after a change made by an operator."""
    if Path(root or "/") != Path("/"):
        return {"ok": True, "problems": {}, "ended": 0}
    try:
        cfg = json.loads(Path("/etc/drlink/config.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"ok": True, "problems": {}, "ended": 0}
    if cfg.get("web_publishing") is not True:
        return {"ok": True, "problems": {}, "ended": 0}
    reply = request({"op": "sync"})
    if not reply.get("ok"):
        raise WebManagerError(str(reply.get("error")))
    return reply


def request(message, path=SOCKET, timeout=90.0) -> dict:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.sendall(json.dumps(message).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            part = sock.recv(65536)
            if not part:
                raise OSError(errno.EPIPE, "web manager closed the connection")
            data += part
    return json.loads(data)


def serve(manager, listener, stop, db_watcher=None):
    listener.setblocking(False)
    seen, next_full, last = None, 0.0, None
    with selectors.DefaultSelector() as poll:
        poll.register(listener, selectors.EVENT_READ)
        while not stop():
            now = time.monotonic()
            try:
                generation = db_watcher.generation if db_watcher is not None else now
                if now >= next_full or generation != seen:
                    seen = generation  # also when it fails: the same state is tried again after the pause below
                    manager.tick(force=now >= next_full)
                    if now >= next_full:
                        next_full = now + FULL_SECONDS
                last = None
            except Exception as exc:
                next_full = now + 5
                if str(exc) != last:
                    last = str(exc)
                    LOG.error("web publishing could not be brought up to date: %s", exc)
            if not poll.select(CHECK_SECONDS):
                continue
            try:
                conn, _ = listener.accept()
            except OSError as exc:
                LOG.warning("local request not accepted: %s", exc)
                continue
            with conn:
                try:
                    conn.settimeout(5)
                    data = b""
                    while not data.endswith(b"\n") and len(data) < 32768:
                        part = conn.recv(32768)
                        if not part:
                            break
                        data += part
                    try:
                        reply = manager.handle(json.loads(data))
                    except Exception as exc:
                        reply = {"ok": False, "error": str(exc) or type(exc).__name__}
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                except OSError as exc:
                    LOG.warning("request failed: %s", exc)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--once", action="store_true", help="bring everything up to date and exit")
    parser.add_argument("--converge", action="store_true", help="follow the stored setting after an update or restore")
    parser.add_argument("--restart-relay", action="store_true", help="with --converge: the relay program changed")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    if args.converge:
        try:
            result = converge(relay=args.restart_relay)
        except (OSError, WebManagerError) as exc:
            print("ERROR: web publishing: %s" % exc, file=sys.stderr)
            return 1
        for problem in sorted({str(p) for p in result.get("problems", {}).values()}):
            print("Attention: web publishing: %s" % problem, file=sys.stderr)
        return 0
    manager = Manager()
    if args.once:
        print(json.dumps(manager.reconcile(), sort_keys=True))
        return 0
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("the local socket is provided by the service manager")
    from drlink_control_db import db_path
    from drlink_db_watch import get_watcher

    import threading

    import drlink_web_check

    stopped = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stopped.append(1))
    # A thread of its own: DNS and other hosts may be slow, a change of access must not be.
    threading.Thread(target=drlink_web_check.Watcher().run, args=(lambda: stopped,), daemon=True, name="external-check").start()
    serve(manager, socket.socket(fileno=3), lambda: stopped, get_watcher(db_path()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
