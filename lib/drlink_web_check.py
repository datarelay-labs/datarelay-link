#!/usr/bin/env python3
"""Can a visitor use a published name? Checked the way a visitor would.

``INGRESS_READY`` only says that this Server would serve the name. This module
follows the name from public DNS to the TLS certificate and the answer of the
service, and says where it stops. It decides nothing about access: it is an
ordinary visitor at the Server's own address, bound by the same policy.

An address or hostname that already works is given up only after ``VERIFIED``
that is still ``current``.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LOG = logging.getLogger("drlink.web.check")
VERIFIED = "VERIFIED"
NOT_READY = "NOT_READY"
DNS_NOT_SET, DNS_ELSEWHERE, DNS_UNKNOWN = "DNS_NOT_SET", "DNS_ELSEWHERE", "DNS_UNKNOWN"
UNREACHABLE, TLS_FAILED = "UNREACHABLE", "TLS_FAILED"
NOT_ALLOWED, SERVICE_FAILED = "NOT_ALLOWED", "SERVICE_FAILED"
NOT_CHECKED = "NOT_CHECKED"
VISITORS = "var/log/drlink-web/connections.jsonl"
TIMEOUT = 5.0
# A service that sends its answer byte by byte must not hold up the check of all other names.
ANSWER_SECONDS = 15.0
# How long the visit of an allowed visitor speaks for a name that this Server may not visit itself.
VISITOR_SECONDS = 86400
# How soon a name is looked at again once it is verified, and at most until then.
AGAIN, SOON = 300.0, 30.0
STALE = 3 * AGAIN
_REPLIES = {        # what the relay itself answers; anything else came from the service
    b"Service is not published\n": (NOT_READY, "This Server does not publish the name yet"),
    b"Access is not permitted\n": (NOT_ALLOWED, "Remote Access policy does not allow this Server itself as a visitor"),
    b"Connection limit reached\n": (SERVICE_FAILED, "The connection limit is reached"),
    b"Authorization cannot be verified\n": (NOT_READY, "Authorization cannot be verified, so nobody is admitted"),
    b"Service is unavailable\n": (SERVICE_FAILED, "The Agent or the service behind it does not answer"),
}


def _exchange(sock, hostname) -> tuple:
    sock.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: DataRelay-Link-check\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                  % hostname).encode())
    data, until = b"", time.monotonic() + ANSWER_SECONDS
    while len(data) < 65536:
        left = until - time.monotonic()
        if left <= 0:
            return SERVICE_FAILED, "The service did not finish its answer within %d seconds" % ANSWER_SECONDS
        sock.settimeout(min(TIMEOUT, left))
        part = sock.recv(16384)
        if not part:
            break
        data += part
        head, sep, body = data.partition(b"\r\n\r\n")
        if sep and (len(body) >= 64 or not body and b"\r\ncontent-length: 0" in head.lower()):
            break
    if not data.startswith(b"HTTP/"):
        return SERVICE_FAILED, "The service closed the connection without an answer"
    head, _, body = data.partition(b"\r\n\r\n")
    try:
        code = int(head.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return SERVICE_FAILED, "The service did not answer with HTTP"
    if body in _REPLIES and code in (403, 404, 502, 503):
        return _REPLIES[body]
    if code in (502, 504):      # nginx says it in its own words when the relay got no answer to pass on
        return SERVICE_FAILED, "The Agent or the service behind it does not answer (HTTP %d)" % code
    if code == 421:
        return TLS_FAILED, "The Server refused the name in the request"
    return VERIFIED, "The service answered (HTTP %d)" % code


def _covers(der, hostname) -> str:
    """Why this certificate cannot serve the name now; empty when it can."""
    from cryptography import x509
    from datetime import datetime, timezone

    from drlink_mcp_tls import _remote_service_san_matches

    cert = x509.load_der_x509_certificate(der)
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    if not any(_remote_service_san_matches(hostname, name.lower()) for name in sans):
        return "The certificate is for other names (%s)" % (", ".join(sans[:4]) or "none")
    start = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    end = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    return "" if start <= datetime.now(timezone.utc) < end else "The certificate is outside its validity period"


def _publicly_trusted(address, port, hostname) -> bool:
    try:
        with socket.create_connection((address, port), TIMEOUT) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=hostname):
                return True
    except (OSError, ValueError):
        return False


def visit(address, hostname, *, scheme="https", tls_mode="server", fingerprint=None, port=None) -> dict:
    """One visit to one address."""
    port = port or (443 if scheme == "https" else 80)
    try:
        raw = socket.create_connection((address, port), TIMEOUT)
    except OSError as exc:
        return {"state": UNREACHABLE, "detail": "%s port %d does not answer (%s)" % (address, port, exc.strerror or exc)}
    with raw:
        raw.settimeout(TIMEOUT)
        if scheme == "http":
            try:
                state, detail = _exchange(raw, hostname)
            except OSError as exc:
                return {"state": SERVICE_FAILED, "detail": "No answer over HTTP (%s)" % exc}
            return {"state": state, "detail": detail}
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # The certificate is judged below, so that the reason can be told.
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        try:
            secure = context.wrap_socket(raw, server_hostname=hostname)
        except (OSError, ValueError) as exc:
            return {"state": TLS_FAILED, "detail": "No TLS connection for this name (%s)" % (
                getattr(exc, "reason", None) or exc.__class__.__name__)}
        with secure:
            der = secure.getpeercert(binary_form=True)
            problem = _covers(der, hostname)
            if not problem and fingerprint and hashlib.sha256(der).hexdigest() != fingerprint:
                problem = "The address answers with a certificate that this Server does not use for the name"
            if problem:
                return {"state": TLS_FAILED, "detail": problem}
            try:
                state, detail = _exchange(secure, hostname)
            except OSError as exc:
                return {"state": SERVICE_FAILED, "detail": "No answer over HTTPS (%s)" % exc}
        return {"state": state, "detail": detail, "trusted": _publicly_trusted(address, port, hostname)}


def _lines(path, since):
    """Lines of one log file; none when it does not exist or ended before ``since``."""
    try:
        stream = open(path, "rb")
    except FileNotFoundError:
        return
    with stream:
        if os.fstat(stream.fileno()).st_mtime >= since:
            yield from stream


def _decision(line) -> dict:
    try:
        return json.loads(line)
    except ValueError:      # the relay is still writing this line
        return {}


def visitor_seen(root, hostname, since, *, until=None) -> dict:
    """The latest admission decision for a real visitor of this name after ``since``.

    One visitor who is refused says nothing about another who was admitted. A
    tunnel that did not answer does: it ends what an earlier visit has shown.
    """
    base, last = Path(root or "/") / VISITORS, {}
    for path in [base.with_suffix(".jsonl.%d" % n) for n in range(5, 0, -1)] + [base]:
        for line in _lines(path, since):
            if hostname.encode() not in line:
                continue
            row = _decision(line)
            if row.get("hostname") == hostname and since <= float(row.get("timestamp") or 0) <= (until or float("inf")):
                if (row.get("decision") == "ALLOW" or last.get("decision") != "ALLOW"
                        or row.get("reason") == "SERVICE_UNAVAILABLE"):
                    last = row
    return last


def check(root, entry, lookup, *, fingerprint=None, since=0, ready=None, go=visit) -> dict:
    """Follow one published name. ``ready`` is (state, reason) of this Server for it."""
    from drlink_dns import ELSEWHERE, HERE, NO_ADDRESS, NOT_SET, PARTLY

    name = entry["hostname"]
    dns = lookup(name)
    result = {"hostname": name, "dns": dns, "checked_at": int(time.time())}
    if dns["state"] != HERE:
        state = {NOT_SET: DNS_NOT_SET, NO_ADDRESS: DNS_NOT_SET, ELSEWHERE: DNS_ELSEWHERE, PARTLY: DNS_ELSEWHERE}.get(
            dns["state"], DNS_UNKNOWN)
        return {**result, "state": state, "detail": dns["detail"]}
    if ready is not None and ready[0] != "INGRESS_READY":
        return {**result, "state": NOT_READY, "detail": ready[1] or "This Server does not serve the name now"}
    from drlink_dns import local_addresses

    own, seen = local_addresses(), None
    for address in dns["addresses"][:8]:
        options = {"scheme": entry["scheme"], "tls_mode": entry["tls_mode"], "fingerprint": fingerprint}
        began = time.time()
        seen = go(address, name, **options)
        if seen["state"] == UNREACHABLE and address not in own:
            # Many routers do not lead a host back to its own public address. The
            # Agents already reach this Server there, so its own door is tested.
            elsewhere, seen = seen, go("127.0.0.1", name, **options)
            if entry["scheme"] == "http" and seen["state"] == VERIFIED:
                # Agents come through the HTTPS port. That says nothing about port 80.
                if visitor_seen(root, name, max(since, began - VISITOR_SECONDS)).get("decision") != "ALLOW":
                    seen = {"state": UNREACHABLE, "detail": "%s from this Server itself; whether port 80 is open from "
                                                            "outside could not be confirmed" % elsewhere["detail"]}
        if entry["tls_mode"] == "passthrough" and seen["state"] in (TLS_FAILED, SERVICE_FAILED) and visitor_seen(
                root, name, began - 1).get("reason") == "SOURCE_NOT_ALLOWED":
            seen = {"state": NOT_ALLOWED, "detail": _REPLIES[b"Access is not permitted\n"][1]}
        if seen["state"] == NOT_ALLOWED:
            last = visitor_seen(root, name, max(since, began - VISITOR_SECONDS))
            if last.get("decision") == "ALLOW":
                seen = {**seen, "state": VERIFIED, "visitor_at": int(last["timestamp"]),
                        "detail": "An allowed visitor has used the name within the last day; this Server itself may not visit it"}
        if seen["state"] != VERIFIED:
            break
    return {**result, **seen}


def current(result, *, now=None) -> bool:
    """Enough to give up what works today: verified, and a visitor who vouches for it came just now."""
    now = time.time() if now is None else now
    return result.get("state") == VERIFIED and now - result.get("visitor_at", now) <= STALE


def advise(result, entry, config) -> str:
    from drlink_web_names import advice

    state, name = result["state"], result["hostname"]
    if state in (DNS_NOT_SET, DNS_ELSEWHERE, DNS_UNKNOWN):
        return advice(result["dns"], config)
    if state == NOT_ALLOWED:
        return "Open %s://%s once from an address that the policy allows" % (entry["scheme"], name)
    if state == TLS_FAILED:
        if entry["tls_mode"] == "passthrough":
            return "The target itself serves this name; give it a certificate for %s" % name
        return "Check: system certificate remote-service status"
    if state == UNREACHABLE:
        return "Open this port on the way to this Server" + (
            "; a visit from outside confirms it" if entry["scheme"] == "http" else "")
    if state == SERVICE_FAILED:
        if entry.get("origin_trust_ref"):
            return ("Check on the Managed Host that the application runs, and that its certificate is valid, signed by Origin Trust %s "
                    "and made out to %s. This Server passes nobody on to an application that it cannot check"
                    % (entry["origin_trust_ref"], entry.get("origin_tls_name") or name))
        return "Check the service on the Agent"
    return ""


def _fingerprint(root, entry, records):
    import drlink_mcp_tls as tls

    if entry["tls_mode"] != "server":
        return None
    chosen = tls._select_remote_service_certificate_from_records(entry["hostname"], records)
    if chosen is None:
        raise tls.McpTlsError("no certificate covers this name")
    return chosen["fingerprint_sha256"]


def examine(plane, entries, *, lookup, config, states=None, since=None) -> dict:
    """Results by hostname. Names are followed side by side; one that hangs delays no other."""
    import drlink_mcp_tls as tls
    from drlink_web_publication import status

    root = plane.root
    states = status(plane) if states is None else states
    records = tls.remote_service_certificate_status(root)

    def one(entry):
        ready = states.get(entry["id"])
        try:
            fingerprint = _fingerprint(root, entry, records)
        except tls.McpTlsError as exc:
            fingerprint, ready = None, (NOT_READY, str(exc))
        try:
            result = check(root, entry, lookup, fingerprint=fingerprint, ready=ready,
                           since=(since or {}).get(entry["hostname"], 0))
        except Exception as exc:
            LOG.warning("%s could not be checked: %s", entry["hostname"], exc)
            result = {"hostname": entry["hostname"], "state": NOT_CHECKED, "detail": "The check failed: %s" % exc,
                      "checked_at": int(time.time())}
        text = advise(result, entry, config)
        return {**result, **({"advice": text} if text else {})}
    if not entries:
        return {}
    with ThreadPoolExecutor(max_workers=min(16, len(entries))) as pool:
        return {r["hostname"]: r for r in pool.map(one, entries)}


def verify(plane, hostname, *, since=0) -> dict:
    """Check one name now."""
    from drlink_dns import for_server
    from drlink_web_publication import publications, servable
    from frp_server_config import load_config

    config = load_config(Path(plane.root or "/") / "etc/drlink/config.json")
    entry = next((e for e in publications(plane) if e["hostname"] == hostname), None)
    if entry is None or not servable(entry):
        return {"hostname": hostname, "state": NOT_READY, "detail": (entry or {}).get("problem") or "The name is not published"}
    lookup = for_server(plane.root, config)
    if lookup is None:
        return {"hostname": hostname, "state": NOT_CHECKED, "detail": "There is no installed Server to check"}
    return examine(plane, [entry], lookup=lookup, config=config, since={hostname: since})[hostname]


class Watcher:
    """Keeps ``external.json`` current, and withdraws a replaced hostname once its successor is verified.

    It runs beside the web manager's own work and shares nothing with it, so that
    no answer from DNS or from a service can delay a change of access.
    """

    def __init__(self, root=None):
        self.root, self.path = root, Path(root or "/") / "var/lib/drlink/web/external.json"
        self.due, self.known, self.lookup, self.lookup_until = {}, {}, None, 0.0
        self.wake, self.certificate_due = threading.Event(), 0.0

    def round(self, now=None):
        from drlink_control_plane import ControlPlane
        from drlink_dns import for_server
        from drlink_web_files import write_file
        from drlink_web_names import names, retire_previous
        from drlink_web_publication import moving, publications, publishing_enabled, servable
        from frp_server_config import load_config

        now = time.monotonic() if now is None else now
        plane = ControlPlane(self.root, read_only=True)
        try:
            entries = [e for e in publications(plane) if servable(e)] if publishing_enabled(self.root) else []
            wanted = {e["hostname"]: e for e in entries}
            renamed, moves = names(plane), moving(plane)
            since = {e["hostname"]: (moves.get(e["id"]) or renamed.get(e["id"]) or {}).get("since", 0) for e in entries}
            ready = self._ready_stamp()
            signature = {h: json.dumps([e["key"], e["scheme"], e["tls_mode"], e["proxy_name"], ready]) for h, e in wanted.items()}
            batch = [e for h, e in wanted.items() if self.due.get(h, ("", 0, 0))[0] != signature[h] or self.due[h][1] <= now]
            if batch:
                config = load_config(Path(self.root or "/") / "etc/drlink/config.json")
                if self.lookup is None or now >= self.lookup_until:
                    self.lookup, self.lookup_until = for_server(self.root, config), now + SOON
                found = examine(plane, batch[:64], lookup=self.lookup, config=config, since=since)
                for name, result in found.items():
                    # After a change the Agent needs a moment: look again soon, then less often.
                    known, _, tries = self.due.get(name, ("", 0, 0))
                    tries = tries + 1 if known == signature[name] and result["state"] != VERIFIED else 0
                    self.due[name] = (signature[name], now + (
                        AGAIN if result["state"] == VERIFIED else min(SOON, 3.0 * 2 ** min(tries, 8))), tries)
                self.known.update(found)
        finally:
            plane.close()
        self.known = {h: r for h, r in self.known.items() if h in wanted}
        self.due = {h: d for h, d in self.due.items() if h in wanted}
        write_file(self.path, json.dumps(self.known, sort_keys=True))
        for entry in entries:
            result = self.known.get(entry["hostname"], {})
            if (not entry["previous"] and (renamed.get(entry["id"]) or {}).get("previous")
                    and current(result) and entry["hostname"] in {e["hostname"] for e in batch}):
                plane = ControlPlane(self.root)
                try:
                    if retire_previous(plane, entry["id"], entry["hostname"]):
                        LOG.info("%s is verified; the name it replaces is withdrawn", entry["hostname"])
                finally:
                    plane.close()

    def _ready_stamp(self):
        """Changes whenever a certificate, or what the web manager reports, does."""
        import drlink_mcp_tls as tls

        parts = []
        for path in [self.path.with_name("problems.json"), *sorted(tls._remote_service_store(Path(self.root or "/")).glob("*.json"))]:
            try:
                info = path.stat()
                parts.append([path.name, info.st_mtime_ns, info.st_ino])
            except FileNotFoundError:
                parts.append([path.name, None])
        return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:16]

    def obtain_certificate(self):
        """Start the ordinary renewal service when the wildcard certificate is missing, not only twice a day."""
        import subprocess

        import drlink_mcp_tls as tls

        if time.monotonic() >= self.certificate_due and tls.wildcard_missing(self.root):
            self.certificate_due = time.monotonic() + AGAIN
            subprocess.run(["systemctl", "start", "--no-block", "drlink-mcp-tls-renew.service"], timeout=20, check=False)

    def run(self, stop, interval=5.0):
        last = None
        while not stop():
            try:
                self.round()
                self.obtain_certificate()
                last = None
            except Exception as exc:
                if str(exc) != last:
                    last = str(exc)
                    LOG.error("published names could not be checked: %s", exc)
            self.wake.wait(interval)
            self.wake.clear()


def describe(result, *, now=None) -> str:
    """One line for people about the way from outside."""
    if not result:
        return "not checked yet"
    old = (time.time() if now is None else now) - float(result.get("checked_at") or 0) > STALE
    words = {VERIFIED: "verified from DNS to the service", NOT_READY: "not ready", DNS_NOT_SET: "DNS is not set",
             DNS_ELSEWHERE: "DNS points elsewhere", DNS_UNKNOWN: "DNS does not answer", UNREACHABLE: "not reachable",
             TLS_FAILED: "TLS fails", NOT_ALLOWED: "not confirmed", SERVICE_FAILED: "the service does not answer"}
    text = words.get(result.get("state"), "not checked")
    if result.get("state") == VERIFIED and result.get("visitor_at"):
        text = "used by an allowed visitor within the last day; this Server may not visit it, so the service is not checked"
    if result.get("state") != VERIFIED and result.get("detail"):
        text += " - " + result["detail"]
    elif result.get("trusted") is False:
        text += "; browsers show a warning, because the certificate is not from a public authority"
    return text + (" (no recent check)" if old else "")


def outside(root, config, *, lookup=None) -> list:
    """What publishing by hostname needs beyond this Server, checked now: (topic, "ok", "hint" or "problem", text, to do)."""
    import drlink_mcp_tls as tls
    from drlink_dns import HERE, for_server, required_records
    from drlink_web_names import advice
    from frp_server_config import publication_domain

    domain, found = publication_domain(config), []
    if not domain:
        return [("dns", "hint", "no publication domain is set", "set server publication-domain <DOMAIN>")]
    try:
        names = json.loads((Path(root or "/") / "var/lib/drlink/web/external.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        names = {}
    bad = {h: r for h, r in names.items() if r.get("state") != VERIFIED}
    lookup = lookup or for_server(root, config)
    if lookup is None:
        found.append(("dns", "hint", "DNS was not checked", required_records(domain, config)[0]))
    else:
        verdict = lookup.wildcard(domain)
        good = verdict["state"] == HERE
        # Without the record for all names, each published name may still have its own.
        found.append(("dns", "ok" if good else "hint" if names and not bad else "problem",
                      "*.%s: %s" % (domain, verdict["detail"]), "" if good else advice(verdict, config)))
    view = tls.wildcard_status(root)
    level = {"ACTIVE": "ok", "IMPORTED": "ok", "PENDING": "hint", "STAGING": "hint", "NOT_SET": "hint"}.get(view["state"], "problem")
    stored, todo, trust = view.get("certificate") or {}, "", ""
    serves = stored.get("state") == "STAGED"
    if view["state"] == "NOT_SET":
        todo = "one certificate for all names, renewed automatically: sudo drlink system certificate remote-service wildcard set cloudflare"
        level = "ok" if serves else level
    elif level == "problem":
        todo = "system certificate remote-service wildcard check"
    if serves and view["state"] != "STAGING":
        # Valid, and for the right name: that alone does not make it ready for visitors.
        warning = tls.remote_service_trust_problem(root, stored["scope_id"])
        level, trust = "hint" if warning and level == "ok" else level, "; " + tls.trust_text(warning)
    found.append(("certificate", level, "*.%s: %s%s" % (domain, view["detail"], trust), todo))
    if names:
        first = sorted(bad)[:3]
        warned = sum(1 for h, r in names.items() if h not in bad and r.get("trusted") is False)
        found.append(("names", "problem" if bad else "hint" if warned else "ok", "%d of %d published names are verified from outside%s%s" % (
            len(names) - len(bad), len(names), "; browsers show a certificate warning for %d of them" % warned if warned else "",
            "".join("; %s: %s" % (h, describe(bad[h])) for h in first)),
            "show remote-services" if bad else ""))
    return found
