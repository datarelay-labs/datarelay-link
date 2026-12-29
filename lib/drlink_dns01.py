#!/usr/bin/env python3
"""Proof of control over the publication domain by DNS (ACME DNS-01).

One wildcard certificate for ``*.<publication domain>`` serves every name this
Server publishes. The certificate authority wants a TXT record for it, so this
Server may write, through the DNS provider's API, ``_acme-challenge`` TXT
records and nothing else. Every record it is about to make is written down
first; whatever a stopped process left behind is removed by the next one, by
its identity and its random content. Records of others are never touched.

Issuing, storing, serving and renewing the certificate is the ordinary
certificate management in ``drlink_mcp_tls``.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LOG = logging.getLogger("drlink.dns01")
CHALLENGE = "_acme-challenge."
MARK = "Data Relay Link certificate check"
TTL = 60
SETTINGS = "var/lib/drlink/tls/dns01/settings.json"
PENDING = "var/lib/drlink/tls/dns01/pending.json"
PROPAGATION_SECONDS = 180


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The request carries the token: it goes to the address it was made for or nowhere."""
    def redirect_request(self, *_args):
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


class Dns01Error(Exception):
    def __init__(self, text, code, *, retry_after=0):
        super().__init__(text)
        self.code, self.retry_after = code, retry_after


# -- protected files -------------------------------------------------------
def _path(root, name) -> Path:
    return Path(root or "/") / name


def _read(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not path.is_file() or path.is_symlink() or info.st_mode & 0o077 or info.st_uid != os.geteuid():
        raise Dns01Error("%s must be a private file of root" % path, "DNS_SETTINGS_UNSAFE")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise Dns01Error("%s is damaged" % path, "DNS_SETTINGS_INVALID") from exc


def _write(path: Path, value) -> None:
    from drlink_web_files import write_file

    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    write_file(path, json.dumps(value, sort_keys=True))


def load_settings(root=None):
    settings = _read(_path(root, SETTINGS))
    if settings is None:
        return None
    if (not isinstance(settings, dict) or settings.get("schema") != 1 or settings.get("provider") not in PROVIDERS
            or not isinstance(settings.get("token"), str) or not settings["token"]):
        raise Dns01Error("the stored DNS provider settings are invalid; set them again", "DNS_SETTINGS_INVALID")
    return settings


def save_settings(root, settings) -> None:
    _write(_path(root, SETTINGS), settings)


def remove_settings(root) -> bool:
    path = _path(root, SETTINGS)
    known = path.exists()
    path.unlink(missing_ok=True)
    return known


def public_settings(settings) -> dict:
    """What may be shown. Never the token, not even a part of it."""
    return {k: settings[k] for k in ("provider", "directory", "zone", "failures", "retry_after", "last_error") if k in settings}


# -- providers -------------------------------------------------------------
class Provider:
    """What issuing needs from a DNS provider. Another one implements these six."""

    def zone(self, name) -> dict:
        """{"id", "name", "nameservers"} of the zone that holds ``name``."""
        raise NotImplementedError

    def delegated(self, zone, name) -> str:
        """The name at which this zone hands ``name`` over to other servers; empty when it does not."""
        raise NotImplementedError

    def aliased(self, zone, name) -> bool:
        """Whether the zone itself holds an alias at ``name``."""
        raise NotImplementedError

    def add(self, zone, name, value) -> str:
        raise NotImplementedError

    def find(self, zone, name) -> list:
        """TXT records at ``name``: {"id", "value"}."""
        raise NotImplementedError

    def remove(self, zone, record_id) -> None:
        raise NotImplementedError


class Cloudflare(Provider):
    title = "Cloudflare"
    api = "https://api.cloudflare.com/client/v4"
    permissions = "Zone > Zone > Read and Zone > DNS > Edit, for this zone only"

    def __init__(self, token, api=None, timeout=20):
        if not re.fullmatch(r"[A-Za-z0-9_\-.]{20,512}", token or ""):
            raise Dns01Error("this is not a Cloudflare API token", "DNS_TOKEN_INVALID")
        self._token, self.timeout = token, timeout
        self.api = (api or os.environ.get("DRLINK_CLOUDFLARE_API") or self.api).rstrip("/")
        parts = urllib.parse.urlsplit(self.api)
        if parts.scheme != "https" and parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise Dns01Error("the Cloudflare address must use HTTPS", "DNS_PROVIDER_ADDRESS")

    def _call(self, method, path, body=None, query=None):
        url = self.api + path + ("?" + urllib.parse.urlencode(query) if query else "")
        request = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode(),
                                         headers={"Authorization": "Bearer " + self._token, "Content-Type": "application/json",
                                                  "User-Agent": "DataRelay-Link"})
        for attempt in range(3):
            try:
                with _NO_REDIRECT.open(request, timeout=self.timeout) as reply:
                    answer = json.loads(reply.read(4 << 20))
                break
            except urllib.error.HTTPError as exc:
                self._refused(exc, attempt)
            except (OSError, ValueError) as exc:
                # A record may have been made although its answer was lost. It is
                # written down as pending, so it is found again and removed.
                if method != "GET" or attempt == 2:
                    reason = getattr(exc, "reason", None) or exc.__class__.__name__
                    raise Dns01Error("Cloudflare cannot be reached (%s)" % reason, "DNS_PROVIDER_UNREACHABLE") from None
            time.sleep(1 + attempt)
        if not isinstance(answer, dict) or answer.get("success") is not True:
            raise Dns01Error("Cloudflare gave an unexpected answer", "DNS_PROVIDER_FAILED")
        return answer

    def _refused(self, exc, attempt):
        try:
            errors = json.loads(exc.read(65536)).get("errors") or []
        except (ValueError, AttributeError, OSError):
            errors = []
        codes = {e.get("code") for e in errors if isinstance(e, dict)}
        text = "; ".join(str(e.get("message"))[:200] for e in errors if isinstance(e, dict) and e.get("message"))
        if exc.code == 429:
            try:
                wait = max(1, int(exc.headers.get("Retry-After") or 300))
            except ValueError:
                wait = 300
            raise Dns01Error("Cloudflare limits requests now; it accepts them again in %d seconds" % wait,
                             "DNS_RATE_LIMITED", retry_after=wait) from None
        if exc.code in (400, 401) and codes & {1000, 6003, 6111, 9106, 9109, 10000} or exc.code == 401:
            raise Dns01Error("Cloudflare does not accept the API token: it is wrong, expired or was withdrawn",
                             "DNS_TOKEN_INVALID") from None
        if exc.code == 403 and "invalid access token" in text.lower():
            raise Dns01Error("Cloudflare does not accept the API token: it is wrong, expired or was withdrawn",
                             "DNS_TOKEN_INVALID") from None
        if exc.code == 403:
            raise Dns01Error("the API token may not do this. It needs %s" % self.permissions, "DNS_TOKEN_NOT_ALLOWED") from None
        if exc.code == 404:
            raise Dns01Error("Cloudflare does not know this record", "DNS_RECORD_UNKNOWN") from None
        if exc.code >= 500 and attempt < 2:
            return
        raise Dns01Error("Cloudflare refused the request (HTTP %d%s)" % (exc.code, ": " + text if text else ""),
                         "DNS_PROVIDER_FAILED") from None

    def zones(self) -> int:
        """How many zones the token can see."""
        answer = self._call("GET", "/zones", query={"per_page": 5})
        return int((answer.get("result_info") or {}).get("total_count") or len(answer.get("result") or []))

    def zone(self, name):
        labels = name.split(".")
        for start in range(len(labels) - 1):
            candidate = ".".join(labels[start:])
            found = self._call("GET", "/zones", query={"name": candidate}).get("result") or []
            if found:
                if found[0].get("status") != "active":
                    raise Dns01Error("the zone %s is not active at Cloudflare (%s)" % (candidate, found[0].get("status")),
                                     "DNS_ZONE_INACTIVE")
                return {"id": str(found[0]["id"]), "name": candidate, "nameservers": list(found[0].get("name_servers") or [])}
        raise Dns01Error("the API token cannot see a zone for %s. It needs %s" % (name, self.permissions), "DNS_ZONE_NOT_FOUND")

    def _records(self, zone, kind, name):
        answer = self._call("GET", "/zones/%s/dns_records" % zone["id"], query={"type": kind, "name": name, "per_page": 100})
        return [r for r in answer.get("result") or [] if str(r.get("name", "")).lower() == name and r.get("type") == kind]

    def delegated(self, zone, name):
        labels = name.split(".")
        depth = len(zone["name"].split("."))
        for start in range(len(labels) - depth):
            candidate = ".".join(labels[start:])
            if self._records(zone, "NS", candidate):
                return candidate
        return ""

    def aliased(self, zone, name):
        return bool(self._records(zone, "CNAME", name))

    def add(self, zone, name, value):
        body = {"type": "TXT", "name": name, "content": '"%s"' % value, "ttl": TTL, "comment": MARK}
        return str(self._call("POST", "/zones/%s/dns_records" % zone["id"], body)["result"]["id"])

    def find(self, zone, name):
        return [{"id": str(r["id"]), "value": str(r.get("content", "")).strip('"')} for r in self._records(zone, "TXT", name)]

    def remove(self, zone, record_id):
        try:
            self._call("DELETE", "/zones/%s/dns_records/%s" % (zone["id"], record_id))
        except Dns01Error as exc:
            if exc.code != "DNS_RECORD_UNKNOWN":    # already gone
                raise


PROVIDERS = {"cloudflare": Cloudflare}


def provider(settings) -> Provider:
    return PROVIDERS[settings["provider"]](settings["token"])


# -- challenge records -----------------------------------------------------
def _pending(root) -> list:
    found = _read(_path(root, PENDING))
    if found is None:
        return []
    if not isinstance(found, list) or any(
            not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p["name"].startswith(CHALLENGE)
            or not isinstance(p.get("value"), str) or len(p["value"]) < 32 or not isinstance(p.get("zone"), dict) for p in found):
        raise Dns01Error("the list of unfinished DNS records is damaged: %s" % _path(root, PENDING), "DNS_SETTINGS_INVALID")
    return found


def records_left(root) -> bool:
    return _path(root, PENDING).exists()


def forget_left_records(root) -> list:
    """Names of the records that stay in DNS, when the token that could remove them goes away."""
    names = sorted({item["name"] for item in _pending(root)})
    _path(root, PENDING).unlink(missing_ok=True)
    return names


def remove_left_records(root, service, zone=None) -> int:
    """Remove what this Server made and did not remove. The caller holds the issuance lock.

    With ``zone``, the zone of the work at hand, records left in other zones only give a warning.
    """
    left = _pending(root)
    removed = 0
    kept = []
    while left:
        item = left[0]
        try:
            records = service.find(item["zone"], item["name"])
        except Dns01Error as exc:
            # The token may belong to another zone by now. That zone's old record must not stop the new one.
            if zone is None or item["zone"].get("name") == zone:
                raise
            LOG.warning("the DNS record %s in the zone %s could not be removed (%s); it is of no use to anyone, "
                        "remove it at the provider", item["name"], item["zone"].get("name"), exc)
            kept.append(item)
            records = []
        for record in records:
            # Its content is this Server's own random value; nothing else can match.
            if record["value"] == item["value"]:
                service.remove(item["zone"], record["id"])
                removed += 1
        left = left[1:]
        if kept + left:
            _write(_path(root, PENDING), kept + left)
        else:
            _path(root, PENDING).unlink(missing_ok=True)
    return removed


def _authoritative(zone) -> list:
    """Addresses of the name servers that the certificate authority will ask."""
    import drlink_dns as dns

    found = []
    for name in zone["nameservers"][:4]:
        try:
            found += dns.resolve(name)["addresses"][:1]
        except dns.DnsError as exc:
            LOG.warning("the name server %s of %s is not asked: %s", name, zone["name"], exc)
    return found


def challenge_name(domain, lookup=None) -> str:
    """Where the TXT record belongs: an alias there leads to another name."""
    import drlink_dns as dns

    name = CHALLENGE + domain
    try:
        aliases = (lookup or dns.resolve)(name)["aliases"]
    except dns.DnsError:
        return name
    return aliases[-1] if aliases else name


def wait_until_visible(zone, name, value, *, seconds=PROPAGATION_SECONDS, ask=None, servers=None, sleep=time.sleep, clock=time.monotonic):
    """Until every authoritative name server gives the value. ``ask`` reads TXT values from one server."""
    import drlink_dns as dns

    ask = ask or (lambda server: dns.texts(name, server))
    until, servers = clock() + seconds, servers if servers is not None else _authoritative(zone)
    if not servers:
        raise Dns01Error("the name servers of %s cannot be found" % zone["name"], "DNS_NOT_VISIBLE")
    while True:
        missing, silent = [], {}
        for server in servers:
            try:
                if value not in ask(server):
                    missing.append(server)
            except dns.DnsError as exc:
                silent[server] = str(exc)
        if not missing and not silent:
            return
        if clock() >= until:
            told = []
            if missing:
                told.append("the TXT record is not visible at %s after %d seconds" % (", ".join(missing), seconds))
            if silent:
                told.append("no answer from %s" % ", ".join("%s (%s)" % item for item in silent.items()))
            if len(silent) == len(servers):
                told.append("this Server has to reach the name servers of the domain on port 53 (UDP and TCP)")
            raise Dns01Error("; ".join(told), "DNS_NOT_VISIBLE")
        sleep(3)


class Solver:
    """Shows the certificate authority's values in DNS, and removes them again."""

    def __init__(self, root, settings, *, service=None, wait=wait_until_visible, locate=challenge_name):
        self.root, self.service, self.wait, self.locate = root, service or provider(settings), wait, locate
        self.zone = None  # the name of the zone this run works in

    def recover(self, zone=None) -> int:
        return remove_left_records(self.root, self.service, zone or self.zone)

    def recover_for(self, domain) -> int:
        """As ``recover``, for work on ``domain``: a record left in another zone does not stop it."""
        try:
            zone = self.service.zone(domain)["name"]
        except Dns01Error:
            zone = None
        return self.recover(zone)

    def place(self, domain) -> tuple:
        """(zone, name) for the challenge of ``domain``, after checking that this zone really answers for it."""
        name = self.locate(domain)
        if not name.startswith(CHALLENGE) and not self.service.aliased(self.service.zone(domain), CHALLENGE + domain):
            # The answer of ``*.domain``. It ends for this name as soon as a record of its own exists.
            name = CHALLENGE + domain
        if not name.startswith(CHALLENGE):
            raise Dns01Error("%s%s is an alias of %s. This Server only writes names that begin with %s" % (
                CHALLENGE, domain, name, CHALLENGE.rstrip(".")), "DNS_DELEGATED")
        zone = self.service.zone(name[len(CHALLENGE):])
        away = self.service.delegated(zone, name)
        if away:
            raise Dns01Error("%s is delegated to other name servers, so records in the zone %s have no effect" % (away, zone["name"]),
                             "DNS_DELEGATED")
        return zone, name

    def show(self, domain, value):
        zone, name = self.place(domain)
        self.zone = zone["name"]
        item = {"zone": zone, "name": name, "value": value}
        # Written down before it exists: a process that stops now leaves a trace.
        _write(_path(self.root, PENDING), _pending(self.root) + [item])
        self.service.add(zone, name, value)
        self.wait(zone, name, value)

    def clear(self) -> None:
        remove_left_records(self.root, self.service, self.zone)


def check(root, settings, domain, *, service=None, locate=challenge_name) -> dict:
    """Prove that the token can do its work, by making and removing one TXT record."""
    solver = Solver(root, settings, service=service, wait=lambda *a: None, locate=locate)
    zone, name = solver.place(domain)
    solver.recover(zone["name"])
    value = "drlink-permission-check-" + secrets.token_urlsafe(24)
    try:
        solver.show(domain, value)
    finally:
        solver.clear()
    seen = solver.service.zones() if hasattr(solver.service, "zones") else 1
    return {"zone": zone["name"], "challenge": name, "zones_visible": seen}
