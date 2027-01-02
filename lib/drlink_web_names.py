#!/usr/bin/env python3
"""The Server decides the name of a published web service, here and only here.

An automatic name is ``<Managed Host>-<Remote Service>.<publication domain>``,
one DNS label below the domain, so that one wildcard DNS record and one
wildcard certificate cover every service. A name that is taken gets ``-2``,
``-3`` and so on. A name once assigned is never computed again.

DNS is asked before the caller takes any lock (``review``); the name is taken
inside the caller's transaction (``choose``). A slow or broken DNS therefore
delays only the command that asked for a name.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

LABEL_MAX = 63
NAME_MAX = 253
SUFFIX_MAX = 999
KEY = "web_name:"


class WebNameError(ValueError):
    """A name that cannot be used, explained for the operator."""


class WebNameHeld(WebNameError):
    """An enrollment command that was not used yet holds the name. ``public`` is for people who do not manage the Server."""

    def __init__(self, name, holder):
        shown = holder.get("shown") or holder["id"]
        start = "The name %s is already used by this Server: an enrollment command%s that was not used yet holds it"
        super().__init__((start + " (Enrollment ID %s). Enroll the host with that command, choose another name, or free this one: "
                          "sudo drlink unset enrollment %s") % (
            name, " for Managed Host %s" % holder["label"] if holder["label"] else "", shown, shown))
        self.public = (start + ". Choose another one, use hostname auto, or ask the administrator of the Server to free it") % (name, "")


class WebNameTaken(WebNameError):
    """The automatic name that a person agreed to went to another request. ``hostname`` is the one that is free now."""

    TEXT = "The hostname %s was taken meanwhile. This service would get %s now. Review it again"

    def __init__(self, reviewed, hostname):
        super().__init__(self.TEXT % (reviewed, hostname))
        self.hostname = hostname


def _part(text, fallback):
    return re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-") or fallback


def automatic_name(host, service, domain, number=1) -> str:
    """The name for one Managed Host and Remote Service; ``number`` counts from 1."""
    suffix = "" if number == 1 else "-%d" % number
    room = min(LABEL_MAX, NAME_MAX - 1 - len(domain)) - len(suffix)
    if room < 8:
        raise WebNameError("The publication domain leaves no room for a name")
    host, service = _part(host, "host"), _part(service, "service")
    if len(host) + 1 + len(service) > room:
        # Shorten the longer part first, so that both stay recognizable.
        half = (room - 1) // 2
        if len(service) <= half:
            host = host[:room - 1 - len(service)]
        elif len(host) <= half:
            service = service[:room - 1 - len(host)]
        else:
            host, service = host[:half], service[:room - 1 - half]
    return "%s-%s%s.%s" % (host.strip("-"), service.strip("-"), suffix, domain)


def requested_name(hostname, domain):
    """None for automatic; otherwise the full name an operator meant.

    A single label is a name below the publication domain. Anything with a dot
    is a complete name and is used exactly as given.
    """
    from frp_hostname import normalize_public_hostname

    text = str(hostname if hostname is not None else "auto").strip()
    if text.casefold() == "auto":
        return None
    if not text or text.casefold() == "none":
        raise WebNameError("A web service needs a hostname: auto, a name such as portal, or a full DNS name")
    if "." not in text.rstrip("."):
        if not domain:
            raise WebNameError("The name %s is not a full DNS name, and this Server has no publication-domain to add. "
                             "Use a full name such as %s.example.com" % (text, text))
        text = text.rstrip(".") + "." + domain
    try:
        name = normalize_public_hostname(text)
    except ValueError as exc:
        raise WebNameError("The name %s: %s" % (hostname, exc)) from exc
    if not name:
        raise WebNameError("A web service needs a hostname")
    return name


def _domain(config):
    from frp_server_config import publication_domain

    return publication_domain(config)


def _owner_name(plane, owner_id):
    row = plane.conn.execute("SELECT label,hostname FROM clients WHERE id=?", (owner_id,)).fetchone()
    return (row["label"] or row["hostname"] or owner_id) if row else owner_id


def _in_use(plane, config, existing=None, exclude_migration=None, *, enrollment=None, also_used=()):
    """Every name this Server already serves or has promised. ``existing`` and ``enrollment`` (one ID or several) may keep their own."""
    from drlink_web_enrollment import promised
    from frp_frontend import web_ingress_reserved_hosts

    reserved = web_ingress_reserved_hosts(plane, config=config, exclude_migration=exclude_migration, own_service=existing)
    own = {n["hostname"] for n in (names(plane).get(existing) or {}).get("previous", ())} if existing else set()
    mine = {enrollment} if isinstance(enrollment, str) else set(enrollment or ())
    waiting = {name for name, owner in promised(plane.root, config).items() if not owner or owner not in mine}

    def used(name):
        """What uses the name: "service", "enrollment" when nothing but an open enrollment does, or None."""
        if name in also_used or (name in reserved and name not in own) or plane.conn.execute(
                "SELECT 1 FROM published_services WHERE public_hostname=? COLLATE NOCASE AND released=0 AND id<>? LIMIT 1",
                (name, existing or "")).fetchone() is not None:
            return "service"
        return "enrollment" if name in waiting else None
    return used


class Review:
    """What DNS said, for the names a request may end up with."""

    def __init__(self, verdicts=None, wildcard=None, checked=True):
        self.verdicts, self.wildcard, self.checked = {} if verdicts is None else verdicts, wildcard, checked
        self.expected = None    # the automatic name that a person was shown; no other one is given without asking

    def verdict(self, name):
        from drlink_dns import NOT_CHECKED

        return self.verdicts.get(name) or {"name": name, "state": NOT_CHECKED, "detail": "DNS was not checked",
                                           "addresses": [], "aliases": []}

    def claimed(self, name):
        """The name has a DNS entry of its own that leads to another server."""
        from drlink_dns import TAKEN

        verdict = self.verdict(name)
        return verdict["state"] in TAKEN and not (
            self.wildcard and sorted(self.wildcard["addresses"]) == sorted(verdict["addresses"]))

    def known(self, name):
        return not self.checked or name in self.verdicts


def review(plane, owner_id, name, hostname, *, config=None, existing=None, exclude_migration=None, lookup=None, owner=None,
           enrollment=None) -> Review:
    """Ask DNS about the names this request may get. Call it without holding a lock.

    ``owner`` is the name of a Managed Host that is not enrolled yet."""
    from drlink_dns import UNKNOWN, for_server
    from frp_server_config import load_config

    if config is None:
        config = load_config(Path(plane.root or "/") / "etc/drlink/config.json")
    lookup = lookup if lookup is not None else for_server(plane.root, config)
    domain = _domain(config)
    wanted = requested_name(hostname, domain)
    if lookup is None:
        return Review(checked=False)
    if wanted:
        below = [lookup.unclaimed(domain)] if domain and wanted.partition(".")[2] == domain else []
        found = lookup.many([wanted] + below)
        return Review({wanted: found[wanted]}, found[below[0]] if below else None)
    if not domain:
        return Review()
    used, verdicts, owner = _in_use(plane, config, existing, exclude_migration, enrollment=enrollment), {}, owner or _owner_name(plane, owner_id)
    free = (n for n in (automatic_name(owner, name, domain, i) for i in range(1, SUFFIX_MAX + 1)) if not used(n))
    result, probe = Review(verdicts), lookup.unclaimed(domain)
    for _ in range(5):
        # Some to spare: another request may take the first ones meanwhile.
        batch = [n for _, n in zip(range(4), free)]
        found = lookup.many(batch + ([probe] if result.wildcard is None else []))
        result.wildcard = found.pop(probe, result.wildcard)
        verdicts.update(found)
        if any(not result.claimed(n) for n in batch) or any(verdicts[n]["state"] in UNKNOWN for n in batch):
            break
    return result


def choose(plane, owner_id, name, *, config, hostname=None, existing=None, exclude_migration=None, reviewed=None,
           owner=None, enrollment=None, also_used=()) -> tuple:
    """(name, "auto" or "explicit"), free at this moment of the caller's transaction."""
    from drlink_dns import NOT_CHECKED, UNKNOWN

    reviewed = reviewed or Review(checked=False)
    domain = _domain(config)
    wanted = requested_name(hostname, domain)
    used = _in_use(plane, config, existing, exclude_migration, enrollment=enrollment, also_used=also_used)
    if wanted:
        by = used(wanted)
        if by == "enrollment":
            from drlink_web_enrollment import holders

            holder = holders(plane.root, config).get(wanted)
            if holder and holder["id"]:
                raise WebNameHeld(wanted, holder)
        if by:
            raise WebNameError("The name %s is already used by this Server. Choose another one, or use hostname auto" % wanted)
        return wanted, "explicit"
    if not domain:
        raise WebNameError("This Server cannot name services yet. Set it on the Server first: set server publication-domain <DOMAIN>")
    owner = owner or _owner_name(plane, owner_id)
    for number in range(1, SUFFIX_MAX + 1):
        candidate = automatic_name(owner, name, domain, number)
        if used(candidate):
            continue
        if not reviewed.known(candidate):
            raise WebNameError("The name chosen for this service was taken by another request. Run the command again")
        verdict = reviewed.verdict(candidate)
        if reviewed.claimed(candidate):
            continue
        if verdict["state"] in UNKNOWN - {NOT_CHECKED}:
            raise WebNameError("It cannot be checked whether %s is in use elsewhere: %s. Run the command again, "
                             "or choose the name yourself with hostname <NAME>" % (candidate, verdict["detail"]))
        if reviewed.expected not in (None, candidate):
            raise WebNameTaken(reviewed.expected, candidate)
        return candidate, "auto"
    raise WebNameError("No automatic name is left for this service. Choose one with hostname <NAME>")


def advice(verdict, config) -> str:
    """What an operator does about this DNS answer; empty when nothing."""
    from drlink_dns import ELSEWHERE, HERE, NO_ADDRESS, NOT_CHECKED, NOT_SET, PARTLY, required_records

    state, name, domain = verdict["state"], verdict["name"], _domain(config)
    if state in (HERE, NOT_CHECKED):
        return ""
    below = domain and name.partition(".")[2] == domain
    record = required_records(domain, config)[0] if below else required_records("x", config)[0].replace("*.x.", name + ".", 1)
    if state in (NOT_SET, NO_ADDRESS):
        return "Add this DNS record%s: %s" % (" once for all services" if below else "", record)
    if state in (ELSEWHERE, PARTLY):
        if name.startswith("*."):
            return "Correct the DNS record for all services: %s" % record
        own = record.replace("*.%s." % domain, name + ".", 1)
        return "Correct the DNS record of this name (%s)%s, or give the service another name" % (
            own, ", or remove it when %s is set" % record if below else "")
    return "Check the DNS server that this Server uses"


# -- a name that replaces another ------------------------------------------
def names(plane) -> dict:
    """Stored naming records by publication: the runtime key of the name, and a name being replaced."""
    found = {}
    for row in plane.conn.execute("SELECT key,value FROM system_meta WHERE key GLOB ?", (KEY + "*",)):
        record = json.loads(row["value"])
        previous = record.get("previous") if isinstance(record, dict) else None
        if (not isinstance(record, dict) or not isinstance(record.get("key"), str) or type(record.get("serial")) is not int
                or not isinstance(previous, list) or any(
                    not isinstance(p, dict) or not isinstance(p.get("hostname"), str) or not isinstance(p.get("key"), str)
                    for p in previous)):
            raise ValueError("a stored hostname record is invalid")
        found[row["key"][len(KEY):]] = record
    return found


def store(conn, sid, record):
    from drlink_control_plane import published_name_record

    published_name_record(conn, KEY + sid, json.dumps(record, sort_keys=True))


def replace(plane, sid, old, new, *, keep, now):
    """Inside the transaction that gives ``sid`` another name: the old one goes on until the new one is verified."""
    record = names(plane).get(sid) or {"key": sid, "serial": 1, "previous": []}
    back = next((p for p in record["previous"] if p["hostname"] == new), None)
    if back:        # the change is taken back
        store(plane.conn, sid, {**record, "key": back["key"], "since": back.get("since", now), "previous": []})
        return
    previous = record["previous"]
    if not previous and keep:
        previous = [{"hostname": old, "key": record["key"], "since": record.get("since", 0)}]
    serial = record["serial"] + 1
    store(plane.conn, sid, {"key": "%s.%d" % (sid, serial), "serial": serial, "since": now, "previous": previous})


def forget(conn, sid):
    from drlink_control_plane import published_name_record

    published_name_record(conn, KEY + sid, None)


def retire_previous(plane, sid, hostname) -> bool:
    """Withdraw the replaced name. ``hostname`` is the one that was verified in its place."""
    from drlink_control_db import NoOpMutation

    done = []

    def write():
        record = names(plane).get(sid)
        row = plane.conn.execute("SELECT name,public_hostname FROM published_services WHERE id=? AND released=0", (sid,)).fetchone()
        if not record or not record["previous"] or row is None or row["public_hostname"] != hostname:
            raise NoOpMutation("nothing to withdraw")
        store(plane.conn, sid, {**record, "previous": []})
        done.append(record["previous"][0]["hostname"])
        return {"entity": {"type": "published-service", "id": sid, "name": row["name"]},
                "operation": "hostname-replaced", "after": "%s only; %s is withdrawn" % (hostname, done[0])}

    try:
        plane._mutate("withdraw replaced hostname", "the new hostname is verified", write)
    except NoOpMutation:
        return False
    return bool(done)


def preview(plane, owner_id, name, hostname, *, config) -> dict:
    """What ``choose`` would answer now, for a person to look at. Nothing is taken."""
    from drlink_control_db import ControlPlaneError

    row = plane.conn.execute(
        "SELECT id,public_hostname,publication_intent_json FROM published_services WHERE client_id=? AND name=? COLLATE NOCASE "
        "AND released=0 AND publication_mode='fqdn'", (owner_id, name)).fetchone()
    if row is not None and hostname == "auto" and json.loads(row["publication_intent_json"]).get("hostname_intent") == "auto":
        return {"hostname": row["public_hostname"], "hostname_intent": "auto", "dns": {}}
    existing = row["id"] if row is not None else None
    try:
        reviewed = review(plane, owner_id, name, hostname, config=config, existing=existing)
        chosen, intent = choose(plane, owner_id, name, hostname=hostname, config=config, existing=existing, reviewed=reviewed)
    except ValueError as exc:
        raise ControlPlaneError(str(exc)) from exc
    verdict = reviewed.verdict(chosen)
    return {"hostname": chosen, "hostname_intent": intent,
            "dns": {"state": verdict["state"], "detail": verdict["detail"], "advice": advice(verdict, config)}}
