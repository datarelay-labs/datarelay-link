#!/usr/bin/env python3
"""What public DNS says about a published name, and nothing else.

The answer keeps apart what an operator has to treat differently: a name that
does not exist, one that points to another server, one that points only partly
here, and a DNS server that did not answer. Nothing here changes DNS. The hosts
file is not consulted, because no visitor uses it.
"""
from __future__ import annotations

import hashlib
import ipaddress
import secrets
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

A, CNAME, TXT, AAAA = 1, 5, 16, 28
TIMEOUT = 1.5
RESOLV_CONF = "/etc/resolv.conf"
# Every address belongs to this Server.
HERE = "HERE"
# No record at all / a record without any address.
NOT_SET, NO_ADDRESS = "NOT_SET", "NO_ADDRESS"
# Only addresses of other servers / some of each.
ELSEWHERE, PARTLY = "ELSEWHERE", "PARTLY"
NO_ANSWER, FAILED = "NO_ANSWER", "FAILED"
NOT_CHECKED = "NOT_CHECKED"
# The name is in use for something else.
TAKEN = frozenset({ELSEWHERE, PARTLY})
# Nothing is known, so nothing may be concluded.
UNKNOWN = frozenset({NO_ANSWER, FAILED, NOT_CHECKED})


def _address(text):
    """The canonical form of an IP address; None for anything else."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


class DnsError(Exception):
    def __init__(self, state, detail):
        super().__init__(detail)
        self.state = state


def nameservers(path=None) -> list:
    found = []
    try:
        for line in Path(path or RESOLV_CONF).read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and _address(parts[1].split("%", 1)[0]):
                found.append(parts[1])
    except OSError as exc:
        raise DnsError(FAILED, "the DNS configuration of this Server cannot be read: %s" % exc) from exc
    return found[:3] or ["127.0.0.1"]


def _question(name, kind, number):
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    # Recursion desired; one question; an OPT record allows long answers over UDP.
    return struct.pack("!HHHHHH", number, 0x0100, 1, 0, 0, 1) + labels + b"\0" + struct.pack("!HH", kind, 1) + (
        b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0))


def _name(data, at):
    labels, end, jumps = [], None, 0
    while True:
        size = data[at]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = at + 2
            at = struct.unpack("!H", data[at:at + 2])[0] & 0x3FFF
            jumps += 1
            if jumps > 32:
                raise ValueError("compression loop")
        elif size == 0:
            return ".".join(labels).lower(), end if end is not None else at + 1
        else:
            labels.append(data[at + 1:at + 1 + size].decode("ascii"))
            at += 1 + size


def _parse(data, number, name, kind):
    got, flags, questions, answers = struct.unpack("!HHHH", data[:8])
    if got != number or not flags & 0x8000 or questions != 1:
        raise ValueError("answer to another question")
    asked, at = _name(data, 12)
    if asked != name or struct.unpack("!HH", data[at:at + 4]) != (kind, 1):
        raise ValueError("answer to another question")
    at += 4
    records = []
    for _ in range(answers):
        owner, at = _name(data, at)
        rtype, _, _, size = struct.unpack("!HHIH", data[at:at + 10])
        at += 10
        if rtype == CNAME:
            records.append((owner, CNAME, _name(data, at)[0]))
        elif rtype in (A, AAAA) and size == (4 if rtype == A else 16):
            records.append((owner, rtype, str(ipaddress.ip_address(data[at:at + size]))))
        elif rtype == TXT:
            text, end, start = b"", at + size, at
            while start < end:
                text += data[start + 1:start + 1 + data[start]]
                start += 1 + data[start]
            records.append((owner, TXT, text.decode("utf-8", "replace")))
        at += size
    return flags, records


def _own_answer(data, number, name, kind):
    """The parsed answer; None when the packet is not an answer to this question."""
    try:
        return _parse(data, number, name, kind)
    except (ValueError, IndexError, struct.error, UnicodeError):
        return None


def _ask(server, name, kind, timeout):
    """One question to one server; truncated answers are read again over TCP."""
    number = secrets.randbelow(65536)
    packet = _question(name, kind, number)
    host = server.split("%", 1)[0]
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    until, answer = time.monotonic() + timeout, None
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.connect((server, 53))
        sock.send(packet)
        while answer is None:
            left = until - time.monotonic()
            if left <= 0:
                raise socket.timeout()
            sock.settimeout(left)
            answer = _own_answer(sock.recv(4096), number, name, kind)
    flags, records = answer
    if flags & 0x0200:
        with socket.create_connection((server, 53), timeout=timeout) as sock:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            stream = sock.makefile("rb")
            size = struct.unpack("!H", stream.read(2))[0]
            flags, records = _parse(stream.read(size), number, name, kind)
    return flags & 0x000F, records


def _query(name, kind, servers, timeout):
    problem = None
    for server in servers[:2]:
        try:
            code, records = _ask(server, name, kind, timeout)
        except socket.timeout:
            problem = problem or DnsError(NO_ANSWER, "DNS did not answer in time")
            continue
        except (OSError, ValueError, IndexError, struct.error, UnicodeError) as exc:
            problem = problem or DnsError(FAILED, "DNS cannot be reached: %s" % exc)
            continue
        if code in (0, 3):
            return code, records
        problem = DnsError(FAILED, "DNS refused the question (%s)" % {2: "SERVFAIL", 5: "REFUSED"}.get(code, "code %d" % code))
    raise problem or DnsError(FAILED, "no DNS server is configured")


def resolve(name, servers=None, timeout=TIMEOUT) -> dict:
    """Addresses of ``name`` and the aliases that led to them."""
    servers = servers or nameservers()
    aliases, addresses, exists = [], [], False

    def follow(kind):
        exists, aliases, current, seen = False, [], name, {name}
        for _ in range(9):
            code, records = _query(current, kind, servers, timeout)
            exists = exists or code == 0
            links = {owner: value for owner, rtype, value in records if rtype == CNAME}
            while current in links:
                current = links[current]
                if current in seen:
                    raise DnsError(FAILED, "the aliases of %s form a loop" % name)
                seen.add(current)
                if current not in aliases:
                    aliases.append(current)
            found = [value for owner, rtype, value in records if rtype == kind and owner == current]
            # A resolver normally follows aliases itself; otherwise go on from the last one.
            if found or not links or code != 0:
                return exists, aliases, found
        raise DnsError(FAILED, "%s has too many aliases" % name)

    with ThreadPoolExecutor(max_workers=2) as pool:
        for known, via, found in pool.map(follow, (A, AAAA)):
            exists = exists or known
            aliases += [a for a in via if a not in aliases]
            addresses += [a for a in found if a not in addresses]
    return {"exists": exists, "aliases": aliases, "addresses": addresses}


def texts(name, server, timeout=3.0) -> list:
    """TXT values of ``name`` as one particular name server gives them."""
    _, records = _query(name, TXT, [server], timeout)
    return [value for _, rtype, value in records if rtype == TXT]


def local_addresses() -> set:
    """Addresses of this host that a name may point to, besides its public one."""
    import json
    import subprocess

    try:
        done = subprocess.run(["ip", "-j", "address", "show", "scope", "global"], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=5, check=False)
        return {info["local"] for link in json.loads(done.stdout or b"[]") for info in link.get("addr_info", [])
                if info.get("local")}
    except (OSError, ValueError, subprocess.SubprocessError, KeyError):
        return set()


def server_addresses(config, resolver=None) -> set:
    """Where visitors reach this Server: its configured public address, and its own."""
    found, public, problem = set(local_addresses()), set(), None
    for key in ("public_host", "public_ip"):
        value = str(config.get(key) or "").strip().strip("[]").rstrip(".").lower()
        if _address(value):
            public.add(_address(value))
        elif value:
            try:
                public.update((resolver or resolve)(value)["addresses"])
            except (DnsError, UnicodeError) as exc:
                problem = DnsError(FAILED, "the public name %s of this Server cannot be resolved: %s" % (value, exc))
    if problem and not public:
        raise problem
    return found | public


def classify(answer, here) -> tuple:
    """(state, explanation) of a resolver answer for a Server with addresses ``here``."""
    via = " (alias of %s)" % answer["aliases"][-1] if answer["aliases"] else ""
    if not answer["addresses"]:
        if answer["aliases"]:
            return NOT_SET, "DNS has an alias to %s, which has no address" % answer["aliases"][-1]
        return (NO_ADDRESS, "DNS knows the name, but it has no A or AAAA record") if answer["exists"] else (
            NOT_SET, "DNS has no record for this name")
    mine = [a for a in answer["addresses"] if a in here]
    other = [a for a in answer["addresses"] if a not in here]
    if not other:
        return HERE, "DNS points to this Server: %s%s" % (", ".join(mine), via)
    if mine:
        return PARTLY, "DNS points to this Server (%s) and also to %s%s" % (", ".join(mine), ", ".join(other), via)
    return ELSEWHERE, "DNS points to another server: %s%s" % (", ".join(other), via)


class Lookup:
    """Names judged for one Server. Safe to use from several threads."""

    def __init__(self, here, servers=None, timeout=TIMEOUT, resolver=None, unsure=None):
        """``unsure`` says why ``here`` may lack an address of this Server."""
        self.here, self.servers, self.timeout, self.resolver, self.unsure = set(here), servers, timeout, resolver, unsure

    def __call__(self, name) -> dict:
        result = {"name": name, "aliases": [], "addresses": []}
        try:
            answer = self.resolver(name) if self.resolver else resolve(name, self.servers, self.timeout)
        except DnsError as exc:
            return {**result, "state": exc.state, "detail": str(exc)}
        state, detail = classify(answer, self.here)
        if self.unsure and state in TAKEN:
            state, detail = FAILED, "DNS points to %s, but %s" % (", ".join(answer["addresses"]), self.unsure)
        return {**result, "aliases": answer["aliases"], "addresses": answer["addresses"], "state": state, "detail": detail}

    def many(self, names) -> dict:
        names = list(dict.fromkeys(names))
        if not names:
            return {}
        with ThreadPoolExecutor(max_workers=min(8, len(names))) as pool:
            return dict(zip(names, pool.map(self, names)))

    def wildcard(self, domain) -> dict:
        """What a name that nobody registered under ``domain`` resolves to."""
        return {**self(self.unclaimed(domain)), "name": "*." + domain}

    @staticmethod
    def unclaimed(domain) -> str:
        return "drlink-check-%s.%s" % (hashlib.sha256(domain.encode()).hexdigest()[:10], domain)


def for_server(root=None, config=None):
    """The Lookup of an installed Server; None where there is no public DNS to ask (tests, previews)."""
    from frp_server_config import load_config

    if str(root or "/") != "/":
        return None
    config = config if config is not None else load_config(Path(root or "/") / "etc/drlink/config.json")
    try:
        return Lookup(server_addresses(config))
    except DnsError as exc:
        return Lookup(local_addresses(), unsure=str(exc))


def required_records(domain, config) -> list:
    """The one DNS entry an operator makes for all published names."""
    here, records = set(), []
    for key in ("public_host", "public_ip"):
        value = str(config.get(key) or "").strip().strip("[]").rstrip(".")
        if not value:
            continue
        try:
            here.add(ipaddress.ip_address(value))
        except ValueError:
            records.append("*.%s.  CNAME  %s." % (domain, value.lower()))
            break
    if records:
        return records
    return ["*.%s.  %s  %s" % (domain, "A" if a.version == 4 else "AAAA", a) for a in sorted(here, key=str)] or [
        "*.%s.  A  <public address of this Server>" % domain]
