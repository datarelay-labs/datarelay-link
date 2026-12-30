#!/usr/bin/env python3
"""Where was a failed connection of the soak lost: on the network, or at the Server?

soak-failure-cause.py DIR FAILURES.tsv SERVER : DIR holds <alias>.syn, what tcpdump saw of the first packets of each
connection on that host. One line for each failure. It explains a failure and never excuses it: the soak has failed.
A request keeps its sequence number on the way, so both recordings are matched by it, also behind a router.
"""
import re
import sys
from pathlib import Path

LINE = re.compile(r"^(\d+\.\d+) .*?IP6? (\S+) > (\S+): Flags \[(S\.?)\], seq (\d+)(?:, ack (\d+))?")


def flows(path):
    """Sequence number of the request -> when, from where, how often it was seen and how often it was answered."""
    found = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return found
    for at, source, target, flags, seq, ack in (m.groups() for m in map(LINE.match, lines) if m):
        request = flags == "S"
        flow = found.setdefault(int(seq) if request else (int(ack or 0) - 1) % 2**32,
                                {"first": float(at), "source": source if request else target, "asked": 0, "answered": 0})
        flow["asked" if request else "answered"] += 1
    return found


def cause(started, client, server):
    mine = {seq: flow for seq, flow in client.items() if flow["asked"] and started - 2 <= flow["first"] <= started + 8}
    if not mine:
        return "UNKNOWN the host recorded no request at that time"
    seq, flow = min(mine.items(), key=lambda item: item[1]["answered"])
    there = server.get(seq)
    if flow["answered"]:
        return "SERVER the connection was made, so the Server or the service behind it did not answer in time"
    if there is None or not there["asked"]:
        if not any(started - 2 <= other["first"] <= started + 30 for other in server.values()):
            return "UNKNOWN the Server recorded nothing at that time"
        if not any(other["answered"] and known in server for known, other in client.items()):
            return "UNKNOWN the recordings cannot be matched: the network changes sequence numbers"
        return "NETWORK the request did not reach the Server (sent %d times)" % flow["asked"]
    seen = "seen as %s: %d requests, %d answers" % (there["source"].rstrip(":"), there["asked"], there["answered"])
    if there["answered"]:
        return "NETWORK the answer of the Server did not come back (%s)" % seen
    return "SERVER the request arrived and was not answered (%s)" % seen


def main():
    folder, failures, server = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    at_server = flows(folder / (server + ".syn"))
    for row in failures.read_text(encoding="utf-8").splitlines()[1:]:
        utc, host, _answer, _direct, started = (row.split("\t") + [""] * 5)[:5]
        told = cause(float(started), flows(folder / (host + ".syn")), at_server) if started else "UNKNOWN no start time"
        print("%s %s %s" % (utc, host, told))


if __name__ == "__main__":
    main()
