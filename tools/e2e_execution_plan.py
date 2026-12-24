#!/usr/bin/env python3
"""Machine-readable execution plan of the CLI and Full User E2E contracts.

One row per original scenario: wave, Server lock, platform cells, fixtures,
predecessors, planned minutes and recovery class. The ledger tools read this
plan, so a criterion cannot pass on one Linux host when Windows and macOS are
required, and a Server lock is the same in the document and in the tool.

Nothing here contacts a host. Minutes are planning estimates, never a time
limit and never evidence. The original scenario body stays authoritative: a
cell is the minimum coverage of an assertion, not a reduction of it.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs"

# --- Server lock -----------------------------------------------------------
# S    several lanes at once, each with its own namespaced resources
# IA   as S, but alone on the Internet Access policy of that Server
# EN   as S, but alone on the enrollment capacity (10 unused tickets)
# X    alone on the Server
# D    alone on a Server that may be reinstalled: the recovery Server when the
#      owner assigned one, otherwise the functional Server
# M    MCP Server lane of the full profile
LOCKS = {"S", "IA", "EN", "X", "D", "M"}
# A shared lane that depends on one of these planes takes it shared, so an
# exclusive owner of the plane keeps it away.
PLANE = {"IA": "ia", "EN": "enroll"}
USES_PLANE = {"O-002": ("enroll", "ia"), "O-003": ("enroll",), "S-023": ("enroll", "ia"),
              "O-011": ("enroll", "ia"), "O-009": ("ia",)}

# --- Platform cells --------------------------------------------------------
# l any Linux, a apt family, r rpm family, w Windows, m macOS,
# P every platform of the registered estate, - Server only
FAMILY = {"l": "linux", "a": "linux-apt", "r": "linux-rpm", "w": "windows", "m": "macos"}
APT = ("ubuntu", "debian")
RPM = ("rocky", "amazon")

# --- Fixtures that a host reset cannot create ------------------------------
FIXTURE = {
    "proxy": "dev-drproxy lane: customer HTTP CONNECT proxy, without and with login",
    "zone": "test DNS zone: one wildcard record and one A record that point at the functional Server",
    "cf-token": "Cloudflare API token limited to that test zone",
    "offsite": "client outside the network of the functional Server",
    "baseline": "2.4 development baseline package named in VERSION_POLICY.md",
    "mcp": "MCP Server with public TLS",
    "ai-client": "real AI client with an owner at the consent page",
    "plugin": "optional ChatGPT Plugin stack",
}
OWNER_FIXTURES = {"zone", "cf-token", "ai-client", "plugin"}

PLAN_TEXT = """
# id   wave close lock cells   linux after                core cell cases class
U-013  W0  W8  S   l,w,m      1 O-001                     45 25 0 read
O-001  W0  W0  S   l,w,m      1 -                         30 15 0 read
O-012  W0  W0  S   l,w,m      1 -                         12  8 0 read
S-006  W0  W0  S   l,w,m      1 O-012                     15 10 0 read
U-001  W1  W1  S   l,w,m      2 O-002                     30 20 0 object
U-009  W1  W1  X   l,w,m      1 O-002                     60 30 0 web
O-002  W1  W1  S   P          1 -                         45 20 0 enroll
O-003  W1  W1  EN  l,w        2 O-002                     45 15 0 enroll
A-001  W1  W1  S   l          1 O-002                     40  0 0 object
A-012  W1  W1  EN  l          2 O-002                     60  0 0 enroll
S-023  W1  W1  S   l,w,m      1 O-002                     25 20 0 enroll
C-001  W1  W1  X   P          1 O-002                     30  0 0 fleet
C-002  W1  W1  X   P          1 O-002                     50  0 0 enroll
U-002  W2  W2  S   l,w,m      2 U-001                     55 30 0 object
U-004  W2  W2  S   l,w        2 U-001                     40 25 0 object
U-005  W2  W2  S   l,w        2 U-001                     25 15 0 object
U-010  W2  W2  S   l,w        1 O-001                     50 25 0 object
O-004  W2  W2  S   l,w,m      1 U-001                     60 35 0 object
O-006  W2  W2  S   l,w,m      1 U-001                     35 25 0 agent
O-007  W2  W2  S   l,w,m      1 U-001                     40 25 0 object
O-013  W2  W2  S   l          1 U-001                     40  0 0 object
O-014  W2  W2  X   l          1 O-013                     45  0 0 object
O-015  W2  W2  S   l,w        1 O-001                     35 20 0 object
A-010  W2  W2  X   -          1 O-013                     40  0 0 object
A-013  W2  W2  X   l          1 U-005                     40  0 0 pool
S-002  W2  W2  S   l          1 -                         30  0 0 object
S-013  W2  W2  X   l          1 A-013                     45  0 0 pool
S-014  W2  W2  S   l          1 -                         40  0 0 object
S-018  W2  W2  X   l          1 A-010                     40  0 0 object
S-020  W2  W2  X   l          1 S-013                     25  0 0 pool
C-003  W2  W2  X   P          1 C-001                     40  0 0 fleet
C-010  W2  W2  X   P          1 C-001                     35  0 0 fleet
U-003  W3  W3  X   l          2 U-001                     55  0 0 policy
U-006  W3  W3  IA  a,r        1 -                         75 40 0 policy
U-012  W3  W3  IA  l,w,m      1 U-006                     70 35 0 policy
A-002  W3  W3  S   -          1 -                         30  0 0 object
A-003  W3  W3  S   l          1 -                         30  0 0 object
A-004  W3  W3  X   l          2 U-003                     50  0 0 policy
A-005  W3  W3  IA  l          2 -                         55  0 0 policy
A-007  W3  W3  S   l          1 A-002,A-003               35  0 0 object
S-001  W3  W3  X   l          2 U-003,A-005               15  0 0 policy
C-005  W3  W3  IA  a,r        4 U-006                     40  0 0 policy
C-007  W3  W3  X   P          1 C-004                     45  0 0 fleet
A-018  W4  W4  X   l,w,m      1 U-009                     80 35 0 web
S-017  W4  W4  X   l,w        1 A-018                    120 25 0 web
U-008  W5  W5  X   l,w,m      1 U-001                     40 25 0 outage
O-005  W5  W5  X   l,w        1 O-004                     40 20 0 outage
S-007  W5  W5  X   l          1 O-005                     25  0 0 outage
S-008  W5  W5  S   l,w,m      2 U-001                     45 30 0 agent
S-009  W6  W6  D   l          1 U-001                     40  0 0 rebuild
S-011  W5  W5  S   l          1 O-004                     35  0 0 agent
S-012  W5  W5  S   l          1 O-004                     30  0 0 agent
S-015  W5  W5  X   l,w        2 U-002                     70 30 0 outage
S-021  W6  W6  D   l          1 S-009                     50  0 0 rebuild
S-022  W5  W5  S   l,w        2 U-002                     50 30 0 object
S-024  W5  W5  X   l,w,m      1 U-010                     90 30 0 object
S-025  W6  W8  X   l,w        1 S-024                     90 30 0 object
C-004  W5  W5  X   P          1 C-003                     50  0 0 fleet
C-008  W5  W5  X   P          1 C-004                     40  0 0 fleet
C-009  W5  W5  X   P          1 C-008                     45  0 0 fleet
C-011  W5  W5  X   l          4 C-003                     60  0 0 pool
C-014  W5  W5  X   P          1 C-004                     45  0 0 fleet
C-015  W5  W5  X   P          1 C-014                     75  0 0 fleet
O-008  W6  W6  S   l,w,m      1 -                         20 12 0 read
O-009  W6  W6  S   a,r,w,m    1 O-002                     40 25 0 agent
O-010  W6  W6  S   P          1 U-001                     15 12 0 agent
O-011  W6  W6  S   a,r,w,m    1 O-010                     35 25 0 enroll
A-008  W6  W6  X   l          1 A-004                     40  0 0 object
A-009  W6  W6  D   l          1 A-008                     90  0 0 rebuild
A-011  W6  W6  X   l,w        1 -                         50 20 0 agent
A-014  W6  W6  X   -          1 A-002                     30  0 0 object
A-015  W6  W6  D   l          1 A-009                    100  0 0 rebuild
A-017  W6  W6  X   -          1 A-014                     40  0 0 object
A-019  W6  W6  D   a,r,w,m    2 O-009                    110 35 0 rebuild
A-020  W6  W6  D   l,w,m      1 A-019                    120 40 0 rebuild
S-010  W6  W6  D   -          1 A-009                     45  0 0 rebuild
C-012  W6  W6  X   P          1 O-010                     35  0 0 fleet
C-013  W6  W6  X   P          1 O-009                     50  0 0 fleet
P-001  W7  W7  X   l          2 U-002                     15  0 4 load
P-002  W7  W7  X   l          2 P-001                     10  0 2 load
P-003  W7  W7  X   l          2 P-001                      5  0 2 load
P-004  W7  W7  X   l          2 P-001                      5  0 1 load
P-005  W7  W7  X   l          2 P-001                     15  0 3 load
P-006  W7  W7  X   l          2 P-001                     15  0 3 load
P-007  W7  W7  X   l          2 P-001                     10  0 4 load
P-008  W7  W7  X   l          2 P-002                     10  0 1 load
P-009  W7  W7  X   P          1 C-004                     20  0 3 load
P-010  W7  W7  X   l          2 U-006                     15  0 3 load
P-012  W7  W7  X   P          1 C-008                     30  0 1 load
P-013  W7  W7  X   P          1 P-008                     75  0 0 load
P-014  W7  W7  D   l          2 A-009                     45  0 1 load
P-015  W7  W7  X   P          1 P-009                     15  0 3 load
P-016  W7  W7  X   P          1 P-015                     10  0 1 load
P-017  W7  W7  X   P          1 C-009                     60  0 0 load
P-018  W7  W7  X   P          1 P-013                      0  0 0 load
P-019  W7  W7  X   P          1 P-013                    480  0 0 load
P-020  W7  W7  X   l          2 P-002                     20  0 5 load
P-021  W7  W7  X   l          3 P-005                     25  0 2 load
P-022  W7  W7  X   P          1 P-015                     15  0 1 load
P-023  W7  W7  X   P          1 P-022                     30  0 2 load
P-024  W7  W7  X   P          1 P-013                     30  0 3 load
A-016  W8  W8  S   l,w,m      1 U-013                     40 15 0 read
U-007  W3  W3  M   l          1 A-006                     60  0 0 ai
U-011  W3  W3  M   l,w,m      1 U-007                     80 40 0 ai
A-006  W3  W3  M   l          1 -                        120  0 0 ai
C-006  W3  W3  M   l          3 U-007                     40  0 0 ai
P-011  W7  W7  M   l          3 C-006                     20  0 5 ai
X-001  W8  W8  M   l          1 U-007                     10  0 0 ai
X-002  W8  W8  M   l          1 X-001                     10  0 0 ai
X-003  W8  W8  M   l          1 X-002                     30  0 0 ai
X-004  W8  W8  M   l          1 X-003                     20  0 0 ai
X-005  W8  W8  M   l          1 X-004                     25  0 0 ai
X-007  W8  W8  M   l          1 X-005                     10  0 0 ai
X-008  W8  W8  M   l          1 X-003                     30  0 0 ai
X-009  W8  W8  M   l          1 X-008                     25  0 0 ai
X-010  W8  W8  M   l          1 X-005                     40  0 0 ai
DA-01  W3  W3  X   -          1 O-001                     50  0 0 ai
DA-02  W3  W3  X   -          1 DA-01                     40  0 0 ai
DA-03  W3  W3  S   -          1 O-001                     25  0 0 ai
DA-04  W3  W3  X   l          1 DA-02,DA-03               45  0 0 ai
DA-05  W3  W3  X   l          2 DA-04,A-001               45  0 0 ai
DA-06  W3  W3  X   l,w,m      1 DA-04                     40 20 0 ai
DA-07  W6  W6  X   l          1 DA-06,A-019               35  0 0 ai
DA-08  W3  W3  X   l          1 DA-06                     30  0 0 ai
DA-09  W6  W6  D   l          1 DA-05,A-009               45  0 0 ai
DA-10  W3  W3  X   -          1 DA-05,DA-08               30  0 0 ai
"""

# Criteria whose platforms or fixtures differ from their scenario row.
CELLS = {
    "U-009.01": "-", "U-009.02": "-", "A-018.01": "-", "A-018.04": "l", "A-018.05": "l",
    "A-012.01": "-", "O-003.02": "-", "O-008.01": "-", "S-006.01": "-", "O-012.01": "-",
    "O-015.01": "-", "S-017.01": "l", "S-017.02": "l", "S-017.05": "-", "S-017.06": "l",
    "U-002.04": "l,w,m", "O-002.04": "w,l", "O-014.05": "l", "A-011.01": "-", "A-011.02": "-",
    "A-011.03": "-", "A-011.04": "l,w", "A-019.01": "l", "A-019.04": "l", "A-020.04": "l",
    "A-020.05": "l", "A-015.04": "l,w", "U-012.01": "l", "U-012.02": "l", "U-012.03": "l",
    "U-012.04": "l", "S-024.05": "l", "S-024.06": "l", "S-024.08": "l", "S-025.04": "-",
    "S-025.07": "-", "S-015.03": "l", "A-016.01": "-", "A-016.02": "-",
    "U-013.05": "-", "O-005.03": "l", "C-004.03": "l,w", "P-018.02": "-", "P-022.02": "-",
}
NEEDS = {
    "U-006.05": "proxy", "U-012.05": "proxy", "O-002.04": "proxy",
    "A-018.04": "zone,offsite", "A-018.05": "zone", "S-017.05": "zone,cf-token",
    "S-017.06": "zone", "S-017.07": "zone,offsite", "U-002.04": "zone", "C-004.03": "zone",
    "P-024.09": "zone", "A-019.01": "baseline", "A-019.02": "baseline", "A-019.03": "baseline",
    "A-019.04": "baseline", "A-020.05": "baseline", "C-013.01": "baseline", "O-009.02": "baseline",
    "DA-02": "ai-client", "DA-07": "baseline",
}
SCENARIO_NEEDS = {"U-007": "mcp,ai-client", "U-011": "mcp,ai-client", "A-006": "mcp,ai-client",
                  "C-006": "mcp,ai-client", "P-011": "mcp",
                  **{f"X-{n:03d}": "mcp,ai-client,plugin" for n in (1, 2, 3, 4, 5, 7, 8, 9, 10)}}

# Before / done / after an interruption, by the kind of state a scenario changes.
CLASS = {
    "read": ("Installed candidate, its version output recorded in the first action.",
             "Every screen and error recorded with its exit code; state revision unchanged.",
             "Read the revision again and continue at the first command without a receipt."),
    "object": ("A free namespace prefix; revision noted.",
               "Three create-edit-disable-enable-delete cycles, a refused invalid input, real traffic, and no object with the prefix left.",
               "List objects with the prefix. Complete or delete the open one, then repeat only the open cycle."),
    "enroll": ("A clean Agent host and free ticket capacity.",
               "Two fresh enrollments and one refused reuse, real SSH traffic, unused tickets revoked.",
               "Revoke unused tickets, remove a half-enrolled host on both sides, repeat that enrollment only."),
    "agent": ("One enrolled Agent with a HEALTHY service; separate SSH path to the host.",
              "Three rounds with the same identity and public port, first successful connection timed.",
              "Start the Agent through the CLI, wait for HEALTHY, repeat the interrupted round only."),
    "policy": ("Two client addresses that the Server sees as different; policy state noted.",
               "Allowed and refused real connections for each state, then the starting policy.",
               "Reset the policy of the plane, confirm the default result with a real connection, repeat the open state."),
    "pool": ("No other lane allocates ports; range read from the product.",
             "Maximum, maximum + 1 refused, one freed and reused, starting count restored.",
             "Delete ports with the prefix until the starting count is back, repeat from the open step."),
    "web": ("Hostname settings noted; fixtures of the row present.",
            "Each name resolved and opened by a real client, refusals proven, settings for the next scenario set and read back.",
            "Read hostname, move and certificate status. Cancel an open move or finish it, then continue at the open name."),
    "outage": ("Working traffic on every protocol of the row; service start command known.",
               "Two outages with recovery, same ports, unrelated paths measured during the outage.",
               "Start the stopped side, wait for synchronization, discard only the interrupted outage."),
    "fleet": ("Every registered platform enrolled with one working service.",
              "Three rounds with overlapping timestamps and a result for each host.",
              "Bring the fleet back to connected, repeat the interrupted round. A sleeping host keeps its own cell open."),
    "rebuild": ("A Server that may be reinstalled; its Agents listed; candidate package at hand.",
                "Failure injected, stated truthfully, recovered with public commands, traffic after recovery.",
                "Read rollback and update status first. If the product cannot recover, record FAIL, reinstall the candidate and continue at the next failure."),
    "load": ("Direct baseline and working paths; nothing else on the Server.",
             "60 s warm-up and three 300 s windows for each case, receiver-side integrity, CPU, memory and descriptors, recovery.",
             "Stop generators by recorded process id. Repeat only the window that was cut; a soak restarts from zero."),
    "ai": ("Isolated AI identities; policy state noted.",
           "Allowed and refused result for each rule, revocation effective, only owned identities removed.",
           "Disable the owned rules, list pending requests, continue at the first cell without a receipt."),
}

WARMUP_MIN, STEADY_MIN, SAMPLES = 1, 5, 3
CASE_MIN = WARMUP_MIN + STEADY_MIN * SAMPLES
SHARED_LANES = 4
WAVES = {
    "W0": "First contact: discovery, roles, wrong place, help",
    "W1": "Connect hosts: every enrollment path and platform",
    "W2": "Publish services: objects, services, bundles, ports",
    "W3": "Control access: both directions, expiry, AI administration",
    "W4": "Names and certificates: domain, DNS, TLS, moves",
    "W5": "Incidents: outages, races, whole fleet",
    "W6": "Maintenance: update, rollback, restore, reboot, uninstall",
    "W7": "Load: baseline, tiers, mixed load, one-hour soak",
    "W8": "Close: traceability, remaining cells, external clients",
}
# Aliases that repository documents already name. Addresses, accounts and
# routes stay in the owner-private inventory.
ESTATE = {
    "frp-e2e-server": "server", "frp-e2e-ubuntu22": "ubuntu-22.04", "frp-e2e-ubuntu24": "ubuntu-24.04",
    "frp-e2e-ubuntu26": "ubuntu-26.04", "frp-e2e-debian12": "debian-12", "frp-e2e-debian13": "debian-13",
    "frp-e2e-rocky8": "rocky-linux-8.10", "frp-e2e-rocky9": "rocky-linux-9",
    "frp-e2e-al2023": "amazon-linux-2023", "frp-e2e-windows": "windows-10", "frp-e2e-macos": "macos-arm64",
}


def _parse():
    rows = {}
    for line in PLAN_TEXT.strip().splitlines():
        if line.startswith("#"):
            continue
        sid, wave, close, lock, cells, linux, after, core, cell, cases, kind = line.split()
        if sid in rows or lock not in LOCKS or kind not in CLASS:
            raise ValueError("invalid execution plan row: " + line)
        rows[sid] = {"wave": wave, "close": close, "lock": lock, "cells": cells, "linux": int(linux),
                     "after": [] if after == "-" else after.split(","), "core": int(core),
                     "cell": int(cell), "cases": int(cases), "class": kind}
    return rows


PLAN = _parse()


def server_resources(sid):
    """Lock mode of the Server and of its planes for one scenario."""
    lock = PLAN[sid]["lock"]
    planes = {name: "shared" for name in USES_PLANE.get(sid, ())}
    if lock in PLANE:
        planes[PLANE[lock]] = "exclusive"
    return ("shared" if lock in {"S", "IA", "EN"} else "exclusive"), planes


def rebuilds_server(sid):
    return PLAN[sid]["lock"] == "D"


def host_cells(row):
    """Platform cells that one inventory row can prove."""
    profile = row.get("profile") or ""
    if row.get("platform_kind") == "windows":
        return {"windows", "platform:" + profile}
    if row.get("platform_kind") == "macos":
        return {"macos", "platform:" + profile}
    if row.get("platform_kind") != "linux":
        return set()
    cells = {"linux"}
    if row.get("network_scope") != "independent-external":
        cells.add("platform:" + profile)
    if profile.startswith(APT):
        cells.add("linux-apt")
    if profile.startswith(RPM):
        cells.add("linux-rpm")
    return cells


def required_cells(cid, hosts):
    """Return (cells to prove, cells for which no host is registered)."""
    sid = cid.split(".")[0]
    if sid not in PLAN:
        return [], []
    spec = CELLS.get(cid, PLAN[sid]["cells"])
    known = set().union(*[host_cells(h) for h in hosts]) if hosts else set()
    if spec == "-":
        return [], []
    if spec == "P":
        wanted = sorted(c for c in known if c.startswith("platform:"))
        missing = sorted({"windows", "macos", "linux-apt", "linux-rpm"} - known)
        return wanted, missing
    wanted = [FAMILY[c] for c in spec.split(",")]
    return [c for c in wanted if c in known], [c for c in wanted if c not in known]


def needs(cid):
    text = NEEDS.get(cid) or SCENARIO_NEEDS.get(cid.split(".")[0], "")
    return [x for x in text.split(",") if x]


def minutes(sid):
    """Planned minutes: main lane, each further platform."""
    row = PLAN[sid]
    return row["core"] + row["cases"] * CASE_MIN, row["cell"]


def validate(scenario_ids, criteria):
    """Fail on any gap between the contract, the catalog and this plan."""
    planned = {s for s in PLAN if not s.startswith("DA-")}
    if planned != set(scenario_ids):
        raise ValueError("plan and contract differ: %s" % sorted(planned ^ set(scenario_ids)))
    unknown = [c for c in [*CELLS, *NEEDS] if c not in criteria and c not in PLAN]
    if unknown:
        raise ValueError("plan names unknown criteria: %s" % unknown)
    for name in {n for cid in [*NEEDS, *SCENARIO_NEEDS] for n in needs(cid)}:
        if name not in FIXTURE:
            raise ValueError("unknown fixture: " + name)
    order = {}

    def depth(sid, path=()):
        if sid in path:
            raise ValueError("dependency cycle: " + " > ".join([*path, sid]))
        if sid not in PLAN:
            raise ValueError("unknown predecessor: " + sid)
        if sid not in order:
            order[sid] = 1 + max([depth(p, (*path, sid)) for p in PLAN[sid]["after"]], default=0)
        return order[sid]
    for sid, row in PLAN.items():
        depth(sid)
        if row["close"] < row["wave"]:
            raise ValueError("scenario closes before it starts: " + sid)
    return order


# --- schedule --------------------------------------------------------------
def estate_hosts():
    return [{"ssh_alias": a, "profile": p, "role": "agent" if p[0] in "udra" else "native-agent",
             "platform_kind": "windows" if p.startswith("win") else "macos" if p.startswith("mac") else "linux"}
            for a, p in ESTATE.items() if p != "server"]


def segments(sid, hosts):
    """Work packages of one scenario. Shared scenarios split by platform."""
    row = PLAN[sid]
    main, cell = minutes(sid)
    linux = [h["ssh_alias"] for h in hosts if h["platform_kind"] == "linux"]
    wanted, _missing = required_cells(sid, hosts)
    if row["cells"] == "P" and row["lock"] != "S":
        return [{"sid": sid, "min": main, "need": [[h["ssh_alias"]] for h in hosts]}]
    if row["cells"] == "-":
        return [{"sid": sid, "min": main, "need": []}]
    groups = [[h["ssh_alias"] for h in hosts if c in host_cells(h)] for c in wanted]
    if row["lock"] in {"X", "D", "M"}:
        extra = [linux] * max(0, row["linux"] - sum(1 for g in groups if set(g) <= set(linux)))
        return [{"sid": sid, "min": main + (cell if len(groups) > 1 else 0), "need": groups + extra}]
    first = {"sid": sid, "min": main, "need": [groups[0]] + [linux] * (row["linux"] - 1)}
    return [first] + [{"sid": sid, "min": cell or main, "need": [g]} for g in groups[1:]]


def simulate(ids, hosts, recovery_server=False, lanes=SHARED_LANES):
    """Greedy schedule with the same locks the lease tool enforces."""
    todo = [s for sid in ids for s in segments(sid, hosts)]
    rank = {}

    def tail(sid):
        if sid not in rank:
            rank[sid] = sum(minutes(sid)) + max([tail(o) for o in ids if sid in PLAN[o]["after"]], default=0)
        return rank[sid]
    todo.sort(key=lambda s: (-tail(s["sid"]), s["sid"], -s["min"]))
    left = {}
    for s in todo:
        left[s["sid"]] = left.get(s["sid"], 0) + 1
    clock, running, done, log, used = 0, [], set(), [], {}

    def fits(task):
        lock = PLAN[task["sid"]]["lock"]
        server = "R" if lock == "D" and recovery_server else "M" if lock == "M" else "F"
        mode, planes = server_resources(task["sid"])
        mine = [r for r in running if r["server"] == server]
        if mode == "exclusive" and mine or any(r["mode"] == "exclusive" for r in mine):
            return None
        if mode == "shared" and len(mine) >= lanes:
            return None
        for name, want in planes.items():
            if any(name in r["planes"] and "exclusive" in (want, r["planes"][name]) for r in mine):
                return None
        busy = {h for r in running for h in r["hosts"]}
        chosen = []
        for group in sorted(task["need"], key=len):
            free = [h for h in group if h not in busy and h not in chosen]
            if not free:
                return None
            chosen.append(min(free, key=lambda h: used.get(h, 0)))
        return {**task, "server": server, "mode": mode, "planes": planes, "hosts": chosen}
    while todo or running:
        for task in list(todo):
            if any(p in left and p not in done for p in PLAN[task["sid"]]["after"]):
                continue
            slot = fits(task)
            if slot:
                slot["start"], slot["end"] = clock, clock + task["min"]
                running.append(slot)
                for h in slot["hosts"]:
                    used[h] = used.get(h, 0) + task["min"]
                log.append(slot)
                todo.remove(task)
        if not running:
            raise ValueError("no host set can run: " + ", ".join(sorted({t["sid"] for t in todo})))
        clock = min(r["end"] for r in running)
        for r in [r for r in running if r["end"] <= clock]:
            running.remove(r)
            left[r["sid"]] -= 1
            if not left[r["sid"]]:
                done.add(r["sid"])
    alone = sum(t["min"] for t in log if t["mode"] == "exclusive" and t["server"] == "F")
    serial = sum(t["min"] for t in log)
    return {"minutes": clock, "server_alone_minutes": alone, "serial_minutes": serial, "log": log}


def cli_ids(companion=True, soak=False):
    out = [s for s, r in PLAN.items() if r["lock"] != "M" and (soak or s != "P-019")]
    return [s for s in out if companion or not s.startswith("DA-")]


# --- commands --------------------------------------------------------------
def next_work(root):
    """Continuations first, then scenarios whose predecessors have a result."""
    import cli_only_e2e_inventory as cli
    import e2e_scenario_lifecycle as life
    if not life.path(root).exists():
        raise ValueError("next needs a run with a frozen host inventory")
    full = not cli.ledger_path(root).exists()
    rows = {} if full else {r["SCENARIO_ID"]: r for r in cli.read_ledger(root)}
    plan = None if full else cli.read_criteria(root)
    with life.transaction(root) as (state, _frozen):
        active, waiting = dict(state["sessions"]), dict(state.get("suspended", {}))
        in_run = set(state["plan"])
        frozen_cells = {sid: rule.get("cells", {}) for sid, rule in state["plan"].items()}
    final = {h["scenario_id"]: h["result"] for h in state["history"] if h["result"] != "SUSPENDED"}
    out = []
    for sid in sorted(in_run, key=lambda s: (s not in active, s not in waiting, PLAN[s]["wave"], s)):
        if sid in final and sid not in active and sid not in waiting:
            continue
        if sid == "P-019" and not full and rows[sid]["PERFORMANCE_PROFILE"] != cli.OPTIONAL_SELECTED:
            continue
        open_cells = frozen_cells[sid] if full else {
            cid: cli.open_cells(item) for cid, item in plan["results"].items()
            if cid.startswith(sid + ".") and item["result"] == "NOT_RUN"}
        before = [p for p in PLAN[sid]["after"] if p in in_run and p not in final]
        place = life.available(root, sid)
        out.append({
            "scenario_id": sid, "wave": PLAN[sid]["wave"],
            "state": "ACTIVE" if sid in active else "CONTINUE" if sid in waiting else
                     "WAITS_FOR" if before else "READY",
            "waits_for": before, "continuation": waiting.get(sid, {}).get("continuation", ""),
            "failed_predecessors": [p for p in PLAN[sid]["after"] if str(final.get(p, "")).startswith("FAIL")],
            "open": open_cells, "lock": PLAN[sid]["lock"], "minutes": minutes(sid),
            "fixtures": sorted({n for cid in [*open_cells, sid] for n in needs(cid)}),
            "free_hosts": place["free"], "busy_hosts": place["busy_or_cleanup"]})
    return out


def pace(root):
    """Measured lease time against the plan, and what that means for the rest."""
    import datetime as dt
    import cli_only_e2e_inventory as cli
    import e2e_scenario_lifecycle as life
    with life.transaction(root) as (state, _frozen):
        history, in_run = list(state["history"]), set(state["plan"])
    actual = {}
    for h in history:
        span = dt.datetime.fromisoformat(h["ended_utc"]) - dt.datetime.fromisoformat(h["started_utc"])
        actual[h["scenario_id"]] = actual.get(h["scenario_id"], 0) + span.total_seconds() / 60
    closed = {h["scenario_id"] for h in history if h["result"] != "SUSPENDED"}
    optional = {r["SCENARIO_ID"] for r in cli.read_ledger(root)
                if r["SCENARIO_ID"] == "P-019" and r["PERFORMANCE_PROFILE"] != cli.OPTIONAL_SELECTED}
    planned = sum(sum(minutes(s)) for s in closed)
    rest = [s for s in in_run if s not in closed | optional]
    factor = sum(actual[s] for s in closed) / planned if planned else None
    schedule = simulate(rest, estate_hosts())["minutes"] if rest else 0
    return {"closed": len(closed), "open": len(rest), "measured_over_planned": factor and round(factor, 2),
            "remaining_planned_minutes": schedule,
            "remaining_estimate_minutes": round(schedule * factor) if factor else None}


def check_estate(data, config):
    """Compare the documented estate with the private inventory. Aliases only."""
    import e2e_host_inventory as registry
    rows = {h["ssh_alias"]: h for h in data["hosts"]}
    aliases = registry.config_aliases(config)
    profiles = {a: (rows[a].get("profile") or rows[a]["role"]) for a in rows}
    recovery = [a for a, h in rows.items() if h["role"] == "server" and "recovery-server" in h.get("test_roles", [])]
    return {
        "documented_but_not_registered": sorted(a for a in ESTATE if a not in rows),
        "profile_differs": sorted(a for a, p in ESTATE.items() if a in rows and profiles[a] != p),
        "registered_without_ssh_alias": sorted(set(rows) - aliases),
        "ssh_alias_not_registered": sorted(aliases - set(rows)),
        "assigned_agents": sorted(h["ssh_alias"] for h in registry.assigned(data, {"agent", "native-agent"})),
        "offsite_client": sorted(a for a, h in rows.items() if h.get("network_scope") == "independent-external"),
        "recovery_server": recovery,
        "reachability": "not-tested",
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["check", "schedule", "next", "pace", "estate"])
    p.add_argument("--run-root", type=Path)
    p.add_argument("--ssh-config", type=Path, default=Path.home() / ".ssh/config")
    p.add_argument("--recovery-server", action="store_true")
    p.add_argument("--limit", type=int, default=12)
    a = p.parse_args()
    try:
        if a.action == "check":
            import cli_only_e2e_inventory as cli
            text = cli.CANONICAL.read_text(encoding="utf-8")
            validate([r["SCENARIO_ID"] for r in cli.scopes(text)], cli.criteria_catalog(text))
            print("E2E_EXECUTION_PLAN=PASS (plan only)")
        elif a.action == "schedule":
            result = simulate(cli_ids(), estate_hosts(), a.recovery_server)
            for t in result["log"]:
                print("%5d-%-5d %-6s %s%s %s" % (t["start"], t["end"], t["sid"], t["server"],
                      "*" if t["mode"] == "exclusive" else " ", ",".join(h[8:] for h in t["hosts"])))
            print(json.dumps({k: v for k, v in result.items() if k != "log"}))
        elif a.action in {"next", "pace"} and not a.run_root:
            p.error(a.action + " needs --run-root")
        elif a.action == "pace":
            print(json.dumps(pace(a.run_root)))
        elif a.action == "next":
            print(json.dumps(next_work(a.run_root)[:a.limit], indent=1, ensure_ascii=False))
        else:
            import e2e_host_inventory as registry
            data = registry.load()
            if data is None:
                raise ValueError("no owner-private host inventory")
            print(json.dumps(check_estate(data, a.ssh_config), indent=1))
    except (ValueError, OSError, KeyError) as exc:
        p.exit(2, "E2E_EXECUTION_PLAN_ERROR: %s\n" % exc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
