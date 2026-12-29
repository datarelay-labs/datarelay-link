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
# L    the soak: shared with scenarios that only read, away from every change.
#      Contract section 12 asks to overlap read-only work with the soak.
# M    MCP Server lane of a Full campaign
LOCKS = {"S", "IA", "EN", "X", "D", "L", "M"}
# A shared lane that depends on one of these planes takes it shared, so an
# exclusive owner of the plane keeps it away.
PLANE = {"IA": "ia", "EN": "enroll", "L": "change"}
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
C-007  W7  W7  X   P          1 C-004                     45  0 0 fleet
A-018  W4  W4  X   l,w,m      1 U-009                     80 35 0 web
S-017  W4  W4  X   l,w        1 A-018                    120 25 0 web
U-008  W5  W5  X   l,w,m      1 U-001                     40 25 0 outage
O-005  W5  W5  X   l,w        1 O-004                     40 20 0 outage
S-007  W5  W5  X   l          1 O-005                     25  0 0 outage
S-008  W5  W5  S   l,w,m      2 U-001                     45 30 0 agent
S-009  W6  W6  D   l          1 S-021                     40  0 0 rebuild
S-011  W5  W5  S   l          1 O-004                     35  0 0 agent
S-012  W5  W5  S   l          1 O-004                     30  0 0 agent
S-015  W5  W5  X   l,w        2 U-002                     70 30 0 outage
S-021  W6  W6  D   l          1 U-001                     50  0 0 rebuild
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
O-009  W6  W6  S   a,r,w,m    1 A-019                     40 25 0 agent
O-010  W6  W6  S   P          1 C-012                     15 12 0 agent
O-011  W6  W6  S   a,r,w,m    1 O-010                     35 25 0 enroll
A-008  W6  W6  X   l          1 A-004                     40  0 0 object
A-009  W6  W6  D   l          1 A-008                     90  0 0 rebuild
A-011  W6  W6  X   l,w        1 -                         50 20 0 agent
A-014  W6  W6  X   -          1 A-017                     30  0 0 object
A-015  W6  W6  D   l          1 A-009                    100  0 0 rebuild
A-017  W6  W6  X   -          1 A-002                     40  0 0 object
A-019  W6  W6  D   a,r,w,m    2 O-002                    110 35 0 rebuild
A-020  W6  W6  D   l,w,m      1 A-019                    120 40 0 rebuild
S-010  W6  W6  D   -          1 A-009                     45  0 0 rebuild
C-012  W6  W6  X   P          1 C-001                     35  0 0 fleet
C-013  W6  W6  X   P          1 A-019                     50  0 0 fleet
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
P-013  W7  W7  L   P          1 P-008                     75  0 0 load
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
A-016  W8  W8  S   l,w,m      1 S-025                     40 15 0 read
U-007  W3  W3  M   l          1 A-006                     90  0 0 ai
U-011  W3  W3  M   l,w,m      1 U-007                     90 50 0 ai
A-006  W3  W3  M   l          1 DA-04                     75  0 0 ai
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

# AI part of each scenario that has a Direct and an AI side. In a Full campaign
# it is an entry of its own on the MCP Server, beside the Direct part.
AI_PART_TEXT = """
AI-U-003  W3  W3  M   l          1 A-006                     15  0 0 ai
AI-A-004  W3  W3  M   l          1 A-006                     15  0 0 ai
AI-A-007  W3  W3  M   -          1 A-006                     10  0 0 ai
AI-A-012  W3  W3  M   l          1 A-006                     20  0 0 ai
AI-U-009  W4  W4  M   l          1 U-007                     15  0 0 ai
AI-S-017  W4  W4  M   l          1 AI-U-009                  25  0 0 ai
AI-A-011  W4  W4  M   l          1 AI-S-017                  25  0 0 ai
AI-S-024  W5  W5  M   l          1 U-011                     20  0 0 ai
AI-C-015  W5  W5  M   l          1 C-006                     30  0 0 ai
AI-A-009  W6  W6  M   l          1 U-011                     30  0 0 ai
AI-P-023  W7  W7  M   l          1 P-011                     15  0 0 ai
AI-P-024  W7  W7  M   l          1 P-011                     15  0 0 ai
AI-U-013  W8  W8  M   -          1 U-007                     25  0 0 ai
AI-A-016  W8  W8  M   -          1 AI-U-013                  25  0 0 ai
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
             "60 s warm-up and 300 s of steady load for each case with samples in each third, receiver-side integrity, CPU, memory and descriptors, recovery.",
             "Stop generators by recorded process id. Repeat only the window that was cut; a soak restarts from zero."),
    "ai": ("Isolated AI identities; policy state noted.",
           "Allowed and refused result for each rule, revocation effective, only owned identities removed.",
           "Disable the owned rules, list pending requests, continue at the first cell without a receipt."),
}

# Contract 1.3.2 and 12: 60 s of warm-up, 300 s of steady load for each case and
# at least three point samples after the warm-up. The samples are taken inside
# the one steady window; the contract does not ask for three windows.
WARMUP_MIN, STEADY_MIN, SAMPLES = 1, 5, 3
CASE_MIN = WARMUP_MIN + STEADY_MIN
SOAK_MIN = {"P-013": 60, "P-019": 480}
# Every separate load case by name. A case is closed only by its own window.
CASES = {k: v.split() for k, v in {
    "P-001": "tcp-up tcp-down connect-rate https-latency", "P-002": "stream file", "P-003": "stream file",
    "P-004": "duplex", "P-005": "ramp-low ramp-mid ramp-limit", "P-006": "sessions-4 sessions-16 sessions-64",
    "P-007": "direct relay fixed https", "P-008": "mixed", "P-009": "hosts-1 hosts-2 hosts-all",
    "P-010": "up down duplex", "P-011": "host-info file-read file-write sessions denied", "P-012": "churn",
    "P-014": "backup-restore", "P-015": "up down duplex", "P-016": "cps-with-throughput",
    "P-020": "latency jitter loss bandwidth partition", "P-021": "saturation single-port", "P-022": "control-plane",
    "P-023": "ramp peak", "P-024": "throughput churn mixed-protocol"}.items()}
# Criteria whose action must happen while representative load runs.
LOAD_ONLY = {"C-007", "P-014", "P-016", "P-018", "P-022", "P-023", "P-024"}

# --- Repetition ------------------------------------------------------------
# Minimum of contract 1.3.2 by class, counted over all proofs of a scenario,
# also the shared ones. 'contexts' is one idle and one busy context.
REPEAT_CLASS = {"read": "contexts:2", "object": "cycle:3", "enroll": "fresh:2 refused:1", "agent": "recovery:3",
                "policy": "cycle:3", "pool": "cycle:3", "web": "cycle:3", "outage": "fault:2", "fleet": "round:3",
                "rebuild": "fault:2", "load": "", "ai": "state:2"}
REPEAT = {"C-001": "round:1", "C-008": "recovery:3", "C-012": "recovery:3", "O-009": "cycle:3", "O-011": "cycle:3",
          "A-009": "cycle:3", "A-011": "cycle:3", "A-015": "cycle:3", "A-019": "cycle:3", "P-017": "recovery:3",
          "S-025": "contexts:2 cycle:3 fresh:2 refused:1 recovery:3 round:3 fault:2"}

# --- Shared proof ----------------------------------------------------------
# criterion: scenarios whose own action can also prove it. The tool still checks
# run, candidate, host, platform, time, background and repetition of the proof.
# A criterion that is not named here always needs its own action.
SHARED_TEXT = """
S-001.01 U-003 A-004 | S-001.02 U-006 U-012 A-005 | S-002.01 S-014 | S-002.02 O-014 A-010 | S-002.03 O-013
S-006.01 O-012 | S-006.02 O-012 | S-006.03 O-012
S-007.01 O-005 C-009 | S-007.02 O-005 C-009 | S-007.03 O-005 C-009 | S-008.02 U-004 O-004 | S-008.03 U-004 O-004
S-009.01 S-021 A-020 | S-009.02 S-021 A-020 | S-009.03 S-021 A-020 | S-010.01 A-009
S-012.01 C-009 | S-012.02 C-009 | S-012.03 C-009
S-013.01 A-013 | S-013.02 A-013 | S-013.03 A-013 | S-018.01 A-010 | S-018.02 O-014 A-010 | S-018.03 A-010 O-014
S-020.01 A-012 O-003 | S-020.02 S-013 A-013 | S-020.03 C-011
S-023.01 O-002 | S-023.02 O-002 | S-023.03 O-002
S-024.01 O-012 S-006 O-015 U-010 | S-024.02 S-014 A-007 | S-024.03 S-002 S-014 S-018 | S-024.04 O-015 A-014 A-017
S-024.05 O-002 A-012 S-017 | S-024.06 S-015 C-011 | S-024.07 S-014 O-013 | S-024.08 O-015 S-014 DA-04
S-025.01 O-001 O-008 P-018 | S-025.02 U-001 O-004 A-002 A-003 U-003 A-004 A-005 | S-025.03 O-002 O-003 A-012 S-023
S-025.04 O-014 A-010 A-008 A-009 S-010 | S-025.05 O-006 O-010 C-012 A-019 A-020 C-013
S-025.06 C-011 A-013 S-013 A-020 | S-025.07 S-017 DA-02
O-003.02 A-012 | O-003.03 A-012 | O-009.02 A-019 C-013 | O-010.01 C-012 | O-010.02 C-012 | O-010.03 C-012
U-008.01 O-005 O-006 | U-008.03 O-005 O-006 | U-010.03 O-015 | U-012.02 U-006 | U-012.04 U-006
A-004.02 U-003 | A-004.03 U-003 | A-005.02 U-006 | A-005.04 U-006 U-012 | A-007.01 A-002 | A-007.02 A-003 | A-007.03 A-001
A-014.02 A-017 | A-014.03 A-017 | A-018.02 U-009 | C-002.03 A-012 | C-011.03 C-002 A-012 | S-017.03 A-018
P-012.03 C-009 | P-017.01 C-008 C-009 O-005 | P-017.02 S-008 S-015 | P-017.03 A-013 S-013
P-018.01 P-013 P-022 P-024 | P-018.02 P-014 P-013 P-024 | P-018.03 P-013 P-022 P-024
P-024.01 P-013 P-022 | P-024.02 C-007 P-013 | P-024.03 P-013 P-022 | P-024.05 P-016 | P-024.06 P-020 | P-024.07 P-013
U-013.01 * | U-013.02 * | U-013.03 * | U-013.04 * | U-013.05 * | A-016.02 * | A-016.03 *
"""


def _shared():
    out = {}
    for part in SHARED_TEXT.replace("\n", "|").split("|"):
        if part.strip():
            cid, *names = part.split()
            if cid in out or not names:
                raise ValueError("shared proof row is not unique: " + part)
            out[cid] = names
    return out


SHARED = _shared()


def sources(cid):
    """Scenarios whose lease may supply a proof for this criterion."""
    names = SHARED.get(cid, [])
    return set(PLAN) - {cid.split(".")[0]} if names == ["*"] else set(names)


def needs_load(cid):
    return cid.split(".")[0] in LOAD_ONLY


def repeats(sid):
    text = REPEAT.get(sid, REPEAT_CLASS[PLAN[sid]["class"]])
    return {k: int(v) for k, v in (x.split(":") for x in text.split())}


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
    for line in (PLAN_TEXT.strip() + AI_PART_TEXT).splitlines():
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
    if lock in {"S", "IA", "EN"} and PLAN[sid]["class"] != "read":
        planes["change"] = "shared"
    if lock in PLANE:
        planes[PLANE[lock]] = "exclusive"
    return ("shared" if lock in {"S", "IA", "EN", "L"} else "exclusive"), planes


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
    planned = {s for s in PLAN if s[:3] not in {"DA-", "AI-"}}
    if planned != set(scenario_ids):
        raise ValueError("plan and contract differ: %s" % sorted(planned ^ set(scenario_ids)))
    unknown = [c for c in [*CELLS, *NEEDS] if c not in criteria and c not in PLAN]
    if unknown:
        raise ValueError("plan names unknown criteria: %s" % unknown)
    for cid, names in SHARED.items():
        if cid not in criteria or (names != ["*"] and not set(names) <= set(PLAN)):
            raise ValueError("shared proof names an unknown criterion or scenario: " + cid)
    if {s: len(v) for s, v in CASES.items()} != {s: r["cases"] for s, r in PLAN.items() if r["cases"]}:
        raise ValueError("load cases and their names differ")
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
# Planning assumptions, all in minutes. They are estimates until 'pace' has
# measured the same class in a run; they are never a time limit.
SHARED_SAVING = 0.65   # part of a criterion's own work saved when a proof of another scenario fits
# Work of a scenario that needs its hosts but not the Server (before), and the
# recording afterwards that needs neither. Both are part of the core minutes.
OFF_SERVER = {"read": (0, 5), "object": (5, 5), "enroll": (5, 5), "agent": (5, 5), "policy": (5, 5), "pool": (3, 4),
              "web": (15, 10), "outage": (5, 5), "fleet": (0, 8), "rebuild": (10, 8), "load": (3, 5), "ai": (4, 6)}
# Waiting for a person or for DNS, on top of the core, without any lock.
WAITS = {"S-017": 25, "A-018": 10, "DA-02": 15, "U-007": 40, "U-011": 10, "X-002": 15}
SETUP_MIN = 60         # clean estate, install the candidate, first enrollments
RESERVE = 0.25         # failed steps, reinstalls, sleeping hosts
MOVE_MIN = 10          # an Agent host changes from the functional to the MCP Server, and back
# Command forms. Pilot of 24 December 2026 on frp-e2e-rocky9 with the installed
# 569a5a5b, three commands at a time: 176 commands in 225 s, 3.4 s for one command.
PROBE_SECONDS = 4
PROBE_COMMANDS = {"help": 3, "refuse": 1, "json": 2}
PROBE_SESSIONS = 3     # probe types that many commands of one host at the same time
PROBE_PART_MIN = 30    # forms are typed in parts that fit beside other shared work and the soak
TYPED_FORM_MIN = 1.0   # one form typed only for its receipt
TYPED_IN_SCENARIOS = 0.6   # part of the typed forms that scenario steps already show


def estate_hosts():
    return [{"ssh_alias": a, "profile": p, "role": "agent" if p[0] in "udra" else "native-agent",
             "platform_kind": "windows" if p.startswith("win") else "macos" if p.startswith("mac") else "linux"}
            for a, p in ESTATE.items() if p != "server"]


def timing(sid, *, share=True, off=True, waits=True, windows=1, factor=None):
    """Minutes of one scenario: before the Server, with it, after it, each further platform."""
    row = PLAN[sid]
    core = row["core"]
    if share and sid in _criteria():
        own = _criteria()[sid]
        core *= 1 - SHARED_SAVING * sum(1 for c in own if c in SHARED) / len(own)
    before, after = OFF_SERVER[row["class"]] if off and sid not in SOAK_MIN else (0, 0)
    limit = 0.4 * core
    if before + after > limit:
        before, after = before * limit / (before + after), after * limit / (before + after)
    scale = (factor or {}).get(row["class"], 1)
    held = (core - before - after) * scale + row["cases"] * (WARMUP_MIN + STEADY_MIN * windows)
    if row["lock"] == "M" and row["cells"] != "-":
        before, held = before + MOVE_MIN, held + MOVE_MIN
    before, after = before * scale, after * scale + (WAITS.get(sid, 0) if waits else 0)
    return {"before": round(before), "held": max(1, round(held)), "after": round(after), "cell": round(row["cell"] * scale)}


_CRITERIA = {}


def _criteria():
    if not _CRITERIA:
        for cid in re.findall(r"(?m)^\| ([UOASCP]-\d{3}\.\d{2}) \|", (DOC / "CLI_ONLY_E2E_CRITERIA.md").read_text(encoding="utf-8")):
            _CRITERIA.setdefault(cid.split(".")[0], []).append(cid)
    return _CRITERIA


def segments(sid, hosts, **options):
    """Work packages of one scenario. One lease holds them; a shared one runs its platforms side by side."""
    row = PLAN[sid]
    t = timing(sid, **options)
    linux = [h["ssh_alias"] for h in hosts if h["platform_kind"] == "linux"]
    wanted, _missing = required_cells(sid, hosts)
    base = {"sid": sid, "lock": row["lock"], "before": t["before"], "min": t["held"], "after": t["after"]}
    if row["cells"] == "P" and row["lock"] != "S":
        return [{**base, "cells": wanted, "need": [[h["ssh_alias"]] for h in hosts]}]
    if row["cells"] == "-":
        return [{**base, "cells": [], "need": []}]
    groups = [[h["ssh_alias"] for h in hosts if c in host_cells(h)] for c in wanted]
    if row["lock"] in {"X", "D", "M"}:
        extra = [linux] * max(0, row["linux"] - sum(1 for g in groups if set(g) <= set(linux)))
        return [{**base, "cells": wanted, "min": t["held"] + (t["cell"] if len(groups) > 1 else 0), "need": groups + extra}]
    first = {**base, "cells": wanted[:1], "need": [groups[0]] + [linux] * (row["linux"] - 1)}
    return [first] + [{**base, "cells": [c], "before": 0, "after": 0, "min": t["cell"] or t["held"], "need": [g]}
                      for c, g in zip(wanted[1:], groups[1:])]


def form_segments(hosts):
    """The command ledger as shared work under U-013 and O-012, one lane for each platform."""
    import cli_e2e_companion as companion
    seconds, typed = {}, {}
    for row in companion.variants().values():
        for cell in row["cells"]:
            if row["kind"] in PROBE_COMMANDS:
                seconds[cell] = seconds.get(cell, 0) + PROBE_SECONDS * PROBE_COMMANDS[row["kind"]]
            else:
                typed[cell] = typed.get(cell, 0) + 1
    out = []
    for cell in sorted(set(seconds) | set(typed)):
        minutes_ = seconds.get(cell, 0) / 60 / PROBE_SESSIONS + typed.get(cell, 0) * (1 - TYPED_IN_SCENARIOS) * TYPED_FORM_MIN
        group = [h["ssh_alias"] for h in hosts if cell in host_cells(h)]
        parts = max(1, round(minutes_ / PROBE_PART_MIN))
        out += [{"sid": "FORMS-" + cell, "lock": "S", "before": 0, "min": round(minutes_ / parts), "after": 0, "cells": [cell],
                 "need": [group] if group else [], "wait_for": ["O-002"]} for _ in range(parts)]
    return out


def predecessors(sid, ids):
    """Ordered work: what must exist first, and the scenario whose proof is meant to be shared."""
    out = list(PLAN[sid]["after"]) if sid in PLAN else []
    for cid in _criteria().get(sid, ()):
        names = SHARED.get(cid, [])
        if names and names != ["*"]:
            out.append(names[0])
    return [s for s in dict.fromkeys(out) if s in ids]


def simulate(ids, hosts, recovery_server=False, **options):
    """Shortest of several greedy schedules.

    They differ in how much shared work is collected before it starts, and in how
    early the work comes that only one lane can do: Windows, macOS and the policy
    of Internet Access.
    """
    return min((_simulate(ids, hosts, recovery_server, batch=n, scarce=m, **options) for n in (1, 3) for m in (0, 400)),
               key=lambda r: r["minutes"])


def _simulate(ids, hosts, recovery_server, batch, scarce=0, lanes=SHARED_LANES, forms=False, full=False, **options):
    """One schedule with the locks that the lease tool enforces."""
    todo = [s for sid in ids for s in segments(sid, hosts, **options)]
    if full:
        import e2e_scenario_lifecycle as life
        for task in todo:  # AI administration prepares the same MCP Server that the AI clients use
            if task["sid"] in life.MCP_DA:
                task["lock"] = "M"
                if task["cells"]:
                    task.update(before=task["before"] + MOVE_MIN, min=task["min"] + MOVE_MIN)
    if forms:
        todo += form_segments(hosts)
    known = set(ids)
    follow = {s["sid"]: [p for p in s.get("wait_for", predecessors(s["sid"], known)) if p in known] for s in todo}
    rank = {}

    def tail(sid):
        if sid not in rank:
            own = max(s["before"] + s["min"] for s in todo if s["sid"] == sid)
            rank[sid] = own + max([tail(o) for o in follow if sid in follow[o]], default=0)
        return rank[sid]
    for s in todo:
        s["rank"] = tail(s["sid"]) + (scarce if s["lock"] == "IA" or s["lock"] == "S" and set(s["cells"]) & {"windows", "macos"} else 0)
    todo.sort(key=lambda s: (-s["rank"], s["sid"], -s["min"]))
    open_parts = {}
    for s in todo:
        open_parts.setdefault(s["sid"], []).append(s)
    clock, active, log, used = 0, [], [], {}

    def blocked(task):
        """A predecessor part is still open: the one for the same platform, or its first part."""
        for p in follow[task["sid"]]:
            parts = open_parts[p]
            same = [x for x in parts if set(x["cells"]) & set(task["cells"])] or parts[:1]
            for x in same:
                if x.get("end") is None or x["end"] > clock:
                    return True
        return False

    def server_free(task):
        mode, planes = ("exclusive", {}) if task["lock"] in {"X", "D", "M"} else server_resources(task["sid"]) if task["sid"] in PLAN else ("shared", {})
        task.update(mode=mode, planes=planes, server="R" if task["lock"] == "D" and recovery_server else "M" if task["lock"] == "M" else "F")
        mine = [r for r in active if r["server"] == task["server"] and r.get("start") is not None]
        if mine and (mode == "exclusive" or any(r["mode"] == "exclusive" for r in mine)) or len(mine) >= lanes:
            return False
        # The platforms of one scenario share one lease and run side by side.
        return not any(name in r["planes"] and "exclusive" in (want, r["planes"][name])
                       for name, want in planes.items() for r in mine if r["sid"] != task["sid"])

    def hosts_for(task):
        busy = {h for r in active for h in r["hosts"]}
        chosen = []
        for group in sorted(task["need"], key=len):
            free = [h for h in group if h not in busy and h not in chosen]
            if not free:
                return None
            chosen.append(min(free, key=lambda h: used.get(h, 0)))
        return chosen
    while todo or active:
        for task in [r for r in active if r.get("start") is None and r["ready"] <= clock]:
            if server_free(task):
                task.update(start=clock, end=clock + task["min"])
        waiting = {r["server"] for r in active if r.get("start") is None}
        ready = [t for t in todo if not blocked(t) and server_free(t) and hosts_for(t) is not None]
        shared = [t for t in ready if t["mode"] == "shared"]
        collect = (len(shared) < batch and any(t["mode"] == "exclusive" and t["server"] == "F" for t in ready)
                   or "F" in waiting) and not any(r["server"] == "F" and r.get("start") is not None for r in active)
        for task in list(todo):
            if blocked(task):
                continue
            free = server_free(task)
            alone = task["mode"] == "exclusive"
            # One scenario at a time may prepare its hosts while it waits for the Server.
            if not free and (not alone or not task["before"] or task["server"] in waiting) or collect and not alone:
                continue
            chosen = hosts_for(task)
            if chosen is None:
                continue
            task.update(hosts=chosen, begin=clock)
            if alone and task["before"]:
                task.update(ready=clock + task["before"])
                waiting.add(task["server"])
            else:
                task.update(start=clock, end=clock + task["before"] + task["min"], ready=clock)
            for h in chosen:
                used[h] = used.get(h, 0) + task["before"] + task["min"]
            active.append(task)
            log.append(task)
            todo.remove(task)
        times = [r["end"] for r in active if r.get("end") is not None] + \
                [r["ready"] for r in active if r.get("start") is None and r["ready"] > clock]
        if not times:
            raise ValueError("no host set can run: " + ", ".join(sorted({t["sid"] for t in todo + active})))
        clock = min(times)
        active = [r for r in active if r.get("end") is None or r["end"] > clock]
    finish = max(t["end"] + t["after"] for t in log)
    # The longest chain of work that must follow each other, with any number of hosts and Servers.
    chain = [max(rank, key=rank.get)]
    while any(chain[-1] in follow[o] for o in follow):
        chain.append(max((o for o in follow if chain[-1] in follow[o]), key=rank.get))
    alone = sum(t["end"] - t["start"] for t in log if t["mode"] == "exclusive" and t["server"] == "F")
    return {"minutes": finish, "server_alone_minutes": alone,
            "serial_minutes": sum(t["before"] + t["min"] + t["after"] for t in log),
            "chain": chain, "chain_minutes": rank[chain[0]], "log": log}


def estimate(hosts, factor=None):
    """Planned time of each result, without and with the recovery Server. Not a time limit."""
    cli = cli_ids(companion=False)
    out = {}
    for name, ids, extra in (("CLI_ONLY_E2E", cli, {}), ("ALL_CLI_USER_JOURNEYS", cli_ids(), {"forms": True}),
                             ("FULL_USER_E2E", cli_ids() + [s for s in PLAN if PLAN[s]["lock"] == "M"], {"forms": True, "full": True})):
        for recovery in (False, True):
            r = simulate(ids, hosts, recovery, factor=factor, **extra)
            one = SETUP_MIN + r["minutes"]
            out.setdefault(name, []).append({"recovery_server": recovery, "one_pass": one, "with_reserve": round(one * (1 + RESERVE)),
                                             "two_passes": 2 * one, "two_with_reserve": round(2 * one * (1 + RESERVE)),
                                             "server_alone": r["server_alone_minutes"], "chain_minutes": r["chain_minutes"], "chain": r["chain"]})
    return out


def cli_ids(companion=True, soak=False):
    out = [s for s, r in PLAN.items() if r["lock"] != "M" and (soak or s != "P-019")]
    return [s for s in out if companion or not s.startswith("DA-")]


# --- commands --------------------------------------------------------------
def _proven(items, wanted):
    """Every criterion has a PASS on a platform that the next scenario uses, or on any if none is common."""
    for item in items:
        cells = item.get("cells") or {}
        same = [c for name, c in cells.items() if name in wanted] or list(cells.values()) or [item]
        if not any(c["result"] == "PASS" for c in same):
            return False
    return bool(items)


def next_work(root):
    """Continuations first, then scenarios whose predecessors gave the state that they need.

    A predecessor need not be closed: a sleeping macOS host must not stop work
    that only needs the Linux part of it.
    """
    import cli_only_e2e_inventory as cli
    import e2e_scenario_lifecycle as life
    if not life.path(root).exists():
        raise ValueError("next needs a run with a frozen host inventory")
    full = not cli.ledger_path(root).exists()
    book = {}
    if cli.campaign(root):
        import full_e2e_campaign as joint
        book, scoped = joint.read_ai(root), joint.read_campaign(root)["scoped_out"]
    rows = {} if full else {r["SCENARIO_ID"]: r for r in cli.read_ledger(root)}
    plan = None if full else cli.read_criteria(root)
    with life.transaction(root) as (state, _frozen):
        active, waiting = dict(state["sessions"]), dict(state.get("suspended", {}))
        in_run = set(state["plan"])
        frozen_cells = {sid: rule.get("cells", {}) for sid, rule in state["plan"].items()}
    final = {h["scenario_id"]: h["result"] for h in state["history"] if h["result"] != "SUSPENDED"}
    ai, forms, out = {}, {}, []
    companion_file = life.safe_root(root) / "ledger/companion.json"
    if companion_file.is_file():
        ledger = json.loads(companion_file.read_text(encoding="utf-8"))
        ai = {k: ledger["results"][k] for k in ledger["plan"]["ai"]}
        for cid in book.get("catalog", {}):
            ai.setdefault(joint.entry_of(cid), {})[cid] = book["results"][cid]
        for fid, row in ledger["plan"]["commands"].items():
            for cell, item in ledger["results"][fid].items():
                if item["result"] == "NOT_RUN" and "primary" in row:
                    left = forms.setdefault(row["primary"], {})
                    left[cell] = left.get(cell, 0) + 1
    for sid in sorted(in_run, key=lambda s: (s not in active, s not in waiting, PLAN[s]["wave"], s)):
        if sid in final and sid not in active and sid not in waiting:
            continue
        if sid == "P-019" and not full and rows[sid]["PERFORMANCE_PROFILE"] != cli.OPTIONAL_SELECTED:
            continue
        if book and sid in scoped:
            continue
        open_cells = frozen_cells[sid] if full else {
            cid: [n for n, c in cells.items() if c["result"] == "NOT_RUN"] for cid, cells in ai[sid].items()
            if any(c["result"] == "NOT_RUN" for c in cells.values())} if book and sid in ai and not sid.startswith("DA-") else {
            cid: cli.open_cells(item) for cid, item in plan["results"].items()
            if cid.startswith(sid + ".") and item["result"] == "NOT_RUN"}
        wanted = sorted({c for cells in frozen_cells[sid].values() for c in cells})
        pending = [p for p in PLAN[sid]["after"] if p in in_run and p not in final]

        def gave(p, cells):
            if full:
                return False
            if book and p in ai and not p.startswith("DA-"):
                return all(c["result"] == "PASS" for v in ai[p].values() for c in v.values())
            if p in ai:
                return ai[p].get("server", {}).get("result") == "PASS"
            return _proven([v for c, v in plan["results"].items() if c.startswith(p + ".")], cells)
        ready = [c for c in wanted if all(gave(p, {c}) for p in pending)]
        before = [] if ready else [p for p in pending if not gave(p, set(wanted))]
        share = sorted({n for c in open_cells for n in SHARED.get(c, []) if n != "*" and n in in_run and n not in final})
        place = life.available(root, sid)
        out.append({
            "scenario_id": sid, "wave": PLAN[sid]["wave"],
            "state": "ACTIVE" if sid in active else "CONTINUE" if sid in waiting else
                     "WAITS_FOR" if before else "READY",
            "waits_for": before, "ready_platforms": ready, "proof_can_come_from": share, "open_forms": forms.get(sid, {}), "continuation": waiting.get(sid, {}).get("continuation", ""),
            "failed_predecessors": [p for p in PLAN[sid]["after"] if str(final.get(p, "")).startswith("FAIL")],
            "open": open_cells, "lock": PLAN[sid]["lock"], "minutes": minutes(sid),
            "fixtures": sorted({n for cid in [*open_cells, sid] for n in needs(cid)}),
            "free_hosts": place["free"], "busy_hosts": place["busy_or_cleanup"]})
    return out


def pace(root):
    """Measured time against the plan by class, and what that means for the rest of the run."""
    import datetime as dt
    import e2e_scenario_lifecycle as life
    with life.transaction(root) as (state, _frozen):
        history, in_run = list(state["history"]), set(state["plan"])

    def span(a, b):
        return (dt.datetime.fromisoformat(b) - dt.datetime.fromisoformat(a)).total_seconds() / 60
    leased, alone = {}, {}
    for h in history:
        sid = h["scenario_id"]
        leased[sid] = leased.get(sid, 0) + span(h["started_utc"], h["ended_utc"])
        if state["plan"][sid]["server_access"] == "exclusive":
            alone[sid] = alone.get(sid, 0) + sum(span(a, b or h["ended_utc"]) for a, b in life.alone(h))
    closed = {h["scenario_id"] for h in history if h["result"] != "SUSPENDED"}
    planned, actual = {}, {}
    for sid in closed:
        t, kind = timing(sid, waits=False), PLAN[sid]["class"]
        planned[kind] = planned.get(kind, 0) + t["before"] + t["held"] + t["cell"]
        actual[kind] = actual.get(kind, 0) + leased[sid]
    factor = {k: actual[k] / planned[k] for k in planned if planned[k]}
    whole = sum(actual.values()) / sum(planned.values()) if planned else None
    rest = [s for s in in_run if s not in closed and s != "P-019"]
    use = {k: factor.get(k, whole) for k in CLASS} if whole else None
    return {"closed": len(closed), "open": len(rest), "measured_over_planned": whole and round(whole, 2),
            "by_class": {k: round(v, 2) for k, v in factor.items()},
            "server_alone_minutes_measured": round(sum(alone.values())),
            "remaining_planned_minutes": simulate(rest, estate_hosts())["minutes"] if rest else 0,
            "remaining_estimate_minutes": simulate(rest, estate_hosts(), factor=use)["minutes"] if rest and use else None}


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
    p.add_argument("action", choices=["check", "schedule", "estimate", "next", "pace", "estate"])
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
            result = simulate(cli_ids(), estate_hosts(), a.recovery_server, forms=True)
            for t in result["log"]:
                print("%5d-%-5d %-6s %s%s %s" % (t["start"], t["end"], t["sid"], t["server"],
                      "*" if t["mode"] == "exclusive" else " ", ",".join(h[8:] for h in t["hosts"])))
            print(json.dumps({k: v for k, v in result.items() if k != "log"}))
        elif a.action == "estimate":
            print(json.dumps(estimate(estate_hosts()), indent=1))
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
