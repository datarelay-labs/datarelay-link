#!/usr/bin/env python3
"""Read-only checks of an installed Data Relay Link 3.0 host.

Runs as root on the test host, normally over SSH with the script on standard input:

    ssh HOST sudo python3 - units '<expected JSON>' < tests/lib/v30_host_check.py

Each command prints one JSON object and exits 1 when it found a problem. Nothing on the
host is changed. File contents are never printed, only paths.
"""
import glob
import json
import os
import pwd
import socket
import sqlite3
import subprocess
import sys

UNIT_KEYS = ("User", "NoNewPrivileges", "PrivateTmp", "ProtectSystem", "ProtectHome")
SECRET_ROOTS = ("/etc/drlink", "/etc/frp", "/var/lib/drlink")
# What each unprivileged account may read below the roots. Everything else is a problem.
READABLE = {
    "drlink-egress": (
        "/etc/drlink/config.json",
        "/etc/drlink/egress-tls/",
        "/var/lib/drlink/egress-control.json",
        # The gateway decides each connection from the database, read only.
        "/var/lib/drlink/drlink.db", "/var/lib/drlink/drlink.db-wal", "/var/lib/drlink/drlink.db-shm",
        "/var/lib/drlink/runtime/internet-access.json",
        # No secrets: the installed version, a process number, the hash of a public file.
        "/etc/drlink/version", "/var/lib/drlink/server-lifecycle.lock.pid",
        "/var/lib/drlink/runtime-active/drlink-mcp-bridge.sha",
    ),
    "drlink-console": (),
    "nobody": ("/var/lib/drlink/tls/mcp/acme-www/",),
}
WEB_PATHS = (
    "/usr/local/share/drlink-web", "/var/lib/drlink-console", "/run/drlink-console",
    "/etc/systemd/system/drlink-web.service",
    "/etc/systemd/system/drlink-console-core.service",
    "/etc/systemd/system/drlink-console-core.socket",
)
SERVER_PATHS = (
    "/usr/local/bin/frps", "/etc/drlink/pki", "/etc/drlink/egress-tls",
    "/var/lib/drlink/drlink.db", "/var/log/drlink", "/usr/local/share/drlink/artifacts",
    "/etc/systemd/system/drlink-server.service", "/etc/systemd/system/drlink-allocator.service",
    "/etc/systemd/system/drlink-access.service", "/etc/systemd/system/drlink-egress.service",
    "/etc/systemd/system/drlink-tcp-egress.service",
    "/etc/systemd/system/drlink-mcp-bridge.service",
    "/etc/systemd/system/drlink-frontend.service",
)
ALL_PATHS = SERVER_PATHS + (
    "/etc/drlink", "/etc/frp", "/var/lib/drlink", "/usr/local/lib/drlink",
    "/usr/local/bin/drlink",
)
WEB_PORT = 8741
DATABASE = "/var/lib/drlink/drlink.db"


def run(*argv):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)


def parse_unit(text):
    """The checked settings of a unit file; an absent one gets the systemd default."""
    found = {"User": "", "NoNewPrivileges": "no", "PrivateTmp": "no",
             "ProtectSystem": "no", "ProtectHome": "no"}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in UNIT_KEYS:
            value = value.strip()
            if key != "User":
                value = {"true": "yes", "1": "yes", "false": "no", "0": "no"}.get(value.lower(), value)
            found[key.strip()] = value
    return found


def expected_units(directory):
    found = {}
    for path in sorted(glob.glob(os.path.join(directory, "drlink-*.service"))):
        if "@" not in path:
            with open(path, encoding="utf-8") as handle:
                found[os.path.basename(path)] = parse_unit(handle.read())
    return found


def compare_units(expected, actual):
    """Compare the settings systemd reports with those of the shipped units."""
    problems = []
    for unit, found in sorted(actual.items()):
        want = expected.get(unit)
        if want is None:
            problems.append("%s is not a shipped unit" % unit)
            continue
        for key in UNIT_KEYS:
            left, right = want.get(key, ""), found.get(key, "")
            if key == "User":
                left, right = left or "root", right or "root"
            if left != right:
                problems.append("%s %s is %s, shipped %s" % (unit, key, right or "-", left or "-"))
    return problems


def check_units(expected):
    actual = {}
    for path in sorted(glob.glob("/etc/systemd/system/drlink-*.service")):
        unit = os.path.basename(path)
        if "@" in unit or unit not in expected:
            if "@" not in unit and unit not in ("drlink-client.service", "drlink-ai-agent.service", "drlink-lifecycle.service"):
                actual[unit] = {}
            continue
        shown = run("systemctl", "show", unit, "-p", ",".join(UNIT_KEYS)).stdout
        actual[unit] = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    problems = compare_units(expected, actual)
    if "drlink-server.service" not in actual:
        problems.append("drlink-server.service is not installed")
    return {"units": sorted(actual)}, problems


def allowed(account, path):
    return any(path == item or (item.endswith("/") and path.startswith(item))
               for item in READABLE.get(account, ()))


def file_problems(paths, accounts, can_read):
    return ["%s can read %s" % (account, path)
            for account in accounts for path in paths
            if can_read(account, path) and not allowed(account, path)]


def account_can_read(account, path):
    return run("runuser", "-u", account, "--", "test", "-r", path).returncode == 0


def check_files():
    paths = []
    for root in SECRET_ROOTS:
        for base, _dirs, names in os.walk(root):
            paths += [os.path.join(base, name) for name in names]
    accounts = []
    for account in READABLE:
        try:
            pwd.getpwnam(account)
            accounts.append(account)
        except KeyError:
            pass
    problems = file_problems(paths, accounts, account_can_read)
    if not paths:
        problems.append("no installed files were found")
    if "drlink-egress" not in accounts:
        problems.append("the account drlink-egress does not exist")
    return {"files": len(paths), "accounts": accounts}, problems


def port_open(port):
    with socket.socket() as sock:
        sock.settimeout(2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def account_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def check_web_absent():
    problems = ["%s exists" % path for path in WEB_PATHS if os.path.lexists(path)]
    if account_exists("drlink-console"):
        problems.append("the account drlink-console exists")
    if port_open(WEB_PORT):
        problems.append("port %d is open" % WEB_PORT)
    return {}, problems


def check_running():
    """Every enabled product service is active and none has failed."""
    problems, pids = [], {}
    for path in sorted(glob.glob("/etc/systemd/system/drlink-*.service")):
        unit = os.path.basename(path)
        if "@" in unit:
            continue
        state = dict(line.split("=", 1) for line in run(
            "systemctl", "show", unit, "-p", "ActiveState,Type,MainPID,UnitFileState").stdout.splitlines() if "=" in line)
        if state.get("ActiveState") == "failed":
            problems.append("%s failed" % unit)
        elif state.get("UnitFileState") == "enabled" and state.get("Type") != "oneshot" and state.get("ActiveState") != "active":
            problems.append("%s is %s" % (unit, state.get("ActiveState")))
        if state.get("MainPID", "0") != "0":
            pids[unit] = int(state["MainPID"])
    timer = "drlink-audit-ingest.timer"
    if os.path.exists("/etc/systemd/system/" + timer) and run("systemctl", "is-active", timer).stdout.strip() != "active":
        problems.append("%s is not running" % timer)
    if account_exists("drlink-egress") and os.path.exists(DATABASE):
        # The account of the gateways, not root: it cannot make the side files of SQLite.
        read = "import sqlite3; sqlite3.connect('file:%s?mode=ro', uri=True).execute('SELECT COUNT(*) FROM policy_rules').fetchone()" % DATABASE
        done = run("runuser", "-u", "drlink-egress", "--", "/usr/bin/python3", "-c", read)
        if done.returncode:
            problems.append("drlink-egress cannot read the database: %s" % (done.stderr.strip().splitlines() or ["?"])[-1])
    if "drlink-server.service" not in pids:
        problems.append("drlink-server.service is not running")
    return {"pids": pids}, problems


def check_removed():
    problems = ["%s exists" % path for path in ALL_PATHS + WEB_PATHS if os.path.lexists(path)]
    for account in ("drlink-egress", "drlink-console"):
        if account_exists(account):
            problems.append("the account %s exists" % account)
    problems += ["%s exists" % path for path in sorted(glob.glob("/etc/systemd/system/drlink-*"))]
    return {}, sorted(set(problems))


def check_database(path="/var/lib/drlink/drlink.db", prefix="crash-"):
    """After an interrupted change: a sound database with whole changes only."""
    conn = sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=10)
    try:
        problems = [row[0] for row in conn.execute("PRAGMA integrity_check") if row[0] != "ok"]
        if conn.execute("PRAGMA foreign_key_check").fetchone():
            problems.append("a foreign key points to nothing")
        half = conn.execute(
            "SELECT COUNT(*) FROM objects o WHERE o.name LIKE ? AND NOT EXISTS "
            "(SELECT 1 FROM object_values v WHERE v.object_id=o.id)", (prefix + "%",)).fetchone()[0]
        if half:
            problems.append("%d objects were saved without their value" % half)
        saved = conn.execute("SELECT COUNT(*) FROM objects WHERE name LIKE ?", (prefix + "%",)).fetchone()[0]
        return {"saved": saved}, problems
    finally:
        conn.close()


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    command, rest = argv[0], argv[1:]
    if command == "expected-units":
        print(json.dumps(expected_units(rest[0]), sort_keys=True))
        return 0
    checks = {
        "units": lambda: check_units(json.loads(rest[0])),
        "files": check_files,
        "web-absent": check_web_absent,
        "running": check_running,
        "removed": check_removed,
        "database": lambda: check_database(*rest),
    }
    if command not in checks:
        print("unknown command: %s" % command, file=sys.stderr)
        return 2
    facts, problems = checks[command]()
    print(json.dumps({"check": command, "ok": not problems, "problems": problems, **facts}, sort_keys=True))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
