#!/usr/bin/env python3
"""Real OpenSSH qualification for SSH Config Export (CEX-R02).

Starts a user-mode sshd on 127.0.0.1, exports profiles from a real
ControlPlane database, then drives the real `ssh` client through the exported
file (Include), proving import, an authorized SSH connection, preserved user
config and preserved host-key verification. Uses temporary keys that are
deleted afterwards; touches no production state.

Prints PASS/FAIL lines. Prints NOT_RUN and exits 0 only when OpenSSH client or
server binaries are missing (never reported as PASS).
"""
from __future__ import annotations

import getpass
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

SSH = shutil.which("ssh")
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
KEYGEN = shutil.which("ssh-keygen")

if not (SSH and SSHD and KEYGEN):
    print("NOT_RUN OPENSSH_LIVE (ssh/sshd/ssh-keygen not available)")
    sys.exit(0)

import drlink_control_plane as cp  # noqa: E402
import drlink_v24 as v24  # noqa: E402
import drlink_ssh_config_export as cex  # noqa: E402

NOW = "2026-12-01T00:00:00Z"
failures = []


def check(name, ok, detail=""):
    if ok:
        print("PASS " + name)
    else:
        print("FAIL %s %s" % (name, detail))
        failures.append(name)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, **kw)


tmp = Path(tempfile.mkdtemp(prefix="cex-openssh-"))
sshd_proc = None
try:
    user = getpass.getuser()
    host_key, user_key = tmp / "host_ed25519", tmp / "user_ed25519"
    for key in (host_key, user_key):
        run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    (tmp / "authorized_keys").write_text((tmp / "user_ed25519.pub").read_text())
    os.chmod(tmp / "authorized_keys", 0o600)
    port = free_port()
    dead_port = free_port()
    (tmp / "sshd_config").write_text(
        "Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\n"
        "PidFile %s\nPubkeyAuthentication yes\nPasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nLogLevel ERROR\n"
        % (port, host_key, tmp / "authorized_keys", tmp / "sshd.pid")
    )
    sshd_proc = subprocess.Popen([SSHD, "-D", "-e", "-f", str(tmp / "sshd_config")],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            if sshd_proc.poll() is not None:
                print("FAIL SSHD_START %s" % sshd_proc.stderr.read()[-300:])
                sys.exit(1)
            time.sleep(0.1)

    # Real control-plane inventory: two hosts, one reachable SSH service each.
    root = tmp / "root"
    root.mkdir()
    plane = cp.ControlPlane(root=str(root))
    c = plane.conn
    for cid, label in (("c1", "alpha"), ("c2", "beta")):
        c.execute("INSERT INTO clients(id,label,hostname,status,trust_status,connected,created_at,updated_at) "
                  "VALUES (?,?,?,?,?,?,?,?)", (cid, label, label + ".internal", "connected", "trusted", 1, NOW, NOW))
    ssh_obj = c.execute("SELECT id FROM service_objects WHERE name='ssh' COLLATE NOCASE").fetchone()["id"]
    for sid, cid, pport in (("s1", "c1", port), ("s2", "c2", dead_port)):
        c.execute("INSERT INTO published_services(id,client_id,name,service_type,target_mode,target_host,"
                  "target_port,public_port,enabled,released,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,1,0,?,?)",
                  (sid, cid, "ssh", "tcp", "local", "127.0.0.1", 22, pport, NOW, NOW))
        c.execute("INSERT INTO remote_service_meta(service_id,status,service_object_id,runtime_verified) "
                  "VALUES (?,?,?,1)", (sid, "HEALTHY", ssh_obj))
    c.commit()

    def export(client, extra=()):
        out, err = io.StringIO(), io.StringIO()
        cex.run_show(plane, [client, "user", user] + list(extra), "127.0.0.1", out=out, err=err)
        return out.getvalue()

    exported = tmp / "datarelay-link.conf"
    exported.write_text(export("openssh"))
    user_conf = tmp / "ssh_config"
    known = tmp / "known_hosts"
    user_conf.write_text(
        "Host *\n    ServerAliveInterval 17\n    IdentityFile %s\n    IdentitiesOnly yes\n"
        "    UserKnownHostsFile %s\n    GlobalKnownHostsFile /dev/null\n\nInclude %s\n"
        % (user_key, known, exported)
    )

    g = run([SSH, "-F", str(user_conf), "-G", "alpha-ssh"])
    fields = dict(line.split(" ", 1) for line in g.stdout.splitlines() if " " in line)
    check("OPENSSH_IMPORT_RESOLVES_ENDPOINT",
          g.returncode == 0 and fields.get("hostname") == "127.0.0.1"
          and fields.get("port") == str(port) and fields.get("user") == user, g.stderr + g.stdout[:200])
    check("OPENSSH_USER_CONFIG_PRESERVED", fields.get("serveralive" + "interval") == "17"
          and fields.get("identitiesonly") == "yes")
    check("OPENSSH_HOST_KEY_CHECK_NOT_DISABLED", fields.get("stricthostkeychecking") in ("ask", None)
          and "userknownhostsfile" in fields)

    # Termius imports an ssh_config file; the real ssh parser must resolve the
    # exact same endpoint from the Termius export.
    termius_conf = tmp / "termius_ssh_config"
    termius_conf.write_text(export("termius"))
    tg = run([SSH, "-F", str(termius_conf), "-G", "alpha-ssh"])
    tfields = dict(line.split(" ", 1) for line in tg.stdout.splitlines() if " " in line)
    check("TERMIUS_SSH_CONFIG_PARSED_BY_REAL_SSH",
          tg.returncode == 0 and tfields.get("hostname") == "127.0.0.1"
          and tfields.get("port") == str(port) and tfields.get("user") == user, tg.stderr + tg.stdout[:200])

    strict = run([SSH, "-F", str(user_conf), "-o", "BatchMode=yes", "alpha-ssh", "echo", "CEX_OK"])
    check("OPENSSH_UNKNOWN_HOST_KEY_STILL_REJECTED",
          strict.returncode != 0 and "Host key verification failed" in strict.stderr and not known.exists()
          or (known.exists() and known.read_text() == ""), strict.stderr[-200:])

    conn = run([SSH, "-F", str(user_conf), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                "alpha-ssh", "echo", "CEX_OK"])
    check("OPENSSH_AUTHORIZED_CONNECTION", conn.returncode == 0 and conn.stdout.strip() == "CEX_OK",
          conn.stderr[-300:])
    again = run([SSH, "-F", str(user_conf), "-o", "BatchMode=yes", "alpha-ssh", "echo", "CEX_OK"])
    check("OPENSSH_RECONNECT_WITH_PINNED_HOST_KEY", again.returncode == 0 and again.stdout.strip() == "CEX_OK",
          again.stderr[-300:])

    # Re-import: deterministic and idempotent; Include twice resolves the same profile.
    check("OPENSSH_REEXPORT_BYTE_IDENTICAL", export("openssh") == exported.read_text())
    user_conf.write_text(user_conf.read_text() + "Include %s\n" % exported)
    g2 = run([SSH, "-F", str(user_conf), "-G", "alpha-ssh"])
    check("OPENSSH_DUPLICATE_INCLUDE_IDEMPOTENT", g2.returncode == 0 and g2.stdout == g.stdout, g2.stderr)

    # Group export contains only the group's profile.
    import unittest.mock as mock
    inv = {"groups": {"grp_0a1b2c3d": {"name": "Prod"}}, "clients": {"c1": {"group_ids": ["grp_0a1b2c3d"]}}}
    with mock.patch.object(v24, "_managed_host_group_inventory", return_value=inv):
        grouped = export("openssh", ["group", "Prod"])
    check("OPENSSH_GROUP_EXPORT_SCOPED", "alpha-ssh" in grouped and "beta-ssh" not in grouped)

    # Stale endpoint: the file imported while the service sat on another port no longer connects after
    # the allocation moved; a fresh export connects again.
    c.execute("UPDATE published_services SET public_port=? WHERE id='s1'", (dead_port,))
    c.commit()
    exported.write_text(export("openssh"))       # profile generated before the move
    c.execute("UPDATE published_services SET public_port=? WHERE id='s1'", (port,))
    c.commit()
    stale = run([SSH, "-F", str(user_conf), "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "alpha-ssh", "true"])
    check("OPENSSH_STALE_PROFILE_DETECTED_BY_FAILURE", stale.returncode != 0)
    exported.write_text(export("openssh"))       # refreshed after the move
    fresh = run([SSH, "-F", str(user_conf), "-o", "BatchMode=yes", "alpha-ssh", "echo", "CEX_OK"])
    check("OPENSSH_REFRESHED_PROFILE_CONNECTS", fresh.returncode == 0 and fresh.stdout.strip() == "CEX_OK",
          fresh.stderr[-300:])
finally:
    if sshd_proc is not None:
        sshd_proc.terminate()
        try:
            sshd_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sshd_proc.kill()
    shutil.rmtree(tmp, ignore_errors=True)

if failures:
    print("FAILED: " + ", ".join(failures))
    sys.exit(1)
print("ALL OPENSSH LIVE CHECKS PASSED")
