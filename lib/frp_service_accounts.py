#!/usr/bin/env python3
"""Accounts of the services that run without root.

Each service has an account of its own, so that one of them cannot read what
belongs to another. ``drlink-state`` is the group that may read the Server's
configuration and Control DB; nothing may write them through it. ``drlink-run``
is the group that may read the installed program files.
"""
from __future__ import annotations

import grp
import pwd
import shutil
import subprocess
import sys

STATE_GROUP = "drlink-state"
RUN_GROUP = "drlink-run"
# account -> supplementary groups
SERVER = {
    "drlink-frps": (),
    "drlink-access": (STATE_GROUP, RUN_GROUP),
    "drlink-egress": (STATE_GROUP, RUN_GROUP),
    "drlink-mcp-net": (),
    "drlink-frontend": (),
    "drlink-relay": (RUN_GROUP,),
    "drlink-web-authority": (STATE_GROUP, RUN_GROUP),
}
SERVER_GROUPS = (STATE_GROUP, RUN_GROUP, "drlink-web-lane")
AGENT = {"drlink-frpc": (), "drlink-web": ()}


def _run(*command):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, check=False)
    if done.returncode:
        raise SystemExit("ERROR: %s failed: %s" % (" ".join(command), done.stdout.decode("utf-8", "replace").strip()))


def _group(name):
    try:
        return grp.getgrnam(name)
    except KeyError:
        return None


def ensure(accounts, groups=()):
    """Create what is missing. An account that already exists is only checked."""
    shell = next((p for p in ("/usr/sbin/nologin", "/sbin/nologin") if shutil.which(p)), "/bin/false")
    for name in groups:
        if _group(name) is None:
            _run("groupadd", "--system", name)
    for name, extra in accounts.items():
        if _group(name) is None:
            _run("groupadd", "--system", name)
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            _run("useradd", "--system", "--gid", name, "--no-create-home", "--home-dir", "/nonexistent",
                 "--shell", shell, name)
            account = pwd.getpwnam(name)
        if account.pw_uid == 0:
            raise SystemExit("ERROR: account %s must not be root" % name)
        for group in extra:
            if name not in _group(group).gr_mem:
                _run("usermod", "--append", "--groups", group, name)


def main(argv):
    if argv == ["ensure", "server"]:
        ensure(SERVER, SERVER_GROUPS)
    elif argv == ["ensure", "agent"]:
        ensure(AGENT)
    else:
        raise SystemExit("usage: frp_service_accounts.py ensure server|agent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
