#!/usr/bin/env python3
"""SSH Config Export (CEX-04): real PuTTY qualification on Windows.

Generates the PuTTY export from the real renderer, imports it with the real
`reg import` into the current user's PuTTY Saved Sessions, reads it back with
`reg query`, and then runs the real `plink -load <session>` against a local
listener on the exported port. The listener records the bytes PuTTY sends, so
the evidence is that PuTTY itself connected to the exported host and port with
the SSH protocol. SSH authentication is NOT exercised here (NOT_RUN): that
needs a real sshd with credentials on the Windows runner.

Prints NOT_RUN (exit 0) when not on Windows or when plink/reg are missing so
the check can sit in a cross-platform suite without a false PASS.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

FAILED = []


def report(ok: bool, name: str, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + ((" :: " + detail) if detail and not ok else ""))
    if not ok:
        FAILED.append(name)


def find_plink() -> str | None:
    found = shutil.which("plink")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")):
        if base:
            cand = Path(base) / "PuTTY" / "plink.exe"
            if cand.is_file():
                return str(cand)
    return None


class Listener:
    """Accept one connection, send an SSH banner, capture what the client sends."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.sock.settimeout(30)
        self.port = self.sock.getsockname()[1]
        self.received = b""
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(10)
            try:
                conn.sendall(b"SSH-2.0-DRLinkQualificationBanner\r\n")
                while len(self.received) < 8:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    self.received += chunk
            except OSError:
                pass

    def close(self) -> None:
        self.sock.close()
        self.thread.join(timeout=5)


def main() -> int:
    if os.name != "nt":
        print("NOT_RUN PUTTY_WINDOWS_QUALIFICATION :: requires Windows (reg.exe + PuTTY)")
        return 0
    plink = find_plink()
    reg = shutil.which("reg")
    if not plink or not reg:
        print("NOT_RUN PUTTY_WINDOWS_QUALIFICATION :: plink=%s reg=%s" % (bool(plink), bool(reg)))
        return 0

    import drlink_ssh_config_export as cex

    listener = Listener()
    profile = "drlink-qual-web01-ssh"
    ep = {"profile": profile, "host_label": "web01", "service": "ssh",
          "address": "127.0.0.1", "port": listener.port, "status": "HEALTHY"}
    snap = cex.Snapshot(endpoints=[ep], skipped=[])
    text = cex.render("putty", snap, user="qualuser")

    key = r"HKCU\Software\SimonTatham\PuTTY\Sessions\%s" % profile
    tmp = tempfile.mkdtemp(prefix="cex-putty-")
    reg_file = Path(tmp) / "drlink-ssh.reg"
    # .reg files are CRLF text; write bytes so Windows never rewrites newlines.
    reg_file.write_bytes(text.encode("utf-8"))
    try:
        imp = subprocess.run([reg, "import", str(reg_file)], capture_output=True, text=True, timeout=60)
        report(imp.returncode == 0, "PUTTY_REG_IMPORT_SUCCEEDS", (imp.stdout + imp.stderr).strip())
        q = subprocess.run([reg, "query", key], capture_output=True, text=True, timeout=60)
        out = q.stdout
        report(q.returncode == 0, "PUTTY_SESSION_VISIBLE_AFTER_IMPORT", (q.stdout + q.stderr).strip())
        report("127.0.0.1" in out and "HostName" in out, "PUTTY_SESSION_HOSTNAME_IMPORTED", out)
        report(("0x%x" % listener.port) in out.lower() and "PortNumber" in out,
               "PUTTY_SESSION_PORT_IMPORTED", out)
        report("ssh" in out.lower() and "Protocol" in out, "PUTTY_SESSION_PROTOCOL_SSH", out)
        report("qualuser" in out and "UserName" in out, "PUTTY_SESSION_USER_IMPORTED", out)

        # Real PuTTY connects using only the imported Saved Session.
        try:
            subprocess.run([plink, "-load", profile, "-batch", "-no-antispoof", "exit"],
                           capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            pass
        listener.thread.join(timeout=20)
        report(listener.received.startswith(b"SSH-2.0-PuTTY"), "PUTTY_CONNECTS_TO_EXPORTED_ENDPOINT",
               repr(listener.received[:40]))
        print("NOT_RUN PUTTY_SSH_AUTHENTICATION :: needs real sshd + credentials on the runner")
    finally:
        subprocess.run([reg, "delete", key, "/f"], capture_output=True, text=True, timeout=60)
        listener.close()
        shutil.rmtree(tmp, ignore_errors=True)

    if FAILED:
        print("FAILED: " + ", ".join(FAILED))
        return 1
    print("ALL PUTTY WINDOWS LIVE CHECKS PASSED (authentication NOT_RUN)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
