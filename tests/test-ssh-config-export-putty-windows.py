#!/usr/bin/env python3
"""SSH Config Export (CEX-04): real PuTTY qualification on Windows.

Starts a temporary real SSH server (asyncssh, 127.0.0.1, random port, random
password, throw-away host key), renders the PuTTY export for that endpoint
with the real renderer, imports it with the real `reg import` into the
current user's PuTTY Saved Sessions, reads it back with `reg query`, then
drives the real `plink -load <session>` to authenticate and run a command.

Evidence recorded: import and readback, unrelated sessions preserved, re-import
idempotent, wrong password rejected, host-key mismatch rejected (host key
checking stays on, pinned with -hostkey), authentication with the imported
user name, and remote command execution.

Prints NOT_RUN (exit 0) when not on Windows or when plink/reg/asyncssh are
missing, so the check can sit in a cross-platform suite without a false PASS.
"""
from __future__ import annotations

import asyncio
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

FAILED = []
USER = "qualuser"
COMMAND = "echo DRLINK_PUTTY_EXEC_OK"
MARKER = "DRLINK_PUTTY_EXEC_OK"
PROFILE = "drlink-qual-web01-ssh"
UNRELATED = "drlink-qual-unrelated"
SESSIONS = r"HKCU\Software\SimonTatham\PuTTY\Sessions"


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


def build_server_class(asyncssh):
    class _Auth(asyncssh.SSHServer):
        def __init__(self, owner):
            self.owner = owner

        def begin_auth(self, username):
            self.owner.auth_users.append(username)
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            ok = username == self.owner.user and password == self.owner.password
            self.owner.auth_results.append(ok)
            return ok

    class TempSshServer:
        """Real SSH server: password auth, one permitted command, nothing else."""

        def __init__(self) -> None:
            self.user = USER
            self.password = secrets.token_urlsafe(18)
            self.auth_users: list[str] = []
            self.auth_results: list[bool] = []
            self.commands: list[str] = []
            self.port = 0
            self.fingerprint = ""
            self.error: str | None = None
            self.ready = threading.Event()
            self.loop: asyncio.AbstractEventLoop | None = None
            self.server = None
            self.thread = threading.Thread(target=self._run, daemon=True)

        async def _process(self, process):
            command = (process.command or "").strip()
            self.commands.append(command)
            if command == COMMAND:
                process.stdout.write(MARKER + "\n")
                process.exit(0)
            else:
                process.stderr.write("command not permitted\n")
                process.exit(126)

        def _run(self) -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self.loop = loop
            try:
                key = asyncssh.generate_private_key("ssh-ed25519")
                self.fingerprint = key.get_fingerprint("sha256")

                async def start():
                    return await asyncssh.create_server(
                        lambda: _Auth(self), "127.0.0.1", 0,
                        server_host_keys=[key], process_factory=self._process)

                self.server = loop.run_until_complete(start())
                self.port = self.server.get_port()
            except Exception as exc:  # noqa: BLE001 - reported as a failed check
                self.error = repr(exc)
                self.ready.set()
                return
            self.ready.set()
            loop.run_forever()

        def start(self) -> None:
            self.thread.start()
            self.ready.wait(timeout=30)

        def stop(self) -> None:
            if self.loop is not None and self.loop.is_running():
                if self.server is not None:
                    self.loop.call_soon_threadsafe(self.server.close)
                self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=10)

    return TempSshServer


def run(cmd, timeout=90):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def main() -> int:
    if os.name != "nt":
        print("NOT_RUN PUTTY_WINDOWS_QUALIFICATION :: requires Windows (reg.exe + PuTTY)")
        return 0
    plink = find_plink()
    reg = shutil.which("reg")
    try:
        import asyncssh  # type: ignore
    except ImportError:
        asyncssh = None
    if not plink or not reg or asyncssh is None:
        print("NOT_RUN PUTTY_WINDOWS_QUALIFICATION :: plink=%s reg=%s asyncssh=%s"
              % (bool(plink), bool(reg), asyncssh is not None))
        return 0

    import drlink_ssh_config_export as cex

    server = build_server_class(asyncssh)()
    server.start()
    if server.error or not server.port:
        report(False, "PUTTY_TEMP_SSH_SERVER_STARTS", server.error or "no port")
        return 1

    ep = {"profile": PROFILE, "host_label": "web01", "service": "ssh",
          "address": "127.0.0.1", "port": server.port, "status": "HEALTHY"}
    text = cex.render("putty", cex.Snapshot(endpoints=[ep], skipped=[]), user=USER)

    key = r"%s\%s" % (SESSIONS, PROFILE)
    unrelated_key = r"%s\%s" % (SESSIONS, UNRELATED)
    tmp = tempfile.mkdtemp(prefix="cex-putty-")
    reg_file = Path(tmp) / "drlink-ssh.reg"
    cmd_file = Path(tmp) / "command.txt"
    # .reg files are CRLF text; write bytes so Windows never rewrites newlines.
    reg_file.write_bytes(text.encode("utf-8"))
    cmd_file.write_bytes(COMMAND.encode("ascii"))

    def plink_run(password, hostkey):
        return run([plink, "-load", PROFILE, "-batch", "-no-antispoof", "-pw", password,
                    "-hostkey", hostkey, "-m", str(cmd_file)])

    try:
        run([reg, "add", unrelated_key, "/v", "HostName", "/d", "keep.example.net", "/f"])
        imp = run([reg, "import", str(reg_file)])
        report(imp.returncode == 0, "PUTTY_REG_IMPORT_SUCCEEDS", (imp.stdout + imp.stderr).strip())
        q = run([reg, "query", key])
        out = q.stdout
        report(q.returncode == 0, "PUTTY_SESSION_VISIBLE_AFTER_IMPORT", (q.stdout + q.stderr).strip())
        report("127.0.0.1" in out and "HostName" in out, "PUTTY_SESSION_HOSTNAME_IMPORTED", out)
        report(("0x%x" % server.port) in out.lower() and "PortNumber" in out,
               "PUTTY_SESSION_PORT_IMPORTED", out)
        report("ssh" in out.lower() and "Protocol" in out, "PUTTY_SESSION_PROTOCOL_SSH", out)
        report(USER in out and "UserName" in out, "PUTTY_SESSION_USER_IMPORTED", out)

        imp2 = run([reg, "import", str(reg_file)])
        q2 = run([reg, "query", key])
        report(imp2.returncode == 0 and q2.stdout == out, "PUTTY_REIMPORT_IDEMPOTENT",
               (imp2.stdout + imp2.stderr).strip())
        keep = run([reg, "query", unrelated_key])
        report(keep.returncode == 0 and "keep.example.net" in keep.stdout,
               "PUTTY_UNRELATED_SESSION_PRESERVED", keep.stdout + keep.stderr)

        # Negative checks first: nothing may authenticate or execute.
        before_attempts = len(server.auth_results)
        bad_key = plink_run(server.password, "SHA256:" + "A" * 43)
        report(bad_key.returncode != 0 and len(server.auth_results) == before_attempts
               and not server.commands, "PUTTY_HOST_KEY_MISMATCH_REJECTED",
               "rc=%s attempts=%s" % (bad_key.returncode, len(server.auth_results) - before_attempts))
        bad_pw = plink_run("definitely-wrong-" + secrets.token_hex(4), server.fingerprint)
        report(bad_pw.returncode != 0 and server.auth_results and not any(server.auth_results)
               and not server.commands, "PUTTY_WRONG_PASSWORD_REJECTED",
               "rc=%s results=%s" % (bad_pw.returncode, server.auth_results))

        good = plink_run(server.password, server.fingerprint)
        report(good.returncode == 0 and any(server.auth_results), "PUTTY_AUTHENTICATES_WITH_IMPORTED_SESSION",
               "rc=%s stderr=%s" % (good.returncode, good.stderr.strip()[:200]))
        report(server.auth_users and set(server.auth_users) == {USER}, "PUTTY_USES_IMPORTED_USERNAME",
               repr(server.auth_users))
        report(MARKER in good.stdout and server.commands == [COMMAND], "PUTTY_REMOTE_COMMAND_EXECUTED",
               "stdout=%r commands=%r" % (good.stdout[:80], server.commands))
    finally:
        run([reg, "delete", key, "/f"])
        run([reg, "delete", unrelated_key, "/f"])
        server.stop()
        shutil.rmtree(tmp, ignore_errors=True)

    if FAILED:
        print("FAILED: " + ", ".join(FAILED))
        return 1
    print("ALL PUTTY WINDOWS LIVE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
