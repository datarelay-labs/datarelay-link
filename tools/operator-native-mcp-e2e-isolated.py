#!/usr/bin/env python3
"""Operator-applied isolated HTTPS E2E environment for the Rust Native MCP server.

Isolation contract (enforced by validate_isolation and tests/test-e2e-isolated-env.py):
  * its own systemd unit, loopback port, control socket and state root;
  * never the live Server DB (/var/lib/drlink), nginx, frps, or the existing
    Native MCP preview unit, which this tool does not read, stop or modify;
  * auto-approval, the Server-self target and Server-local execution stay off;
  * public HTTPS is a time-limited Cloudflare quick tunnel that exposes only this
    loopback port, and starting it needs --consent-third-party-exposure.

The tool writes no tokens or credentials. Real user authentication for Claude
Code, ChatGPT Web and Claude Web is performed by the owner (see --checklist).
"""
from __future__ import annotations

import argparse
import io
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent
SERVICE = "drlink-e2e-isolated.service"
TUNNEL_UNIT = "drlink-e2e-tunnel"
PORT = 16190
STATE_ROOT = Path("/var/lib/drlink-e2e-iso")
ENV_FILE = Path("/etc/drlink-e2e-isolated/public.env")
UNIT_PATH = Path("/etc/systemd/system") / SERVICE
ROOT_INSTALL = Path("/opt/drlink-e2e-isolated/releases")
RUN_DIR = "drlink-e2e-isolated"
CLOUDFLARED = Path("/usr/local/bin/cloudflared")
TUNNEL_MAX_SECONDS = 4 * 3600
FORBIDDEN_PORTS = frozenset({80, 443, 7000, 16105, 16106})
FORBIDDEN_SERVICES = frozenset({
    "drlink-server.service", "drlink-mcp-native-preview.service", "drlink-mcp-bridge.service",
    "nginx.service", "frps.service", "frpc.service",
})
LIVE_STATE = Path("/var/lib/drlink")
NATIVE_TARGET = {
    ("x86_64", "Linux"): "x86_64-unknown-linux-gnu",
    ("aarch64", "Linux"): "aarch64-unknown-linux-gnu",
}.get((platform.machine().lower(), platform.system()))
SERVER_RELATIVE = Path("lib/native") / (NATIVE_TARGET or "unsupported") / "drlink-mcp-server"
RUNTIME_RELATIVE = Path("lib/native") / (NATIVE_TARGET or "unsupported") / "libdrlink_mcp_runtime.so"
TUNNEL_URL = re.compile(r"https://([a-z0-9][a-z0-9-]*)\.trycloudflare\.com(?![A-Za-z0-9.\-])")


def validate_isolation(port: int = PORT, state_root: Path = STATE_ROOT, service: str = SERVICE) -> None:
    if port in FORBIDDEN_PORTS:
        raise RuntimeError(f"port {port} belongs to a live listener")
    root = str(state_root)
    if root == str(LIVE_STATE) or root.startswith(str(LIVE_STATE) + "/"):
        raise RuntimeError("state root overlaps the live Server state")
    if service in FORBIDDEN_SERVICES or not service.startswith("drlink-e2e-"):
        raise RuntimeError(f"service {service} is not an isolated E2E unit")


def require_consent(flag: bool) -> None:
    if not flag:
        raise RuntimeError(
            "starting the public tunnel sends traffic through a third party (Cloudflare "
            "quick tunnel); pass --consent-third-party-exposure to proceed")


def parse_tunnel_url(text: str):
    match = TUNNEL_URL.search(text)
    return match.group(0) if match else None


def public_mcp_url(origin: str) -> str:
    if not origin.startswith("https://"):
        raise RuntimeError("public E2E origin must be https")
    return origin.rstrip("/") + "/mcp"


def unit_content(release: Path) -> str:
    validate_isolation()
    server = release / SERVER_RELATIVE
    runtime = release / RUNTIME_RELATIVE
    return f"""# Managed by operator-native-mcp-e2e-isolated.py; isolated E2E only
[Unit]
Description=Data Relay Link isolated Native MCP E2E candidate
After=network.target

[Service]
Type=simple
User=root
Group=root
UMask=0077
RuntimeDirectory={RUN_DIR}
RuntimeDirectoryMode=0700
EnvironmentFile={ENV_FILE}
Environment=DRLINK_MCP_ROOT={STATE_ROOT}
Environment=DRLINK_MCP_CONTROL_SOCKET=/run/{RUN_DIR}/mcp-control.sock
Environment=DRLINK_MCP_CONTROL_PROGRAM={release}/lib/drlink_mcp_control.py
Environment=DRLINK_MCP_NATIVE_LIBRARY={runtime}
Environment=DRLINK_MCP_RUNTIME=rust
Environment=DRLINK_MCP_LISTEN=127.0.0.1
Environment=DRLINK_MCP_PORT={PORT}
Environment=DRLINK_MCP_SERVER_SELF_ENABLED=0
Environment=DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED=0
ExecStart={server}
Restart=on-failure
RestartSec=4
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={STATE_ROOT}
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
"""


def checklist(public_url: str) -> str:
    return f"""DRLink isolated E2E evidence checklist (owner-run; every item starts NOT_RUN)
Endpoint under test: {public_url}
Scope: this isolated instance only; it uses its own database and AI Access rules.
Record per client: client name/version, date, observed result, exact error text.
Never paste tokens, authorization codes or cookies into evidence.

1. Claude Code
   - Re-login to the MCP server (remove and re-add the URL above, then complete OAuth).
   - Expected: consent shown, tools/list works, a denied tool is refused. Status: NOT_RUN
2. ChatGPT Web
   - Add the URL above as a connector and complete OAuth in the browser.
   - Expected: connector lists tools; a call outside AI Access is refused. Status: NOT_RUN
3. Claude Web
   - Add the URL above as a custom connector and complete OAuth in the browser.
   - Expected: connector lists tools; refresh keeps the session. Status: NOT_RUN

After the run: python3 tools/operator-native-mcp-e2e-isolated.py --teardown
"""


def command(args, *, check: bool = True, capture: bool = True):
    return subprocess.run(args, check=check, capture_output=capture, text=True)


def git(*args: str):
    return command(["git", "-c", f"safe.directory={SOURCE}", "-C", str(SOURCE), *args])


def source_integrity(expected: str) -> None:
    if git("rev-parse", "HEAD").stdout.strip() != expected:
        raise RuntimeError("candidate HEAD mismatch")
    for probe in (["diff", "--quiet"], ["diff", "--cached", "--quiet"]):
        if subprocess.run(["git", "-c", f"safe.directory={SOURCE}", "-C", str(SOURCE), *probe]).returncode:
            raise RuntimeError("candidate worktree has uncommitted tracked changes")
    for rel in (SERVER_RELATIVE, RUNTIME_RELATIVE):
        committed = subprocess.check_output(
            ["git", "-c", f"safe.directory={SOURCE}", "-C", str(SOURCE), "show", f"{expected}:{rel.as_posix()}"])
        if (SOURCE / rel).read_bytes() != committed:
            raise RuntimeError(f"asset does not match the exact HEAD: {rel}")
    print(f"SOURCE_HEAD_PASS={expected}")


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def preflight(expected: str) -> None:
    if NATIVE_TARGET is None:
        raise RuntimeError("unsupported platform for the packaged Rust server")
    validate_isolation()
    source_integrity(expected)
    if os.geteuid() == 0:
        if UNIT_PATH.exists():
            raise RuntimeError(f"isolated unit already exists: {UNIT_PATH}; use --teardown first")
        if not port_free(PORT):
            raise RuntimeError(f"loopback port {PORT} is occupied")
    print(f"ISOLATED_PORT={PORT}\nISOLATED_STATE_ROOT={STATE_ROOT}")
    print("LIVE_SERVICES_TOUCHED=NONE\nPREFLIGHT=PASS")


def snapshot(expected: str) -> Path:
    dest = ROOT_INSTALL / expected
    if dest.exists():
        raise RuntimeError("immutable snapshot already exists; refusing overwrite")
    ROOT_INSTALL.mkdir(parents=True, exist_ok=True, mode=0o755)
    archive = subprocess.check_output(
        ["git", "-c", f"safe.directory={SOURCE}", "-C", str(SOURCE), "archive", "--format=tar",
         expected, "lib", "server", "VERSION"])
    with tempfile.TemporaryDirectory(prefix=".e2e-iso-", dir=str(ROOT_INSTALL)) as work:
        temp = Path(work)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tf:
            for entry in tf.getmembers():
                rel = Path(entry.name)
                if rel.is_absolute() or ".." in rel.parts or rel.parts[0] not in ("lib", "server", "VERSION"):
                    raise RuntimeError("unsafe archive path")
                if not (entry.isfile() or entry.isdir()):
                    raise RuntimeError("unsupported archive object")
            tf.extractall(temp, filter="data")
        for rel in (SERVER_RELATIVE, RUNTIME_RELATIVE, Path("lib/drlink_mcp_control.py")):
            if not (temp / rel).is_file():
                raise RuntimeError(f"asset absent from snapshot: {rel}")
        for item in temp.rglob("*"):
            item.chmod(0o755 if item.is_dir() or item.relative_to(temp) == SERVER_RELATIVE else 0o644)
        os.replace(temp, dest)
    return dest


def init_state(release: Path) -> None:
    """Create the isolated control DB inside STATE_ROOT only (never the live DB)."""
    STATE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    code = ("import sys; sys.path.insert(0, sys.argv[1]);"
            "from drlink_control_plane import ControlPlane;"
            "p = ControlPlane(root=sys.argv[2]); print(p.db_file)")
    shown = command([sys.executable, "-I", "-c", code, str(release / "lib"), str(STATE_ROOT)]).stdout.strip()
    if not shown.startswith(str(STATE_ROOT) + "/"):
        raise RuntimeError("isolated DB resolved outside the isolated state root")
    print(f"ISOLATED_DB={shown}")


def apply(expected: str) -> None:
    if os.geteuid() != 0:
        raise RuntimeError("--apply requires direct operator root execution")
    preflight(expected)
    release = snapshot(expected)
    init_state(release)
    ENV_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not ENV_FILE.exists():
        ENV_FILE.write_text("DRLINK_MCP_NATIVE_PUBLIC_URL=https://invalid.example/mcp\n", encoding="utf-8")
        ENV_FILE.chmod(0o600)
    UNIT_PATH.write_text(unit_content(release), encoding="utf-8")
    UNIT_PATH.chmod(0o644)
    command(["systemctl", "daemon-reload"])
    print(f"ISOLATED_SNAPSHOT={release}\nISOLATED_UNIT_WRITTEN={UNIT_PATH}\nISOLATED_SERVICE_STARTED=NO")
    print("AUTO_APPROVE=OFF\nSERVER_SELF=OFF\nSERVER_LOCAL_EXEC=OFF\nAPPLY=PASS")


def local_probe() -> None:
    req = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/mcp",
        data=b'{"jsonrpc":"2.0","method":"tools/list","id":1}',
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        method="POST")
    try:
        urllib.request.urlopen(req, timeout=4)
    except urllib.error.HTTPError as exc:
        if exc.code != 401:
            raise RuntimeError(f"unexpected unauthenticated MCP status: {exc.code}") from None
        return
    raise RuntimeError("unauthenticated tools/list unexpectedly succeeded")


def wait_ready(seconds: float = 20.0) -> None:
    deadline = time.monotonic() + seconds
    while True:
        try:
            local_probe()
            return
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            if time.monotonic() >= deadline:
                raise RuntimeError("isolated listener did not become ready") from None
            time.sleep(0.25)


def tunnel_start(consent: bool) -> None:
    require_consent(consent)
    if os.geteuid() != 0 or not UNIT_PATH.exists():
        raise RuntimeError("run --apply as root first")
    if not CLOUDFLARED.is_file():
        raise RuntimeError(f"{CLOUDFLARED} is not installed")
    command(["systemctl", "start", SERVICE])
    wait_ready()
    command(["systemd-run", f"--unit={TUNNEL_UNIT}", f"--property=RuntimeMaxSec={TUNNEL_MAX_SECONDS}",
             "--property=Restart=no", str(CLOUDFLARED), "tunnel", "--no-autoupdate",
             "--url", f"http://127.0.0.1:{PORT}"])
    origin = None
    for _ in range(60):
        logs = command(["journalctl", "-u", TUNNEL_UNIT, "-o", "cat", "--no-pager"], check=False).stdout
        origin = parse_tunnel_url(logs)
        if origin:
            break
        time.sleep(0.5)
    if not origin:
        command(["systemctl", "stop", TUNNEL_UNIT], check=False)
        raise RuntimeError("tunnel did not publish an https URL; tunnel stopped")
    ENV_FILE.write_text(f"DRLINK_MCP_NATIVE_PUBLIC_URL={public_mcp_url(origin)}\n", encoding="utf-8")
    ENV_FILE.chmod(0o600)
    command(["systemctl", "restart", SERVICE])
    wait_ready()
    print(f"E2E_PUBLIC_MCP_URL={public_mcp_url(origin)}")
    print(f"TUNNEL_EXPIRES_IN_SECONDS={TUNNEL_MAX_SECONDS}\nTUNNEL_START=PASS")


def status() -> None:
    for unit in (SERVICE, TUNNEL_UNIT + ".service"):
        state = command(["systemctl", "is-active", unit], check=False).stdout.strip() or "unknown"
        print(f"{unit}={state}")
    print(f"LISTENER_{PORT}={'FREE' if port_free(PORT) else 'IN_USE'}")
    if ENV_FILE.exists():
        print(ENV_FILE.read_text(encoding="utf-8").strip().replace("DRLINK_MCP_NATIVE_PUBLIC_URL=", "E2E_PUBLIC_MCP_URL="))


def teardown(purge_state: bool) -> None:
    if os.geteuid() != 0:
        raise RuntimeError("--teardown requires direct operator root execution")
    validate_isolation()
    command(["systemctl", "stop", TUNNEL_UNIT], check=False)
    command(["systemctl", "stop", SERVICE], check=False)
    command(["systemctl", "disable", SERVICE], check=False)
    if UNIT_PATH.exists() and "isolated E2E only" in UNIT_PATH.read_text(encoding="utf-8"):
        UNIT_PATH.unlink()
    shutil.rmtree(ENV_FILE.parent, ignore_errors=True)
    command(["systemctl", "daemon-reload"])
    if purge_state and STATE_ROOT.is_dir():
        shutil.rmtree(STATE_ROOT)
    print("ISOLATED_TEARDOWN=PASS\nLIVE_SERVICES_TOUCHED=NONE")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    for flag in ("--preflight", "--apply"):
        mode.add_argument(flag, action="store_true")
    mode.add_argument("--tunnel-start", action="store_true")
    mode.add_argument("--status", action="store_true")
    mode.add_argument("--checklist", action="store_true")
    mode.add_argument("--teardown", action="store_true")
    parser.add_argument("--expected-head", default="")
    parser.add_argument("--consent-third-party-exposure", action="store_true")
    parser.add_argument("--purge-state", action="store_true")
    args = parser.parse_args()
    try:
        if args.preflight or args.apply:
            if len(args.expected_head) != 40:
                raise RuntimeError("--expected-head requires a full 40-character commit")
            (apply if args.apply else preflight)(args.expected_head)
        elif args.tunnel_start:
            tunnel_start(args.consent_third_party_exposure)
        elif args.status:
            status()
        elif args.checklist:
            url = ENV_FILE.read_text(encoding="utf-8").split("=", 1)[1].strip() if ENV_FILE.exists() else "<run --tunnel-start first>"
            print(checklist(url))
        else:
            teardown(args.purge_state)
    except (RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        print(f"E2E_ISOLATED_ERROR={type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
