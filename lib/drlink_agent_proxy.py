#!/usr/bin/env python3
"""Per-Agent customer HTTP CONNECT proxy setting (AP-1/AP-2).

The setting is local to one Agent (no OS-wide proxy, no effect on other
Agents).  It is stored 0600 beside the Agent state, never printed with
credentials, and feeds FRP's native ``transport.proxyURL`` plus the Agent's
own management HTTPS client.  No proxy engine lives here.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional
from urllib.parse import quote, unquote, urlsplit

STORE_NAME = "agent-proxy.json"
CANDIDATE_NAME = "agent-proxy.json.candidate"
PREVIOUS_NAME = "agent-proxy.json.previous"
STORE_VERSION = 1
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


class ProxyConfigError(ValueError):
    """Invalid or unreadable customer proxy setting (never falls back to direct)."""


@dataclass(frozen=True)
class ProxyConfig:
    host: str
    port: int
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    @property
    def authenticated(self) -> bool:
        return bool(self.username or self.password)

    @property
    def endpoint(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    def display(self) -> str:
        auth = "authenticated" if self.authenticated else "no authentication"
        return f"{self.endpoint} ({auth})"

    def url(self) -> str:
        """Full URL including percent-encoded credentials (secret; local use only)."""
        if not self.authenticated:
            return self.endpoint
        # Always "user:password" (password may be empty): a bare "user@" would
        # make Python and Go clients drop Proxy-Authorization entirely.
        user = quote(self.username, safe="") + ":" + quote(self.password, safe="")
        return self.endpoint.replace("http://", f"http://{user}@", 1)

    __str__ = display
    __repr__ = display


def parse_proxy_url(text: str) -> ProxyConfig:
    if not isinstance(text, str) or not text or any(c.isspace() or ord(c) < 32 for c in text):
        raise ProxyConfigError("Proxy URL must be a single http://HOST:PORT value.")
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise ProxyConfigError("Proxy URL is malformed.") from None
    if parts.scheme != "http":
        raise ProxyConfigError("Only http:// CONNECT proxies are supported.")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ProxyConfigError("Proxy URL must not contain a path, query or fragment.")
    if not host or port is None or not (1 <= port <= 65535):
        raise ProxyConfigError("Proxy URL needs a host and a port from 1 to 65535.")
    if ":" in host:
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ProxyConfigError("Proxy host is not a valid IPv6 address.") from None
    elif not _HOST_RE.match(host):
        raise ProxyConfigError("Proxy host is not a valid host name or address.")
    return ProxyConfig(
        host=host,
        port=port,
        username=unquote(parts.username or ""),
        password=unquote(parts.password or ""),
    )


def _store_candidates(root: Optional[str] = None) -> List[Path]:
    import drlink_v24 as v24

    return [
        p.with_name(STORE_NAME)
        for p in v24._agent_state_file_candidates(
            "etc/frp/client-state.json", "client-state.json", root
        )
    ]


def _store_path(root: Optional[str] = None) -> Path:
    cands = _store_candidates(root)
    for p in cands:
        if p.is_file():
            return p
    for p in cands:
        if p.with_name("client-state.json").is_file():
            return p
    for p in cands:
        if p.parent.is_dir():
            return p
    return cands[0]


def load_proxy(root: Optional[str] = None) -> Optional[ProxyConfig]:
    return _read_store(_store_path(root))


def load_proxy_beside(config_path) -> Optional[ProxyConfig]:
    """Setting stored next to an Agent config file (frpc.toml renderer)."""
    return _read_store(Path(config_path).with_name(STORE_NAME))


def _read_store(path: Path) -> Optional[ProxyConfig]:
    try:
        present = os.path.lexists(path)
        regular = present and path.is_file()
    except OSError:
        raise ProxyConfigError(
            "Customer proxy setting is unreadable. Run unset proxy, then set proxy again."
        ) from None
    if not present:
        return None
    if not regular:
        # A directory or dangling link where the setting should be is damage,
        # not "no proxy": treating it as Direct would bypass the proxy.
        raise ProxyConfigError(
            "Customer proxy setting is not a regular file. Remove it, then set proxy again."
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("version") != STORE_VERSION:
            raise ValueError("version")
        return parse_proxy_url(raw["url"])
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        # Fail closed: a damaged setting must never silently become Direct.
        raise ProxyConfigError(
            "Customer proxy setting is unreadable. Run unset proxy, then set proxy again."
        ) from None


def save_proxy(cfg: ProxyConfig, root: Optional[str] = None) -> Path:
    path = _store_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": STORE_VERSION, "url": cfg.url()}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return path


def clear_proxy(root: Optional[str] = None) -> bool:
    removed = False
    for p in _store_candidates(root):
        if p.is_file() or p.is_symlink():
            p.unlink()
            removed = True
    return removed


def _always_proxy_handler(mapping):
    """ProxyHandler that never consults no_proxy or the OS exception list.

    The stdlib ProxyHandler.proxy_open() returns early when proxy_bypass()
    matches (NO_PROXY/no_proxy, and the macOS SystemConfiguration exception
    list), which would send a request Direct although a customer proxy is set.
    """
    import base64
    import urllib.parse
    import urllib.request

    class _Handler(urllib.request.ProxyHandler):
        def proxy_open(self, req, proxy, type):  # noqa: A002 - stdlib signature
            parts = urllib.parse.urlsplit(proxy)
            orig_type = req.type
            proxy_type = parts.scheme or orig_type
            if parts.username is not None:
                # An empty password is still credentials ("user:").
                raw = "%s:%s" % (
                    urllib.parse.unquote(parts.username),
                    urllib.parse.unquote(parts.password or ""),
                )
                token = base64.b64encode(raw.encode()).decode("ascii")
                req.add_header("Proxy-authorization", "Basic " + token)
            hostport = urllib.parse.unquote(parts.netloc.rpartition("@")[2])
            req.set_proxy(hostport, proxy_type)
            # Same scheme (http proxy) or an https target: let the stdlib
            # handlers continue, now routed through the proxy.
            if orig_type == proxy_type or orig_type == "https":
                return None
            # Different scheme: restart through the opener so the handler for
            # the proxy scheme performs the request (stdlib behaviour).
            return self.parent.open(req, timeout=req.timeout)

    return _Handler(mapping)


def build_opener(cfg: Optional[ProxyConfig], context=None):
    """urllib opener for the Agent's own HTTPS calls.

    With a customer proxy every request is an HTTP CONNECT tunnel through it;
    without one the request is direct.  Environment proxy variables are never
    consulted, and a failing proxy never falls back to a direct connection.
    """
    import urllib.request

    mapping = {"http": cfg.url(), "https": cfg.url()} if cfg else {}
    handlers = [_always_proxy_handler(mapping)]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def frpc_transport_lines(cfg: Optional[ProxyConfig]) -> List[str]:
    """frpc.toml lines enabling FRP's native proxy dial for this Agent only."""
    if cfg is None:
        return []
    return [f'transport.proxyURL = "{cfg.url()}"']


# --- AP-2: set / show / unset proxy helpers -------------------------------

def format_show(cfg: Optional[ProxyConfig]) -> str:
    if cfg is None:
        return "Customer proxy: not set (Direct)\nScope: this Agent only"
    auth = "authenticated" if cfg.authenticated else "no authentication"
    return f"Customer proxy: {cfg.endpoint} ({auth})\nScope: this Agent only"


def _atomic_private_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def candidate_from_url(url: str, config_dir, prompt=None) -> ProxyConfig:
    """Validate a new proxy and stage it as a 0600 candidate (not yet active).

    Credentials never travel in the URL (argv/history); they are requested
    through ``prompt(label, secret)`` when an interactive terminal exists.
    """
    cfg = parse_proxy_url(url)
    if cfg.authenticated:
        raise ProxyConfigError(
            "Do not put credentials in the proxy URL. Enter them when prompted."
        )
    if prompt is not None:
        user = prompt("Proxy username (blank = no authentication): ", False)
        if user:
            cfg = ProxyConfig(cfg.host, cfg.port, user, prompt("Proxy password: ", True))
    _atomic_private_write(
        Path(config_dir) / CANDIDATE_NAME,
        json.dumps({"version": STORE_VERSION, "url": cfg.url()}),
    )
    return cfg


def _authority(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def connect_tunnel(cfg: ProxyConfig, host: str, port: int, timeout: float = 10.0) -> int:
    """Open and close one CONNECT tunnel; returns the proxy's status code."""
    import base64
    import socket

    target = _authority(host, port)
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if cfg.authenticated:
        token = base64.b64encode(f"{cfg.username}:{cfg.password}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    with socket.create_connection((cfg.host, cfg.port), timeout=timeout) as sock:
        sock.sendall(request)
        data = b""
        while b"\r\n" not in data and len(data) < 4096:
            chunk = sock.recv(1024)
            if not chunk:
                break
            data += chunk
    parts = data.split(b"\r\n", 1)[0].split()
    try:
        return int(parts[1])
    except (IndexError, ValueError):
        raise OSError("proxy returned an unreadable response") from None


def probe_route(cfg: ProxyConfig, mgmt_base, frp_host, frp_port, context, timeout=10.0):
    """Prove the proxy can carry this Agent's management HTTPS and FRP connection.

    Raises ProxyConfigError (no secrets in the message) on the first failure.
    """
    import urllib.error
    import urllib.request

    results = []
    if mgmt_base:
        try:
            build_opener(cfg, context).open(
                urllib.request.Request(mgmt_base.rstrip("/") + "/"), timeout=timeout
            ).close()
        except urllib.error.HTTPError as exc:
            if exc.code == 407:
                raise ProxyConfigError("Proxy authentication failed (407).") from None
            # Any other HTTP status was produced by the Server behind the tunnel.
        except (urllib.error.URLError, OSError) as exc:
            if "407" in str(exc):
                raise ProxyConfigError("Proxy authentication failed (407).") from None
            raise ProxyConfigError(
                "Management HTTPS is not reachable through the proxy."
            ) from None
        results.append(("management HTTPS", True))
    if frp_host:
        try:
            status = connect_tunnel(cfg, frp_host, int(frp_port), timeout)
        except OSError:
            raise ProxyConfigError(
                "FRP connection is not reachable through the proxy."
            ) from None
        if status == 407:
            raise ProxyConfigError("Proxy authentication failed (407).")
        if not 200 <= status < 300:
            raise ProxyConfigError(f"Proxy refused the FRP connection (HTTP {status}).")
        results.append(("FRP connection", True))
    return results


def proxy_names(host_id: str, services) -> List[str]:
    if isinstance(services, dict):
        services = [dict(v, id=v.get("id") or k) for k, v in services.items()]
    return [f"{host_id}-{s['id']}" for s in services if s.get("enabled", True) is not False]


def _dir_store(config_dir) -> Path:
    return Path(config_dir) / STORE_NAME


def activate_candidate(config_dir) -> None:
    d = Path(config_dir)
    cand, store, prev = d / CANDIDATE_NAME, _dir_store(d), d / PREVIOUS_NAME
    if not cand.is_file():
        raise ProxyConfigError("No staged proxy candidate.")
    if prev.exists():
        prev.unlink()
    had_store = store.is_file()
    if had_store:
        os.replace(store, prev)
    try:
        os.replace(cand, store)
    except OSError:
        # Never leave the active store missing (that would silently become Direct).
        if had_store and prev.is_file() and not store.exists():
            os.replace(prev, store)
        raise


def clear_active(config_dir) -> bool:
    d = Path(config_dir)
    store, prev = _dir_store(d), d / PREVIOUS_NAME
    if prev.exists():
        prev.unlink()
    if not store.is_file():
        return False
    os.replace(store, prev)
    return True


def rollback_previous(config_dir) -> None:
    d = Path(config_dir)
    store, prev = _dir_store(d), d / PREVIOUS_NAME
    if prev.is_file():
        os.replace(prev, store)
    elif store.exists():
        store.unlink()


def recover_interrupted(config_dir, mode: str) -> None:
    """Undo a proxy change that was interrupted (SIGINT/SIGTERM/SIGHUP).

    mode "set":   a candidate was being activated over the previous setting.
    mode "unset": the active setting was being moved aside.
    The previous setting is restored when it was already moved aside; a
    candidate that was never activated leaves the active setting untouched; a
    set over "Direct" that already completed is removed again. Never deletes
    an active setting that was not changed.
    """
    if mode not in ("set", "unset"):
        raise ProxyConfigError("Unknown recovery mode.")
    d = Path(config_dir)
    store, prev, cand = _dir_store(d), d / PREVIOUS_NAME, d / CANDIDATE_NAME
    if prev.is_file():
        os.replace(prev, store)
    elif mode == "set" and not cand.exists() and store.exists():
        store.unlink()


def finish(config_dir) -> None:
    for name in (CANDIDATE_NAME, PREVIOUS_NAME):
        p = Path(config_dir) / name
        if p.exists():
            p.unlink()


def _tty_prompt(label: str, secret: bool) -> str:
    import getpass

    return getpass.getpass(label) if secret else input(label)


def main(argv=None) -> int:
    import argparse
    import sys

    ap = argparse.ArgumentParser(prog="drlink_agent_proxy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("show", "candidate", "probe", "activate", "clear", "rollback", "recover",
                 "finish", "names"):
        p = sub.add_parser(name)
        p.add_argument("--dir", required=True)
        if name == "recover":
            p.add_argument("--mode", required=True, choices=("set", "unset"))
        if name == "candidate":
            p.add_argument("url")
        if name in ("probe", "names"):
            p.add_argument("--state", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "show":
            print(format_show(_read_store(_dir_store(args.dir))))
        elif args.cmd == "candidate":
            interactive = sys.stdin.isatty() and sys.stderr.isatty()
            cfg = candidate_from_url(
                args.url, args.dir, prompt=_tty_prompt if interactive else None
            )
            print("Proxy candidate: " + cfg.display())
        elif args.cmd == "probe":
            cand = _read_store(Path(args.dir) / CANDIDATE_NAME)
            if cand is None:
                raise ProxyConfigError("No staged proxy candidate.")
            state = json.loads(Path(args.state).read_text(encoding="utf-8"))
            root = os.environ.get("FRP_CLIENT_TEST_ROOT") or None
            import drlink_mgmt_sync as MS

            base = MS.resolve_mgmt_base_url(root)
            ctx = MS._tls_context(base, root) if base else None
            for name, ok in probe_route(
                cand, base, state.get("frp_server"), state.get("frp_server_port"), ctx
            ):
                print(f"Route check OK: {name}")
        elif args.cmd == "activate":
            activate_candidate(args.dir)
        elif args.cmd == "clear":
            print("changed" if clear_active(args.dir) else "unchanged")
        elif args.cmd == "rollback":
            rollback_previous(args.dir)
        elif args.cmd == "recover":
            recover_interrupted(args.dir, args.mode)
        elif args.cmd == "finish":
            finish(args.dir)
        elif args.cmd == "names":
            state = json.loads(Path(args.state).read_text(encoding="utf-8"))
            for n in proxy_names(state["host_id"], state.get("services", [])):
                print(n)
    except ProxyConfigError as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
