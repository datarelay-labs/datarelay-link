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
        user = quote(self.username, safe="")
        if self.password:
            user += ":" + quote(self.password, safe="")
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
    if not path.is_file():
        return None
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
        if p.is_file():
            p.unlink()
            removed = True
    return removed


def build_opener(cfg: Optional[ProxyConfig], context=None):
    """urllib opener for the Agent's own HTTPS calls.

    With a customer proxy every request is an HTTP CONNECT tunnel through it;
    without one the request is direct.  Environment proxy variables are never
    consulted, and a failing proxy never falls back to a direct connection.
    """
    import urllib.request

    mapping = {"http": cfg.url(), "https": cfg.url()} if cfg else {}
    handlers = [urllib.request.ProxyHandler(mapping)]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def frpc_transport_lines(cfg: Optional[ProxyConfig]) -> List[str]:
    """frpc.toml lines enabling FRP's native proxy dial for this Agent only."""
    if cfg is None:
        return []
    return [f'transport.proxyURL = "{cfg.url()}"']
