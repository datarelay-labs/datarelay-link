#!/usr/bin/env python3
"""Time-limited installation grants (IE-1/IE-2) over the existing Egress engine.

A grant is a narrowly scoped, expiring profile inside the existing Controlled
Egress state plus a private grant record. There is no second proxy engine, no
package catalogue, cache or repository mirror here: the existing engine keeps
enforcing default DENY, SSRF/SNI checks and its own logging.

A grant is always bound to a holder: a valid Bootstrap/Enrollment credential
before an Agent exists, or the Agent identity for a later update. Holder ids
are stored only as a salted-free SHA-256 digest so the record never carries a
credential in clear.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Optional

try:
    import frp_egress_control as EC
except ImportError:  # pragma: no cover - loaded by path without lib/ on sys.path
    import importlib.util as _importlib_util
    import sys as _sys

    _EC_PATH = Path(__file__).resolve().parent / "frp_egress_control.py"
    if _EC_PATH.is_file():
        _spec = _importlib_util.spec_from_file_location(
            "frp_egress_control", str(_EC_PATH))
        EC = _importlib_util.module_from_spec(_spec)
        _sys.modules.setdefault("frp_egress_control", EC)
        _spec.loader.exec_module(EC)
    else:
        # Agent payloads carry no Egress engine; grants are a Server role.
        EC = None

STORE_VERSION = 1
STORE_NAME = "install-grants.json"
GRANT_ID_PREFIX = "ig_"
PROFILE_PREFIX = "install-grant-"
DEFAULT_LIFETIME_SEC = 900
MAX_LIFETIME_SEC = 3600
MAX_REPOSITORIES = 8
HOLDER_KINDS = ("enrollment", "agent")
ALLOWED_REPOSITORY_PORTS = (80, 443)
HOLDER_ID_MAX_LEN = 128
STATUS_ACTIVE = "active"

_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


class GrantError(ValueError):
    """An installation grant was refused; nothing was changed."""


def store_path_for(cfg: Optional[dict] = None) -> Path:
    """Private grant record file next to the existing egress control state."""
    return EC.egress_control_path(cfg).parent / STORE_NAME


def _holder_digest(holder_id: str) -> str:
    return hashlib.sha256(holder_id.encode("utf-8")).hexdigest()


def _validate_holder(holder_kind, holder_id) -> tuple[str, str]:
    kind = str(holder_kind or "").strip().lower()
    if kind not in HOLDER_KINDS:
        raise GrantError("grant holder must be an enrollment credential or an Agent identity")
    ident = str(holder_id or "").strip()
    if not ident or len(ident) > HOLDER_ID_MAX_LEN or any(ord(c) < 0x20 for c in ident):
        raise GrantError("grant holder identity is required")
    return kind, ident


def _validate_source_ip(source_ip) -> str:
    text = str(source_ip or "").strip()
    if not text:
        raise GrantError("observed source address is required")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise GrantError("observed source address is not an IP address") from None
    if (addr.is_unspecified or addr.is_loopback or addr.is_multicast
            or addr.is_reserved or addr.is_link_local):
        raise GrantError("observed source address cannot hold a grant")
    return str(addr)


def _validate_lifetime(lifetime_sec) -> int:
    if lifetime_sec is None:
        return DEFAULT_LIFETIME_SEC
    try:
        value = int(lifetime_sec)
    except (TypeError, ValueError):
        raise GrantError("grant lifetime must be a whole number of seconds") from None
    if value <= 0 or value > MAX_LIFETIME_SEC:
        raise GrantError("grant lifetime must be between 1 and %d seconds" % MAX_LIFETIME_SEC)
    return value


def validate_repository(authority) -> tuple[str, int, str]:
    """Validate one repository endpoint; returns (host, port, protocol)."""
    text = str(authority or "").strip()
    if not text or any(ord(c) < 0x21 or ord(c) == 0x7F for c in text):
        raise GrantError("repository endpoint must be host:port")
    if "/" in text or "?" in text or "#" in text or "@" in text or "*" in text:
        raise GrantError("repository endpoint must be host:port with no path or wildcard")
    host, sep, port_text = text.rpartition(":")
    if not sep or not host:
        raise GrantError("repository endpoint must include a port")
    try:
        port = int(port_text)
    except ValueError:
        raise GrantError("repository port must be a number") from None
    if port not in ALLOWED_REPOSITORY_PORTS:
        raise GrantError("repository port must be 80 or 443")
    host = host.strip().lower()
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise GrantError("repository endpoint must be a public FQDN, not an IP address")
    if not _HOST_RE.match(host):
        raise GrantError("repository endpoint must be a public FQDN")
    canon, match_mode = EC.canonicalize_hostname(host, allow_wildcard=False)
    if match_mode != "exact":
        raise GrantError("repository endpoint must be an exact FQDN")
    return canon, port, (EC.PROTOCOL_HTTPS if port == 443 else EC.PROTOCOL_HTTP)


def _validate_repositories(repositories) -> list[tuple[str, int, str]]:
    if isinstance(repositories, str) or repositories is None:
        raise GrantError("repository endpoints must be a list of host:port values")
    items = list(repositories)
    if not items:
        raise GrantError("at least one repository endpoint is required")
    if len(items) > MAX_REPOSITORIES:
        raise GrantError("at most %d repository endpoints per grant" % MAX_REPOSITORIES)
    out = []
    for item in items:
        entry = validate_repository(item)
        if entry not in out:
            out.append(entry)
    return out


def _empty_store() -> dict:
    return {"version": STORE_VERSION, "grants": {}}


def read_store(store_path) -> dict:
    path = Path(store_path)
    if not path.is_file():
        return _empty_store()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise GrantError("installation grant records are unreadable") from None
    if not isinstance(data, dict) or int(data.get("version") or 0) != STORE_VERSION:
        raise GrantError("installation grant records have an unsupported version")
    grants = data.get("grants")
    if not isinstance(grants, dict):
        raise GrantError("installation grant records are invalid")
    return {"version": STORE_VERSION, "grants": grants}


def _write_store(store_path, data: dict) -> None:
    path = Path(store_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _drop_profile(state: Optional[dict], record: dict) -> None:
    """Remove a grant's own profile; never touch any other profile."""
    if state is None:
        return
    for selector in (record.get("profile_id"), record.get("profile")):
        if not selector:
            continue
        try:
            EC.delete_profile(state, str(selector))
            return
        except Exception:
            continue


def _close_record(record: dict, now: int, reason: str) -> None:
    record["status"] = reason
    record["closed_at"] = int(now)


def open_grant(*, holder_kind, holder_id, source_ip, repositories, state,
               store_path, lifetime_sec=None, now=None) -> dict:
    """Open one scoped, expiring grant for this holder; replaces an earlier one."""
    kind, ident = _validate_holder(holder_kind, holder_id)
    source = _validate_source_ip(source_ip)
    lifetime = _validate_lifetime(lifetime_sec)
    repos = _validate_repositories(repositories)
    moment = int(now if now is not None else __import__("time").time())
    store = read_store(store_path)
    digest = _holder_digest(ident)
    for grant_id, record in list(store["grants"].items()):
        if (record.get("status") == STATUS_ACTIVE
                and record.get("holder", {}).get("kind") == kind
                and record.get("holder", {}).get("id_sha256") == digest):
            _drop_profile(state, record)
            _close_record(record, moment, "replaced")
    grant_id = GRANT_ID_PREFIX + secrets.token_hex(8)
    profile_name = PROFILE_PREFIX + grant_id[len(GRANT_ID_PREFIX):]
    profile_id, _profile = EC.create_profile(
        state, profile_name,
        description="Installation grant %s (%s holder); expires automatically." % (grant_id, kind),
        enabled=False,
    )
    EC.add_source(state, profile_id, "%s/32" % source, name="install-grant-source")
    for host, port, protocol in repos:
        EC.add_destination(state, profile_id, host, port, protocol=protocol)
    EC.set_profile_enabled(state, profile_id, True)
    record = {
        "id": grant_id,
        "holder": {"kind": kind, "id_sha256": digest},
        "source_ip": source,
        "repositories": ["%s:%d" % (host, port) for host, port, _p in repos],
        "profile": profile_name,
        "profile_id": profile_id,
        "opened_at": moment,
        "expires_at": moment + lifetime,
        "status": STATUS_ACTIVE,
        "closed_at": None,
    }
    store["grants"][grant_id] = record
    _write_store(store_path, store)
    return {
        "id": grant_id,
        "profile": profile_name,
        "profile_id": profile_id,
        "holder_kind": kind,
        "source_ip": source,
        "repositories": list(record["repositories"]),
        "expires_at": record["expires_at"],
        "lifetime_sec": lifetime,
    }


def active_grant(grant_id, *, store_path, now=None) -> Optional[dict]:
    """Return the grant record while it is open and unexpired, else None."""
    ident = str(grant_id or "").strip()
    if not ident:
        return None
    try:
        store = read_store(store_path)
    except GrantError:
        return None
    record = store["grants"].get(ident)
    if not isinstance(record, dict) or record.get("status") != STATUS_ACTIVE:
        return None
    moment = int(now if now is not None else __import__("time").time())
    if moment >= int(record.get("expires_at") or 0):
        return None
    return dict(record)


def close_grant(grant_id, *, state, store_path, now=None, reason="closed") -> bool:
    ident = str(grant_id or "").strip()
    store = read_store(store_path)
    record = store["grants"].get(ident)
    if not isinstance(record, dict) or record.get("status") != STATUS_ACTIVE:
        return False
    moment = int(now if now is not None else __import__("time").time())
    _drop_profile(state, record)
    _close_record(record, moment, reason)
    _write_store(store_path, store)
    return True


def purge_expired_grants(*, state, store_path, now=None) -> list:
    store = read_store(store_path)
    moment = int(now if now is not None else __import__("time").time())
    closed = []
    for grant_id, record in list(store["grants"].items()):
        if (record.get("status") == STATUS_ACTIVE
                and moment >= int(record.get("expires_at") or 0)):
            _drop_profile(state, record)
            _close_record(record, moment, "expired")
            closed.append(grant_id)
    if closed:
        _write_store(store_path, store)
    return closed


def revoke_grants_for_holder(holder_kind, holder_id, *, state, store_path, now=None) -> list:
    kind, ident = _validate_holder(holder_kind, holder_id)
    digest = _holder_digest(ident)
    store = read_store(store_path)
    moment = int(now if now is not None else __import__("time").time())
    revoked = []
    for grant_id, record in list(store["grants"].items()):
        holder = record.get("holder") or {}
        if (record.get("status") == STATUS_ACTIVE and holder.get("kind") == kind
                and holder.get("id_sha256") == digest):
            _drop_profile(state, record)
            _close_record(record, moment, "revoked")
            revoked.append(grant_id)
    if revoked:
        _write_store(store_path, store)
    return revoked


def list_grants(*, store_path) -> list:
    try:
        store = read_store(store_path)
    except GrantError:
        return []
    return sorted(store["grants"].values(), key=lambda r: int(r.get("opened_at") or 0))
