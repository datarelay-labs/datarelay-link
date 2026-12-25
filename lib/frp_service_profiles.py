#!/usr/bin/env python3
"""Server-owned Service Profiles (creation templates only).

LEGACY/MIGRATION state previously lived in /var/lib/drlink/service-profiles.json.

Profiles seed client service drafts. They never store remote_port, CLIENT ID,
Service ID, or ACL assignments. Editing or deleting a profile must not mutate
existing services.
"""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROFILES_SCHEMA_VERSION = 1
DEFAULT_PROFILES_PATH = "/var/lib/drlink/service-profiles.json"
PROFILE_ID_PREFIX = "prof_"
PROFILE_ID_HEX_LEN = 12
PROFILE_ID_RE = re.compile(r"^prof_[0-9a-f]{12}$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DESCRIPTION_MAX_LEN = 1024
PRESETS = frozenset({"ssh", "http", "https", "custom"})
FORBIDDEN_PROFILE_KEYS = frozenset(
    {
        "remote_port",
        "client_id",
        "machine_id",
        "service_id",
        "access_mode",
        "access_list_id",
        "access_list",
        "acl_id",
        "ssh_user",
    }
)


class ProfileError(Exception):
    """User-facing service-profile error."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def utc_now_iso() -> str:
    return utc_now().isoformat().replace("+00:00", "Z")


def deploy_root() -> str:
    return os.environ.get("FRP_DEPLOY_TEST_ROOT", "")


def _rooted(path: str | Path) -> Path:
    path = Path(path)
    root = deploy_root()
    if not root:
        return path
    text = str(path)
    if text.startswith("/"):
        return Path(root + text)
    return Path(root) / path


def service_profiles_path(cfg: Optional[dict] = None) -> Path:
    configured = ""
    if isinstance(cfg, dict):
        configured = str(cfg.get("service_profiles_file") or "").strip()
    if not configured:
        configured = os.environ.get("FRP_SERVICE_PROFILES_FILE", "") or DEFAULT_PROFILES_PATH
    return _rooted(configured)


_LOCKS = None


def _locks():
    global _LOCKS
    if _LOCKS is None:
        existing = sys.modules.get("frp_control_locks")
        if existing is not None:
            _LOCKS = existing
        else:
            path = Path(__file__).resolve().parent / "frp_control_locks.py"
            spec = importlib.util.spec_from_file_location("frp_control_locks", str(path))
            mod = importlib.util.module_from_spec(spec)
            sys.modules["frp_control_locks"] = mod
            spec.loader.exec_module(mod)
            _LOCKS = mod
    return _LOCKS


def _control_state_mutation_lock(state_path):
    return _locks().mutation_lock(state_path=state_path)


def atomic_write_json(path: Path, data: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        _locks().durable_replace(tmp, path)
        # Do NOT chmod shared parent (/var/lib/drlink): that clears ACL mask /
        # group+x needed by drlink-egress. File writers own only their inode.
        pass
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


class FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None


def _load_health_module():
    candidates = []
    root = deploy_root()
    if root:
        candidates.append(Path(root) / "usr/local/lib/drlink/frp_health_check.py")
    here = Path(__file__).resolve().parent
    candidates.extend(
        [
            here / "frp_health_check.py",
            Path("/usr/local/lib/drlink/frp_health_check.py"),
        ]
    )
    for path in candidates:
        if not path.is_file():
            continue
        try:
            spec = importlib.util.spec_from_file_location("frp_health_check", str(path))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
        except (ImportError, OSError, AttributeError, SyntaxError, ValueError):
            continue
    return None


def normalize_health_check_optional(raw: Any) -> Optional[dict]:
    """Normalize optional health_check; uses frp_health_check when available."""
    if raw is None or raw is False:
        return None
    if isinstance(raw, str):
        text = raw.strip().lower()
        if text in ("", "disabled", "none", "off"):
            return None
        raise ProfileError("invalid health_check; expected an object")
    if not isinstance(raw, dict):
        raise ProfileError("invalid health_check; expected an object")
    if not raw:
        return None

    health = _load_health_module()
    if health is not None:
        try:
            return health.normalize_health_check(raw)
        except Exception as exc:
            raise ProfileError(str(exc)) from exc

    # Fallback when frp_health_check.py is unavailable (incomplete install).
    type_raw = str(raw.get("type", "") or "").strip().lower()
    if type_raw in ("", "disabled", "none", "off"):
        return None
    if type_raw not in ("tcp", "http"):
        raise ProfileError("invalid health type; use tcp, http, or disabled")

    def _pos(field: str, default: int) -> int:
        try:
            number = int(str(raw.get(field, default)).strip())
        except (TypeError, ValueError) as exc:
            raise ProfileError("invalid %s; must be a positive integer" % field) from exc
        if number < 1:
            raise ProfileError("invalid %s; must be a positive integer" % field)
        return number

    out = {
        "type": type_raw,
        "timeout_seconds": _pos("timeout_seconds", 3),
        "interval_seconds": _pos("interval_seconds", 10),
        "max_failed": _pos("max_failed", 1),
    }
    if type_raw == "http":
        path = str(raw.get("path") or "/health").strip() or "/health"
        if not path.startswith("/") or len(path) > 256:
            raise ProfileError("invalid health path; must start with /")
        out["path"] = path
    return out


def validate_profile_name(name: str) -> str:
    text = str(name or "").strip()
    if not text or not NAME_RE.match(text):
        raise ProfileError(
            "invalid profile name (1-64 chars; letters, digits, ._-; "
            "must start alphanumeric)"
        )
    return text


def validate_preset(value: str) -> str:
    text = str(value or "").strip().lower()
    if text not in PRESETS:
        raise ProfileError("preset must be ssh, http, https, or custom")
    return text


def validate_target_host(value: str) -> str:
    text = str(value or "").strip()
    if (
        not text
        or len(text) > 253
        or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in text)
        or any(c in text for c in " /\\;|&$`'\"<>")
    ):
        raise ProfileError("invalid target host")
    return text


def validate_target_port(value: Any) -> int:
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ProfileError("invalid target port; must be an integer 1-65535") from exc
    if port < 1 or port > 65535:
        raise ProfileError("invalid target port; must be an integer 1-65535")
    return port


def reject_forbidden_fields(raw: dict) -> None:
    for key in FORBIDDEN_PROFILE_KEYS:
        if key in raw and raw.get(key) not in (None, "", False):
            raise ProfileError("profiles must not store %s" % key)


def _parse_profiles_state(raw: object) -> dict:
    if not isinstance(raw, dict):
        raise ProfileError("service-profiles.json must be a JSON object")
    version = raw.get("schema_version")
    if version != PROFILES_SCHEMA_VERSION:
        raise ProfileError("unsupported service-profiles schema version %s" % version)
    if not isinstance(raw.get("profiles"), dict):
        raise ProfileError("profiles must be an object")
    return raw


def require_profiles_state(path: Optional[Path] = None, cfg: Optional[dict] = None) -> dict:
    """Load authoritative profile store. Missing file is corruption."""
    path = path or service_profiles_path(cfg)
    if not path.exists():
        raise ProfileError(
            "service-profiles.json is missing (legacy service-profiles.json missing (use published-service/presets))"
        )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProfileError("service-profiles.json is unreadable: %s" % exc) from exc
    return _parse_profiles_state(raw)


def load_profiles_state(path: Optional[Path] = None, cfg: Optional[dict] = None) -> dict:
    """Load profile store for installed runtime (missing → error)."""
    return require_profiles_state(path=path, cfg=cfg)


def resolve_profile(state: dict, selector: str) -> tuple[str, dict]:
    text = str(selector or "").strip()
    if not text:
        raise ProfileError("profile selector is required")
    profiles = state.get("profiles") or {}
    if text in profiles and isinstance(profiles[text], dict):
        return text, profiles[text]
    lowered = text.lower()
    if PROFILE_ID_RE.fullmatch(lowered) and lowered in profiles:
        return lowered, profiles[lowered]
    matches = []
    for pid, profile in profiles.items():
        if not isinstance(profile, dict):
            continue
        if str(profile.get("name") or "").strip().lower() == lowered:
            matches.append(pid)
    if len(matches) == 1:
        return matches[0], profiles[matches[0]]
    if len(matches) > 1:
        raise ProfileError("ambiguous profile name: %s" % text)
    raise ProfileError("unknown profile: %s" % text)


def list_profiles(state: dict) -> list[tuple[str, dict]]:
    items = []
    for pid, profile in (state.get("profiles") or {}).items():
        if isinstance(profile, dict):
            items.append((pid, profile))
    items.sort(key=lambda item: str(item[1].get("name") or item[0]).lower())
    return items


def public_profile_view(profile: dict) -> dict:
    """Return a client-safe profile dict (no forbidden identity fields)."""
    out = {
        "id": profile.get("id"),
        "name": profile.get("name"),
        "preset": profile.get("preset"),
        "local_ip": profile.get("local_ip"),
        "local_port": profile.get("local_port"),
        "created_at": profile.get("created_at"),
        "updated_at": profile.get("updated_at"),
    }
    if profile.get("description"):
        out["description"] = profile.get("description")
    health = normalize_health_check_optional(profile.get("health_check"))
    if health:
        out["health_check"] = health
    return out


def default_service_id_for_profile(profile: dict, override: str = "") -> str:
    text = str(override or "").strip().lower()
    if text:
        return text
    preset = str(profile.get("preset") or "custom").strip().lower()
    if preset in ("ssh", "http", "https"):
        return preset
    name = str(profile.get("name") or "svc").strip().lower()
    name = re.sub(r"[^a-z0-9._-]+", "-", name).strip("-._")
    if not name or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,31}", name):
        return "svc"
    return name[:32]


def profile_to_service_payload(
    profile: dict,
    *,
    service_id: str = "",
    name: str = "",
) -> dict:
    """Map a profile template to a client draft service payload."""
    reject_forbidden_fields(profile)
    preset = validate_preset(profile.get("preset") or "")
    sid = default_service_id_for_profile(profile, service_id)
    display = str(name or "").strip() or str(profile.get("name") or sid).strip() or sid
    payload = {
        "id": sid,
        "name": display,
        "preset": preset,
        "protocol": "tcp",
        "local_ip": validate_target_host(profile.get("local_ip") or ""),
        "local_port": validate_target_port(profile.get("local_port")),
    }
    health = normalize_health_check_optional(profile.get("health_check"))
    if health:
        payload["health_check"] = health
    # Explicitly never carry identities or public ports.
    for key in FORBIDDEN_PROFILE_KEYS:
        payload.pop(key, None)
    return payload
