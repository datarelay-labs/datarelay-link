"""Runs inside frp_egress_control: see egress_state.attach."""
from __future__ import annotations


def empty_egress_state() -> dict:
    return {
        "schema_version": EGRESS_SCHEMA_VERSION,
        "egress_profiles": {},
        "tcp_relays": {},
    }


def save_egress_state(state: dict, path: Optional[Path] = None, cfg: Optional[dict] = None) -> None:
    path = path or egress_control_path(cfg)
    validate_egress_state(state)
    locks = _locks()
    try:
        with _control_state_mutation_lock(path):
            with FileLock(egress_lock_path(path)):
                atomic_write_json(path, state)
    except locks.LockTimeout as exc:
        raise EgressError("timed out waiting for control-state lock") from exc


def mutate_egress_state(mutator, path: Optional[Path] = None, cfg: Optional[dict] = None):
    path = path or egress_control_path(cfg)
    locks = _locks()
    try:
        with _control_state_mutation_lock(path):
            with FileLock(egress_lock_path(path)):
                # persist_migration=False: load may otherwise reacquire FileLock.
                state = load_egress_state(path=path, cfg=cfg, persist_migration=False)
                result = mutator(state)
                validate_egress_state(state)
                atomic_write_json(path, state)
                return result if result is not None else state
    except locks.LockTimeout as exc:
        raise EgressError("timed out waiting for control-state lock") from exc


def create_profile(
    state: dict,
    name: str,
    *,
    description: str = "",
    enabled: bool,
) -> tuple[str, dict]:
    name = validate_profile_name(name)
    desc = str(description or "")
    if len(desc) > DESCRIPTION_MAX_LEN:
        raise EgressError("description too long")
    if enabled:
        raise EgressError(
            "cannot create an enabled egress profile; create disabled, "
            "add at least one source and destination, then enable"
        )
    for _pid, existing in (state.get("egress_profiles") or {}).items():
        if str(existing.get("name") or "").lower() == name.lower():
            raise EgressError("egress profile already exists: %s" % name)
    pid = _new_id(PROFILE_ID_PREFIX)
    now = utc_now_iso()
    record = {
        "id": pid,
        "name": name,
        "description": desc,
        "enabled": False,
        "sources": [],
        "destinations": [],
        "created_at": now,
        "updated_at": now,
    }
    state.setdefault("egress_profiles", {})[pid] = record
    return pid, record


def profile_enable_blockers(profile: dict) -> list[str]:
    """Human-readable reasons a profile cannot be enabled."""
    blockers = []
    sources = profile.get("sources") or []
    destinations = profile.get("destinations") or []
    if not isinstance(sources, list) or not sources:
        blockers.append("no source")
    if not isinstance(destinations, list) or not destinations:
        blockers.append("no destination")
    return blockers


def require_profile_complete_for_enable(profile: dict) -> None:
    blockers = profile_enable_blockers(profile)
    if not blockers:
        return
    raise EgressError(
        "cannot enable incomplete egress profile (%s); "
        "add source and destination, then enable"
        % ", ".join(blockers)
    )


def set_profile_enabled(state: dict, selector: str, enabled: bool) -> tuple[str, dict]:
    pid, profile = resolve_profile(state, selector)
    if enabled:
        require_profile_complete_for_enable(profile)
    profile["enabled"] = bool(enabled)
    profile["updated_at"] = utc_now_iso()
    return pid, profile


def delete_profile(state: dict, selector: str) -> tuple[str, dict]:
    pid, profile = resolve_profile(state, selector)
    for rid, relay in (state.get("tcp_relays") or {}).items():
        if isinstance(relay, dict) and relay.get("profile_id") == pid:
            raise EgressError(
                "cannot delete profile %s while tcp relay %s references it"
                % (profile.get("name") or pid, relay.get("name") or rid)
            )
    del state["egress_profiles"][pid]
    return pid, profile


def add_source(state: dict, selector: str, cidr: str, *, name: str = "") -> tuple[str, dict, dict]:
    pid, profile = resolve_profile(state, selector)
    canon = canonicalize_cidr(cidr)
    for existing in profile.get("sources") or []:
        if canonicalize_cidr(existing.get("cidr") or "") == canon:
            raise EgressError("source already present: %s" % canon)
    entry = {
        "id": _new_id(SOURCE_ID_PREFIX),
        "name": str(name or "").strip(),
        "cidr": canon,
        "created_at": utc_now_iso(),
    }
    profile.setdefault("sources", []).append(entry)
    profile["updated_at"] = utc_now_iso()
    return pid, profile, entry


def remove_source(state: dict, selector: str, source_selector: str) -> tuple[str, dict, dict]:
    pid, profile = resolve_profile(state, selector)
    needle = str(source_selector or "").strip()
    if not needle:
        raise EgressError("source selector is required")
    sources = profile.get("sources") or []
    matches = []
    for idx, entry in enumerate(sources):
        if entry.get("id") == needle:
            matches.append(idx)
            continue
        try:
            if canonicalize_cidr(entry.get("cidr") or "") == canonicalize_cidr(needle):
                matches.append(idx)
                continue
        except EgressError:
            pass
        if str(entry.get("name") or "") == needle:
            matches.append(idx)
    if not matches:
        raise EgressError("source not found: %s" % source_selector)
    if len(matches) > 1:
        raise EgressError("ambiguous source selector: %s" % source_selector)
    removed = sources.pop(matches[0])
    profile["updated_at"] = utc_now_iso()
    return pid, profile, removed


def add_destination(
    state: dict,
    selector: str,
    host: str,
    port: Any,
    *,
    protocol: Any,
) -> tuple[str, dict, dict]:
    pid, profile = resolve_profile(state, selector)
    proto = validate_protocol(protocol)
    allow_wild = proto != PROTOCOL_TCP
    canon_host, match_mode = canonicalize_hostname(host, allow_wildcard=allow_wild)
    if proto == PROTOCOL_TCP and match_mode != "exact":
        raise EgressError("tcp destinations require an exact FQDN (no wildcard)")
    port_i = validate_port(port)
    for existing in profile.get("destinations") or []:
        if (
            str(existing.get("host") or "").lower() == canon_host
            and int(existing.get("port")) == port_i
            and str(existing.get("match") or "exact") == match_mode
            and str(existing.get("protocol") or "").lower() == proto
        ):
            raise EgressError(
                "destination already present: %s:%s/%s" % (canon_host, port_i, proto)
            )
    entry = {
        "id": _new_id(DEST_ID_PREFIX),
        "host": canon_host,
        "port": port_i,
        "match": match_mode,
        "protocol": proto,
        "created_at": utc_now_iso(),
    }
    profile.setdefault("destinations", []).append(entry)
    profile["updated_at"] = utc_now_iso()
    return pid, profile, entry


def resolve_destination(profile: dict, dest_selector: str) -> dict:
    needle = str(dest_selector or "").strip()
    if not needle:
        raise EgressError("destination selector is required")
    destinations = profile.get("destinations") or []
    matches = []
    host_part = needle
    port_part = None
    if ":" in needle and not needle.startswith("*."):
        try:
            maybe_host, maybe_port = needle.rsplit(":", 1)
            if maybe_port.isdigit():
                host_part = maybe_host
                port_part = int(maybe_port)
        except ValueError:
            pass
    for entry in destinations:
        if not isinstance(entry, dict):
            continue
        if entry.get("id") == needle:
            matches.append(entry)
            continue
        entry_host = str(entry.get("host") or "")
        entry_port = int(entry.get("port"))
        if port_part is not None:
            try:
                canon, _mode = canonicalize_hostname(host_part, allow_wildcard=True)
            except EgressError:
                continue
            if entry_host == canon and entry_port == port_part:
                matches.append(entry)
        elif entry_host == needle.lower().rstrip("."):
            matches.append(entry)
    by_id = {m["id"]: m for m in matches}
    if not by_id:
        raise EgressError("destination not found: %s" % dest_selector)
    if len(by_id) > 1:
        raise EgressError("ambiguous destination selector: %s" % dest_selector)
    return next(iter(by_id.values()))


def resolve_tcp_relay(state: dict, selector: str) -> tuple[str, dict]:
    text = str(selector or "").strip()
    if not text:
        raise EgressError("tcp relay selector is required")
    relays = state.get("tcp_relays") or {}
    if text in relays:
        return text, relays[text]
    matches = []
    needle = text.lower()
    for rid, relay in relays.items():
        if str(relay.get("name") or "").lower() == needle:
            matches.append((rid, relay))
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise EgressError("ambiguous tcp relay name: %s" % selector)
    raise EgressError("tcp relay not found: %s" % selector)


def _tcp_relay_used_ports(state: dict) -> set[int]:
    used = set()
    for _rid, relay in (state.get("tcp_relays") or {}).items():
        if not isinstance(relay, dict):
            continue
        try:
            used.add(int(relay.get("listen_port")))
        except (TypeError, ValueError):
            continue
    return used


def _load_infra_ports():
    try:
        from frp_infrastructure_ports import (  # noqa: WPS433
            coerce_port,
            infrastructure_ports,
            is_tcp_relay_port,
            port_in_service_range,
            protected_listen_ports,
            service_owns_port,
            tcp_relay_port_range,
        )
        return (
            coerce_port,
            infrastructure_ports,
            is_tcp_relay_port,
            port_in_service_range,
            protected_listen_ports,
            service_owns_port,
            tcp_relay_port_range,
        )
    except Exception:
        import importlib.util

        here = Path(__file__).resolve().parent
        path = here / "frp_infrastructure_ports.py"
        spec = importlib.util.spec_from_file_location("frp_infrastructure_ports", str(path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return (
            mod.coerce_port,
            mod.infrastructure_ports,
            mod.is_tcp_relay_port,
            mod.port_in_service_range,
            mod.protected_listen_ports,
            mod.service_owns_port,
            mod.tcp_relay_port_range,
        )


def assert_tcp_relay_listen_port_allowed(
    port: int,
    state: dict,
    *,
    cfg: Optional[dict] = None,
    registry: Optional[dict] = None,
    exclude_relay_id: Optional[str] = None,
) -> int:
    """Fail closed if listen port is protected, out of pool, or already used."""
    (
        coerce_port,
        _infra,
        is_tcp_relay_port,
        port_in_service_range,
        protected_listen_ports,
        service_owns_port,
        _range,
    ) = _load_infra_ports()
    port_i = validate_port(port)
    if coerce_port(port_i) is None:
        raise EgressError("invalid tcp relay listen port")
    if not is_tcp_relay_port(port_i, cfg):
        raise EgressError(
            "tcp relay listen port %s is outside Fixed TCP pool 6200-6299" % port_i
        )
    if port_in_service_range(port_i, cfg):
        raise EgressError(
            "tcp relay listen port %s collides with published service range" % port_i
        )
    protected = protected_listen_ports(cfg)
    if port_i in protected:
        raise EgressError(
            "tcp relay listen port %s is reserved for infrastructure" % port_i
        )
    owner = service_owns_port(registry, port_i)
    if owner is not None:
        mid, sid = owner
        raise EgressError(
            "tcp relay listen port %s is owned by published service %s/%s"
            % (port_i, mid, sid)
        )
    for rid, relay in (state.get("tcp_relays") or {}).items():
        if exclude_relay_id and rid == exclude_relay_id:
            continue
        if not isinstance(relay, dict):
            continue
        try:
            if int(relay.get("listen_port")) == port_i:
                raise EgressError(
                    "tcp relay listen port %s already used by %s"
                    % (port_i, relay.get("name") or rid)
                )
        except (TypeError, ValueError):
            continue
    # Also refuse HTTP egress listen port even if somehow outside protected set.
    try:
        _host, http_port = listen_bind(cfg)
        if int(http_port) == port_i:
            raise EgressError(
                "tcp relay listen port %s collides with HTTP egress listen" % port_i
            )
    except EgressError:
        raise
    except Exception as exc:
        raise EgressError(
            "cannot validate TCP relay port against the HTTP egress listener"
        ) from exc
    return port_i


def allocate_tcp_relay_listen_port(
    state: dict,
    *,
    cfg: Optional[dict] = None,
    registry: Optional[dict] = None,
) -> int:
    _coerce, _infra, _is_pool, _svc_range, _prot, _owns, tcp_relay_port_range = _load_infra_ports()
    start, end = tcp_relay_port_range(cfg)
    used = _tcp_relay_used_ports(state)
    for candidate in range(start, end + 1):
        if candidate in used:
            continue
        try:
            return assert_tcp_relay_listen_port_allowed(
                candidate, state, cfg=cfg, registry=registry
            )
        except EgressError:
            continue
    raise EgressError(
        "no free Fixed TCP Egress listen port in %s-%s" % (start, end)
    )


def tcp_relay_enable_blockers(state: dict, relay: dict) -> list[str]:
    blockers = []
    profile_id = str(relay.get("profile_id") or "")
    destination_id = str(relay.get("destination_id") or "")
    profiles = state.get("egress_profiles") or {}
    profile = profiles.get(profile_id)
    if not isinstance(profile, dict):
        blockers.append("missing profile")
        return blockers
    if not profile.get("enabled"):
        blockers.append("profile disabled")
    dest = None
    for entry in profile.get("destinations") or []:
        if isinstance(entry, dict) and entry.get("id") == destination_id:
            dest = entry
            break
    if dest is None:
        blockers.append("missing destination")
    else:
        try:
            if validate_protocol(dest.get("protocol")) != PROTOCOL_TCP:
                blockers.append("destination not tcp")
            if str(dest.get("match") or "exact") != "exact":
                blockers.append("destination not exact")
        except EgressError:
            blockers.append("invalid destination")
    sources = profile.get("sources") or []
    if not isinstance(sources, list) or not sources:
        blockers.append("no source")
    try:
        validate_port(relay.get("listen_port"))
        _validate_listen_addr(relay.get("listen_addr") or DEFAULT_LISTEN_ADDR)
    except EgressError:
        blockers.append("invalid listen")
    return blockers


def create_tcp_relay(
    state: dict,
    name: str,
    *,
    profile_selector: str,
    destination_selector: str,
    listen_port: Optional[Any] = None,
    listen_addr: str = DEFAULT_LISTEN_ADDR,
    cfg: Optional[dict] = None,
    registry: Optional[dict] = None,
    enabled: bool = False,
) -> tuple[str, dict]:
    if enabled:
        raise EgressError(
            "cannot create an enabled tcp relay; create disabled, then enable"
        )
    name = validate_profile_name(name)
    for _rid, existing in (state.get("tcp_relays") or {}).items():
        if str(existing.get("name") or "").lower() == name.lower():
            raise EgressError("tcp relay already exists: %s" % name)
    pid, profile = resolve_profile(state, profile_selector)
    dest = resolve_destination(profile, destination_selector)
    if validate_protocol(dest.get("protocol")) != PROTOCOL_TCP:
        raise EgressError("tcp relay destination must use protocol=tcp")
    if str(dest.get("match") or "exact") != "exact":
        raise EgressError("tcp relay destination must use match=exact")
    addr = _validate_listen_addr(listen_addr or DEFAULT_LISTEN_ADDR)
    if listen_port is None or str(listen_port).strip() == "":
        port_i = allocate_tcp_relay_listen_port(state, cfg=cfg, registry=registry)
    else:
        port_i = assert_tcp_relay_listen_port_allowed(
            listen_port, state, cfg=cfg, registry=registry
        )
    rid = _new_id(RELAY_ID_PREFIX)
    now = utc_now_iso()
    record = {
        "id": rid,
        "name": name,
        "profile_id": pid,
        "destination_id": dest.get("id"),
        "listen_addr": addr,
        "listen_port": port_i,
        "enabled": False,
        "created_at": now,
        "updated_at": now,
    }
    state.setdefault("tcp_relays", {})[rid] = record
    return rid, record


def set_tcp_relay_enabled(state: dict, selector: str, enabled: bool) -> tuple[str, dict]:
    rid, relay = resolve_tcp_relay(state, selector)
    if enabled:
        blockers = tcp_relay_enable_blockers(state, relay)
        if blockers:
            raise EgressError(
                "cannot enable incomplete tcp relay (%s)" % ", ".join(blockers)
            )
    relay["enabled"] = bool(enabled)
    relay["updated_at"] = utc_now_iso()
    return rid, relay
