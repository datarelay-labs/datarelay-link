"""Read-only SSH Config Export (roadmap #184, CEX-01..05).

Builds OpenSSH, Termius (CSV) and PuTTY (Saved Sessions .reg) connection
profiles from the authoritative Managed Services inventory: registered
service identity, the current public endpoint host and the allocated public
port. The module never writes to the control plane, never imports or
overwrites anything on a client, and never emits secrets, private keys,
tokens or host-key policy directives.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from typing import Iterable, List, Optional

from drlink_control_db import ControlPlaneError
import drlink_v24 as v24

SUPPORTED_CLIENTS = ("openssh", "termius", "putty")

# Termius publishes its CSV template only inside the application (Hosts >
# New Host > Import > CSV). This header follows the template layout and is
# reported as FORMAT_UNVERIFIED until a real import has been recorded.
TERMIUS_HEADER = (
    "Groups", "Label", "Tags", "Hostname/IP", "Protocol", "Port",
    "Username", "Password", "SSH Key",
)

PUTTY_SESSIONS_KEY = r"HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions"

_PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SERVICE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_STATUS_RE = re.compile(r"^[A-Z_]{1,16}$")
_LABEL_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_UNRESOLVED_HOSTS = {"", "pending", "unconfigured"}
_RETIRED = ("retired", "removed", "deleted")


class ExportError(ControlPlaneError):
    """Export refused; nothing was generated."""


class Snapshot:
    """One consistent read of eligible SSH endpoints plus omitted records."""

    def __init__(self, endpoints: Optional[List[dict]] = None, skipped: Optional[List[dict]] = None):
        self.endpoints = list(endpoints or [])
        self.skipped = list(skipped or [])

    @property
    def has_degraded(self) -> bool:
        return any(e.get("status") != "HEALTHY" for e in self.endpoints)


def validate_user(user: Optional[str]) -> Optional[str]:
    if user is None:
        return None
    if not isinstance(user, str) or not _USER_RE.fullmatch(user):
        raise ExportError(
            "SSH username must start with a letter or '_' and contain only letters, digits, '.', '_' and '-' "
            "(max 32 characters). No profile was generated."
        )
    return user


def validate_host(host: str) -> str:
    text = host if isinstance(host, str) else ""
    if text.lower() in _UNRESOLVED_HOSTS:
        raise ExportError("The public endpoint host is not resolved; configure it before exporting profiles.")
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        pass
    if not _HOST_RE.fullmatch(text):
        raise ExportError("The public endpoint host is not a valid hostname or IP address.")
    return text


def _client_row(row) -> dict:
    return {k[len("c__"):]: row[k] for k in row.keys() if k.startswith("c__")}


def _safe_profile(label: str, service: str) -> str:
    base = _LABEL_RE.sub("_", "%s-%s" % (label, service)).strip("_.-")
    if not base or not base[0].isalnum():
        base = "h" + base
    return base[:64].rstrip("._-") or "host"


def _assign_names(items: List[dict]) -> None:
    """Deterministic, case-insensitively unique profile names."""
    items.sort(key=lambda e: (e["host_label"].lower(), e["service"].lower(), e["_id"]))
    used = set()
    for e in items:
        base = _safe_profile(e["host_label"], e["service"])
        for candidate in (base, "%s-%d" % (base, e["port"]), "%s-%d-%s" % (base, e["port"], e["_id"][-6:])):
            candidate = candidate[:64].rstrip("._-")
            if candidate.lower() not in used:
                used.add(candidate.lower())
                e["profile"] = candidate
                break
        else:  # pragma: no cover - ids are unique
            raise ExportError("Unable to derive a unique profile name.")
    items.sort(key=lambda e: e["profile"].lower())


def collect_endpoints(plane, endpoint_host: str, *, group: Optional[str] = None) -> Snapshot:
    host = validate_host(endpoint_host)
    group_id = None
    inventory = {}
    if group is not None:
        try:
            group_id = v24.resolve_managed_host_group_target(plane, v24.MANAGED_HOST_GROUP_PREFIX + str(group))
        except ControlPlaneError as exc:
            raise ExportError("Managed Host Group '%s' was not found or its inventory is invalid." % group) from exc
        inventory = v24._managed_host_group_inventory(plane) or {}
        if group_id not in (inventory.get("groups") or {}):
            raise ExportError("Managed Host Group '%s' was not found or its inventory is invalid." % group)

    client_cols = [r[1] for r in plane.conn.execute("PRAGMA table_info(clients)")]
    select_clients = ", ".join("c.%s AS c__%s" % (c, c) for c in client_cols)
    # One statement = one consistent snapshot of services, meta and hosts.
    rows = plane.conn.execute(
        "SELECT s.id AS s_id, s.client_id AS s_client_id, s.name AS s_name, s.public_port AS s_public_port, "
        "s.enabled AS s_enabled, m.status AS m_status, m.pending_allocation AS m_pending, "
        "m.delete_pending AS m_delete_pending, m.runtime_verified AS m_verified, so.name AS so_name, "
        + select_clients +
        " FROM published_services s JOIN clients c ON c.id = s.client_id "
        "LEFT JOIN remote_service_meta m ON m.service_id = s.id "
        "LEFT JOIN service_objects so ON so.id = m.service_object_id "
        "WHERE s.released = 0"
    ).fetchall()

    endpoints: List[dict] = []
    skipped: List[dict] = []
    for row in rows:
        client = _client_row(row)
        label = client.get("label") or client.get("hostname") or str(client.get("id") or "")[:8]
        trust = str(client.get("trust_status") or "")
        status_word = str(client.get("status") or "").lower()
        if trust != "trusted" or status_word in _RETIRED:
            continue
        if group_id is not None and group_id not in (
            (inventory.get("clients") or {}).get(client["id"], {}).get("group_ids") or []
        ):
            continue

        def skip(reason):
            skipped.append({"host": label, "service": row["s_name"], "reason": reason})

        if not row["s_enabled"]:
            skip("disabled")
        elif row["m_delete_pending"]:
            skip("delete-pending")
        elif row["m_pending"] or row["s_public_port"] is None:
            skip("pending-allocation")
        elif str(row["so_name"] or "").lower() != "ssh":
            skip("not-ssh")
        else:
            status = v24.inventory_remote_service_status(
                plane, client, enabled=True, stored_status=row["m_status"] or "",
                runtime_verified=bool(row["m_verified"]),
            )
            if status == "DISABLED":
                skip("disabled")
                continue
            endpoints.append({
                "_id": str(row["s_id"]), "host_label": label, "service": row["s_name"],
                "address": host, "port": int(row["s_public_port"]), "status": status,
            })
    _assign_names(endpoints)
    for e in endpoints:
        e.pop("_id", None)
    skipped.sort(key=lambda s: (s["host"].lower(), s["service"].lower(), s["reason"]))
    return Snapshot(endpoints, skipped)


def _validated(snapshot: Snapshot) -> List[dict]:
    if not snapshot.endpoints:
        raise ExportError("No eligible SSH Managed Services were found; nothing was exported.")
    seen = set()
    out = []
    for e in snapshot.endpoints:
        profile, service, status = e.get("profile"), e.get("service"), e.get("status")
        port = e.get("port")
        if not isinstance(profile, str) or not _PROFILE_RE.fullmatch(profile):
            raise ExportError("Refusing to export an unsafe profile name.")
        if profile.lower() in seen:
            raise ExportError("Refusing to export duplicate profile names.")
        seen.add(profile.lower())
        if not isinstance(service, str) or not _SERVICE_RE.fullmatch(service):
            raise ExportError("Refusing to export an unsafe service name.")
        if not isinstance(status, str) or not _STATUS_RE.fullmatch(status):
            raise ExportError("Refusing to export an unsafe status value.")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ExportError("Refusing to export an invalid port.")
        out.append({"profile": profile, "service": service, "status": status, "port": port,
                    "address": validate_host(e.get("address"))})
    return out


def _render_openssh(eps: List[dict], user: Optional[str]) -> str:
    lines = [
        "# DataRelay Link SSH Config Export (openssh)",
        "# Read-only snapshot generated from Managed Services. Review it, then add to ~/.ssh/config:",
        "#   Include ~/.ssh/datarelay-link.conf",
        "# Host-key checking and your existing SSH settings are not modified.",
    ]
    if any(e["status"] != "HEALTHY" for e in eps):
        lines.append("# Some profiles are not HEALTHY; refresh this file after endpoint changes.")
    for e in eps:
        lines += ["", "# %s service=%s status=%s" % (e["profile"], e["service"], e["status"]),
                  "Host %s" % e["profile"], "    HostName %s" % e["address"], "    Port %d" % e["port"]]
        if user:
            lines.append("    User %s" % user)
    return "\n".join(lines) + "\n"


def _csv_cell(value: str) -> str:
    if value[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        raise ExportError("Refusing to export a CSV cell that spreadsheets would execute.")
    return value


def _render_termius(eps: List[dict], user: Optional[str]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    writer.writerow(TERMIUS_HEADER)
    for e in eps:
        row = {"Groups": "", "Label": e["profile"], "Tags": "", "Hostname/IP": e["address"],
               "Protocol": "ssh", "Port": str(e["port"]), "Username": user or "", "Password": "", "SSH Key": ""}
        writer.writerow([_csv_cell(row[name]) for name in TERMIUS_HEADER])
    return buf.getvalue()


def _render_putty(eps: List[dict], user: Optional[str]) -> str:
    lines = ["Windows Registry Editor Version 5.00", ""]
    for e in eps:
        lines += ["[%s\\%s]" % (PUTTY_SESSIONS_KEY, e["profile"]),
                  '"HostName"="%s"' % e["address"], '"Protocol"="ssh"',
                  '"PortNumber"=dword:%08x' % e["port"]]
        if user:
            lines.append('"UserName"="%s"' % user)
        lines.append("")
    return "\r\n".join(lines) + "\r\n"


_RENDERERS = {"openssh": _render_openssh, "termius": _render_termius, "putty": _render_putty}


def render(client: str, snapshot: Snapshot, *, user: Optional[str] = None) -> str:
    renderer = _RENDERERS.get(str(client or "").lower())
    if renderer is None:
        raise ExportError("Unsupported SSH client '%s'. Use one of: %s." % (client, ", ".join(SUPPORTED_CLIENTS)))
    validated_user = validate_user(user)
    return renderer(_validated(snapshot), validated_user)


def report_notes(snapshot: Snapshot) -> Iterable[str]:
    """Human-readable notes for stderr; never part of the generated file."""
    for s in snapshot.skipped:
        yield "omitted %s/%s: %s" % (s["host"], s["service"], s["reason"])
    if snapshot.has_degraded:
        yield "some exported profiles are not HEALTHY; refresh profiles after endpoint changes"


_USAGE = "Usage: show ssh-config openssh|termius|putty [group <GROUP>] [user <USERNAME>]"


def parse_show_args(args) -> tuple:
    args = list(args or [])
    if not args:
        raise ExportError(_USAGE)
    client = str(args[0]).lower()
    if client not in SUPPORTED_CLIENTS:
        raise ExportError("Unsupported SSH client '%s'.\n%s" % (args[0], _USAGE))
    options = {}
    rest = args[1:]
    while rest:
        key = str(rest[0]).lower()
        if key not in ("group", "user") or len(rest) < 2 or key in options:
            raise ExportError(_USAGE)
        options[key] = rest[1]
        rest = rest[2:]
    return client, options.get("group"), options.get("user")


def run_show(plane, args, endpoint_host, *, out=None, err=None) -> int:
    """Read-only `show ssh-config`: profile text to ``out``, notes to ``err``.

    Nothing is written to ``out`` unless the whole export succeeded.
    """
    import sys
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    client, group, user = parse_show_args(args)
    validate_user(user)
    snapshot = collect_endpoints(plane, endpoint_host, group=group)
    text = render(client, snapshot, user=user)
    out.write(text)
    for note in report_notes(snapshot):
        err.write("# %s\n" % note)
    return 0
