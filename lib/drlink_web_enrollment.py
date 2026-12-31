#!/usr/bin/env python3
"""Web services of a host that is not enrolled yet.

An enrollment holds its web services apart from the services with a Port. The
Agent does not take part in this: it enrolls with the Port services only, and the
Server publishes the others by hostname in the transaction that stores the host.
The names are chosen when the enrollment is issued, so that the Review shows the
address that visitors use later, and nobody else gets them while it is valid.

An enrollment from an earlier release has no such list. Its HTTP and HTTPS
services keep the Port that it was issued for; ``move start`` changes that later.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

MAX = 32
_FIELDS = {"name", "application", "local_ip", "local_port", "hostname", "hostname_intent", "public_scheme", "tls_mode",
           "origin_host", "origin_tls_name", "origin_trust_ref"}


class WebEnrollmentError(ValueError):
    """A web service that an enrollment cannot carry, explained for the operator."""


def normalize(raw, port_services=()) -> list:
    """The stored form. ``port_services`` are the services with a Port of the same enrollment."""
    from drlink_v24 import enrolled_destination_reference, validate_public_name
    from frp_hostname import normalize_public_hostname, normalize_web_origin_fields, WEB_ORIGIN_FIELDS

    if not isinstance(raw, list) or len(raw) > MAX:
        raise WebEnrollmentError("web services must be a list of at most %d" % MAX)
    taken, hosts, result = {str(s["id"]).casefold() for s in port_services}, set(), []
    for item in raw:
        if not isinstance(item, dict) or set(item) - _FIELDS:
            raise WebEnrollmentError("a web service has unknown settings")
        try:
            name = validate_public_name(str(item.get("name") or "").strip().lower(), "Remote Service name")
            target, _object = enrolled_destination_reference(item.get("local_ip") or "127.0.0.1")
            hostname = normalize_public_hostname(item.get("hostname"))
            port = int(item.get("local_port") or 0)
        except (ValueError, TypeError) as exc:
            raise WebEnrollmentError(str(exc)) from exc
        except Exception as exc:
            if type(exc).__name__ != "ControlPlaneError":
                raise
            raise WebEnrollmentError(str(exc)) from exc
        app, scheme, tls = item.get("application"), item.get("public_scheme"), item.get("tls_mode")
        if name in taken:
            raise WebEnrollmentError("two services are called %s" % name)
        if not hostname or item.get("hostname_intent") not in ("auto", "explicit"):
            raise WebEnrollmentError("web service %s has no hostname" % name)
        if hostname in hosts:
            raise WebEnrollmentError("two services use the hostname %s" % hostname)
        if not 1 <= port <= 65535:
            raise WebEnrollmentError("the port of web service %s must be 1-65535" % name)
        if app not in ("http", "https") or (scheme, tls) not in (
                ("http", None), ("https", "server"), ("https", "passthrough")) or tls == "passthrough" and app != "https":
            raise WebEnrollmentError("web service %s: these protocol settings do not go together" % name)
        try:
            origin = normalize_web_origin_fields({k: item[k] for k in WEB_ORIGIN_FIELDS if item.get(k)}, application=app, tls_mode=tls)
        except ValueError as exc:
            raise WebEnrollmentError("web service %s: %s" % (name, exc)) from exc
        taken.add(name)
        hosts.add(hostname)
        result.append({"name": name, "application": app, "local_ip": target, "local_port": port, "hostname": hostname,
                       "hostname_intent": item["hostname_intent"], "public_scheme": scheme, "tls_mode": tls, **origin})
    return result


def tickets_dir(root, config) -> Path:
    """Where the Zero-Touch enrollments of this Server are, below a test root as well."""
    path = Path(str(config.get("bootstrap_dir") or "").strip() or Path(str(config.get("enrollments_dir") or "/nonexistent/x")).parent / "bootstrap")
    if root and str(root) != "/" and not str(path).startswith(str(root)):
        return Path(str(root) + str(path))
    return path


def promised(root, config, now=None) -> dict:
    """Hostname -> enrollment, for every enrollment that can still be used."""
    return {name: holder["id"] for name, holder in holders(root, config, now).items()}


def holders(root, config, now=None) -> dict:
    """Hostname -> ID and Managed Host name of the enrollment that holds it."""
    return {name: {key: entry[key] for key in ("id", "shown", "label")} for entry in waiting(root, config, now) for name in entry["hostnames"]}


def waiting(root, config, now=None) -> list:
    """Every Zero-Touch enrollment that can still be used, with what it promised.

    ``id`` is what an enrolling host presents; ``shown`` is the ID that people see and type."""
    now, found = int(now if now is not None else time.time()), []
    try:
        paths = sorted(tickets_dir(root, config).glob("*.json"))
    except OSError:
        return found
    for path in paths:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            usable = (not record.get("completed_at") and not record.get("revoked_at") and int(record.get("expires_at") or 0) > now)
            entry = {"id": str(record.get("enrollment_id") or ""), "shown": str(record.get("id") or record.get("enrollment_id") or ""), "label": str(record.get("label") or ""),
                     "expires_at": int(record.get("expires_at") or 0), "started": bool(record.get("bound_machine_id")),
                     "hostnames": [str(service["hostname"]) for service in record.get("web_services") or ()]}
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            # It cannot be used to enroll either, so it keeps no name.
            sys.stderr.write("WARNING: enrollment record %s is unreadable (%s).\n" % (path.name, type(exc).__name__))
            continue
        if usable:
            found.append(entry)
    return found


def propose(plane, label, services, *, config, replaces=()) -> list:
    """Each service with the hostname it would get now and what DNS says. Nothing is taken.

    ``replaces`` are enrollments that the new one takes the place of, with their names."""
    import drlink_web_names as names

    chosen, result = set(), []
    for service in services:
        wanted = service.get("hostname") or "auto"
        reviewed = names.review(plane, None, service["name"], wanted, config=config, owner=label, enrollment=replaces)
        hostname, intent = names.choose(plane, None, service["name"], config=config, hostname=wanted, reviewed=reviewed,
                                        owner=label, also_used=chosen, enrollment=replaces)
        chosen.add(hostname)
        verdict = reviewed.verdict(hostname)
        result.append({**service, "hostname": hostname, "hostname_intent": intent,
                       "dns": {"state": verdict["state"], "detail": verdict["detail"], "advice": names.advice(verdict, config)}})
    return result


def refuse_taken_names(root, config, services, owner) -> None:
    """Call it inside the lock that stores the enrollment: the reviewed names are promised to nobody else meanwhile."""
    import drlink_web_names as names
    from drlink_control_plane import ControlPlane

    if not services:
        return
    plane = ControlPlane(str(root) if root else None, read_only=True)
    try:
        for service in services:
            names.choose(plane, None, service["name"], config=config, hostname=service["hostname"], owner=owner)
    finally:
        plane.close()


def publish(plane, client_id, services, *, config, enrollment_id="") -> list:
    """Inside the transaction that stores the enrolled host: one result for each service.

    A service that cannot be published does not undo the enrollment. The result
    says why, and the host is there to publish it again with the Wizard.
    """
    import drlink_v24 as v24
    import drlink_web_names as names
    from drlink_control_db import ControlPlaneError

    results = []
    label = plane.conn.execute("SELECT label,hostname FROM clients WHERE id=?", (client_id,)).fetchone()
    for service in services:
        done = {"name": service["name"], "scheme": service["public_scheme"], "hostname": service["hostname"]}
        current = v24.pending_web_managed_record(plane, client_id, service["name"])
        if current is not None:     # the answer to an earlier attempt was lost
            results.append({**done, "hostname": current["public_hostname"]})
            continue
        try:
            with plane.batch():
                _host, target = v24.ensure_enrolled_destination_object(plane, service["local_ip"])
                obj = v24.ensure_enrolled_service_object(plane, service["application"], service["local_port"])
                hostname = service["hostname"]
                if service["hostname_intent"] == "auto":
                    # Kept for this enrollment. Only an operator who gave the name away meanwhile changes it.
                    used = names._in_use(plane, config, enrollment=enrollment_id)
                    if used(hostname):
                        hostname, _intent = names.choose(
                            plane, client_id, service["name"], config=config, owner=(label["label"] or label["hostname"]) if label else None,
                            enrollment=enrollment_id)
                record = plane.reserve_pending_web_publication(
                    client_id, service["name"], destination=target or "this-host", service=obj["name"], enabled=True,
                    application=service["application"], public_scheme=service["public_scheme"], tls_mode=service["tls_mode"],
                    hostname="auto" if service["hostname_intent"] == "auto" else hostname,
                    assigned_hostname=hostname if service["hostname_intent"] == "auto" else None,
                    expected_version={"id": None, "generation": None}, expected_epoch=v24.current_server_epoch(plane),
                    # All three: what the Review showed, not a CA that was chosen for new services since.
                    origin_fields={k: service.get(k) for k in ("origin_host", "origin_tls_name", "origin_trust_ref")},
                    origin_contract=True, name_review=names.Review(checked=False), enrollment=enrollment_id)
            results.append({**done, "hostname": record["public_hostname"]})
        except (ControlPlaneError, ValueError) as exc:
            # The Agent shows it: no word about the enrollment of another host.
            told = getattr(exc, "public", None) or getattr(exc.__cause__, "public", None) or str(exc)
            results.append({**done, "error": " ".join(told.split())[:300]})
    return results


def result_lines(results, host) -> list:
    """What a person needs after the enrollment: the address, or the reason and the one command that goes on."""
    lines = []
    for item in results or ():
        if item.get("error"):
            lines += ["  %s: not published. %s" % (item["name"], item["error"]),
                      "    On the Server: sudo drlink set managed-host %s remote-service %s" % (host, item["name"])]
        else:
            lines.append("  %s: %s://%s" % (item["name"], item["scheme"], item["hostname"]))
    return lines
