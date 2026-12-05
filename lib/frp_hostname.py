"""Validation for operator-owned public Remote Service DNS identities."""
from __future__ import annotations

import ipaddress
import re
from typing import Optional


def normalize_stored_public_hostname(value: Optional[str]) -> Optional[str]:
    """Canonicalize a stored/server-owned FQDN without reapplying new-input policy.

    The value is a DNS name only: URLs, ports, wildcards and IP literals are
    rejected. DNS and TLS certificates remain operator-managed.
    """
    text = str(value or "").strip().rstrip(".").lower()
    if not text:
        return None
    try:
        host = text.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise ValueError("public hostname must be a valid DNS name") from exc
    if len(host) > 253 or "." not in host:
        raise ValueError("public hostname must be a fully qualified DNS name")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("public hostname must not be an IP address")
    labels = host.split(".")
    if any(
        len(label) > 63
        or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("public hostname must be a valid DNS name")
    return host


def normalize_public_hostname(value: Optional[str]) -> Optional[str]:
    """Validate a new/changed operator hostname and return its canonical value."""
    host = normalize_stored_public_hostname(value)
    if host is None:
        return None
    reserved = {"localhost", "localdomain"}
    # `.internal` is supported for private DNS when the operator supplies a
    # matching certificate. `.local` and localhost remain unsafe defaults.
    reserved_suffixes = ("localhost", "local", "test", "invalid", "onion")
    if host in reserved or any(host == suffix or host.endswith("." + suffix) for suffix in reserved_suffixes):
        raise ValueError("public hostname uses a reserved DNS suffix")
    return host
