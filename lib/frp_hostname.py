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


def normalize_requested_hostname(value: str, domain: Optional[str] = None) -> str:
    """A hostname as an operator types it: ``auto``, one label, or a full DNS name.

    One label is a name below the Server's publication domain; it is completed
    when ``domain`` is known. Anything with a dot is used exactly as given.
    """
    text = str(value or "").strip().rstrip(".").lower()
    if text == "auto":
        return text
    if text and "." not in text:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", text) or text == "none":
            raise ValueError("a name below the publication domain has letters, digits and hyphens only")
        return normalize_public_hostname(text + "." + domain) if domain else text
    host = normalize_public_hostname(text)
    if not host:
        raise ValueError("enter auto, a name such as portal, or a full DNS name")
    return host


def preserve_stored_public_hostname(value: Optional[str]) -> Optional[str]:
    """Return a canonical stored FQDN, preserving legacy non-FQDN values."""
    try:
        return normalize_stored_public_hostname(value)
    except (TypeError, ValueError):
        return str(value) if value is not None else None


def normalize_public_hostname_change(
    stored: Optional[str], candidate: Optional[str]
) -> Optional[str]:
    """Normalize an edit while allowing an unchanged legacy stored value.

    New and changed values still pass the strict input policy. This narrow
    exception lets old single-label/localhost rows survive unrelated edits
    and be replaced with a valid hostname.
    """
    try:
        previous = normalize_stored_public_hostname(stored)
        previous_invalid = False
    except (TypeError, ValueError):
        previous = str(stored) if stored is not None else None
        previous_invalid = bool(stored)
    if candidate is None:
        return previous
    if previous_invalid and candidate == stored:
        return previous
    parsed = normalize_stored_public_hostname(candidate)
    if parsed == previous:
        return previous
    return normalize_public_hostname(candidate)


# TLS identity suffix of private relay lanes on a Server whose control address
# is an IP literal. It is only presented as SNI to that address and is never
# resolved; `.internal` is reserved for private use.
RELAY_CONTROL_SUFFIX = "control.drlink.internal"


def canonical_control_host(value: str) -> str:
    """Return the Server control address: a canonical IP literal or DNS name."""
    if not isinstance(value, str) or not value:
        raise ValueError("control host must be a canonical address or DNS name")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        if normalize_public_hostname(value) != value:
            raise ValueError("control host must be a canonical DNS name") from None
        return value
    if (str(address) != value or address.is_unspecified or address.is_multicast
            or getattr(address, "scope_id", None)):
        raise ValueError("control host must be a canonical unicast address")
    return value


def relay_control_tls_name(lease_id: str, control_host: str) -> str:
    """Exclusive TLS name of one private relay lane on the shared control port."""
    if not isinstance(lease_id, str) or not re.fullmatch(r"[0-9a-f]{32}", lease_id):
        raise ValueError("invalid relay lease identity")
    host = canonical_control_host(control_host)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        suffix = host
    else:
        suffix = RELAY_CONTROL_SUFFIX
    name = "drlink-relay-" + lease_id + "." + suffix
    if normalize_public_hostname(name) != name:
        raise ValueError("invalid relay control TLS name")
    return name


WEB_ORIGIN_FIELDS = ("origin_host", "origin_tls_name", "origin_trust_ref")
WEB_ORIGIN_CLI_FIELDS = dict(zip(WEB_ORIGIN_FIELDS, ("origin-host","origin-tls-name","origin-trust")))
WEB_ORIGIN_BUNDLE_FIELDS = dict(zip(WEB_ORIGIN_FIELDS, ("originHost","originTlsName","originTrustRef")))


def _origin_dns_name(value):
    # Canonical ASCII DNS labels, including private single-label origins.
    # No wildcards, interpolation, paths, control characters or userinfo.
    if not isinstance(value,str) or not value or len(value)>253 or value!=value.lower():
        raise ValueError("origin DNS name must be canonical lowercase ASCII")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label)
           for label in value.split(".")):
        raise ValueError("invalid origin DNS name")
    return value


def _is_address(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def normalize_web_origin_fields(values, *, application, tls_mode):
    """Validate explicit origin overrides, never change the relay destination.

    Values are canonical ASCII; none/null means clear. HTTP Host may carry an
    explicit port. TLS verification identity is DNS-only. Passthrough cannot
    rewrite HTTP or TLS; a plaintext origin has no TLS trust settings.
    """
    if not isinstance(values,dict) or set(values)-set(WEB_ORIGIN_FIELDS):
        raise ValueError("invalid web origin fields")
    result={}
    for key,value in values.items():
        if value is None or value=="none":
            continue
        if not isinstance(value,str) or not value:
            raise ValueError("invalid web origin override")
        if key=="origin_trust_ref":
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}",value):
                raise ValueError("origin trust must be a named Server trust reference")
        elif key=="origin_tls_name":
            _origin_dns_name(value)
            # Agents validate this too and have no Server PKI module.
            if _is_address(value):
                raise ValueError("origin TLS name must be a DNS name")
        else:
            if value.startswith("["):
                match=re.fullmatch(r"\[([0-9a-f:]+)\](?::([1-9][0-9]{0,4}))?",value)
                if not match or str(ipaddress.IPv6Address(match[1]))!=match[1]:
                    raise ValueError("invalid canonical IPv6 origin Host")
                port=match[2]
            else:
                host,sep,port=value.partition(":")
                if sep and not re.fullmatch(r"[1-9][0-9]{0,4}",port):
                    raise ValueError("invalid origin Host port")
                _origin_dns_name(host)
            if port and int(port)>65535:
                raise ValueError("invalid origin Host port")
        result[key]=value
    if result and tls_mode=="passthrough":
        raise ValueError("origin overrides are not applicable to TLS passthrough")
    if application!="https" and set(result)&{"origin_tls_name","origin_trust_ref"}:
        raise ValueError("origin TLS name/trust require HTTPS origin")
    return result
