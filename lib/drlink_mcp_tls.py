#!/usr/bin/env python3
"""MCP public TLS certificate lifecycle for Data Relay Link.

Canonical authority for MCP public TLS intent and activation lives here and in
SQLite system_meta (non-secret). Private keys remain filesystem-only under the
DRLink state tree. Generated nginx config is a derived runtime artifact.

TLS modes:
  AUTO_ACME         — publicly trusted cert via standard ACME (default for cloud MCP)
  USER_CERTIFICATE  — operator-imported cert/key/chain
  PRIVATE_CA        — DRLink private CA leaf (internal/test; not cloud-default)

ACME protocol is NOT implemented here. Issuance uses the mature python3-acme
library (Let's Encrypt / Certbot ACME client) against a configurable directory.
"""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import struct
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from frp_control_locks import (ExclusiveFileLock, LockTimeout, durable_replace,
                               acquire_lifecycle_lock, acquire_tls_issuance_lock, fsync_dir)

_LOG = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MODE_AUTO_ACME = "AUTO_ACME"
MODE_USER_CERTIFICATE = "USER_CERTIFICATE"
MODE_PRIVATE_CA = "PRIVATE_CA"
MODES = (MODE_AUTO_ACME, MODE_USER_CERTIFICATE, MODE_PRIVATE_CA)
DEFAULT_PUBLIC_CLOUD_TLS_MODE = MODE_AUTO_ACME

ACME_ENV_STAGING = "STAGING"
ACME_ENV_PRODUCTION = "PRODUCTION"
ACME_ENVIRONMENTS = (ACME_ENV_STAGING, ACME_ENV_PRODUCTION)

# Let's Encrypt directories (standard ACME; product is not LE-API-specific).
LE_PRODUCTION_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
LE_STAGING_DIRECTORY = "https://acme-staging-v02.api.letsencrypt.org/directory"

ACME_IMPLEMENTATION = "python3-acme"
# Packaged dependency policy: distro python3-acme (Ubuntu 24.04 = 2.9.0;
# EL8 EPEL = 1.22.x). Runtime requires the ClientV2 HTTP-01 surface.
ACME_IMPLEMENTATION_VERSION = "2.9.0"
ACME_MIN_VERSION = (1, 22)
ACME_DISTRO_PACKAGE = "python3-acme"

# Renew when fewer than this many days remain (conservative; avoids rate limits).
RENEWAL_DAYS_BEFORE_EXPIRY = 30
# Backoff after failed renewal attempts (seconds).
RENEWAL_BACKOFF_SCHEDULE = (300, 900, 3600, 14400, 86400)

STATUS_VALID = "VALID"
STATUS_RENEWAL_DUE = "RENEWAL_DUE"
STATUS_RENEWAL_FAILED = "RENEWAL_FAILED_USING_CURRENT_CERT"
STATUS_EXPIRED = "EXPIRED"
STATUS_INVALID = "INVALID"
STATUS_PENDING = "PENDING_ISSUANCE"
STATUS_ABSENT = "ABSENT"

META_KEY = "mcp_tls"
# The lock survives a purge of certificate/account material; unlinking a held
# lock would let a concurrent renewal acquire a second inode.
LOCK_REL = "var/lib/drlink/mcp-tls.lock"
STATE_TREE_REL = "var/lib/drlink/tls/mcp"

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class McpTlsError(Exception):
    """Operator-facing TLS lifecycle error."""

    def __init__(self, message: str, *, failure_class: str = "TLS_ERROR"):
        super().__init__(message)
        self.failure_class = failure_class


# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------

def _root(root: Optional[str | Path] = None) -> Path:
    if root is not None:
        return Path(root)
    env = (os.environ.get("DRLINK_TEST_ROOT") or os.environ.get("FRP_DEPLOY_TEST_ROOT") or "").strip()
    if env:
        return Path(env)
    return Path("/")


def explicit_deployment_mode(root: Optional[str | Path] = None) -> Optional[str]:
    """Return deployment mode, empty when absent, or None when unreadable/invalid."""
    path = _root(root) / "etc/drlink/config.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ""
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return str(data.get("deployment_mode") or "").strip().lower().replace("-", "").replace("_", "")


def single443_recovery_guidance() -> str:
    """Exact supported Direct -> single443 recovery action for public MCP."""
    return (
        "Re-run the Data Relay Link Server installer from the same immutable "
        "release/source ref with FRP_DEPLOYMENT_MODE=single443. Confirm the "
        "cutover by typing SWITCH on a TTY, or set "
        "FRP_CONFIRM_MODE_SWITCH=yes for a non-interactive run."
    )


def require_public_frontend(root: Optional[str | Path] = None) -> None:
    """Fail closed when MCP public TLS is requested on explicit Direct mode."""
    mode = explicit_deployment_mode(root)
    if mode is None:
        raise McpTlsError(
            "Cannot verify the Server deployment mode because config.json is unreadable.",
            failure_class="MCP_DEPLOYMENT_MODE_UNKNOWN",
        )
    if mode and mode not in ("single443", "enterprise", "enterprisesingle443"):
        raise McpTlsError(
            "MCP public access requires the single-443 HTTPS frontend; "
            "current deployment mode is direct. " + single443_recovery_guidance(),
            failure_class="MCP_FRONTEND_REQUIRED",
        )


def tls_tree(root: Optional[str | Path] = None) -> Path:
    return _root(root) / STATE_TREE_REL


def lock_path(root: Optional[str | Path] = None) -> Path:
    return _root(root) / LOCK_REL


def active_dir(root: Optional[str | Path] = None) -> Path:
    return tls_tree(root) / "active"


def previous_dir(root: Optional[str | Path] = None) -> Path:
    return tls_tree(root) / "previous"


def staging_dir(root: Optional[str | Path] = None) -> Path:
    return tls_tree(root) / "staging"


def account_dir(root: Optional[str | Path] = None) -> Path:
    return tls_tree(root) / "account"


def acme_webroot(root: Optional[str | Path] = None) -> Path:
    """HTTP-01 webroot (nginx root). Challenge files live under .well-known/acme-challenge/."""
    return tls_tree(root) / "acme-www"


def challenges_dir(root: Optional[str | Path] = None) -> Path:
    return acme_webroot(root) / ".well-known" / "acme-challenge"


def ensure_tree(root: Optional[str | Path] = None) -> Path:
    tree = tls_tree(root)
    secret_dirs = {active_dir(root), previous_dir(root), staging_dir(root), account_dir(root)}
    public_dirs = {acme_webroot(root), acme_webroot(root) / ".well-known", challenges_dir(root)}
    for path in (
        tree,
        active_dir(root),
        previous_dir(root),
        staging_dir(root),
        account_dir(root),
        acme_webroot(root),
        acme_webroot(root) / ".well-known",
        challenges_dir(root),
    ):
        path.mkdir(parents=True, exist_ok=True)
        # Secrets stay 0700. TLS tree + HTTP-01 webroot must be traversable by
        # the frontend nginx worker (often nobody/www-data) without exposing keys.
        if path in secret_dirs:
            os.chmod(path, 0o700)
        elif path in public_dirs or path == tree:
            os.chmod(path, 0o755)
        else:
            os.chmod(path, 0o700)
    # Certificate storage/recovery must work with a stopped frontend.
    # Verify the running worker only when publishing an HTTP-01 challenge.
    return tree


def _frontend_http_user() -> str:
    """Return the *running DRLink frontend worker* identity, not a guessed user.

    The distro nginx.conf may declare 'user www-data', but the separately
    managed /etc/drlink/frontend.conf has no user directive. Its worker can
    run as 'nobody' even when www-data is installed. ACLs granted to that
    unrelated distro identity make real Let's Encrypt HTTP-01 return EACCES.
    """
    import pwd

    # The exact installed service owner is available on modern Linux. A
    # failed observation is not a reason to fall back to an unverified PID.
    # Keep the pre-existing compatibility path only for older Python/OS
    # versions without pidfd support; it is not native Relay qualification.
    if sys.platform=='linux' and hasattr(os,'pidfd_open'):
        owner=None
        try:
            finish_frontend_update()
            owner=NativeSystemdFrontendIdentity()
            uid=owner.worker_uid()
            return pwd.getpwuid(uid).pw_name
        except (OSError,ValueError,KeyError,subprocess.SubprocessError):
            return ""
        finally:
            if owner is not None:
                owner.close()

    try:
        master = subprocess.run(
            ["systemctl", "show", "drlink-frontend.service",
             "--property=MainPID", "--value"],
            check=True, capture_output=True, text=True, timeout=5,
        )
        pid = int(master.stdout.strip())
        if pid <= 1:
            return ""
        workers = subprocess.run(
            ["ps", "-o", "uid=", "--ppid", str(pid)],
            check=True, capture_output=True, text=True, timeout=5,
        )
        ids = {int(v) for v in workers.stdout.split() if v.isdecimal()}
        if len(ids) != 1 or 0 in ids:
            return ""
        return pwd.getpwuid(next(iter(ids))).pw_name
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return ""


def ensure_http01_publish_permissions(root: Optional[str | Path] = None) -> None:
    """Ensure frontend can traverse to the HTTP-01 webroot; secrets stay closed."""
    base = _root(root)
    webroot = acme_webroot(root)
    well_known = webroot / ".well-known"
    challenges = challenges_dir(root)
    # The intermediate .well-known directory is created by mkdir(parents=True)
    # under the operator's umask. An umask of 077 otherwise leaves it 0700,
    # even though webroot and acme-challenge themselves are chmod 0755.
    for path in (webroot, well_known, challenges):
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o755)
    # mcp TLS tree itself must be traversable (account/active remain 0700).
    try:
        os.chmod(tls_tree(root), 0o755)
    except OSError as exc:
        raise McpTlsError(
            "Unable to make the MCP TLS tree traversable for HTTP-01 publication",
            failure_class="ACME_WEBROOT_PERMISSIONS",
        ) from exc
    # When operating on the live filesystem root, grant the frontend user
    # execute-only on ancestor state dirs without world-listing secrets.
    if str(base) not in ("/", ""):
        # Test roots: make ancestors traversable under the fake root only.
        for ancestor in (base / "var" / "lib" / "drlink", base / "var" / "lib" / "drlink" / "tls"):
            if ancestor.is_dir():
                try:
                    os.chmod(ancestor, 0o755)
                except OSError as exc:
                    raise McpTlsError(
                        "Unable to make an HTTP-01 ancestor directory traversable",
                        failure_class="ACME_WEBROOT_PERMISSIONS",
                    ) from exc
        return
    user = _frontend_http_user()
    if not user:
        raise McpTlsError(
            "Cannot identify the running DRLink HTTPS frontend nginx worker; "
            "refusing to expose the ACME challenge or weaken directory permissions",
            failure_class="ACME_WORKER_IDENTITY_UNAVAILABLE",
        )
    ancestors = [
        Path("/var/lib/drlink"),
        Path("/var/lib/drlink/tls"),
        tls_tree(root),
    ]
    if shutil.which("setfacl"):
        for ancestor in ancestors:
            if not ancestor.is_dir():
                continue
            try:
                subprocess.run(
                    ["setfacl", "-m", "u:%s:--x" % user, str(ancestor)],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise McpTlsError(
                    "Unable to grant the actual frontend nginx worker execute-only "
                    "access to the ACME HTTP-01 ancestor directory",
                    failure_class="ACME_WEBROOT_PERMISSIONS",
                ) from exc
    else:
        # Legacy platform fallback with no POSIX ACL support: traverse only,
        # never read/list permissions, on the three required ancestor dirs.
        for ancestor in ancestors:
            if not ancestor.is_dir():
                continue
            mode = stat.S_IMODE(ancestor.stat().st_mode)
            os.chmod(ancestor, mode | 0o011)


# ---------------------------------------------------------------------------
# Hostname validation / preflight
# ---------------------------------------------------------------------------

def canonicalize_hostname(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise McpTlsError("MCP TLS hostname is required", failure_class="HOSTNAME_INVALID")
    if text.endswith(".") and text.count(".") > 1:
        text = text[:-1]
    try:
        text = text.encode("idna").decode("ascii")
    except Exception as exc:
        raise McpTlsError("MCP TLS hostname IDNA conversion failed", failure_class="HOSTNAME_INVALID") from exc
    text = text.lower()
    if text in ("localhost", "localhost.localdomain"):
        raise McpTlsError("localhost is not valid for MCP public TLS", failure_class="HOSTNAME_INVALID")
    if "*" in text:
        raise McpTlsError("wildcard hostnames are not supported for MCP TLS", failure_class="HOSTNAME_INVALID")
    if _is_ip_address(text):
        raise McpTlsError("raw IP addresses are not valid ACME certificate hostnames", failure_class="HOSTNAME_INVALID")
    if any(ch in text for ch in " /:?#@[]"):
        raise McpTlsError("MCP TLS hostname contains invalid characters", failure_class="HOSTNAME_INVALID")
    if not _HOSTNAME_RE.fullmatch(text):
        raise McpTlsError("MCP TLS hostname is not a valid FQDN", failure_class="HOSTNAME_INVALID")
    labels = text.split(".")
    if any(label.endswith("-") or label.startswith("-") for label in labels):
        raise McpTlsError("MCP TLS hostname labels are malformed", failure_class="HOSTNAME_INVALID")
    # Reject obviously private-only single-label and .local / .internal style names for AUTO_ACME
    # (PRIVATE_CA may still use them when explicitly selected).
    return text


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_private_only_hostname(hostname: str) -> bool:
    host = canonicalize_hostname(hostname)
    tld = host.rsplit(".", 1)[-1]
    if tld in ("local", "localhost", "internal", "intranet", "lan", "home", "corp", "private"):
        return True
    return False


def preflight_hostname(hostname: str, *, require_public_dns: bool = True) -> dict:
    host = canonicalize_hostname(hostname)
    result: dict[str, Any] = {
        "hostname": host,
        "resolves": False,
        "addresses": [],
        "private_only": is_private_only_hostname(host),
        "challenge_port_80_open": None,
        "ok": True,
        "warnings": [],
        "errors": [],
    }
    if require_public_dns and result["private_only"]:
        result["ok"] = False
        result["errors"].append("hostname appears private-only; AUTO_ACME requires a public DNS name")
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addrs = sorted({item[4][0] for item in infos})
        result["addresses"] = addrs
        result["resolves"] = bool(addrs)
    except socket.gaierror:
        result["ok"] = False
        result["errors"].append("hostname does not resolve")
        return result
    # Port-80 reachability is advisory locally; ACME validation remains authoritative.
    try:
        sock = socket.create_connection((host, 80), timeout=2)
        sock.close()
        result["challenge_port_80_open"] = True
    except OSError:
        result["challenge_port_80_open"] = False
        result["warnings"].append("TCP/80 not reachable from this host; HTTP-01 may fail if externally blocked")
    return result


# ---------------------------------------------------------------------------
# Certificate material helpers (cryptography / openssl)
# ---------------------------------------------------------------------------

def _load_cryptography():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID
    except ImportError as exc:
        raise McpTlsError("python3-cryptography is required for MCP TLS", failure_class="DEPENDENCY_MISSING") from exc
    return x509, hashes, serialization, ec, rsa, NameOID


def fingerprint_pem(cert_pem: bytes | str) -> str:
    x509, hashes, *_rest = _load_cryptography()
    if isinstance(cert_pem, str):
        cert_pem = cert_pem.encode("utf-8")
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.fingerprint(hashes.SHA256()).hex()


def parse_cert_meta(cert_pem: bytes | str) -> dict:
    x509, hashes, serialization, ec, rsa, NameOID = _load_cryptography()
    if isinstance(cert_pem, str):
        cert_pem = cert_pem.encode("utf-8")
    cert = x509.load_pem_x509_certificate(cert_pem)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(n) for n in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        sans = []
    subject = ""
    try:
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attrs:
            subject = str(attrs[0].value)
    except Exception:
        subject = ""
    issuer = ""
    try:
        attrs = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attrs:
            issuer = str(attrs[0].value)
        if not issuer:
            issuer = cert.issuer.rfc4514_string()
    except Exception:
        issuer = cert.issuer.rfc4514_string()
    now = datetime.now(timezone.utc)
    days = int((not_after - now).total_seconds() // 86400)
    return {
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "subject_cn": subject,
        "issuer": issuer,
        "not_before": not_before.isoformat().replace("+00:00", "Z"),
        "not_after": not_after.isoformat().replace("+00:00", "Z"),
        "days_remaining": days,
        "sans": sans,
        "expired": now > not_after,
        "not_yet_valid": now < not_before,
    }


def _pem_first_cert(blob: bytes | str) -> bytes:
    text = blob.decode("utf-8") if isinstance(blob, (bytes, bytearray)) else str(blob)
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start = text.find(begin)
    stop = text.find(end, start)
    if start < 0 or stop < 0:
        raise McpTlsError("certificate PEM is missing", failure_class="INVALID_CERT")
    return (text[start : stop + len(end)] + "\n").encode("utf-8")


def _validate_key_material(
    cert_pem: bytes | str, key_pem: bytes | str, *, allow_expired: bool = False
) -> dict:
    x509, hashes, serialization, ec, rsa, NameOID = _load_cryptography()
    if isinstance(cert_pem, str):
        cert_pem_b = cert_pem.encode("utf-8")
    else:
        cert_pem_b = cert_pem
    if isinstance(key_pem, str):
        key_pem_b = key_pem.encode("utf-8")
    else:
        key_pem_b = key_pem
    try:
        cert = x509.load_pem_x509_certificate(cert_pem_b)
    except Exception as exc:
        raise McpTlsError("certificate does not parse as X.509 PEM", failure_class="INVALID_CERT") from exc
    try:
        key = serialization.load_pem_private_key(key_pem_b, password=None)
    except Exception as exc:
        raise McpTlsError("private key does not parse as PEM", failure_class="INVALID_KEY") from exc
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < 2048:
            raise McpTlsError("RSA private key must be at least 2048 bits", failure_class="INVALID_KEY")
        pub = key.public_key().public_numbers()
        cert_pub = cert.public_key()
        if not isinstance(cert_pub, rsa.RSAPublicKey) or cert_pub.public_numbers() != pub:
            raise McpTlsError("certificate and private key do not match", failure_class="CERT_KEY_MISMATCH")
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        cert_pub = cert.public_key()
        if not isinstance(cert_pub, ec.EllipticCurvePublicKey):
            raise McpTlsError("certificate and private key do not match", failure_class="CERT_KEY_MISMATCH")
        if cert_pub.public_numbers() != key.public_key().public_numbers():
            raise McpTlsError("certificate and private key do not match", failure_class="CERT_KEY_MISMATCH")
    else:
        raise McpTlsError("unsupported private key type", failure_class="INVALID_KEY")

    meta = parse_cert_meta(cert_pem_b)
    if meta["expired"] and not allow_expired:
        raise McpTlsError("certificate is expired", failure_class="CERT_EXPIRED")
    if meta["not_yet_valid"]:
        raise McpTlsError("certificate is not yet valid", failure_class="CERT_NOT_YET_VALID")

    return meta


def validate_cert_key_pair(
    cert_pem: bytes | str,
    key_pem: bytes | str,
    *,
    hostname: str,
    allow_expired: bool = False,
    require_chain: bool = False,
    chain_pem: bytes | str | None = None,
) -> dict:
    # MCP remains exact-name only. Remote Service SAN/wildcard matching is
    # deliberately not an option on this management trust boundary.
    host = canonicalize_hostname(hostname)
    cert_pem_b = cert_pem.encode("utf-8") if isinstance(cert_pem, str) else cert_pem
    meta = _validate_key_material(cert_pem, key_pem, allow_expired=allow_expired)
    x509, *_rest = _load_cryptography()

    names = set(n.lower() for n in meta["sans"])
    if meta["subject_cn"]:
        names.add(meta["subject_cn"].lower())
    if host not in names:
        raise McpTlsError(
            "certificate hostname does not match intended MCP hostname %s; it needs a certificate for exactly this name, "
            "a wildcard is not used for AI connections" % host,
            failure_class="HOSTNAME_MISMATCH",
        )

    fullchain = cert_pem_b
    if chain_pem:
        chain_b = chain_pem.encode("utf-8") if isinstance(chain_pem, str) else chain_pem
        # Structural chain parse
        try:
            rest = chain_b
            while b"BEGIN CERTIFICATE" in rest:
                c = _pem_first_cert(rest)
                x509.load_pem_x509_certificate(c)
                idx = rest.find(b"-----END CERTIFICATE-----")
                rest = rest[idx + len(b"-----END CERTIFICATE-----") :]
        except McpTlsError:
            raise
        except Exception as exc:
            raise McpTlsError("certificate chain is structurally invalid", failure_class="INVALID_CHAIN") from exc
        leaf = _pem_first_cert(cert_pem_b).decode("utf-8")
        chain_text = chain_b.decode("utf-8") if isinstance(chain_b, (bytes, bytearray)) else str(chain_pem)
        if leaf.strip() not in chain_text:
            fullchain = (leaf + "\n" + chain_text).encode("utf-8")
        else:
            fullchain = chain_b if isinstance(chain_b, (bytes, bytearray)) else chain_text.encode("utf-8")
    elif require_chain:
        raise McpTlsError("certificate chain is required", failure_class="INVALID_CHAIN")

    meta["fullchain_pem"] = fullchain
    return meta


def _remote_service_san_matches(host: str, name: str) -> bool:
    """Exact DNS SAN or a complete leftmost label wildcard, never CN fallback."""
    from frp_hostname import normalize_public_hostname
    name = name.lower()
    wildcard = name.startswith("*.")
    try:
        canonical = normalize_public_hostname(name[2:] if wildcard else name)
    except (TypeError, ValueError):
        return False
    if not canonical or "*" in canonical:
        return False
    if wildcard:
        return host.endswith("." + canonical) and host.count(".") == canonical.count(".") + 1
    return host == canonical


def _strict_remote_service_chain(blob: bytes | str) -> list[bytes]:
    x509, *_rest = _load_cryptography()
    raw = blob.encode("utf-8") if isinstance(blob, str) else blob
    if not isinstance(raw, bytes) or not raw or len(raw) > 1024 * 1024:
        raise McpTlsError("invalid Remote Service certificate material", failure_class="INVALID_CHAIN")
    pattern = rb"-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----"
    certs = re.findall(pattern, raw)
    if not certs or len(certs) > 16 or re.sub(pattern, b"", raw).strip():
        raise McpTlsError("invalid Remote Service certificate PEM chain", failure_class="INVALID_CHAIN")
    try:
        for cert in certs:
            x509.load_pem_x509_certificate(cert)
    except Exception as exc:
        raise McpTlsError("invalid Remote Service certificate PEM chain", failure_class="INVALID_CHAIN") from exc
    return [cert + b"\n" for cert in certs]


_VERIFIED_SERVICE_CHAINS: dict = {}


def validate_remote_service_certificate(
    cert_pem: bytes | str,
    key_pem: bytes | str,
    *,
    hostname: str,
    chain_pem: bytes | str | None = None,
) -> dict:
    """Validate material for one exact Remote Service publication hostname.

    The supplied last chain certificate is an explicit verification anchor
    only for this offline material check. This does not establish browser trust,
    activate a frontend, change MCP trust, or distribute private material.
    """
    from frp_hostname import normalize_public_hostname
    try:
        host = normalize_public_hostname(hostname)
    except (ValueError, TypeError) as exc:
        raise McpTlsError("invalid Remote Service hostname", failure_class="HOSTNAME_INVALID") from exc
    if not host:
        raise McpTlsError("Remote Service hostname required", failure_class="HOSTNAME_INVALID")
    certs = _strict_remote_service_chain(cert_pem)
    if chain_pem is not None:
        supplied = _strict_remote_service_chain(chain_pem)
        if fingerprint_pem(supplied[0]) == fingerprint_pem(certs[0]):
            supplied = supplied[1:]
        # Both fullchain and separate issuer chain may be provided. Deduplicate
        # only identical material and retain its order.
        known = {fingerprint_pem(c) for c in certs}
        for cert in supplied:
            fingerprint = fingerprint_pem(cert)
            if fingerprint not in known:
                certs.append(cert)
                known.add(fingerprint)
    if len(certs) > 16:
        raise McpTlsError("Remote Service certificate chain too long", failure_class="INVALID_CHAIN")
    if not isinstance(key_pem, (str, bytes)) or len(key_pem) > 1024 * 1024:
        raise McpTlsError("invalid Remote Service private key", failure_class="INVALID_KEY")
    meta = _validate_key_material(certs[0], key_pem)
    if not any(_remote_service_san_matches(host, name) for name in meta["sans"]):
        raise McpTlsError("certificate DNS SAN does not cover Remote Service hostname",
                          failure_class="HOSTNAME_MISMATCH")
    # Require an ordered chain, not an arbitrary set of certificates from which
    # OpenSSL might select an unrelated valid path.
    x509, *_rest = _load_cryptography()
    parsed = [x509.load_pem_x509_certificate(c) for c in certs]
    constraints = [ext.value for ext in parsed[0].extensions
                   if isinstance(ext.value, x509.BasicConstraints)]
    if any(value.ca for value in constraints):
        raise McpTlsError("CA certificate cannot be a Remote Service leaf", failure_class="INVALID_CERT")
    if len(certs) < 2 and parsed[0].issuer != parsed[0].subject:
        raise McpTlsError("Remote Service issuer chain is required", failure_class="INVALID_CHAIN")
    if any(child.issuer != parent.subject for child, parent in zip(parsed, parsed[1:])):
        raise McpTlsError("Remote Service issuer chain is not ordered", failure_class="INVALID_CHAIN")
    # The verdict depends only on this exact chain and on the current time.
    # Relay supervision asks for the same chain several times a second.
    verified = hashlib.sha256(b"".join(certs)).hexdigest()
    now = time.monotonic()
    try:
        if now - _VERIFIED_SERVICE_CHAINS.get(verified, float("-inf")) < 30:
            result = None
        else:
            with tempfile.TemporaryDirectory(prefix="drlink-cert-check-") as directory:
                root = Path(directory)
                leaf = root / "leaf.pem"
                anchor = root / "anchor.pem"
                leaf.write_bytes(certs[0])
                anchor.write_bytes(certs[-1])
                args = ["openssl", "verify", "-purpose", "sslserver", "-partial_chain",
                        "-check_ss_sig", "-trusted", str(anchor)]
                if len(certs) > 2:
                    intermediates = root / "intermediates.pem"
                    intermediates.write_bytes(b"".join(certs[1:-1]))
                    args += ["-untrusted", str(intermediates)]
                result = subprocess.run(args + [str(leaf)], capture_output=True, timeout=10,
                                        check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise McpTlsError("Remote Service chain verifier unavailable", failure_class="INVALID_CHAIN") from exc
    if result is not None:
        if result.returncode:
            _VERIFIED_SERVICE_CHAINS.pop(verified, None)
            raise McpTlsError("Remote Service certificate chain verification failed",
                              failure_class="INVALID_CHAIN")
        if len(_VERIFIED_SERVICE_CHAINS) >= 512:
            _VERIFIED_SERVICE_CHAINS.clear()
        _VERIFIED_SERVICE_CHAINS[verified] = now
    meta.update(purpose="remote-service", hostname=host, fullchain_pem=b"".join(certs),
                browser_trust="NOT_TESTED")
    return meta


_PUBLIC_TRUST: dict = {}


class TrustUnknown(str):
    """A reason why the trust of a certificate could not be judged. That is no statement about the certificate."""


def public_trust_problem(fullchain_pem) -> str:
    """Why an ordinary browser would warn about this chain as it is served; empty when it would not.

    Judged by the CA list of this operating system. That a certificate is valid, fits its key and
    covers a name says nothing about this. ``TrustUnknown`` when the check itself failed.
    """
    certs = _strict_remote_service_chain(fullchain_pem)
    key = hashlib.sha256(b"".join(certs)).hexdigest()
    now = time.monotonic()
    known = _PUBLIC_TRUST.get(key)
    if known and now - known[0] < 300:
        return known[1]
    try:
        with tempfile.TemporaryDirectory(prefix="drlink-trust-check-") as directory:
            leaf, rest = Path(directory) / "leaf.pem", Path(directory) / "rest.pem"
            leaf.write_bytes(certs[0])
            args = ["openssl", "verify", "-purpose", "sslserver"]
            if certs[1:]:
                rest.write_bytes(b"".join(certs[1:]))
                args += ["-untrusted", str(rest)]
            done = subprocess.run(args + [str(leaf)], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return TrustUnknown(exc.__class__.__name__)
    problem = ""
    if done.returncode:
        found = re.search(r"error \d+ at \d+ depth lookup: *(.+)", done.stderr + done.stdout)
        if not found:
            return TrustUnknown("openssl verify gave no reason")
        problem = found.group(1).strip().lower()
    if len(_PUBLIC_TRUST) >= 256:
        _PUBLIC_TRUST.clear()
    _PUBLIC_TRUST[key] = (now, problem)
    return problem


def trust_text(problem) -> str:
    if isinstance(problem, TrustUnknown):
        return "whether browsers trust it could not be checked (%s)" % problem
    if not problem:
        return "browsers trust it, by the public CA list of this Server"
    if "issuer" in problem or "self" in problem or "first certificate" in problem:
        return "browsers show a warning: it is not from a public authority (%s)" % problem
    return "browsers show a warning: %s" % problem


def remote_service_trust_problem(root, scope) -> str:
    """``public_trust_problem`` of the stored certificate that serves now."""
    try:
        record = _read_remote_service_record(_remote_service_store(root) / (scope + ".json"))
        return public_trust_problem(record["current"]["fullchain_pem"])
    except (McpTlsError, OSError, ValueError, KeyError, TypeError) as exc:
        return TrustUnknown("the stored certificate cannot be read: %s" % exc)


def _pem_certificates(blob) -> list[bytes]:
    """Every certificate of a PEM file, also of one with text between them, as other tools write it."""
    raw = blob.encode("utf-8") if isinstance(blob, str) else blob
    return [cert + b"\n" for cert in re.findall(
        rb"-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----", raw)]


def served_chain_problem(certs) -> str:
    """Why these certificates, in this order, are no chain: each one has to be signed by the next. Empty when they are."""
    x509, *_rest = _load_cryptography()
    try:
        parsed = [x509.load_pem_x509_certificate(cert) for cert in certs]
    except ValueError:
        return "one of the certificates cannot be read"
    for number, (child, parent) in enumerate(zip(parsed, parsed[1:]), 2):
        if child.issuer != parent.subject:
            return "certificate %d in the chain is not the CA that signed the one before it" % number
    with tempfile.TemporaryDirectory(prefix="drlink-chain-check-") as directory:
        child, parent = Path(directory) / "child.pem", Path(directory) / "parent.pem"
        for number, (one, signer) in enumerate(zip(certs, certs[1:]), 2):
            child.write_bytes(one)
            parent.write_bytes(signer)
            try:
                done = subprocess.run(["openssl", "verify", "-partial_chain", "-check_ss_sig", "-trusted", str(parent), str(child)],
                                      capture_output=True, timeout=10, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return "the chain could not be checked (%s)" % exc.__class__.__name__
            if done.returncode:
                return "certificate %d in the chain does not verify the one before it" % number
    return ""


def certificate_file_facts(path, *, strict=True) -> dict:
    """What a certificate file holds, for the questions of an import. Judges nothing about names or keys."""
    x509, *_rest = _load_cryptography()
    raw = _read_remote_service_material(path)
    certs = _strict_remote_service_chain(raw) if strict else _pem_certificates(raw)
    if not certs:
        raise McpTlsError("there is no certificate in PEM form in it", failure_class="INVALID_CERT")
    leaf = x509.load_pem_x509_certificate(certs[0])
    try:
        ca = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = False
    return {**parse_cert_meta(certs[0]), "count": len(certs), "self_signed": leaf.issuer == leaf.subject, "ca": ca,
            "chain_problem": served_chain_problem(certs)}


def review_certificate_import(cert_path, key_path, chain_path=None) -> dict:
    """Everything the import checks, and whether browsers will trust the result. Nothing is stored."""
    cert, key = _read_remote_service_material(cert_path), _read_remote_service_material(key_path, secret=True)
    chain = _read_remote_service_material(chain_path) if chain_path else None
    _scope, names, host = _remote_service_scope(_pem_first_cert(cert))
    meta = validate_remote_service_certificate(cert, key, hostname=host, chain_pem=chain)
    return {"names": names, "issuer": meta["issuer"], "not_after": meta["not_after"],
            "certificates": meta["fullchain_pem"].count(b"BEGIN CERTIFICATE"),
            "trust_problem": public_trust_problem(meta["fullchain_pem"])}


def review_mcp_certificate_import(hostname, cert_path, key_path, chain_path=None) -> dict:
    """The same for the certificate of the MCP name, by the rules of that import."""
    cert, key = _read_remote_service_material(cert_path), _read_remote_service_material(key_path, secret=True)
    meta = validate_cert_key_pair(cert, key, hostname=hostname,
                                  chain_pem=_read_remote_service_material(chain_path) if chain_path else None)
    certs = _pem_certificates(meta["fullchain_pem"])
    problem = served_chain_problem(certs)
    if problem:
        raise McpTlsError(problem, failure_class="INVALID_CHAIN")
    return {"names": meta["sans"] or [meta["subject_cn"]], "issuer": meta["issuer"], "not_after": meta["not_after"],
            "certificates": len(certs), "trust_problem": public_trust_problem(b"".join(certs))}


def _remote_service_store(root) -> Path:
    from frp_state_paths import REMOTE_SERVICE_TLS_TREE
    return _root(root) / REMOTE_SERVICE_TLS_TREE.path


def _remote_service_scope(cert_pem) -> tuple[str, list[str], str]:
    """One canonical SAN set is one staged certificate rotation scope."""
    from frp_hostname import normalize_public_hostname
    names = []
    for san in parse_cert_meta(cert_pem)["sans"]:
        wildcard = san.startswith("*.")
        try:
            name = normalize_public_hostname(san[2:] if wildcard else san)
        except ValueError as exc:
            raise McpTlsError("invalid Remote Service DNS SAN", failure_class="HOSTNAME_INVALID") from exc
        if not name:
            raise McpTlsError("invalid Remote Service DNS SAN", failure_class="HOSTNAME_INVALID")
        names.append(("*." if wildcard else "") + name)
    names = sorted(set(names))
    if not names:
        raise McpTlsError("Remote Service DNS SAN required", failure_class="HOSTNAME_MISMATCH")
    scope = hashlib.sha256(json.dumps(names, separators=(",", ":")).encode()).hexdigest()
    host = ("drlink-cert-check." + names[0][2:]) if names[0].startswith("*.") else names[0]
    return scope, names, host


def _read_remote_service_material(path, *, secret=False, nofollow=False, limit=1024*1024):
    # Check the opened descriptor, not a separate path stat. Source files may
    # be operator-managed symlinks; the product-owned store may never be one.
    flags = os.O_RDONLY | os.O_NONBLOCK
    if nofollow:
        flags |= os.O_NOFOLLOW
    try:
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise McpTlsError("invalid certificate material file", failure_class="IMPORT_READ_FAILED")
            if secret and stat.S_IMODE(info.st_mode) & 0o077:
                raise McpTlsError("private material requires 0600 or stricter",
                                  failure_class="UNSAFE_KEY_PERMISSIONS")
            data = stream.read(limit + 1)
            if not data or len(data) > limit:
                raise McpTlsError("invalid certificate material size", failure_class="IMPORT_READ_FAILED")
            return data
    except OSError as exc:
        raise McpTlsError("unable to read certificate material", failure_class="IMPORT_READ_FAILED") from exc


def _check_remote_service_store(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077 or info.st_uid != os.geteuid():
        raise McpTlsError("unsafe Remote Service certificate store", failure_class="UNSAFE_KEY_PERMISSIONS")


_REMOTE_SERVICE_RECORD_LIMIT = 4 * 1024 * 1024


def _remote_service_cert_identity(material, scope, *, revoked=False):
    fields = {"fullchain_pem"} if revoked else {"fullchain_pem", "key_pem"}
    if not isinstance(material, dict) or set(material) != fields or not all(
            isinstance(material[k], str) for k in fields):
        raise ValueError("invalid certificate material record")
    cert = material["fullchain_pem"]
    actual, names, host = _remote_service_scope(_pem_first_cert(cert))
    if actual != scope:
        raise ValueError("certificate scope mismatch")
    return names, host, cert


def _validate_remote_acme_renewal(policy,names):
    """Optional exact-scope opt-in, never inferred from an imported CA leaf."""
    # ``challenge`` is stored for DNS-01 only. A wildcard can be proven in no other way.
    if (not isinstance(policy,dict) or set(policy)-{"challenge"}!={"hostname","directory","contact_email","failures","retry_after"}
            or policy.get("challenge","dns-01")!="dns-01"
            or str(policy["hostname"]).startswith("*.")!=("challenge" in policy)
            or names!=[policy["hostname"]]
            or any(not isinstance(policy[k],str) or not policy[k] or len(policy[k])>2048 for k in ("hostname","directory"))
            or not isinstance(policy["contact_email"],str) or len(policy["contact_email"])>320
            or type(policy["failures"]) is not int or not 0<=policy["failures"]<=100
            or type(policy["retry_after"]) is not int or not 0<=policy["retry_after"]<=2**63-1):
        raise ValueError("invalid exact-host ACME renewal policy")
    from urllib.parse import urlsplit
    url=urlsplit(policy["directory"])
    if url.scheme!="https" or not url.hostname or url.username or url.password or url.fragment:
        raise ValueError("invalid ACME renewal directory")
    return policy

def _read_remote_service_record(path):
    raw = _read_remote_service_material(path, secret=True, nofollow=True,
                                        limit=_REMOTE_SERVICE_RECORD_LIMIT)
    scope = path.stem
    try:
        from frp_frontend import _unique_json
        record = json.loads(raw, object_pairs_hook=_unique_json)
        if not isinstance(record, dict) or type(record.get("version")) is not int:
            raise ValueError("invalid record version")
        if record["version"] == 1 and set(record) == {"version", "fullchain_pem", "key_pem"}:
            current = {k: record[k] for k in ("fullchain_pem", "key_pem")}
            _remote_service_cert_identity(current, scope)
            # Deterministic migration token for the legacy single-generation record.
            revision = hashlib.sha256(current["fullchain_pem"].encode("ascii")).hexdigest()
            return {"version": 2, "revision": revision, "state": "STAGED",
                    "current": current, "previous": None}
        if (record["version"] != 2 or set(record)-{"acme_renewal"} != {
                "version", "revision", "state", "current", "previous"}
                or not isinstance(record["revision"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", record["revision"])
                or record["state"] not in ("STAGED", "REVOKED")):
            raise ValueError("invalid record version or lifecycle state")
        revoked = record["state"] == "REVOKED"
        names,_,_=_remote_service_cert_identity(record["current"], scope, revoked=revoked)
        if "acme_renewal" in record:
            if revoked:
                raise ValueError("withdrawn scope retains renewal authority")
            _validate_remote_acme_renewal(record["acme_renewal"],names)
        if record["previous"] is not None:
            if revoked:
                raise ValueError("revoked scope retains private history")
            _remote_service_cert_identity(record["previous"], scope)
        return record
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise McpTlsError("invalid staged certificate record", failure_class="INVALID_CERT") from exc


def _remote_service_record_view(scope, record):
    revoked = record["state"] == "REVOKED"
    material = record["current"]
    names, host, cert = _remote_service_cert_identity(material, scope, revoked=revoked)
    meta = parse_cert_meta(_pem_first_cert(cert))
    if revoked:
        state = "REVOKED"
    elif meta["expired"] or meta["not_yet_valid"]:
        state = "EXPIRED" if meta["expired"] else "INVALID"
    else:
        meta = validate_remote_service_certificate(cert, material["key_pem"], hostname=host)
        state = "STAGED"
    meta["chain_sha256"] = hashlib.sha256(b"".join(_strict_remote_service_chain(cert))).hexdigest()
    view = _remote_service_public_view(scope, names, meta, state)
    previous = record["previous"]
    # Status describes the retained candidate, not permission to use it.
    rollback = None
    if previous is not None:
        prior = parse_cert_meta(_pem_first_cert(previous["fullchain_pem"]))
        rollback = {"fingerprint_sha256": prior["fingerprint_sha256"],
                    "not_after": prior["not_after"]}
    renewal = ("REPLACEMENT_REQUIRED" if state in ("REVOKED", "EXPIRED", "INVALID")
               else "DUE" if int(meta["days_remaining"]) <= RENEWAL_DAYS_BEFORE_EXPIRY
               else "NOT_DUE")
    view.update(revision=record["revision"], rollback_candidate=rollback,
                renewal=renewal, renewal_mode="MANUAL_IMPORT")
    if "acme_renewal" in record:
        policy=record["acme_renewal"]
        view.update(renewal_mode="AUTO_ACME",renewal_retry_after=policy["retry_after"],
                    renewal_failures=policy["failures"])
    return view


_SERVICE_RECORD_VIEWS: dict = {}


def _remote_service_record(path: Path) -> dict:
    """Current public view of one stored record, read on every call."""
    return _current_remote_service_view(path.stem, _read_remote_service_record(path))


def _current_remote_service_view(scope, record) -> dict:
    """Public view of a record the caller has just read.

    A replacement or withdrawal is a different record and is judged anew.
    Only the cryptographic judgement of unchanged bytes is reused, and only
    briefly because it also depends on the date.
    """
    from copy import deepcopy
    key = (scope, hashlib.sha256(json.dumps(record, sort_keys=True).encode("utf-8")).digest())
    now = time.monotonic()
    known = _SERVICE_RECORD_VIEWS.get(key)
    if known is None or not 0 <= now - known[0] < 30:
        known = (now, _remote_service_record_view(scope, record))
        if len(_SERVICE_RECORD_VIEWS) >= 512:
            _SERVICE_RECORD_VIEWS.clear()
        _SERVICE_RECORD_VIEWS[key] = known
    return deepcopy(known[1])


def _confirm_remote_service_record(path, record, *, sync_directory=False):
    # A visible rename is not proof of durability. Never replay or silently
    # roll back a potentially committed revision after an uncertain write.
    if sync_directory and not fsync_dir(path.parent):
        raise McpTlsError("Remote Service certificate durability unconfirmed; review status again",
                          failure_class="STAGING_FAILED")
    if _read_remote_service_record(path)!=record:
        raise McpTlsError("Remote Service certificate commit unconfirmed; review status again",
                          failure_class="STAGING_FAILED")


def _write_remote_service_record(path, record):
    raw = json.dumps(record, sort_keys=True).encode("ascii")
    if len(raw) > _REMOTE_SERVICE_RECORD_LIMIT:
        raise McpTlsError("Remote Service certificate history exceeds storage bound",
                          failure_class="STAGING_FAILED")
    fd, tmp = tempfile.mkstemp(prefix=".stage-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if not durable_replace(tmp, path):
            raise McpTlsError("Remote Service certificate durability unconfirmed; review status again",
                              failure_class="STAGING_FAILED")
        _confirm_remote_service_record(path,record)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _remote_certificate_registry_lock(root):
    """Same registry admission fence as the Relay allocator; lifecycle first."""
    from frp_control_locks import registry_lock_path
    from frp_server_config import load_config
    base=_root(root).resolve()
    path=base/"etc/drlink/config.json"
    cfg=load_config(path) if path.exists() or path.is_symlink() or base==Path("/") else {}
    registry=Path(cfg.get("registry_file") or base/"var/lib/drlink/runtime/client-inventory.json")
    if not registry.is_absolute() or base!=Path("/") and base not in registry.resolve().parents:
        raise ValueError("invalid certificate registry authority")
    return ExclusiveFileLock(registry_lock_path(base,registry),timeout=30)


def change_remote_service_certificate(root, *, scope, revision, operation):
    """CAS one staged SAN scope. Withdrawal is local, not CA revocation.

    The web manager puts the result into service; running connections keep the
    certificate they were made with.
    """
    if (not isinstance(scope, str) or not re.fullmatch(r"[0-9a-f]{64}", scope)
            or not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{64}", revision)
            or operation not in ("rollback", "revoke")):
        raise McpTlsError("invalid certificate scope, revision or operation",
                          failure_class="INVALID_CERT")
    store = _remote_service_store(root)
    try:
        with acquire_lifecycle_lock(_root(root),timeout=30), _remote_certificate_registry_lock(root):
            _check_remote_service_store(store)
            path = store / (scope + ".json")
            record = _read_remote_service_record(path)
            if record["revision"] != revision:
                raise McpTlsError("certificate revision changed; review status again",
                                  failure_class="CERT_SCOPE_CONFLICT")
            if operation == "revoke":
                if record["state"] == "REVOKED":
                    _confirm_remote_service_record(path,record,sync_directory=True)
                    return _remote_service_record_view(scope, record)
                # Keep a public tombstone for exact-SAN precedence. Never
                # fall back to a wildcard or keep a rollback key after revoke.
                updated = {"state": "REVOKED", "current": {
                    "fullchain_pem": record["current"]["fullchain_pem"]}, "previous": None}
            else:
                if os.path.lexists(_issuance_receipt_path(_root(root))):
                    raise McpTlsError("TLS issuance recovery required before certificate rollback",
                                      failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
                previous = record["previous"]
                if record["state"] != "STAGED" or previous is None:
                    raise McpTlsError("no retained certificate rollback candidate",
                                      failure_class="CERT_SCOPE_CONFLICT")
                _, host, cert = _remote_service_cert_identity(previous, scope)
                validate_remote_service_certificate(cert, previous["key_pem"], hostname=host)
                updated = {"state": "STAGED", "current": previous, "previous": None}
                if "acme_renewal" in record:
                    updated["acme_renewal"] = record["acme_renewal"]
            updated.update(version=2, revision=secrets.token_hex(32))
            view = _remote_service_record_view(scope, updated)
            _write_remote_service_record(path, updated)
            return view
    except (OSError, ValueError, LockTimeout) as exc:
        raise McpTlsError("unable to change staged Remote Service certificate",
                          failure_class="STAGING_FAILED") from exc



def _remote_service_public_view(scope, names, meta, state="STAGED") -> dict:
    # Allow-list public fields; never return a PEM, source path, or private key.
    return {"scope_id": scope, "sans": names, "state": state,
            "activation": "NOT_ACTIVE", "browser_trust": "NOT_TESTED",
            **{field: meta[field] for field in ("fingerprint_sha256", "issuer", "not_before",
                                                 "not_after", "days_remaining", "chain_sha256")}}


def remote_service_certificate_status(root=None) -> list[dict]:
    store = _remote_service_store(root)
    if not store.exists() and not store.is_symlink():
        return []
    _check_remote_service_store(store)
    result = []
    for path in sorted(store.glob("*.json")):
        if not re.fullmatch(r"[0-9a-f]{64}\.json", path.name):
            raise McpTlsError("unexpected staged certificate record", failure_class="INVALID_CERT")
        try:
            result.append(_remote_service_record(path))
        except (McpTlsError, ValueError, TypeError):
            result.append({"scope_id": path.stem, "state": "INVALID",
                           "activation": "NOT_ACTIVE", "browser_trust": "NOT_TESTED", **_damaged_record_names(path)})
    return result


def _damaged_record_names(path) -> dict:
    """The names of a record that cannot be used, when its certificate still proves them."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        material = record["current"] if record.get("version") == 2 else record
        scope, names, _ = _remote_service_scope(_pem_first_cert(material["fullchain_pem"]))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, McpTlsError):
        return {}
    # The record is stored under the hash of its names.
    return {"sans": names} if scope == path.stem else {}


def _select_remote_service_certificate_from_records(host: str, records: list[dict]) -> Optional[dict]:
    """Evaluate one canonical name against a single verified inventory snapshot.

    ``records`` is the whole inventory. A certificate for exactly this name
    decides alone, also when it is withdrawn, expired or damaged: a wildcard
    never stands in for it.
    """
    own_scope = hashlib.sha256(json.dumps([host], separators=(",", ":")).encode()).hexdigest()
    unreadable = [record for record in records if record["state"] == "INVALID" and "sans" not in record]
    if any(record["scope_id"] == own_scope for record in unreadable):
        raise McpTlsError("the certificate record of this name is damaged; import the certificate again",
                          failure_class="INVALID_CERT")
    exact = [record for record in records if host in record.get("sans", ())]
    wildcard = [record for record in records if any(
        name.startswith("*.") and _remote_service_san_matches(host, name)
        for name in record.get("sans", ()))]
    if not exact:
        # Two wildcard certificates may overlap, for instance one that was imported
        # and the one that is renewed automatically: the valid one that lasts longest.
        usable = sorted((r for r in wildcard if r["state"] == "STAGED"),
                        key=lambda r: (int(r.get("days_remaining") or 0), r["scope_id"]))
        wildcard = usable[-1:] or wildcard[:1]
    matches = exact or wildcard
    if not exact and unreadable:
        raise McpTlsError("a damaged certificate record may belong to this name; import that certificate again",
                          failure_class="INVALID_CERT")
    if not matches:
        return None
    if len(matches) != 1:
        raise McpTlsError("ambiguous Remote Service certificate scope", failure_class="CERT_SCOPE_CONFLICT")
    selected = matches[0]
    if selected["state"] != "STAGED":
        raise McpTlsError("the certificate for this name is %s; import its replacement" % {
                              "EXPIRED": "expired", "REVOKED": "withdrawn"}.get(selected["state"], "not valid"),
                          failure_class={"EXPIRED": "CERT_EXPIRED", "REVOKED": "CERT_REVOKED"}.get(
                              selected["state"], "INVALID_CERT"))
    return selected


def remote_service_certificate_names(records: list[dict]) -> tuple[dict, list]:
    """Which names each valid certificate serves, and the names that no other certificate may serve."""
    served, refused = {}, set()
    for name in sorted({name for record in records for name in record.get("sans", ())}):
        try:
            chosen = _select_remote_service_certificate_from_records(
                "drlink-cert-check" + name[1:] if name.startswith("*.") else name, records)
        except McpTlsError:
            refused.add(name)
            continue
        served.setdefault(chosen["scope_id"], []).append(name)
    return served, sorted(refused)


def _origin_trust_reference(value):
    if not isinstance(value,str) or value == "none" or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}",value):
        raise McpTlsError("Origin trust reference must be a lowercase Server-owned name",
                          failure_class="INVALID_TRUST_REF")
    return value


def _validated_origin_trust(raw):
    """Canonical CA-only PEM bundle, separate from public TLS key material."""
    x509, hashes, serialization, *_ = _load_cryptography()
    certificates = {}
    now = datetime.now(timezone.utc)
    for pem in _strict_remote_service_chain(raw):
        cert = x509.load_pem_x509_certificate(pem)
        try:
            if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError("not a CA")
            try:
                if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
                    raise ValueError("not permitted to sign certificates")
            except x509.ExtensionNotFound:
                # RFC 5280 permits CA certificates without KeyUsage.
                _LOG.debug('CA certificate has no optional KeyUsage extension')
        except (ValueError,x509.ExtensionNotFound) as exc:
            raise McpTlsError("Origin trust accepts CA certificates only",
                              failure_class="INVALID_TRUST_CA") from exc
        start = getattr(cert,"not_valid_before_utc",None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
        end = getattr(cert,"not_valid_after_utc",None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        if not start <= now < end:
            raise McpTlsError("Origin trust CA is outside its validity period",
                              failure_class="CERT_EXPIRED")
        certificates[cert.fingerprint(hashes.SHA256()).hex()] = cert.public_bytes(serialization.Encoding.PEM)
    canonical = b"".join(certificates[k] for k in sorted(certificates))
    return canonical, {"sha256":hashlib.sha256(canonical).hexdigest(),
                       "ca_fingerprints":sorted(certificates),"ca_count":len(certificates)}


def _origin_trust_store(root):
    return _remote_service_store(root) / "origin-trust"


def _read_origin_trust_file(root, reference):
    reference = _origin_trust_reference(reference)
    store = _origin_trust_store(root)
    try:
        _check_remote_service_store(store.parent)
        _check_remote_service_store(store)
        path = store / (reference+".pem")
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode)&0o077 or info.st_nlink!=1 or info.st_size>1024*1024):
                raise McpTlsError("Unsafe Server-owned origin trust record",failure_class="INVALID_TRUST_CA")
            raw = stream.read(1024*1024+1)
    except OSError as exc:
        raise McpTlsError("Server-owned origin trust reference is unavailable",
                          failure_class="TRUST_REF_UNAVAILABLE") from exc
    return raw


def _read_reviewed_origin_trust(root, reference, *, expected_sha256=None):
    """Read and verify the Server-owned trust scope; no caller-supplied path."""
    raw = _read_origin_trust_file(root,reference)
    canonical, view = _validated_origin_trust(raw)
    if canonical!=raw or (expected_sha256 is not None and expected_sha256!=view["sha256"]):
        raise McpTlsError("Reviewed origin trust material changed or is not canonical",
                          failure_class="TRUST_REF_CONFLICT")
    return canonical, {"reference":reference,"state":"STAGED","activation":"NOT_ACTIVE",**view}


def remote_service_origin_trust_status(root=None):
    store = _origin_trust_store(root)
    if not store.exists() and not store.is_symlink():
        return []
    _check_remote_service_store(store.parent)
    _check_remote_service_store(store)
    output=[]
    for path in sorted(store.glob("*.pem")):
        try:
            _, view = _read_reviewed_origin_trust(root,path.stem)
        except (McpTlsError,OSError,ValueError):
            view={"reference":path.stem,"state":"INVALID","activation":"NOT_ACTIVE"}
        output.append(view)
    return output


def stored_origin_trust(root, ca_path) -> str:
    """The name under which exactly this CA is stored already; empty when it is not."""
    _canonical, view = _validated_origin_trust(_read_remote_service_material(ca_path))
    return next((known["reference"] for known in remote_service_origin_trust_status(root)
                 if known.get("sha256") == view["sha256"]), "")


_ORIGIN_TRUST_SETTINGS = "settings.json"


def origin_trust_settings(root=None) -> dict:
    """What new HTTPS services use without being asked again: ``default`` (a stored CA or None) and
    ``names`` (stored CA -> name in the certificates that it signed; "same" is the public hostname)."""
    from frp_hostname import normalize_web_origin_fields
    path = _origin_trust_store(root) / _ORIGIN_TRUST_SETTINGS
    try:
        _check_remote_service_store(path.parent.parent)
        _check_remote_service_store(path.parent)
        value = json.loads(path.read_text(encoding="utf-8"))
        names, default = value["names"], value["default"]
        if set(value) != {"names", "default"} or not isinstance(names, dict):
            raise ValueError("unknown fields")
        for reference, name in names.items():
            _origin_trust_reference(reference)
            if name != "same":
                normalize_web_origin_fields({"origin_tls_name": name}, application="https", tls_mode="server")
        if default is not None:
            _origin_trust_reference(default)
    except FileNotFoundError:
        return {"default": None, "names": {}}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise McpTlsError("The Origin Trust settings of this Server are unreadable. Choose the CA for new services again: "
                          "sudo drlink system certificate", failure_class="INVALID_TRUST_REF") from exc
    return {"default": default, "names": dict(names)}


def set_origin_trust(root, reference, *, tls_name=None, default=False) -> dict:
    """Keep the certificate name that goes with a stored CA, or choose the CA for new HTTPS services."""
    from frp_control_locks import lifecycle_lock_path
    from frp_hostname import normalize_web_origin_fields
    _read_reviewed_origin_trust(root, reference)
    if tls_name not in (None, "same"):
        normalize_web_origin_fields({"origin_tls_name": tls_name}, application="https", tls_mode="server")
    path = _origin_trust_store(root) / _ORIGIN_TRUST_SETTINGS
    try:
        with ExclusiveFileLock(lifecycle_lock_path(_root(root)), timeout=30):
            try:
                settings = origin_trust_settings(root)
            except McpTlsError:
                settings = {"default": None, "names": {}}   # this is how an unreadable file is replaced
            if tls_name is not None:
                settings["names"][reference] = tls_name
            if default:
                settings["default"] = reference
            fd, tmp = tempfile.mkstemp(prefix=".settings-", dir=path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    json.dump(settings, stream, sort_keys=True)
                    stream.flush()
                    os.fsync(stream.fileno())
                durable_replace(tmp, path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
    except (OSError, LockTimeout) as exc:
        raise McpTlsError("Unable to store the Origin Trust settings", failure_class="STAGING_FAILED") from exc
    return settings


def default_origin(root=None) -> dict:
    """The origin settings of a new HTTPS service, or nothing while no stored CA clearly applies.

    That is the chosen CA, or the only one that is stored."""
    usable = [view["reference"] for view in remote_service_origin_trust_status(root) if view["state"] != "INVALID"]
    if not usable:
        return {}
    settings = origin_trust_settings(root)
    chosen = settings["default"] if settings["default"] in usable else usable[0] if len(usable) == 1 else None
    if chosen is None:
        return {}
    name = settings["names"].get(chosen, "same")
    return {"origin_trust_ref": chosen, **({"origin_tls_name": name} if name != "same" else {})}


def stage_remote_service_origin_trust(root, *, reference, ca_path):
    """Atomically stage a CA-only trust reference; never alter live TLS trust."""
    reference = _origin_trust_reference(reference)
    canonical, view = _validated_origin_trust(_read_remote_service_material(ca_path))
    store = _origin_trust_store(root)
    from frp_control_locks import lifecycle_lock_path, fsync_dir
    try:
        with ExclusiveFileLock(lifecycle_lock_path(_root(root)),timeout=30):
            store.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            _check_remote_service_store(store.parent)
            store.mkdir(mode=0o700,exist_ok=True)
            _check_remote_service_store(store)
            fsync_dir(store.parent)
            path = store/(reference+".pem")
            if path.exists() or path.is_symlink():
                # A valid replacement must also repair an expired or invalid
                # previous CA bundle. Still refuse unsafe files/symlinks.
                prior = _read_origin_trust_file(root,reference)
                if prior==canonical:
                    return {"reference":reference,"state":"STAGED","activation":"NOT_ACTIVE",**view}
            fd,tmp = tempfile.mkstemp(prefix=".trust-",dir=store)
            try:
                with os.fdopen(fd,"wb") as stream:
                    stream.write(canonical)
                    stream.flush()
                    os.fsync(stream.fileno())
                durable_replace(tmp,path)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
    except (OSError,LockTimeout) as exc:
        raise McpTlsError("Unable to stage Server origin trust",failure_class="STAGING_FAILED") from exc
    return {"reference":reference,"state":"STAGED","activation":"NOT_ACTIVE",**view}


def stage_remote_service_certificate(root, *, cert_path, key_path, chain_path=None, replace=False) -> dict:
    """Validate and atomically replace one *staged* SAN scope, never activate it.

    A single secret record makes current and previous key/chain replacement
    atomic. Exact SAN equality permits manual renewal/rotation; overlapping
    identical SANs in distinct sets reject. A withdrawn exact scope is a
    tombstone and cannot silently fall back to a covering wildcard.
    """
    cert = _read_remote_service_material(cert_path)
    key = _read_remote_service_material(key_path, secret=True)
    chain = _read_remote_service_material(chain_path) if chain_path is not None else None
    return _stage_remote_service_material(root,cert,key,chain,replace=replace)


_UNREVIEWED_REMOTE_CERT_REVISION=object()


class CertificateOverlap(McpTlsError):
    """Stored certificates cover some of the same names; replacing them is a decision."""

    def __init__(self, records, names):
        self.names = sorted({name for record in records for name in record["sans"]} & set(names))
        self.lost = sorted({name for record in records if record["state"] == "STAGED" for name in record["sans"]} - set(names))
        super().__init__("a stored certificate already covers %s" % ", ".join(self.names),
                         failure_class="CERT_SCOPE_CONFLICT")


def _overlapping_certificates(root, scope, names) -> list[dict]:
    """The other stored records that name one of ``names``.

    A damaged record whose names are unknown does not count: which name it belongs to
    is decided when a name is served, and it must not keep all others from being stored.
    """
    return [record for record in remote_service_certificate_status(root)
            if record["scope_id"] != scope and set(record.get("sans", ())) & set(names)]


def _stage_remote_service_material(root,cert,key,chain=None,*,expected_revision=_UNREVIEWED_REMOTE_CERT_REVISION,
                                   renewal_policy=None,replace=False):
    """Operator import: retain serving authority until safe promotion."""
    try:
        with acquire_lifecycle_lock(_root(root),timeout=30), _remote_certificate_registry_lock(root):
            return _stage_remote_service_material_owned(root,cert,key,chain,
                expected_revision=expected_revision,renewal_policy=renewal_policy,replace=replace)
    except McpTlsError:
        raise
    except (OSError,ValueError,LockTimeout) as exc:
        raise McpTlsError("unable to store staged Remote Service certificate",failure_class="STAGING_FAILED") from exc


def _stage_remote_service_material_owned(root,cert,key,chain=None,*,expected_revision=_UNREVIEWED_REMOTE_CERT_REVISION,
                                         renewal_policy=None,replace=False):
    """Canonical writer; caller owns lifecycle and registry admission locks."""
    try:
        scope, names, host = _remote_service_scope(_pem_first_cert(cert))
    except ValueError as exc:
        raise McpTlsError("invalid Remote Service certificate", failure_class="INVALID_CERT") from exc
    meta = validate_remote_service_certificate(cert, key, hostname=host, chain_pem=chain)
    meta["chain_sha256"] = hashlib.sha256(meta["fullchain_pem"]).hexdigest()
    # Serialize the validated key rather than storing arbitrary trailing input.
    # Encrypted keys are already rejected by the common material validator.
    _, _, serialization, *_rest = _load_cryptography()
    key = serialization.load_pem_private_key(key, password=None).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    current_material = {"fullchain_pem": meta["fullchain_pem"].decode("ascii"),
                        "key_pem": key.decode("ascii")}
    if renewal_policy is not None:
        _validate_remote_acme_renewal(renewal_policy,names)
    store = _remote_service_store(root)
    # Share the lifecycle boundary with Server backup/restore and settings.
    try:
        with acquire_lifecycle_lock(_root(root),timeout=30):
            store.mkdir(mode=0o700, parents=True, exist_ok=True)
            _check_remote_service_store(store)
            if not fsync_dir(store.parent):
                raise McpTlsError("Remote Service certificate store durability unconfirmed; review status again",
                                  failure_class="STAGING_FAILED")
            overlapping = _overlapping_certificates(root, scope, names)
            if overlapping and not replace:
                raise CertificateOverlap(overlapping, names)
            path = store / (scope + ".json")
            previous = None
            try:
                old=_read_remote_service_record(path) if path.exists() or path.is_symlink() else None
            except (McpTlsError, ValueError):
                # Nothing in it can be used. It is kept beside the new record for whoever looks into the damage.
                os.replace(path, path.with_suffix(".damaged"))
                old=None
            if (expected_revision is not _UNREVIEWED_REMOTE_CERT_REVISION
                    and (old['revision'] if old else None)!=expected_revision):
                raise McpTlsError("Remote Service certificate changed during issuance",
                                  failure_class="CERT_SCOPE_CONFLICT")
            if old is not None:
                if old["state"] == "REVOKED":
                    old_meta = parse_cert_meta(_pem_first_cert(old["current"]["fullchain_pem"]))
                    if old_meta["fingerprint_sha256"] == meta["fingerprint_sha256"]:
                        raise McpTlsError("withdrawn certificate cannot be reimported",
                                          failure_class="CERT_REVOKED")
                else:
                    if old["current"] == current_material:
                        if old.get("acme_renewal")==renewal_policy:
                            view = _remote_service_record_view(scope, old)
                            _remove_replaced_certificates(store, overlapping)
                            _confirm_remote_service_record(path,old,sync_directory=True)
                            return view
                        previous=old["previous"]
                    else:
                        previous = old["current"]
            updated = {"version": 2, "revision": secrets.token_hex(32), "state": "STAGED",
                       "current": current_material, "previous": previous}
            if renewal_policy is not None:
                updated["acme_renewal"]=renewal_policy
            view = _remote_service_record_view(scope, updated)
            _write_remote_service_record(path, updated)
            _remove_replaced_certificates(store, overlapping)
            return view
    except (OSError, LockTimeout) as exc:
        raise McpTlsError("unable to store staged Remote Service certificate",
                          failure_class="STAGING_FAILED") from exc


def _remove_replaced_certificates(store, records) -> None:
    # After the new record. Until all are gone the names they share are refused, and the same import finishes it.
    for record in records:
        (store / (record["scope_id"] + ".json")).unlink(missing_ok=True)
    if records and not fsync_dir(store):
        raise McpTlsError("Remote Service certificate store durability unconfirmed; review status again",
                          failure_class="STAGING_FAILED")


def review_remote_service_acme(plane,hostname,*,expected_revision=None,auto_renew=False):
    """Whether a certificate can be issued for this published name now, and for what exactly."""
    if hostname.startswith("*."):
        return review_wildcard_acme(plane,expected_revision=expected_revision,domain=hostname[2:])
    from drlink_web_publication import frontend_settings,publications
    from frp_server_config import load_config
    def refuse(text):
        raise McpTlsError(text,failure_class="REMOTE_SERVICE_ACME_NOT_READY")
    entry=next((e for e in publications(plane) if e["hostname"]==hostname),None)
    if entry is None or entry.get("tls_mode")!="server":
        refuse("no HTTPS Remote Service that this Server terminates uses this hostname")
    settings=frontend_settings(plane.root,load_config(_root(plane.root)/"etc/drlink/config.json"))
    if settings is None or not settings["http"]:
        refuse("the certificate authority checks the hostname over TCP/80; enable web publishing with TCP/80 available, or import a certificate")
    records=[r for r in remote_service_certificate_status(plane.root) if hostname in r.get("sans",())]
    current=records[0] if records else None
    if current is not None and (current["sans"]!=[hostname] or current["state"] not in ("STAGED","EXPIRED")):
        refuse("the existing certificate covers other names or was withdrawn; import its replacement")
    if (current["revision"] if current else None)!=expected_revision:
        refuse("a certificate for this hostname already exists; renew it with its current revision" if current
               else "the certificate to renew no longer exists")
    state=load_state(plane)
    return {"hostname":hostname,"expected_revision":expected_revision,"auto_renew":auto_renew,
            "directory":acme_directory_for_env(state.get("acme_environment") or ACME_ENV_PRODUCTION,
                                               state.get("acme_directory_url") or ""),
            "contact_email":state.get("contact_email") or ""}

def _remote_acme_policy(review):
    return _validate_remote_acme_renewal({
        "hostname":review["hostname"],"contact_email":review["contact_email"],"directory":review["directory"],
        **({"challenge":"dns-01"} if review["hostname"].startswith("*.") else {}),
        "failures":0,"retry_after":0},[review["hostname"]])


def _dns01_settings(root):
    import drlink_dns01 as dns01
    try:
        return dns01.load_settings(root)
    except dns01.Dns01Error as exc:
        raise McpTlsError(str(exc),failure_class=exc.code) from exc


def wildcard_certificate(root,domain):
    """The stored record for exactly ``*.domain``; None when there is none."""
    name="*."+domain
    scope=hashlib.sha256(json.dumps([name],separators=(",",":")).encode()).hexdigest()
    return next((r for r in remote_service_certificate_status(root) if r["scope_id"]==scope),None)


def review_wildcard_acme(plane,*,expected_revision=None,domain=None):
    """One certificate for every name below the publication domain, proven by DNS."""
    from frp_server_config import load_config,publication_domain
    def refuse(text):
        raise McpTlsError(text,failure_class="REMOTE_SERVICE_ACME_NOT_READY")
    configured=publication_domain(load_config(_root(plane.root)/"etc/drlink/config.json"))
    if not configured:
        refuse("this Server has no publication-domain; set it first: set server publication-domain <DOMAIN>")
    if domain is not None and domain!=configured:
        refuse("*.%s is not below the publication-domain %s of this Server"%(domain,configured))
    settings=_dns01_settings(plane.root)
    if settings is None:
        refuse("no DNS provider is set; run: system certificate remote-service wildcard set cloudflare")
    current=wildcard_certificate(plane.root,configured)
    if (current.get("revision") if current else None)!=expected_revision:
        refuse("the wildcard certificate changed; review its status again")
    return {"hostname":"*."+configured,"expected_revision":expected_revision,"auto_renew":True,
            "directory":settings["directory"],"contact_email":settings.get("contact_email") or ""}

def issue_reviewed_remote_service_acme(plane,review,*,policy=None):
    """Obtain and select a certificate. nginx already answers challenges; nothing is reloaded for one."""
    root=_root(plane.root)
    if review["auto_renew"] and policy is None:
        policy=_remote_acme_policy(review)
    try:
        with acquire_tls_issuance_lock(root):
            with acquire_lifecycle_lock(root):
                _recover_abandoned_issuance(plane,root,reload=True)
            solver=None
            if review["hostname"].startswith("*."):
                import drlink_dns01 as dns01
                settings=_dns01_settings(root)
                if settings is None:
                    raise McpTlsError("no DNS provider is set",failure_class="REMOTE_SERVICE_ACME_NOT_READY")
                solver=dns01.Solver(root,settings)
            else:
                pre=preflight_hostname(review["hostname"],require_public_dns=True)
                if not pre["ok"]:
                    raise McpTlsError("Remote Service ACME DNS preflight failed",failure_class="ACME_PREFLIGHT_FAILED")
            material=issue_acme_certificate(root,hostname=review["hostname"],directory_url=review["directory"],
                                             contact_email=review["contact_email"],**({"solver":solver} if solver else {}))
            _,names,_=_remote_service_scope(_pem_first_cert(material["fullchain_pem"]))
            if names!=[review["hostname"]]:
                raise McpTlsError("issued certificate is for another name",failure_class="HOSTNAME_MISMATCH")
            with acquire_lifecycle_lock(root),_remote_certificate_registry_lock(root):
                view=_stage_remote_service_material_owned(root,material["fullchain_pem"],material["key_pem"],
                    expected_revision=review["expected_revision"],renewal_policy=policy)
    except LockTimeout as exc:
        raise McpTlsError("another certificate operation is running; try again",failure_class="TLS_LOCK_TIMEOUT") from exc
    except (OSError,ValueError) as exc:
        raise McpTlsError("Remote Service certificate could not be issued: %s"%exc,
                          failure_class="REMOTE_SERVICE_ACME_NOT_READY") from exc
    _audit(plane,"remote_service_acme_staged",hostname=review["hostname"],mode=MODE_AUTO_ACME,
           extra={"revision":view["revision"],"fingerprint":view["fingerprint_sha256"]},purpose="remote-service")
    return view


def _another_run(problem,seen,present) -> bool:
    """Whether another run is working or finished first. That is no failure of the certificate."""
    return getattr(problem,"failure_class","")=="TLS_LOCK_TIMEOUT" or present!=seen


def renew_remote_service_acme_if_due(plane,*,now=None,max_orders=4):
    """Renew the exact names whose owner chose automatic renewal. A failure keeps the certificate."""
    root=_root(plane.root)
    timestamp=int(time.time() if now is None else now)
    result={"renewed":0,"failed":0,"deferred":0}
    due=[r for r in remote_service_certificate_status(root) if r.get("renewal_mode")=="AUTO_ACME"
         and r["state"] in ("STAGED","EXPIRED") and int(r["days_remaining"])<=RENEWAL_DAYS_BEFORE_EXPIRY]
    for view in sorted(due,key=lambda r:(r["not_after"],r["scope_id"])):
        if view["renewal_retry_after"]>timestamp or result["renewed"]+result["failed"]>=max_orders:
            result["deferred"]+=1
            continue
        path=_remote_service_store(root)/(view["scope_id"]+".json")
        policy=_read_remote_service_record(path)["acme_renewal"]
        if "challenge" in policy and policy["hostname"]!=_automatic_wildcard(root):
            # The provider was removed or the domain changed; status tells what that means.
            result["deferred"]+=1
            continue
        try:
            review=review_remote_service_acme(plane,policy["hostname"],expected_revision=view["revision"],auto_renew=True)
            issue_reviewed_remote_service_acme(plane,{**review,"directory":policy["directory"],
                "contact_email":policy["contact_email"]})
            result["renewed"]+=1
            if "challenge" in policy:
                _wildcard_outcome(root,None,timestamp)
        except (OSError,ValueError,McpTlsError) as exc:
            if _another_run(exc,view["revision"],_read_remote_service_record(path)["revision"]):
                result["deferred"]+=1
                continue
            result["failed"]+=1
            _LOG.warning("certificate renewal for %s failed: %s",policy["hostname"],exc)
            if "challenge" in policy:
                _wildcard_outcome(root,exc,timestamp)
            with acquire_lifecycle_lock(root),_remote_certificate_registry_lock(root):
                latest=_read_remote_service_record(path)
                if latest["revision"]==view["revision"] and latest.get("acme_renewal")==policy:
                    failures=min(policy["failures"]+1,100)
                    delay=RENEWAL_BACKOFF_SCHEDULE[min(failures-1,len(RENEWAL_BACKOFF_SCHEDULE)-1)]
                    delay=max(delay,int(getattr(exc,"retry_after",0) or 0))
                    latest["acme_renewal"]={**policy,"failures":failures,"retry_after":timestamp+delay}
                    _write_remote_service_record(path,latest)
    return result

def _automatic_wildcard(root) -> str:
    """The wildcard this Server keeps valid by itself; empty when no provider or domain is set."""
    from frp_server_config import load_config,publication_domain
    try:
        if _dns01_settings(root) is None:
            return ""
    except McpTlsError:
        return ""
    domain=publication_domain(load_config(_root(root)/"etc/drlink/config.json"))
    return "*."+domain if domain else ""


def _wildcard_outcome(root,problem,timestamp) -> None:
    """Remember how the last attempt ended, for status and for the time of the next one."""
    import drlink_dns01 as dns01
    settings=dns01.load_settings(root)
    if settings is None:
        return
    settings={k:v for k,v in settings.items() if k not in ("failures","retry_after","last_error")}
    if problem is not None:
        failures=min(int((dns01.load_settings(root) or {}).get("failures") or 0)+1,100)
        delay=max(RENEWAL_BACKOFF_SCHEDULE[min(failures-1,len(RENEWAL_BACKOFF_SCHEDULE)-1)],
                  int(getattr(problem,"retry_after",0) or 0))
        settings.update(failures=failures,retry_after=timestamp+delay,
                        last_error="%s (%s)"%(problem,getattr(problem,"failure_class","FAILED")))
    dns01.save_settings(root,settings)


def wildcard_missing(root,*,now=None) -> bool:
    """Whether the first wildcard certificate, or the successor of an imported one, is to be obtained now.

    A certificate obtained here is renewed by ``renew_remote_service_acme_if_due``.
    One that the operator withdrew is not brought back.
    """
    name=_automatic_wildcard(root)
    if not name:
        return False
    settings=_dns01_settings(root)
    if int(settings.get("retry_after") or 0)>int(time.time() if now is None else now):
        return False
    current=wildcard_certificate(root,name[2:])
    if current is None:
        return True
    if current["state"]=="REVOKED" or current.get("renewal_mode")=="AUTO_ACME":
        return False
    return current["state"]!="STAGED" or int(current["days_remaining"])<=RENEWAL_DAYS_BEFORE_EXPIRY


def obtain_wildcard(plane,*,now=None) -> dict:
    """Obtain and serve the wildcard certificate now. A failure changes nothing that is served."""
    timestamp=int(time.time() if now is None else now)
    root=_root(plane.root)
    name=_automatic_wildcard(root)
    def revision():
        return (wildcard_certificate(root,name[2:]) or {}).get("revision") if name else None
    seen=revision()
    try:
        view=issue_reviewed_remote_service_acme(plane,review_wildcard_acme(plane,expected_revision=seen))
    except (OSError,ValueError,McpTlsError) as exc:
        if name and not _another_run(exc,seen,revision()):
            _wildcard_outcome(root,exc,timestamp)
        raise
    _wildcard_outcome(root,None,timestamp)
    return view


def clear_left_dns_records(root) -> int:
    """Remove DNS records that a stopped run of this Server left behind."""
    import drlink_dns01 as dns01
    settings=_dns01_settings(root)
    if settings is None or not dns01.records_left(root):
        return 0
    try:
        with acquire_tls_issuance_lock(_root(root)):
            solver=dns01.Solver(root,settings)
            name=_automatic_wildcard(root)
            return _dns01_step(lambda: solver.recover_for(name[2:]) if name else solver.recover())
    except LockTimeout:
        return 0        # they belong to the run that is working now


def stop_wildcard_renewal(root) -> dict:
    """Forget the provider. The certificate stays in service for as long as it is valid."""
    import drlink_dns01 as dns01
    left=""
    try:
        with acquire_tls_issuance_lock(_root(root)):
            settings=dns01.load_settings(root)
            if settings is not None:
                try:
                    dns01.remove_left_records(root,dns01.provider(settings))
                except dns01.Dns01Error as exc:
                    left="%s; remove at the provider: %s" % (exc,", ".join(dns01.forget_left_records(root)) or "-")
            dns01.remove_settings(root)
            with acquire_lifecycle_lock(_root(root)),_remote_certificate_registry_lock(root):
                kept=None
                for view in remote_service_certificate_status(root):
                    if view.get("renewal_mode")!="AUTO_ACME" or not all(n.startswith("*.") for n in view["sans"]):
                        continue
                    path=_remote_service_store(root)/(view["scope_id"]+".json")
                    record=_read_remote_service_record(path)
                    record.pop("acme_renewal")
                    _write_remote_service_record(path,record)
                    kept=_remote_service_record(path)
    except LockTimeout as exc:
        raise McpTlsError("another certificate operation is running; try again",failure_class="TLS_LOCK_TIMEOUT") from exc
    return {"certificate":kept,"left":left}


def wildcard_status(root,*,now=None) -> dict:
    """The automatic wildcard certificate, for people: one state, and what to do about it."""
    import drlink_dns01 as dns01
    from frp_server_config import load_config,publication_domain
    timestamp=int(time.time() if now is None else now)
    domain=publication_domain(load_config(_root(root)/"etc/drlink/config.json"))
    result={"name":"*."+domain if domain else None}
    try:
        settings=dns01.load_settings(root)
    except dns01.Dns01Error as exc:
        return {**result,"state":"PROVIDER_FAILED","detail":str(exc)}
    current=wildcard_certificate(root,domain) if domain else None
    if current:
        result["certificate"]={k:current[k] for k in ("state","issuer","not_after","days_remaining","revision","scope_id",
                                                      "renewal_mode") if k in current}
    valid=bool(current) and current["state"]=="STAGED"
    if settings is None:
        return {**result,"state":"NOT_SET","detail":("the certificate is valid until %s and is not renewed automatically"%
                current["not_after"]) if valid else "none yet; no DNS provider is set"}
    result["provider"]=dns01.public_settings(settings)
    if not domain:
        return {**result,"state":"NO_DOMAIN","detail":"set server publication-domain <DOMAIN> first"}
    staging=settings["directory"]==LE_STAGING_DIRECTORY
    if current and current["state"]=="REVOKED":
        return {**result,"state":"WITHDRAWN","detail":"the certificate was withdrawn here; obtain a new one: "
                "system certificate remote-service wildcard renew"}
    if settings.get("last_error"):
        text="the last attempt failed: %s. "%settings["last_error"]
        text+=("The present certificate stays in use until %s. "%current["not_after"]) if valid else "No valid certificate is served. "
        wait=int(settings.get("retry_after") or 0)-timestamp
        text+="It is tried again automatically"+(" in %d minutes"%(wait//60+1) if wait>0 else " soon")
        return {**result,"state":"RENEWAL_FAILED" if valid else "FAILED","detail":text}
    if not valid:
        return {**result,"state":"PENDING","detail":"the certificate is obtained within a few minutes"}
    if current.get("renewal_mode")!="AUTO_ACME":
        return {**result,"state":"IMPORTED","detail":"an imported certificate is used until %d days before it ends"%RENEWAL_DAYS_BEFORE_EXPIRY}
    return {**result,"state":"STAGING" if staging else "ACTIVE",
            "detail":"for tests only: browsers do not trust the staging authority" if staging else
            "valid until %s and renewed automatically"%current["not_after"]}


def _write_secret_file(path: Path, data: bytes | str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    tmp = path.with_name(path.name + ".tmp.%s" % os.getpid())
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, raw)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    durable_replace(tmp, path)
    os.chmod(path, mode)


def _write_public_file(path: Path, data: bytes | str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    tmp = path.with_name(path.name + ".tmp.%s" % os.getpid())
    tmp.write_bytes(raw)
    os.chmod(tmp, mode)
    durable_replace(tmp, path)


# ---------------------------------------------------------------------------
# Canonical non-secret state (SQLite system_meta via ControlPlane)
# ---------------------------------------------------------------------------

def default_state() -> dict:
    return {
        "mode": "",
        "hostname": "",
        "acme_environment": ACME_ENV_PRODUCTION,
        "acme_directory_url": "",
        "contact_email": "",
        "status": STATUS_ABSENT,
        "renewal_enabled": False,
        "fingerprint_sha256": "",
        "issuer": "",
        "not_before": "",
        "not_after": "",
        "days_remaining": None,
        "last_success_at": "",
        "last_renewal_at": "",
        "last_failure_class": "",
        "last_failure_at": "",
        "renewal_attempt_count": 0,
        "next_renewal_after": "",
        "pending_intent": None,
        "cloud_compatible": None,
        "private_ca_warning": False,
    }


def load_state(plane) -> dict:
    if plane is None or getattr(plane, "conn", None) is None:
        return default_state()
    row = plane.conn.execute("SELECT value FROM system_meta WHERE key = ?", (META_KEY,)).fetchone()
    state = default_state()
    if not row:
        return state
    try:
        data = json.loads(row["value"])
    except Exception:
        return state
    if not isinstance(data, dict):
        return state
    state.update({k: data[k] for k in state.keys() if k in data})
    return state


def save_state(plane, state: dict, *, commit: bool = True) -> dict:
    payload = default_state()
    payload.update(state or {})
    # Never persist secrets into system_meta.
    for banned in ("private_key", "account_key", "cert_pem", "key_pem", "fullchain_pem"):
        payload.pop(banned, None)
    with plane.batch(transactional=commit):
        plane.conn.execute(
            "INSERT OR REPLACE INTO system_meta(key, value) VALUES (?, ?)",
            (META_KEY, json.dumps(payload, sort_keys=True)),
        )
    return payload


def acme_directory_for_env(env: str, override: str = "") -> str:
    text = str(override or "").strip()
    if text:
        return text
    env_u = str(env or ACME_ENV_PRODUCTION).strip().upper()
    if env_u == ACME_ENV_STAGING:
        return LE_STAGING_DIRECTORY
    return LE_PRODUCTION_DIRECTORY


def normalize_mode(value: str) -> str:
    text = str(value or "").strip().upper().replace("-", "_")
    aliases = {
        "AUTO": MODE_AUTO_ACME,
        "ACME": MODE_AUTO_ACME,
        "AUTOACME": MODE_AUTO_ACME,
        "USER": MODE_USER_CERTIFICATE,
        "USERCERT": MODE_USER_CERTIFICATE,
        "USER_CERT": MODE_USER_CERTIFICATE,
        "IMPORTED": MODE_USER_CERTIFICATE,
        "PRIVATE": MODE_PRIVATE_CA,
        "PRIVATECA": MODE_PRIVATE_CA,
    }
    text = aliases.get(text, text)
    if text not in MODES:
        raise McpTlsError(
            "TLS mode must be AUTO_ACME, USER_CERTIFICATE, or PRIVATE_CA",
            failure_class="TLS_MODE_INVALID",
        )
    return text


def cloud_compatible_for_mode(mode: str) -> bool:
    return mode in (MODE_AUTO_ACME, MODE_USER_CERTIFICATE)


def compute_status(state: dict, meta: Optional[dict] = None) -> str:
    mode = str(state.get("mode") or "")
    if not mode:
        return STATUS_ABSENT
    if state.get("pending_intent"):
        return STATUS_PENDING
    info = meta
    if info is None and state.get("fingerprint_sha256"):
        info = {
            "days_remaining": state.get("days_remaining"),
            "expired": state.get("status") == STATUS_EXPIRED,
        }
    if not state.get("fingerprint_sha256"):
        return STATUS_ABSENT
    if info is not None and state.get("hostname") and info.get("hostname") != state.get("hostname"):
        return STATUS_RENEWAL_DUE
    days = None
    if info is not None:
        days = info.get("days_remaining")
        if info.get("expired"):
            return STATUS_EXPIRED
    elif state.get("days_remaining") is not None:
        days = state.get("days_remaining")
    if state.get("last_failure_class") and state.get("status") == STATUS_RENEWAL_FAILED:
        if days is not None and days < 0:
            return STATUS_EXPIRED
        return STATUS_RENEWAL_FAILED
    if days is not None and days < 0:
        return STATUS_EXPIRED
    if days is not None and days <= RENEWAL_DAYS_BEFORE_EXPIRY:
        return STATUS_RENEWAL_DUE
    return STATUS_VALID


# ---------------------------------------------------------------------------
# Audit (non-secret)
# ---------------------------------------------------------------------------

def _audit(plane, action: str, *, hostname: str = "", mode: str = "", result: str = "ok",
           failure_class: str = "", extra: Optional[dict] = None,
           purpose: str = "mcp") -> None:
    details = {
        "hostname": hostname,
        "mode": mode,
        "result": result,
        "failure_class": failure_class,
    }
    if extra:
        for key, value in extra.items():
            if key.lower() in ("private_key", "account_key", "key_pem", "token", "secret"):
                continue
            details[key] = value
    try:
        with plane.batch():
            revision = plane.current_revision()
            if revision <= 0:
                revision = None
            plane._audit(
                revision=revision,
                action=action,
                entity_type="remote_service_tls" if purpose == "remote-service" else "mcp_tls",
                entity_id=hostname or "mcp-tls",
                operation=action,
                result=result,
                impact=json.dumps(details, sort_keys=True),
            )
    except Exception as exc:
        # Audit must not break TLS operations.
        _LOG.warning("MCP TLS audit write failed (%s): %s", type(exc).__name__, exc)
        pass


# ---------------------------------------------------------------------------
# Active material I/O
# ---------------------------------------------------------------------------

def read_active_material(root: Optional[str | Path] = None) -> Optional[dict]:
    cert_path = active_dir(root) / "fullchain.pem"
    key_path = active_dir(root) / "privkey.pem"
    meta_path = active_dir(root) / "meta.json"
    if not cert_path.is_file() or not key_path.is_file():
        return None
    cert_pem = cert_path.read_bytes()
    meta = {}
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            meta = {}
    # The file says how the certificate was obtained; what the certificate says is read from it every time.
    parsed = {**meta, **parse_cert_meta(cert_pem)}
    parsed["cert_path"] = str(cert_path)
    parsed["key_path"] = str(key_path)
    return parsed


def _stage_material(root, fullchain: bytes | str, key_pem: bytes | str, meta: dict) -> Path:
    ensure_tree(root)
    stage = staging_dir(root)
    # Clear staging
    for child in stage.iterdir():
        if child.is_file():
            child.unlink()
    _write_public_file(stage / "fullchain.pem", fullchain, 0o644)
    _write_secret_file(stage / "privkey.pem", key_pem, 0o600)
    public_meta = {
        k: meta.get(k)
        for k in (
            "fingerprint_sha256",
            "issuer",
            "subject_cn",
            "not_before",
            "not_after",
            "sans",
            "mode",
            "hostname",
        )
        if k in meta
    }
    _write_public_file(stage / "meta.json", json.dumps(public_meta, indent=2, sort_keys=True) + "\n", 0o644)
    return stage


def _activate_staged(root) -> None:
    """Atomically move staging → active, preserving previous."""
    ensure_tree(root)
    stage = staging_dir(root)
    active = active_dir(root)
    previous = previous_dir(root)
    if not (stage / "fullchain.pem").is_file() or not (stage / "privkey.pem").is_file():
        raise McpTlsError("staged certificate material is incomplete", failure_class="ACTIVATION_FAILED")
    # Move active → previous (best effort)
    if (active / "fullchain.pem").is_file():
        for child in list(previous.iterdir()):
            if child.is_file():
                child.unlink()
        for name in ("fullchain.pem", "privkey.pem", "meta.json"):
            src = active / name
            if src.is_file():
                shutil.copy2(src, previous / name)
                if name == "privkey.pem":
                    os.chmod(previous / name, 0o600)
    for name in ("fullchain.pem", "privkey.pem", "meta.json"):
        src = stage / name
        if not src.is_file():
            continue
        dst = active / name
        tmp = active / (name + ".new")
        shutil.copy2(src, tmp)
        if name == "privkey.pem":
            os.chmod(tmp, 0o600)
        else:
            os.chmod(tmp, 0o644)
        durable_replace(tmp, dst)
        if name == "privkey.pem":
            os.chmod(dst, 0o600)
    # Clear staging secrets
    for child in stage.iterdir():
        if child.is_file():
            child.unlink()


def restore_previous_on_failure(root) -> bool:
    """If previous material exists, copy it back to active. Returns True if restored."""
    previous = previous_dir(root)
    active = active_dir(root)
    if not (previous / "fullchain.pem").is_file() or not (previous / "privkey.pem").is_file():
        return False
    for name in ("fullchain.pem", "privkey.pem", "meta.json"):
        src = previous / name
        if not src.is_file():
            continue
        dst = active / name
        shutil.copy2(src, dst)
        if name == "privkey.pem":
            os.chmod(dst, 0o600)
    return True


# ---------------------------------------------------------------------------
# ACME (python3-acme)
# ---------------------------------------------------------------------------

def _parse_acme_version(raw: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in str(raw or "").strip().split("."):
        digits = ""
        for ch in token:
            if ch.isdigit():
                digits += ch
            else:
                break
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def acme_runtime_status() -> dict:
    """Report whether the supported packaged ACME runtime is importable."""
    status = {
        "ok": False,
        "implementation": ACME_IMPLEMENTATION,
        "package": ACME_DISTRO_PACKAGE,
        "min_version": "%d.%d" % ACME_MIN_VERSION,
        "version": "",
        "detail": "",
    }
    try:
        import acme  # noqa: F401
        from acme import challenges, client, messages  # noqa: F401
        import josepy  # noqa: F401
    except ImportError as exc:
        status["detail"] = "missing %s (and josepy): %s" % (ACME_DISTRO_PACKAGE, exc)
        return status
    version = ""
    try:
        from importlib import metadata as importlib_metadata

        version = importlib_metadata.version("acme")
    except Exception:
        version = getattr(acme, "__version__", "") or ""
    status["version"] = str(version or "")
    parsed = _parse_acme_version(status["version"])
    if parsed and parsed < ACME_MIN_VERSION:
        status["detail"] = "python3-acme %s is below supported minimum %s.%s" % (
            status["version"],
            ACME_MIN_VERSION[0],
            ACME_MIN_VERSION[1],
        )
        return status
    status["ok"] = True
    status["detail"] = "python3-acme %s" % (status["version"] or "unknown")
    return status


def _require_acme():
    status = acme_runtime_status()
    if not status.get("ok"):
        raise McpTlsError(
            "AUTO_ACME requires distro package %s (>= %s.%s); %s"
            % (
                ACME_DISTRO_PACKAGE,
                ACME_MIN_VERSION[0],
                ACME_MIN_VERSION[1],
                status.get("detail") or "not installed",
            ),
            failure_class="DEPENDENCY_MISSING",
        )
    return True


def _account_key_path(root) -> Path:
    return account_dir(root) / "account.key"


def _account_regr_path(root) -> Path:
    return account_dir(root) / "regr.json"


def _load_or_create_account_key(root):
    _require_acme()
    import josepy as jose
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    ensure_tree(root)
    path = _account_key_path(root)
    if path.is_file():
        raw = path.read_bytes()
        key = serialization.load_pem_private_key(raw, password=None)
        return jose.JWKRSA(key=key)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _write_secret_file(path, pem, 0o600)
    return jose.JWKRSA(key=key)


def _persist_account_regr(root, regr) -> None:
    """Persist non-secret ACME account URI for reuse (never stores private keys)."""
    ensure_tree(root)
    uri = getattr(regr, "uri", None) or ""
    if not uri:
        return
    payload = {"uri": str(uri)}
    path = _account_regr_path(root)
    _write_public_file(path, json.dumps(payload, indent=2, sort_keys=True) + "\n", 0o644)


def _load_account_regr_uri(root) -> str:
    path = _account_regr_path(root)
    if not path.is_file():
        return ""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("uri") or "").strip()


def _acme_client(root, directory_url: str, account_key):
    from acme import client

    net = client.ClientNetwork(account_key, user_agent="DataRelayLink-MCP-TLS/%s" % ACME_IMPLEMENTATION_VERSION)
    try:
        directory = client.ClientV2.get_directory(directory_url, net)
    except Exception as exc:
        raise McpTlsError(
            "ACME directory is unreachable: %s" % directory_url,
            failure_class="ACME_UNAVAILABLE",
        ) from exc
    return client.ClientV2(directory, net)


def _new_registration_message(email: str):
    from acme import messages

    kwargs = {"terms_of_service_agreed": True}
    text = (email or "").strip()
    if text:
        kwargs["email"] = text
    return messages.NewRegistration.from_data(**kwargs)


def _ensure_acme_account(acme_client, root, email: str):
    """Register or bind an existing ACME account for the local account key.

    Compatible with packaged python3-acme on Ubuntu 24.04 (2.9.x) and EL8 EPEL
    (1.22.x): new_account + ConflictError → query_registration(uri).
    """
    from acme import errors, messages

    # Fast path: previously persisted account URI.
    uri = _load_account_regr_uri(root)
    if uri:
        try:
            regr = messages.RegistrationResource(body=messages.Registration(), uri=uri)
            regr = acme_client.query_registration(regr)
            _persist_account_regr(root, regr)
            return regr
        except Exception as exc:
            # Fall through to create / conflict recovery.
            _LOG.debug("Persisted ACME account lookup failed (%s); trying account recovery", type(exc).__name__)
            pass

    reg = _new_registration_message(email)
    try:
        regr = acme_client.new_account(reg)
    except errors.ConflictError as exc:
        location = getattr(exc, "location", None) or ""
        if not location:
            raise McpTlsError(
                "ACME account already exists but registration URL was not returned",
                failure_class="ACME_ACCOUNT_FAILED",
            ) from exc
        regr = messages.RegistrationResource(body=messages.Registration(), uri=location)
        try:
            regr = acme_client.query_registration(regr)
        except Exception as query_exc:
            raise McpTlsError(
                "ACME account registration conflict could not be resolved",
                failure_class="ACME_ACCOUNT_FAILED",
            ) from query_exc
    except messages.Error as exc:
        typ = str(getattr(exc, "typ", "") or getattr(exc, "type", "") or "").lower()
        detail = str(getattr(exc, "detail", "") or exc)
        if "invalidcontact" in typ or "invalid contact" in detail.lower():
            raise McpTlsError(
                "ACME contact email was rejected by the CA",
                failure_class="ACME_ACCOUNT_FAILED",
            ) from exc
        raise McpTlsError(
            "ACME account registration failed",
            failure_class="ACME_ACCOUNT_FAILED",
        ) from exc
    except McpTlsError:
        raise
    except Exception as exc:
        raise McpTlsError(
            "ACME account registration failed",
            failure_class="ACME_ACCOUNT_FAILED",
        ) from exc
    _persist_account_regr(root, regr)
    return regr


def _classify_acme_messages_error(exc, *, default: str) -> str:
    typ = str(getattr(exc, "typ", "") or getattr(exc, "type", "") or "").lower()
    detail = str(getattr(exc, "detail", "") or exc).lower()
    blob = "%s %s" % (typ, detail)
    if "ratelimit" in blob or "rate limited" in blob:
        return "ACME_RATE_LIMIT"
    if "unauthorized" in blob or "rejectedidentifier" in blob or "dns" in blob:
        return "ACME_AUTHORIZATION_FAILED"
    if "malformed" in blob:
        return default
    return default


def _write_http01_challenge(root, token: str, validation: str) -> Path:
    ensure_tree(root)
    ensure_http01_publish_permissions(root)
    # ACME HTTP-01 token path is /.well-known/acme-challenge/<token>
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}",token):
        raise ValueError("invalid HTTP-01 token")
    dest = challenges_dir(root) / token
    # Challenge responses are not private keys but must be world-readable for nginx.
    _write_public_file(dest, validation + "\n", 0o644)
    return dest


def _unlink_http01_challenge(path: Path) -> Optional[OSError]:
    try:
        path.unlink()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return exc
    return None


def _clear_http01_challenges(root, *, primary_error: Optional[BaseException] = None) -> None:
    path = challenges_dir(root)
    if not path.is_dir():
        return
    failures = []
    for child in path.iterdir():
        if child.is_file():
            failure = _unlink_http01_challenge(child)
            if failure is not None:
                failures.append(failure)
    if failures:
        if primary_error is not None:
            _LOG.warning(
                "MCP TLS HTTP-01 challenge cleanup incomplete (%d file(s), primary=%s)",
                len(failures), type(primary_error).__name__,
            )
            return
        raise McpTlsError(
            "Unable to remove one or more HTTP-01 challenge files",
            failure_class="ACME_WEBROOT_CLEANUP",
        ) from failures[0]


def _dns01_step(step):
    import drlink_dns01 as dns01
    try:
        return step()
    except dns01.Dns01Error as exc:
        failure = McpTlsError(str(exc), failure_class=exc.code)
        failure.retry_after = exc.retry_after
        raise failure from exc


def _clear_dns01_records(solver) -> None:
    """The certificate does not depend on this. What stays is on record and is removed by the next run."""
    try:
        _dns01_step(solver.clear)
    except McpTlsError as exc:
        _LOG.warning("DNS check records could not be removed now; the next run removes them: %s", exc)


def _acme_validation_reason(exc) -> str:
    """The authority's own explanation, such as a CAA record or a name server that did not answer."""
    for authz in getattr(exc, "failed_authzrs", ()) or ():
        for challenge in authz.body.challenges:
            detail = getattr(getattr(challenge, "error", None), "detail", None)
            if detail:
                return ": " + " ".join(str(detail).split())[:300]
    return ""


def _answer_acme_challenge(root, acme_client, authz, account_key, solver, host: str) -> None:
    """Prove one name: by HTTP-01, or by DNS-01 when there is a ``solver``."""
    from acme import challenges

    kind, label = (challenges.HTTP01, "HTTP-01") if solver is None else (challenges.DNS01, "DNS-01")
    challenge = next((c for c in authz.body.challenges if isinstance(c.chall, kind)), None)
    if challenge is None:
        raise McpTlsError("ACME server did not offer %s" % label, failure_class="ACME_CHALLENGE_UNSUPPORTED")
    response, validation = challenge.response_and_validation(account_key)
    if solver is not None:
        _dns01_step(lambda: solver.show(host, validation))
    else:
        path = str(getattr(challenge.chall, "path", "") or "")
        if not path:
            raise McpTlsError("ACME HTTP-01 challenge path missing", failure_class="ACME_CHALLENGE_UNSUPPORTED")
        try:
            _write_http01_challenge(root, path.rstrip("/").split("/")[-1], validation)
        except OSError as exc:
            raise McpTlsError("the HTTP-01 proof could not be written: %s" % exc,
                              failure_class="ACME_AUTHORIZATION_FAILED") from exc
    acme_client.answer_challenge(challenge, response)


def issue_acme_certificate(
    root,
    *,
    hostname: str,
    directory_url: str,
    contact_email: str = "",
    timeout_sec: int = 120,
    solver=None,
) -> dict:
    """Perform ACME issuance using python3-acme. No long DB txn here.

    HTTP-01 without ``solver``; DNS-01 with it, which is the only proof for a
    wildcard ``hostname``.
    """
    _require_acme()
    from acme import errors, messages
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes

    wildcard = hostname.startswith("*.")
    if wildcard and solver is None:
        raise McpTlsError("a wildcard certificate needs a DNS provider", failure_class="ACME_CHALLENGE_UNSUPPORTED")
    host = canonicalize_hostname(hostname[2:] if wildcard else hostname)
    if is_private_only_hostname(host):
        raise McpTlsError("AUTO_ACME rejects private-only hostnames", failure_class="HOSTNAME_INVALID")
    if wildcard:
        host = "*." + host
    if solver is None:
        ensure_http01_publish_permissions(root)
    else:
        # What a stopped run left behind goes first, whatever happens next.
        _dns01_step(lambda: solver.recover_for(host[2:] if wildcard else host))
    account_key = _load_or_create_account_key(root)
    try:
        acme_client = _acme_client(root, directory_url, account_key)
    except McpTlsError:
        raise
    except Exception as exc:
        raise McpTlsError(
            "ACME directory is unreachable",
            failure_class="ACME_UNAVAILABLE",
        ) from exc
    try:
        _ensure_acme_account(acme_client, root, contact_email)
    except McpTlsError:
        raise
    except Exception as exc:
        raise McpTlsError(
            "ACME account registration failed",
            failure_class="ACME_ACCOUNT_FAILED",
        ) from exc

    # CSR
    pkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(pkey, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM)
    key_pem = pkey.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    try:
        order = acme_client.new_order(csr_pem)
    except messages.Error as exc:
        failure = _classify_acme_messages_error(exc, default="ACME_ORDER_FAILED")
        raise McpTlsError("ACME new order failed", failure_class=failure) from exc
    except Exception as exc:
        msg = str(exc).lower()
        failure = "ACME_ORDER_FAILED"
        if "ratelimit" in msg or "rate limited" in msg:
            failure = "ACME_RATE_LIMIT"
        raise McpTlsError("ACME new order failed", failure_class=failure) from exc

    try:
        try:
            for authz in order.authorizations:
                # The authority remembers a proof for some time. It accepts no second answer then.
                if authz.body.status != messages.STATUS_VALID:
                    _answer_acme_challenge(root, acme_client, authz, account_key, solver, host[2:] if wildcard else host)
            deadline = datetime.now() + timedelta(seconds=timeout_sec)
            order = acme_client.poll_and_finalize(order, deadline=deadline)
        except McpTlsError:
            raise
        except errors.TimeoutError as exc:
            raise McpTlsError("ACME certificate issuance timed out", failure_class="ACME_TIMEOUT") from exc
        except errors.ValidationError as exc:
            raise McpTlsError(
                "ACME %s challenge validation failed%s" % (
                    "HTTP-01" if solver is None else "DNS-01", _acme_validation_reason(exc)),
                failure_class="ACME_AUTHORIZATION_FAILED",
            ) from exc
        except messages.Error as exc:
            failure = _classify_acme_messages_error(exc, default="ACME_AUTHORIZATION_FAILED")
            raise McpTlsError("ACME challenge or finalize failed", failure_class=failure) from exc
        except Exception as exc:
            msg = str(exc).lower()
            failure = "ACME_AUTHORIZATION_FAILED"
            if "ratelimit" in msg or "rate limited" in msg:
                failure = "ACME_RATE_LIMIT"
            raise McpTlsError("ACME challenge or finalize failed", failure_class=failure) from exc
    finally:
        if solver is None:
            _clear_http01_challenges(root, primary_error=sys.exc_info()[1])
        else:
            _clear_dns01_records(solver)

    fullchain = order.fullchain_pem
    if not fullchain:
        raise McpTlsError("ACME returned empty certificate chain", failure_class="ACME_ISSUANCE_FAILED")
    if wildcard:
        meta = validate_remote_service_certificate(fullchain, key_pem, hostname="drlink-cert-check" + host[1:])
    else:
        meta = validate_cert_key_pair(fullchain, key_pem, hostname=host)
    meta["mode"] = MODE_AUTO_ACME
    meta["hostname"] = host
    meta["fullchain_pem"] = fullchain.encode("utf-8") if isinstance(fullchain, str) else fullchain
    meta["key_pem"] = key_pem
    return meta


# ---------------------------------------------------------------------------
# PRIVATE_CA issuance (reuse DRLink PKI)
# ---------------------------------------------------------------------------

def _authority_key_identifier(x509, ca_cert):
    try:
        subject = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(subject)
    except x509.ExtensionNotFound:
        return x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())


def _lacks_authority_key(pem) -> bool:
    x509, *_rest = _load_cryptography()
    try:
        x509.load_pem_x509_certificate(pem).extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    except x509.ExtensionNotFound:
        return True
    return False


def issue_private_ca_certificate(root, *, hostname: str, pki_dir: Optional[str | Path] = None) -> dict:
    host = canonicalize_hostname(hostname)
    x509, hashes, serialization, ec, rsa, NameOID = _load_cryptography()
    base = Path(pki_dir) if pki_dir else (_root(root) / "etc" / "drlink" / "pki")
    ca_crt = base / "ca.crt"
    ca_key = base / "ca.key"
    if not ca_crt.is_file() or not ca_key.is_file():
        raise McpTlsError(
            "DRLink private CA is not available; install/run server PKI first",
            failure_class="PRIVATE_CA_MISSING",
        )
    ca_cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    ca_private = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
    pkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .issuer_name(ca_cert.subject)
        .public_key(pkey.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        # Clients with strict checks (Python 3.13 and later) refuse a leaf without these.
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pkey.public_key()), critical=False)
        .add_extension(_authority_key_identifier(x509, ca_cert), critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_private, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = pkey.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fullchain = cert_pem + ca_crt.read_bytes()
    meta = validate_cert_key_pair(fullchain, key_pem, hostname=host)
    meta["mode"] = MODE_PRIVATE_CA
    meta["hostname"] = host
    meta["fullchain_pem"] = fullchain
    meta["key_pem"] = key_pem
    meta["private_ca_warning"] = True
    return meta


# ---------------------------------------------------------------------------
# Frontend reload / HTTPS health
# ---------------------------------------------------------------------------

def finish_frontend_update(timeout=15) -> bool:
    """Restart the frontend when a package update has replaced the program that it runs.

    The distribution restarts only its own nginx.service. The running program is no longer the
    installed one, and a reload would keep it: no certificate or name could be taken over any more.
    """
    owner=NativeSystemdFrontendIdentity
    pid,_invocation,cgroup=owner._unit()
    if (os.readlink('/proc/%d/exe'%pid)!=str(owner.BINARY)+' (deleted)'
            or not owner._root_master(pid) or not owner._cgroup_matches(pid,cgroup)):
        return False
    _validate_frontend_candidate(owner.CONFIG,owner.CONFIG.read_text(encoding='utf-8'))
    _LOG.warning('nginx was updated: restarting %s',owner.UNIT)
    subprocess.run(['systemctl','restart',owner.UNIT],check=True,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60)
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            pid=owner._unit()[0]
            if (Path('/proc')/str(pid)/'task'/str(pid)/'children').read_text().split():
                return True
        except (OSError,ValueError,subprocess.SubprocessError) as exc:
            _LOG.debug('frontend is starting: %s',exc)
        time.sleep(.1)
    raise ValueError('drlink-frontend.service did not start after the update of nginx')


def reload_frontend(root: Optional[str | Path] = None) -> None:
    """Ordinary service reload with an independent new-worker receipt."""
    import frp_frontend
    base=_root(root).resolve()
    if base!=Path('/') and not (base/'run/drlink/frontend/nginx.pid').is_file():
        if (base/'etc/drlink/frontend.conf').is_file():
            raise McpTlsError('installed frontend PID is missing',failure_class='PROXY_RELOAD_FAILED')
        return
    try:
        if base==Path('/'):
            finish_frontend_update()
        frp_frontend.reload_frontend_generation(base)
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        raise McpTlsError(str(exc),failure_class='PROXY_RELOAD_FAILED') from exc


def _render_current_frontend_config(base, *, enabled=None, acme_challenge_hostname=None):
    """Canonical frontend rendering; no file replacement or reload."""
    import frp_frontend as frontend
    import frp_server_config as server_config
    cfg = server_config.load_config(base / 'etc/drlink/config.json')
    def local_path(value):
        value = Path(value)
        return str(value if base == Path('/') or value == base or base in value.parents else base / str(value).lstrip('/'))
    active = active_dir(base)
    active_meta = active / 'meta.json'
    if enabled is not False and not active_meta.is_file() and any(
        (active / name).exists() for name in ('fullchain.pem', 'privkey.pem')
    ):
        raise McpTlsError('active certificate metadata missing', failure_class='PROXY_CONFIG_INVALID')
    if enabled is None:
        enabled=True
        if active_meta.is_file():
            # Retained material is not permission to resurrect a cleared
            # TLS intent during ordinary SNI refresh or Relay rendering.
            # Preserve the prior active leaf during a configured renewal.
            from drlink_control_plane import ControlPlane
            plane=ControlPlane(str(base),read_only=True)
            try:
                intent=load_state(plane)
            finally:
                plane.close()
            enabled=bool(intent.get('mode') and intent.get('hostname'))
    meta = json.loads(active_meta.read_text()) if enabled and active_meta.is_file() else {}
    host = str(meta.get('hostname') or '')
    port = int(cfg.get('frp_control_public_port') or frontend.DEFAULT_FRONTEND_PORT)
    try:
        roles = frontend.external_reserved_roles(base)
        rendered = frontend.render_nginx_conf(
            public_host=server_config.control_host(cfg), frontend_port=port,
            allocator_listen_port=int(cfg.get('allocator_listen_port') or frontend.DEFAULT_ALLOCATOR_LISTEN_PORT),
            control_listen_port=int(cfg.get('frp_control_listen_port') or frontend.DEFAULT_BACKEND_CONTROL_PORT),
            ca_cert=local_path(cfg.get('tls_ca_cert') or '/etc/drlink/pki/ca.crt'),
            server_cert=local_path(cfg.get('tls_server_cert') or '/etc/drlink/pki/server.crt'),
            server_key=local_path(cfg.get('tls_server_key') or '/etc/drlink/pki/server.key'),
            pid_path=str(base / 'run/drlink/frontend/nginx.pid'),
            temp_root=str(base / 'var/lib/drlink/nginx'),
            mcp_tls_hostname=host,
            mcp_tls_cert=str(active / 'fullchain.pem') if enabled and meta else '',
            mcp_tls_key=str(active / 'privkey.pem') if enabled and meta else '',
            acme_webroot=str(acme_webroot(base)) if (
                meta.get('mode') == MODE_AUTO_ACME or acme_challenge_hostname
            ) else '',
            acme_http_hostname=acme_challenge_hostname or '',
            acme_http_preserve_hostname=host if meta.get('mode')==MODE_AUTO_ACME and acme_challenge_hostname else '',
            external_root=base, external_reserved_hosts=roles[0], external_reserved_ports=roles[1],
            service_idle_timeout_seconds=frontend.remote_service_idle_timeout_seconds(cfg),
        )
    except (OSError, ValueError) as exc:
        raise McpTlsError(str(exc), failure_class='PROXY_CONFIG_INVALID') from exc
    return rendered,port


def _nginx_refusal(stderr,candidate):
    """The directive nginx refused: nginx -t names it, never file contents."""
    for line in (stderr or b'').decode('utf-8','replace').splitlines():
        if '[emerg]' in line:
            text=line.split('[emerg]',1)[1].replace(candidate,'frontend')
            text=re.sub(r"[^A-Za-z0-9 ,;:.'/()_-]",'',re.sub(r'^\s*\d+#\d+:','',text)).strip()
            return ': '+text[:110] if text else ''
    return ''


def _validate_frontend_candidate(path,rendered):
    import frp_frontend as frontend
    nginx = shutil.which('nginx')
    if not nginx:
        raise McpTlsError('nginx is required to validate certificate routing', failure_class='PROXY_CONFIG_INVALID')
    fd, candidate = tempfile.mkstemp(prefix='frontend-tls-', dir=str(path.parent))
    os.close(fd)
    try:
        # Use isolated listen ports for nginx -t, never the active public port.
        check = frontend.rewrite_listen_for_syntax_check(rendered, listen_port=49152 + secrets.randbelow(14000))
        Path(candidate).write_text(check)
        result = subprocess.run([nginx, '-t', '-c', candidate], capture_output=True, timeout=15)
        if result.returncode:
            raise McpTlsError('regenerated frontend configuration is invalid'+_nginx_refusal(result.stderr,candidate),
                              failure_class='PROXY_CONFIG_INVALID')
    finally:
        Path(candidate).unlink()


def _ordinary_frontend_bytes(base,path):
    if path.is_symlink() or not path.is_file():
        raise McpTlsError('frontend configuration ownership unavailable',failure_class='PROXY_CONFIG_INVALID')
    return path.read_bytes()


def refresh_frontend_config(root, *, enabled: Optional[bool] = None,
                            acme_challenge_hostname: Optional[str] = None,
                            _before_write=None) -> Optional[dict]:
    """Converge the installed derived frontend using the canonical renderer.

    Isolated material-only fixtures have no installed frontend. Live activation
    requires one. The returned snapshot restores configuration with certificates
    if validation, reload or peer verification fails.
    """
    base = _root(root)
    try:
        with acquire_lifecycle_lock(base):
            return _refresh_frontend_config_locked(base, enabled=enabled,
                acme_challenge_hostname=acme_challenge_hostname, before_write=_before_write)
    except LockTimeout as exc:
        raise McpTlsError('frontend lifecycle busy',failure_class='TLS_LOCK_TIMEOUT') from exc


def _management_path_answers(base, *, attempts=1):
    """Agents and the CLI reach this Server through the frontend. Exit reason, or '' when it answers."""
    import frp_frontend as frontend
    import frp_server_config as server_config
    cfg = server_config.load_config(base / 'etc/drlink/config.json')
    reason = ''
    for attempt in range(attempts):
        if attempt:
            time.sleep(0.5)
        answered, reason = frontend.verify_frontend_proxy(
            cfg.get('public_host'), cfg.get('frp_control_public_port') or frontend.DEFAULT_FRONTEND_PORT,
            cfg.get('tls_ca_cert') or '/etc/drlink/pki/ca.crt', None, timeout=3)
        if answered:
            return ''
    return reason


def converge_frontend(root):
    """Apply the committed frontend intent through the ordinary frontend owner.

    Hold the lifecycle lock through the worker-generation proof and exact
    compensation. Do not overwrite an interrupted or in-flight ACME route.
    Even unchanged bytes need a reload: a previous attempt may have written
    the file but failed before the serving generation changed.
    """
    base = _root(root)
    with acquire_lifecycle_lock(base):
        receipt = _issuance_receipt_path(base)
        if receipt.exists() or receipt.is_symlink():
            raise McpTlsError('TLS issuance recovery required before the frontend can change',
                              failure_class='TLS_ISSUANCE_RECOVERY_REQUIRED')
        answered = base == Path('/') and not _management_path_answers(base)
        snapshot = refresh_frontend_config(root)
        if snapshot is None:
            return None
        try:
            _assert_ordinary_frontend_candidate(base, snapshot)
            reload_frontend(base)
            _assert_ordinary_frontend_candidate(base, snapshot)
            verify_external_frontend_after_reload(base, snapshot)
            reason = answered and _management_path_answers(base, attempts=10)
            if reason:
                raise McpTlsError('the management path stopped answering after the change: ' + reason,
                                  failure_class='PROXY_RELOAD_FAILED')
        except Exception:
            _restore_ordinary_frontend(base, snapshot, reload=True)
            raise
        return snapshot


def _refresh_frontend_config_locked(base, *, enabled, acme_challenge_hostname, before_write=None):
    path = base / 'etc/drlink/frontend.conf'
    if not path.is_file():
        if base == Path('/'):
            raise McpTlsError('installed single-443 frontend configuration is missing', failure_class='PROXY_CONFIG_INVALID')
        return None
    import frp_frontend as frontend
    old = _ordinary_frontend_bytes(base,path)
    external_before=None
    if base==Path('/') or (base/'run/drlink/frontend/nginx.pid').is_file():
        try:
            external_before=frontend.external_ingress_health_snapshot(base)
        except (OSError,ValueError) as exc:
            raise McpTlsError(str(exc),failure_class='PROXY_CONFIG_INVALID') from exc
    rendered,port = _render_current_frontend_config(base,enabled=enabled,
        acme_challenge_hostname=acme_challenge_hostname)
    _validate_frontend_candidate(path,rendered)
    if _ordinary_frontend_bytes(base,path)!=old:
        raise McpTlsError('frontend configuration changed during review',failure_class='PROXY_CONFIG_INVALID')
    try:
        frontend.persist_external_include_migration(base,rendered)
    except (OSError,ValueError) as exc:
        raise McpTlsError(str(exc),failure_class='PROXY_CONFIG_INVALID') from exc
    if _ordinary_frontend_bytes(base,path)!=old:
        raise McpTlsError('frontend changed during ingress migration',failure_class='PROXY_CONFIG_INVALID')
    candidate=rendered.encode('utf-8')
    if before_write is not None:
        before_write(old, candidate)
        if _ordinary_frontend_bytes(base,path)!=old:
            raise McpTlsError('frontend configuration changed during receipt commit',
                              failure_class='PROXY_CONFIG_INVALID')
    _write_public_file(path,candidate,0o600)
    return {'path':path,'previous':old,'candidate':candidate,'port':port,'external_before':external_before}


def verify_external_frontend_after_reload(root,snapshot,*,rollback=False):
    if snapshot and snapshot.get('external_before') is not None:
        import frp_frontend
        try:
            frp_frontend.verify_external_ingress_after(_root(root),snapshot['external_before'],rollback=rollback)
        except (OSError,ValueError) as exc:
            raise McpTlsError(str(exc),failure_class='EXTERNAL_INGRESS_REGRESSION') from exc



def _native_frontend_process_matches(pid,start,binary_identity,config_path):
    """Shared exact executable, start-time, argv and network namespace fence."""
    from drlink_frpc_supervisor import process_start
    try:
        proc=Path('/proc')/str(pid)
        info=(proc/'exe').stat()
        args=(proc/'cmdline').read_bytes().split(b'\0')
        path=os.fsencode(config_path)
        # nginx rewrites argv to its master process title after startup.
        # Choose exactly one representation; reject duplicate config switches.
        selected=args[0].split(b' ') if args[0].startswith(b'nginx: master process ') else args
        config_matches=(selected.count(b'-c')==1
                        and selected[selected.index(b'-c')+1]==path)
        return (bool(start) and process_start(pid)==start
                and (info.st_dev,info.st_ino)==binary_identity
                and (proc/'ns/net').stat().st_ino==Path('/proc/self/ns/net').stat().st_ino
                and config_matches)
    except (OSError,ValueError,IndexError):
        return False


class NativeSystemdFrontendIdentity:
    """Read-only installed frontend ownership, independent of an isolated child.

    Capture the canonical unit and its process generation. A restart, changed
    executable, PID reuse, cgroup change, or failed query invalidates the
    receipt. This observer cannot reload, signal, attach or activate a relay.
    The installed activation contract must qualify that separately.
    """
    UNIT='drlink-frontend.service'
    CONFIG=Path('/etc/drlink/frontend.conf')
    BINARY=Path('/usr/sbin/nginx')
    PROPERTIES=('Id','ActiveState','SubState','Type','MainPID','InvocationID','ControlGroup')

    @classmethod
    def _parse_unit(cls,output):
        fields={}
        for line in output.splitlines():
            key,sep,value=line.partition('=')
            if not sep or key not in cls.PROPERTIES or key in fields:
                raise ValueError('invalid systemd frontend identity response')
            fields[key]=value
        if (set(fields)!=set(cls.PROPERTIES) or fields['Id']!=cls.UNIT
                or fields['ActiveState']!='active' or fields['SubState']!='running'
                or fields['Type']!='simple'
                or not re.fullmatch(r'[1-9][0-9]{0,9}',fields['MainPID'])
                or int(fields['MainPID'])<=1
                or not re.fullmatch(r'[0-9a-f]{32}',fields['InvocationID'])
                or fields['InvocationID']=='0'*32
                or fields['ControlGroup']!='/system.slice/'+cls.UNIT):
            raise ValueError('systemd frontend generation unavailable')
        return (int(fields['MainPID']),fields['InvocationID'],fields['ControlGroup'])

    @classmethod
    def _unit(cls):
        result=subprocess.run(['/usr/bin/systemctl','--system','show',cls.UNIT,
            '--no-pager',*[f'--property={key}' for key in cls.PROPERTIES]],
            check=True,capture_output=True,text=True,timeout=5)
        return cls._parse_unit(result.stdout)

    @classmethod
    def _published_invocation(cls):
        try:
            return os.readlink('/run/systemd/units/invocation:'+cls.UNIT)
        except OSError:
            return None

    def _unit_unchanged(self):
        """The unit still runs the captured start of this service.

        systemd publishes the InvocationID of every running unit in /run. The
        callers hold the exact main process by pidfd, start time and cgroup,
        so an unchanged invocation is an unchanged MainPID. Asking systemctl
        for the same answer costs a process each time and every relayed web
        connection needs it many times over.
        """
        if getattr(self,'invocation_published',False):
            return self._published_invocation()==self.unit[1]
        return self._unit()==self.unit

    @staticmethod
    def _cgroup_matches(pid,expected):
        # On hybrid/v1 systems the name=systemd hierarchy owns unit membership;
        # otherwise use the unified v2 hierarchy. Ambiguous rows fail closed.
        try:
            named=[]
            unified=[]
            for line in (Path('/proc')/str(pid)/'cgroup').read_text().splitlines():
                hierarchy,controllers,path=line.split(':',2)
                if 'name=systemd' in controllers.split(','):
                    named.append(path)
                elif hierarchy=='0' and not controllers:
                    unified.append(path)
            selected=named if named else unified
            return selected==[expected]
        except (OSError,ValueError):
            return False

    @staticmethod
    def _pidfd_live(fd):
        import select
        if fd is None:
            return False
        try:
            poller=select.poll()
            poller.register(fd,select.POLLIN|select.POLLHUP|select.POLLERR)
            return not poller.poll(0)
        except (OSError,ValueError):
            return False

    def __init__(self):
        from drlink_frpc_supervisor import process_start
        if sys.platform!='linux' or not hasattr(os,'pidfd_open'):
            raise ValueError('systemd frontend identity unavailable')
        self.binary_identity=self._installed_files()
        self.unit=self._unit()
        self.invocation_published=self._published_invocation()==self.unit[1]
        self.pid=self.unit[0]
        self.start=process_start(self.pid)
        self.pidfd=os.pidfd_open(self.pid)
        try:
            if not self.current():
                raise ValueError('installed frontend generation changed during capture')
        except BaseException:
            self.close()
            raise

    @classmethod
    def _installed_files(cls):
        info=cls.BINARY.stat()
        config=cls.CONFIG.lstat()
        if (cls.BINARY.resolve(strict=True)!=cls.BINARY
                or not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
                or cls.CONFIG.resolve(strict=True)!=cls.CONFIG
                or not stat.S_ISREG(config.st_mode) or config.st_uid!=0 or config.st_mode&0o022):
            raise ValueError('untrusted installed frontend executable or configuration')
        return (info.st_dev,info.st_ino)

    @staticmethod
    def _root_master(pid):
        try:
            rows=[line.split()[1:] for line in (Path('/proc')/str(pid)/'status').read_text().splitlines()
                  if line.startswith('Uid:')]
            return rows==[['0','0','0','0']]
        except OSError:
            return False

    def current(self):
        try:
            return (self._pidfd_live(self.pidfd) and self._unit_unchanged()
                    and self._installed_files()==self.binary_identity and self._root_master(self.pid)
                    and _native_frontend_process_matches(self.pid,self.start,self.binary_identity,self.CONFIG)
                    and self._cgroup_matches(self.pid,self.unit[2])
                    and self._unit_unchanged() and self._pidfd_live(self.pidfd))
        except (OSError,ValueError,subprocess.SubprocessError):
            return False

    def workers(self):
        from drlink_frpc_supervisor import process_start
        # A worker of the previous configuration may exit at any moment after
        # a reload. That is not a changed master: observe the children again.
        for attempt in range(5):
            if not self.current():
                raise ValueError('installed frontend generation no longer current')
            workers=_native_frontend_workers(self.pid,self.binary_identity,
                lambda pid: self._cgroup_matches(pid,self.unit[2]))
            if self.current() and all(process_start(pid)==start and
                    self._cgroup_matches(pid,self.unit[2]) for pid,start in workers):
                return workers
            time.sleep(0.05)
        raise ValueError('installed frontend generation changed during worker observation')

    def worker_uid(self):
        """One stable non-root effective identity across the owned workers."""
        workers=self.workers()
        if not workers:
            raise ValueError('installed frontend has no workers')
        uids=set()
        for pid,start in workers:
            from drlink_frpc_supervisor import process_start
            if process_start(pid)!=start:
                raise ValueError('installed frontend worker changed')
            rows=[line.split()[1:] for line in
                  (Path('/proc')/str(pid)/'status').read_text().splitlines()
                  if line.startswith('Uid:')]
            if len(rows)!=1 or len(rows[0])!=4:
                raise ValueError('installed frontend worker identity unavailable')
            values={int(value) for value in rows[0]}
            if len(values)!=1 or 0 in values:
                raise ValueError('installed frontend worker identity ambiguous')
            uids.update(values)
        if len(uids)!=1 or self.workers()!=workers:
            raise ValueError('installed frontend worker generation changed')
        return next(iter(uids))

    def close(self):
        if self.pidfd is not None:
            os.close(self.pidfd)
            self.pidfd=None


def _native_frontend_workers(pid,binary_identity,member=lambda pid: True):
    """Inspect only direct children of the selected master, not system-wide PIDs."""
    # A worker keeps its master's title for an instant after the fork. Such a
    # child is observed again; one that never becomes a worker is refused.
    for _ in range(20):
        try:
            return _observe_native_frontend_workers(pid,binary_identity,member)
        except ValueError:
            time.sleep(0.02)
    return _observe_native_frontend_workers(pid,binary_identity,member)


def _observe_native_frontend_workers(pid,binary_identity,member):
    from drlink_frpc_supervisor import process_start
    children=(Path('/proc')/str(pid)/'task'/str(pid)/'children').read_text().split()
    workers=set()
    for value in children:
        child=int(value)
        proc=Path('/proc')/value
        try:
            title=(proc/'cmdline').read_bytes().split(b'\0',1)[0]
            info=(proc/'exe').stat()
            start=process_start(child)
            if ((info.st_dev,info.st_ino)==binary_identity
                    and title in (b'nginx: worker process',b'nginx: worker process is shutting down')
                    and start and member(child)):
                # One that is shutting down accepts nothing any more.
                if title==b'nginx: worker process':
                    workers.add((child,start))
            else:
                raise ValueError('unrecognized native frontend child')
        except FileNotFoundError:
            # Child exited during observation; never include its old identity.
            _LOG.debug('Native frontend child disappeared during snapshot')
    return workers


def _assert_ordinary_frontend_candidate(root,snapshot):
    base=_root(root)
    path=base/'etc/drlink/frontend.conf'
    if (Path(snapshot['path'])!=path or
            _ordinary_frontend_bytes(base,path)!=snapshot['candidate']):
        raise McpTlsError('frontend candidate ownership changed',
                          failure_class='PROXY_CONFIG_INVALID')
    return path


def _restore_ordinary_frontend(root,snapshot,*,reload):
    """Compensate only the exact candidate written by this operation.

    An unrelated writer or a retained relay transition owns its own bytes.
    Never restore an earlier snapshot over that generation or signal it.
    """
    if not snapshot:
        return
    try:
        path=_assert_ordinary_frontend_candidate(root,snapshot)
        _write_public_file(path,snapshot['previous'],0o600)
        if reload:
            if _ordinary_frontend_bytes(_root(root),path)!=snapshot['previous']:
                raise ValueError('restored frontend ownership changed')
            reload_frontend(root)
            verify_external_frontend_after_reload(root,snapshot,rollback=True)
    except (OSError,ValueError,KeyError,McpTlsError) as exc:
        raise McpTlsError('frontend rollback unconfirmed',
                          failure_class='PROXY_ROLLBACK_FAILED') from exc


def restore_acme_http01_frontend(root, snapshot: Optional[dict], *, reload: bool = True) -> None:
    """Roll back only our temporary HTTP-01 route; never touch TLS keys."""
    if not snapshot:
        return
    try:
        with acquire_lifecycle_lock(_root(root)):
            _restore_ordinary_frontend(root,snapshot,reload=reload)
    except LockTimeout as exc:
        raise McpTlsError('frontend rollback lifecycle busy',
                          failure_class='PROXY_ROLLBACK_FAILED') from exc


def prepare_acme_http01_frontend(root, hostname: str, *, reload: bool = True, _before_write=None) -> Optional[dict]:
    """Serve HTTP-01 BEFORE a first certificate exists, retaining FRP/WSS SNI.

    The public hostname's TCP/80 route is challenge-only and requires neither
    an issued MCP certificate nor any private-key exposure. Retain the exact
    prior frontend bytes for rollback on failure; TLS-443 stays unchanged.
    """
    try:
        with acquire_lifecycle_lock(_root(root)):
            return _prepare_acme_http01_frontend_locked(root,hostname,reload=reload,before_write=_before_write)
    except LockTimeout as exc:
        raise McpTlsError('frontend lifecycle busy',failure_class='TLS_LOCK_TIMEOUT') from exc


def _prepare_acme_http01_frontend_locked(root,hostname,*,reload,before_write=None):
    host = canonicalize_hostname(hostname)
    ensure_http01_publish_permissions(root)
    snapshot = refresh_frontend_config(root, acme_challenge_hostname=host, _before_write=before_write)
    try:
        if reload and snapshot:
            _assert_ordinary_frontend_candidate(root,snapshot)
            reload_frontend(root)
            _assert_ordinary_frontend_candidate(root,snapshot)
            verify_external_frontend_after_reload(root,snapshot)
    except Exception:
        if snapshot:
            restore_acme_http01_frontend(root, snapshot, reload=reload)
        raise
    return snapshot


def frontend_tls_material(root) -> dict:
    """Installer projection: retained certificate files alone are not intent."""
    from drlink_control_plane import ControlPlane
    base = _root(root)
    active = active_dir(base)
    if not all((active / name).is_file() for name in ('meta.json', 'fullchain.pem', 'privkey.pem')):
        return {}
    plane = ControlPlane(str(base), read_only=True)
    try:
        state = load_state(plane)
    finally:
        plane.close()
    meta = json.loads((active / 'meta.json').read_text())
    if not state.get('mode') or not state.get('hostname') or state['hostname'] != meta.get('hostname'):
        return {}
    return {'hostname': meta['hostname'], 'mode': meta.get('mode') or state['mode']}


def verify_active_frontend_certificate(root, hostname: str, port: int, fingerprint: str) -> None:
    """Verify configured SNI and exact leaf on loopback with TLS checks intact.

    The question is whether this chain is served, so this chain is the whole trust:
    its root can be absent (staging, a company CA) and no public root counts.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(active_dir(root) / 'fullchain.pem'))
    context.verify_flags |= getattr(ssl, 'VERIFY_X509_PARTIAL_CHAIN', 0x80000)
    deadline = time.monotonic() + 5
    problem = 'another certificate was served'
    while True:
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=1) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as tls:
                    actual = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            if actual == fingerprint:
                return
            problem = 'another certificate was served'
        except (ssl.SSLError, OSError) as exc:
            problem = getattr(exc, 'verify_message', '') or exc.strerror or type(exc).__name__
        if time.monotonic() >= deadline:
            raise McpTlsError('frontend did not serve the activated certificate for the MCP hostname: %s' % problem,
                              failure_class='HTTPS_CERT_VERIFY_FAILED')
        time.sleep(0.05)


def verify_mcp_https(
    hostname: str,
    port: int,
    *,
    ca_file: Optional[str] = None,
    timeout: float = 8.0,
) -> dict:
    """Verify TLS handshake + /mcp routing without disabling verification."""
    host = canonicalize_hostname(hostname)
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    # Hostname validation stays enabled.
    try:
        with socket.create_connection((host if ca_file else "127.0.0.1", int(port)), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                # Minimal HTTP GET /mcp — expect 401/405/406/200, not connection failure.
                raw_req = (
                    "GET /mcp HTTP/1.1\r\n"
                    "Host: %s\r\n"
                    "Connection: close\r\n"
                    "\r\n" % host
                ).encode("ascii")
                tls.sendall(raw_req)
                data = tls.recv(1024)
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "failure_class": "HTTPS_CERT_VERIFY_FAILED", "detail": str(exc)}
    except Exception as exc:
        return {"ok": False, "failure_class": "HTTPS_HEALTH_FAILED", "detail": str(exc)}
    if not data.startswith(b"HTTP/"):
        return {"ok": False, "failure_class": "HTTPS_HEALTH_FAILED", "detail": "non-HTTP response"}
    status_line = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
    # Any HTTP response from /mcp means routing is alive (auth may challenge).
    return {"ok": True, "status_line": status_line, "peer_cert_present": bool(cert)}


# ---------------------------------------------------------------------------
# High-level configure / issue / import / renew
# ---------------------------------------------------------------------------

def configure_intent(
    plane,
    *,
    mode: Optional[str] = None,
    hostname: Optional[str] = None,
    contact_email: Optional[str] = None,
    acme_environment: Optional[str] = None,
    acme_directory_url: Optional[str] = None,
    actor: str = "operator",
) -> dict:
    """Record non-secret TLS intent outside a caller-owned DB transaction."""
    if plane.conn.in_transaction:
        raise McpTlsError('TLS intent requires autonomous transaction',
                          failure_class='PROXY_CONFIG_INVALID')
    try:
        with acquire_lifecycle_lock(_root(getattr(plane,'root',None))):
            return _configure_intent(plane,mode=mode,hostname=hostname,
                contact_email=contact_email,acme_environment=acme_environment,
                acme_directory_url=acme_directory_url,actor=actor)
    except LockTimeout as exc:
        raise McpTlsError('TLS intent lifecycle busy',failure_class='TLS_LOCK_TIMEOUT') from exc


def _configure_intent(
    plane,
    *,
    mode: Optional[str] = None,
    hostname: Optional[str] = None,
    contact_email: Optional[str] = None,
    acme_environment: Optional[str] = None,
    acme_directory_url: Optional[str] = None,
    actor: str = "operator",
) -> dict:
    """DB-only intent writer for real transactions and scratch previews."""
    state = load_state(plane)
    prior = dict(state)
    if mode is not None:
        state["mode"] = normalize_mode(mode)
        if state["mode"] == MODE_AUTO_ACME:
            # Fail closed before advertising AUTO_ACME as configured/ready.
            _require_acme()
    if hostname is not None:
        text = str(hostname).strip()
        if text:
            host = canonicalize_hostname(text)
            if state.get("mode") == MODE_AUTO_ACME and is_private_only_hostname(host):
                raise McpTlsError(
                    "AUTO_ACME requires a public DNS hostname",
                    failure_class="HOSTNAME_INVALID",
                )
            state["hostname"] = host
        else:
            state["hostname"] = ""
    if contact_email is not None:
        email = str(contact_email).strip()
        if email and not _EMAIL_RE.fullmatch(email):
            raise McpTlsError("contact email is invalid", failure_class="EMAIL_INVALID")
        state["contact_email"] = email
    if acme_environment is not None:
        env = str(acme_environment).strip().upper()
        if env not in ACME_ENVIRONMENTS:
            raise McpTlsError("acme environment must be STAGING or PRODUCTION", failure_class="ACME_ENV_INVALID")
        state["acme_environment"] = env
    if acme_directory_url is not None:
        directory = str(acme_directory_url).strip()
        from urllib.parse import urlsplit
        parsed = urlsplit(directory)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.fragment or any(ch.isspace() for ch in directory)):
            raise McpTlsError("ACME directory must be an HTTPS URL without credentials or a fragment",
                              failure_class="ACME_DIRECTORY_INVALID")
        state["acme_directory_url"] = directory
    state["cloud_compatible"] = cloud_compatible_for_mode(state["mode"]) if state.get("mode") else None
    state["private_ca_warning"] = state.get("mode") == MODE_PRIVATE_CA
    if state.get("mode") == MODE_AUTO_ACME:
        state["renewal_enabled"] = True
    elif state.get("mode") == MODE_USER_CERTIFICATE:
        state["renewal_enabled"] = False
    elif state.get("mode") == MODE_PRIVATE_CA:
        state["renewal_enabled"] = True  # local reissue before expiry
    if state.get("hostname") and (hostname is not None or mode is not None):
        _validate_external_tls_role(getattr(plane, "root", None), state["hostname"])
    # Invalidate an in-flight attempt even if a later edit restores the
    # original values (ABA). Real writers share the lifecycle lock.
    if prior.get("pending_intent") and any(state[k] != prior[k] for k in (
            "mode", "hostname", "contact_email", "acme_environment", "acme_directory_url")):
        state["pending_intent"] = None
        state["status"] = compute_status(state)
    save_state(plane, state)
    _audit(
        plane,
        "tls_mode_changed" if mode is not None else "tls_intent_configured",
        hostname=state.get("hostname") or "",
        mode=state.get("mode") or "",
        extra={"acme_environment": state.get("acme_environment")},
    )
    return state


def _with_tls_lock(root, fn):
    try:
        # Same outer lifecycle as Relay transitions, upgrade and restore.
        # Never acquire it while holding a SQLite writer transaction.
        with acquire_lifecycle_lock(_root(root)):
            with ExclusiveFileLock(lock_path(root), timeout=30):
                ensure_tree(root)
                return fn()
    except LockTimeout as exc:
        raise McpTlsError(
            "another MCP TLS operation is in progress",
            failure_class="TLS_LOCK_TIMEOUT",
        ) from exc


def _validate_external_tls_role(root, hostname):
    """Reject external HTTPS authority collisions before persisting MCP intent."""
    import frp_frontend as frontend

    if not hostname:
        return
    try:
        frontend.external_ingress_for_root(_root(root),reserved_hosts=(hostname,))
    except (OSError, ValueError) as exc:
        raise McpTlsError(str(exc), failure_class="ENDPOINT_TLS_ROLE_CONFLICT") from exc


def _validate_agent_tls_roles(root, hostname, mode):
    """Reject an incompatible public MCP role before issuing/activating a leaf."""
    import frp_frontend as frontend
    import frp_server_config as server_config

    _validate_external_tls_role(root, hostname)
    path = _root(root) / "etc/drlink/config.json"
    if not path.is_file():
        return
    cfg = server_config.load_config(path)
    if cfg.get("deployment_mode") != "single443":
        return
    try:
        frontend.validate_pinned_endpoint_roles(
            allocator_url=cfg.get("allocator_public_url"),
            control_host=server_config.control_host(cfg),
            frontend_port=int(cfg.get("frp_control_public_port") or 443),
            mcp_hostname=hostname, mcp_mode=mode)
    except ValueError as exc:
        raise McpTlsError(str(exc), failure_class="ENDPOINT_TLS_ROLE_CONFLICT") from exc


def activate_material(plane, root, meta: dict, *, reload: bool = True, health_port: Optional[int] = None,
                      health_ca: Optional[str] = None, validate_proxy_cfg: Optional[Callable] = None,
                      _renewal: bool = False, _before_activation: Optional[Callable] = None) -> dict:
    """Stage → validate → activate → reload → health. Preserves previous on failure."""
    if plane.conn.in_transaction:
        raise McpTlsError('TLS activation requires autonomous transaction',
                          failure_class='PROXY_CONFIG_INVALID')
    host = meta.get("hostname") or load_state(plane).get("hostname")
    mode = meta.get("mode") or load_state(plane).get("mode")
    _validate_agent_tls_roles(root, host, mode)

    def _do():
        # Refuse an already owned Relay mapping before changing even
        # staged/active material. Recheck the same guard at frontend write.
        frontend_path = _root(root) / 'etc/drlink/frontend.conf'
        if frontend_path.exists() or frontend_path.is_symlink():
            _ordinary_frontend_bytes(_root(root),frontend_path)
        fullchain = meta["fullchain_pem"]
        key_pem = meta["key_pem"]
        _stage_material(root, fullchain, key_pem, meta)
        if validate_proxy_cfg is not None:
            ok, detail = validate_proxy_cfg()
            if not ok:
                # Leave active untouched.
                for child in staging_dir(root).iterdir():
                    if child.is_file():
                        child.unlink()
                raise McpTlsError(
                    "reverse-proxy configuration validation failed: %s" % detail,
                    failure_class="PROXY_CONFIG_INVALID",
                )
        # Snapshot whether we had a prior valid cert
        prior = read_active_material(root)
        prior_digests = _issuance_active_digests(root)
        frontend_snapshot = None
        reload_attempted=False
        try:
            if _before_activation is not None:
                _before_activation({name: _issuance_digest(staging_dir(root) / name) for name in _MATERIAL_FILES})
            _activate_staged(root)
            frontend_snapshot = refresh_frontend_config(root,enabled=True)
            if reload:
                if frontend_snapshot:
                    _assert_ordinary_frontend_candidate(root,frontend_snapshot)
                reload_attempted=True
                reload_frontend(root)
                if frontend_snapshot:
                    verify_active_frontend_certificate(root, host, frontend_snapshot['port'], meta['fingerprint_sha256'])
                    _assert_ordinary_frontend_candidate(root,frontend_snapshot)
                    verify_external_frontend_after_reload(root,frontend_snapshot)
            if health_port:
                ca = health_ca
                if mode == MODE_PRIVATE_CA and not ca:
                    ca = str(_root(root) / "etc" / "drlink" / "pki" / "ca.crt")
                health = verify_mcp_https(host, health_port, ca_file=ca)
                if not health.get("ok"):
                    raise McpTlsError(
                        "post-activation MCP HTTPS health check failed",
                        failure_class=health.get("failure_class") or "HTTPS_HEALTH_FAILED",
                    )
        except Exception as exc:
            try:
                # A pre-activation failure has not changed active material.
                # Restoring the rollback slot in that case would replace the
                # current generation with an older certificate.
                activation_changed = _issuance_active_digests(root) != prior_digests
                if activation_changed and prior:
                    if not restore_previous_on_failure(root):
                        raise ValueError('previous certificate unavailable')
                elif activation_changed:
                    for child in active_dir(root).iterdir():
                        if child.is_file():
                            child.unlink()
                if frontend_snapshot:
                    _restore_ordinary_frontend(root,frontend_snapshot,reload=reload_attempted)
                elif reload_attempted:
                    # No owned frontend candidate: never reload an unknown
                    # installed mapping during compensation.
                    if frontend_path.exists() or frontend_path.is_symlink():
                        raise ValueError('frontend rollback ownership unavailable')
                    reload_frontend(root)
            except Exception as rollback_exc:
                raise McpTlsError('TLS activation failed and rollback is unconfirmed',
                                  failure_class='PROXY_ROLLBACK_FAILED') from rollback_exc
            if isinstance(exc, McpTlsError):
                raise
            raise McpTlsError(str(exc), failure_class="ACTIVATION_FAILED") from exc

        state = load_state(plane)
        state["mode"] = mode
        state["hostname"] = host
        state["fingerprint_sha256"] = meta["fingerprint_sha256"]
        state["issuer"] = meta.get("issuer") or ""
        state["not_before"] = meta.get("not_before") or ""
        state["not_after"] = meta.get("not_after") or ""
        state["days_remaining"] = meta.get("days_remaining")
        state["last_success_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        state["last_failure_class"] = ""
        state["pending_intent"] = None
        state["status"] = compute_status(state, meta)
        state["cloud_compatible"] = cloud_compatible_for_mode(mode)
        state["private_ca_warning"] = mode == MODE_PRIVATE_CA
        state["renewal_enabled"] = mode in (MODE_AUTO_ACME, MODE_PRIVATE_CA)
        if _renewal:
            state["last_renewal_at"] = state["last_success_at"]
            state["renewal_attempt_count"] = 0
            state["next_renewal_after"] = ""
        save_state(plane, state)
        _audit(
            plane,
            "certificate_activated",
            hostname=host,
            mode=mode,
            extra={
                "fingerprint": meta["fingerprint_sha256"],
                "issuer": meta.get("issuer"),
                "not_after": meta.get("not_after"),
            },
        )
        return state

    return _with_tls_lock(root, _do)


def _issuance_receipt_path(root):
    return tls_tree(root) / "issuance-attempt.json"


def _issuance_digest(path):
    if path.is_symlink():
        raise McpTlsError("TLS recovery file ownership unavailable",
                          failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
    if not path.exists():
        return None
    if not path.is_file():
        raise McpTlsError("TLS recovery file ownership unavailable",
                          failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
    return hashlib.sha256(path.read_bytes()).hexdigest()


_MATERIAL_FILES = ("meta.json", "fullchain.pem", "privkey.pem")


def _issuance_active_digests(root):
    return {name: _issuance_digest(active_dir(root) / name) for name in _MATERIAL_FILES}


def _finish_interrupted_activation(root, receipt) -> bool:
    """Whether the new certificate of an interrupted run is in place; a half-done change is undone.

    Every file has to be one of the two that the receipt names. Anything else is not ours.
    """
    old, new, present = receipt["active"], receipt.get("candidate"), _issuance_active_digests(root)
    if present == old:
        return False
    if new is not None and present == new:
        return True
    if new is None or any(present[name] not in (old[name], new[name]) for name in _MATERIAL_FILES):
        raise ValueError("active material changed during interrupted issuance")
    if any(old.values()):
        if any(_issuance_digest(previous_dir(root) / name) != old[name] for name in _MATERIAL_FILES if old[name]):
            raise ValueError("the certificate before the interrupted issuance is not available")
        restore_previous_on_failure(root)
    for name in _MATERIAL_FILES:
        if old[name] is None:
            with contextlib.suppress(FileNotFoundError):
                (active_dir(root) / name).unlink()
    if _issuance_active_digests(root) != old:
        raise ValueError("the certificate before the interrupted issuance could not be restored")
    return False


def _read_issuance_receipt_bytes(path):
    """Read only the exact bounded regular recovery record, never a link."""
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        info=os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1
                or info.st_size>64*1024):
            raise ValueError('unsafe TLS issuance receipt')
        raw=stream.read(64*1024+1)
        after=os.fstat(stream.fileno())
        def identity(st):
            return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_mode,st.st_uid,st.st_nlink)
        if (len(raw)>64*1024 or identity(info)!=identity(after)
                or identity(after)!=identity(path.lstat())):
            raise ValueError('TLS issuance receipt changed during read')
        return raw


def _store_issuance_receipt(root, receipt):
    ensure_tree(root)
    path = _issuance_receipt_path(root)
    if os.path.lexists(path):
        try:
            _read_issuance_receipt_bytes(path)
        except (OSError,ValueError) as exc:
            raise McpTlsError("TLS issuance receipt ownership unavailable",
                              failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED") from exc
    # A visible receipt is not a durable admission fence. Persist the tree
    # entries too, including a newly created TLS state directory.
    base=_root(root).resolve()
    for parent in path.parent.resolve().parents:
        if parent!=base and base not in parent.parents:
            break
        if not fsync_dir(parent):
            raise McpTlsError("TLS issuance receipt durability unconfirmed",
                              failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
        if parent==base:
            break
    raw=json.dumps(receipt,sort_keys=True).encode('utf-8')
    if len(raw)>64*1024:
        raise McpTlsError("TLS issuance receipt exceeds bound",failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
    fd, tmp = tempfile.mkstemp(prefix=".issuance-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if not durable_replace(tmp, path):
            raise McpTlsError("TLS issuance receipt durability unconfirmed",
                              failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
        if _read_issuance_receipt_bytes(path)!=raw:
            raise McpTlsError("TLS issuance receipt readback unconfirmed",
                              failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
    except (OSError,ValueError) as exc:
        raise McpTlsError("TLS issuance receipt persistence unconfirmed",
                          failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED") from exc
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _clear_issuance_receipt(root):
    path = _issuance_receipt_path(root)
    path.unlink(missing_ok=True)
    if path.parent.exists() and not fsync_dir(path.parent):
        raise McpTlsError("TLS issuance receipt deletion durability unconfirmed",
                          failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
    if os.path.lexists(path):
        raise McpTlsError("TLS issuance receipt deletion unconfirmed",
                          failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")


def _recover_abandoned_issuance(plane, root, *, reload):
    """Recover only known temporary frontend bytes and unchanged material.

    With the external lock held there is no live issuer. A changed/partial
    active key set cannot be reconstructed from digests: retain evidence
    and refuse a new issuance rather than overwrite an unproven generation.
    """
    path = _issuance_receipt_path(root)
    state = load_state(plane)
    if not path.exists() and not path.is_symlink():
        if state.get("pending_intent"):
            raise McpTlsError("pending TLS issuance has no recovery receipt",
                              failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
        return
    try:
        from frp_frontend import _unique_json
        receipt = json.loads(_read_issuance_receipt_bytes(path),object_pairs_hook=_unique_json)
        def digest(value):
            return value is None or (isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))
        def material(value):
            return isinstance(value, dict) and set(value) == set(_MATERIAL_FILES) and all(digest(v) for v in value.values())
        if (not isinstance(receipt, dict)
                or set(receipt) - {"candidate"} != {"schema", "attempt_id", "active", "frontend"}
                or type(receipt["schema"]) is not int or receipt["schema"] != 1
                or not isinstance(receipt["attempt_id"], str)
                or not re.fullmatch("[0-9a-f]{32}", receipt["attempt_id"])
                or not material(receipt["active"])
                or "candidate" in receipt and not material(receipt["candidate"])
                or not isinstance(receipt["frontend"], list) or len(receipt["frontend"]) not in (1, 2)
                or not all(digest(v) for v in receipt["frontend"])):
            raise ValueError("invalid issuance receipt")
        pending = state.get("pending_intent")
        if pending is not None and (not isinstance(pending, dict)
                                    or pending.get("attempt_id") != receipt["attempt_id"]):
            raise ValueError("pending issuance ownership changed")
        activated = _finish_interrupted_activation(root, receipt)
        conf = root / "etc/drlink/frontend.conf"
        observed = _issuance_digest(conf)
        if observed not in receipt["frontend"]:
            # A completed clear or ordinary frontend refresh may have
            # superseded the temporary route. Accept only exact canonical
            # bytes, never an arbitrary foreign generation.
            if observed is None:
                raise ValueError("frontend generation disappeared")
            raw = _ordinary_frontend_bytes(root, conf)
            canonical, _port = _render_current_frontend_config(root)
            if raw != canonical.encode("utf-8"):
                raise ValueError("frontend generation changed during interrupted issuance")
        if observed is not None:
            # Keep the recovery write itself restartable. Never restore old
            # bytes: current canonical intent may have superseded the attempt.
            def before_write(old, candidate):
                receipt["frontend"] = [hashlib.sha256(old).hexdigest(),
                                       hashlib.sha256(candidate).hexdigest()]
                _store_issuance_receipt(root, receipt)
            snapshot = refresh_frontend_config(root, _before_write=before_write)
            if snapshot and reload:
                _assert_ordinary_frontend_candidate(root, snapshot)
                reload_frontend(root)
                _assert_ordinary_frontend_candidate(root, snapshot)
        _clear_http01_challenges(root)
        if pending is not None and activated:
            active = read_active_material(root)
            state.update({name: active.get(name) or "" for name in ("fingerprint_sha256", "issuer", "not_before", "not_after")},
                         pending_intent=None, last_failure_class="", days_remaining=active.get("days_remaining"),
                         last_success_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"))
            state["status"] = compute_status(state, active)
            save_state(plane, state)
        elif pending is not None:
            state["pending_intent"] = None
            state["last_failure_class"] = "TLS_ISSUANCE_INTERRUPTED"
            state["last_failure_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            state["status"] = compute_status(state)
            save_state(plane, state)
        _clear_issuance_receipt(root)
        _audit(plane, "tls_issuance_recovered", hostname=state.get("hostname") or "",
               mode=state.get("mode") or "")
    except (OSError, ValueError, TypeError, KeyError, McpTlsError) as exc:
        raise McpTlsError("interrupted TLS issuance requires verified recovery (%s); the record %s is kept. Restore "
                          "the certificate files from a backup, or import a certificate" % (exc, path),
                          failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED") from exc


def _assert_issuance_owner(plane, expected):
    current = load_state(plane)
    if current != expected:
        raise McpTlsError("TLS issuance intent was replaced; discarded obsolete result",
                          failure_class="TLS_ISSUANCE_SUPERSEDED")


def _converge_superseded_acme_frontend(root, snapshot, *, reload):
    """Remove our obsolete temporary route using *current* canonical intent.

    Never restore the old snapshot across a changed intent. A different
    frontend generation (including retained Relay ownership) is not ours.
    Caller holds lifecycle and the external issuance lock.
    """
    if not snapshot:
        return
    try:
        _assert_ordinary_frontend_candidate(root, snapshot)
    except McpTlsError:
        # Another writer has replaced or retired our exact candidate.
        return
    # This is reconciliation, not compensation. Once current intent is
    # rendered, a reload failure cannot justify reviving an obsolete route.
    current = refresh_frontend_config(root)
    if current and reload and current["candidate"] != current["previous"]:
        _assert_ordinary_frontend_candidate(root, current)
        reload_frontend(root)
        _assert_ordinary_frontend_candidate(root, current)


def issue_and_activate(plane, root=None, *, reload: bool = True, health_port: Optional[int] = None,
                       health_ca: Optional[str] = None, validate_proxy_cfg: Optional[Callable] = None,
                       directory_url_override: Optional[str] = None,
                       _expected_state=None, _renewal_now=None) -> dict:
    """One issuer owns shared ACME account/challenges; lifecycle locks are short."""
    root = _root(root)
    if plane.conn.in_transaction:
        raise McpTlsError("TLS issuance requires autonomous transaction",
                          failure_class="PROXY_CONFIG_INVALID")
    try:
        # Separate process-death-released lock, never the SQLite writer,
        # registry or lifecycle lock during external DNS/ACME polling.
        with acquire_tls_issuance_lock(root):
            return _issue_and_activate_owned(
                plane, root, reload=reload, health_port=health_port,
                health_ca=health_ca, validate_proxy_cfg=validate_proxy_cfg,
                directory_url_override=directory_url_override,
                expected_state=_expected_state, renewal_now=_renewal_now)
    except LockTimeout as exc:
        raise McpTlsError("another TLS issuance or lifecycle operation is in progress",
                          failure_class="TLS_LOCK_TIMEOUT") from exc


def _issue_and_activate_owned(plane, root, *, reload, health_port, health_ca,
                              validate_proxy_cfg, directory_url_override,
                              expected_state, renewal_now):
    with acquire_lifecycle_lock(root):
        if expected_state is not None:
            _assert_issuance_owner(plane, expected_state)
        _recover_abandoned_issuance(plane, root, reload=reload)
        state = load_state(plane)
        mode = state.get("mode") or ""
        host = state.get("hostname") or ""
        if not mode:
            raise McpTlsError("configure TLS mode before issuance", failure_class="TLS_MODE_REQUIRED")
        if not host:
            raise McpTlsError("configure MCP TLS hostname before issuance", failure_class="HOSTNAME_REQUIRED")
        if mode == MODE_USER_CERTIFICATE:
            raise McpTlsError(
                "USER_CERTIFICATE mode requires system certificate import, not issue",
                failure_class="TLS_MODE_INVALID",
            )
        _validate_agent_tls_roles(root, host, mode)
        # Unique, durable pending owner. A dead issuer releases the file
        # lock, so a subsequent explicit/automatic attempt can reclaim it.
        if renewal_now is not None:
            active = read_active_material(root)
            if active:
                state["days_remaining"] = active.get("days_remaining")
        state["pending_intent"] = {
            "attempt_id": secrets.token_hex(16),
            "mode": mode,
            "hostname": host,
            "requested_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        }
        state["status"] = STATUS_PENDING
        receipt = {"schema": 1, "attempt_id": state["pending_intent"]["attempt_id"],
                   "active": _issuance_active_digests(root),
                   "frontend": [_issuance_digest(root / "etc/drlink/frontend.conf")]}
        _store_issuance_receipt(root, receipt)
        save_state(plane, state)
        if renewal_now is not None:
            _audit(plane, "renewal_attempted", hostname=host, mode=mode)
        _audit(plane, "acme_issuance_requested" if mode == MODE_AUTO_ACME else "private_ca_issuance_requested",
               hostname=host, mode=mode)

    acme_frontend_snapshot = None
    material_committed = False
    try:
        if mode == MODE_AUTO_ACME:
            pre = preflight_hostname(host, require_public_dns=True)
            if not pre["ok"]:
                raise McpTlsError("; ".join(pre["errors"]) or "preflight failed", failure_class="ACME_PREFLIGHT_FAILED")
            directory = directory_url_override or acme_directory_for_env(
                state.get("acme_environment") or ACME_ENV_PRODUCTION,
                state.get("acme_directory_url") or "",
            )
            if (state.get("acme_environment") or "").upper() == ACME_ENV_STAGING and "staging" not in directory and not directory_url_override:
                directory = LE_STAGING_DIRECTORY
            with acquire_lifecycle_lock(root):
                _assert_issuance_owner(plane, state)
                def before_write(old, candidate):
                    receipt["frontend"] = [hashlib.sha256(old).hexdigest(),
                                           hashlib.sha256(candidate).hexdigest()]
                    _store_issuance_receipt(root, receipt)
                acme_frontend_snapshot = prepare_acme_http01_frontend(
                    root, host, reload=reload, _before_write=before_write)
            meta = issue_acme_certificate(
                root, hostname=host, directory_url=directory,
                contact_email=state.get("contact_email") or "",
            )
        elif mode == MODE_PRIVATE_CA:
            meta = issue_private_ca_certificate(root, hostname=host)
        else:
            raise McpTlsError("unsupported TLS mode for issue", failure_class="TLS_MODE_INVALID")

        with acquire_lifecycle_lock(root):
            _assert_issuance_owner(plane, state)
            if acme_frontend_snapshot:
                _assert_ordinary_frontend_candidate(root, acme_frontend_snapshot)
            result = activate_material(
                plane, root, meta, reload=reload, health_port=health_port,
                health_ca=health_ca, validate_proxy_cfg=validate_proxy_cfg,
                _renewal=renewal_now is not None,
                _before_activation=lambda digests: _store_issuance_receipt(root, dict(receipt, candidate=digests)),
            )
            material_committed = True
            _clear_issuance_receipt(root)
            if renewal_now is not None:
                _audit(plane, "renewal_succeeded", hostname=host, mode=mode,
                       extra={"fingerprint": result.get("fingerprint_sha256")})
            _audit(plane, "acme_issuance_succeeded" if mode == MODE_AUTO_ACME else "certificate_issuance_succeeded",
                   hostname=host, mode=mode,
                   extra={"fingerprint": result.get("fingerprint_sha256"), "issuer": result.get("issuer")})
            return result
    except Exception as exc:
        if material_committed:
            # Activation already committed. A cleanup/audit failure is not
            # supersession and cannot authorize compensating the live state.
            raise
        with acquire_lifecycle_lock(root):
            # Both compensation and failure bookkeeping are owned writes.
            # A clear/reconfigure/import or restore must never be overwritten.
            try:
                _assert_issuance_owner(plane, state)
            except McpTlsError as superseded:
                try:
                    _converge_superseded_acme_frontend(root, acme_frontend_snapshot,
                                                       reload=reload)
                except Exception as recovery_exc:
                    _audit(plane, "acme_superseded_frontend_recovery", hostname=host,
                           mode=mode, result="failed",
                           failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
                    raise McpTlsError("obsolete issuance discarded; current frontend reconciliation required",
                                      failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED") from recovery_exc
                _clear_issuance_receipt(root)
                raise superseded
            rollback_error = None
            if acme_frontend_snapshot:
                try:
                    restore_acme_http01_frontend(root, acme_frontend_snapshot, reload=reload)
                except Exception as restore_exc:
                    rollback_error = restore_exc
            failure_class = ("PROXY_ROLLBACK_FAILED" if rollback_error else
                             getattr(exc, "failure_class", "ACTIVATION_FAILED"))
            failed = dict(state)
            failed["pending_intent"] = None
            failed["last_failure_class"] = failure_class
            failed["last_failure_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            if failed.get("fingerprint_sha256"):
                failed["status"] = compute_status(failed)
            else:
                failed["status"] = STATUS_INVALID
            if renewal_now is not None:
                active = read_active_material(root)
                if failed.get("fingerprint_sha256") and active:
                    failed["status"] = STATUS_RENEWAL_FAILED
                else:
                    days = failed.get("days_remaining")
                    failed["status"] = STATUS_EXPIRED if days is not None and int(days) < 0 else STATUS_INVALID
                attempt = int(failed.get("renewal_attempt_count") or 0) + 1
                failed["renewal_attempt_count"] = attempt
                delay = RENEWAL_BACKOFF_SCHEDULE[min(attempt - 1, len(RENEWAL_BACKOFF_SCHEDULE) - 1)]
                failed["next_renewal_after"] = (renewal_now + timedelta(seconds=delay)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            save_state(plane, failed)
            # Preserve evidence when material compensation or frontend
            # compensation could not be confirmed.
            if not rollback_error and getattr(exc, "failure_class", "") != "PROXY_ROLLBACK_FAILED":
                if _issuance_active_digests(root) == receipt["active"]:
                    _clear_issuance_receipt(root)
            _audit(plane, "acme_issuance_failed" if mode == MODE_AUTO_ACME else "certificate_issuance_failed",
                   hostname=host, mode=mode, result="failed", failure_class=failure_class)
            if renewal_now is not None:
                _audit(plane, "renewal_failed", hostname=host, mode=mode,
                       result="failed", failure_class=failure_class)
            if rollback_error:
                raise McpTlsError("issuance failed and prior frontend could not be restored",
                                  failure_class="PROXY_ROLLBACK_FAILED") from rollback_error
        raise


def import_user_certificate(
    plane,
    root,
    *,
    cert_path: str,
    key_path: str,
    chain_path: Optional[str] = None,
    reload: bool = True,
    health_port: Optional[int] = None,
    health_ca: Optional[str] = None,
    validate_proxy_cfg: Optional[Callable] = None,
) -> dict:
    root = _root(root)
    state = load_state(plane)
    host = state.get("hostname") or ""
    if not host:
        raise McpTlsError("configure MCP TLS hostname before import", failure_class="HOSTNAME_REQUIRED")
    try:
        cert_pem = Path(cert_path).read_bytes()
        key_pem = Path(key_path).read_bytes()
    except OSError as exc:
        raise McpTlsError("unable to read certificate or key file", failure_class="IMPORT_READ_FAILED") from exc
    # Reject world-readable private keys as unsafe permissions.
    try:
        mode = stat.S_IMODE(Path(key_path).stat().st_mode)
        if mode & 0o077:
            raise McpTlsError(
                "private key file permissions are too open (require 0600 or stricter)",
                failure_class="UNSAFE_KEY_PERMISSIONS",
            )
    except McpTlsError:
        raise
    except OSError:
        pass
    chain_pem = None
    if chain_path:
        try:
            chain_pem = Path(chain_path).read_bytes()
        except OSError as exc:
            raise McpTlsError("unable to read certificate chain file", failure_class="IMPORT_READ_FAILED") from exc

    try:
        meta = validate_cert_key_pair(cert_pem, key_pem, hostname=host, chain_pem=chain_pem)
        problem = served_chain_problem(_pem_certificates(meta.get("fullchain_pem") or cert_pem))
        if problem:
            raise McpTlsError("the certificate chain cannot be used: %s" % problem, failure_class="INVALID_CHAIN")
    except McpTlsError as exc:
        _audit(plane, "certificate_imported", hostname=host, mode=MODE_USER_CERTIFICATE,
               result="failed", failure_class=exc.failure_class)
        raise
    meta["mode"] = MODE_USER_CERTIFICATE
    meta["hostname"] = host
    meta["key_pem"] = key_pem
    if "fullchain_pem" not in meta:
        meta["fullchain_pem"] = cert_pem

    _audit(plane, "certificate_imported", hostname=host, mode=MODE_USER_CERTIFICATE,
           extra={"fingerprint": meta["fingerprint_sha256"]})
    try:
        with acquire_tls_issuance_lock(root):
            state = activate_material(
                plane, root, meta, reload=reload, health_port=health_port, health_ca=health_ca,
                validate_proxy_cfg=validate_proxy_cfg)
            if os.path.lexists(_issuance_receipt_path(root)):
                # Nobody issues while this lock is held: the record is of a run that was
                # interrupted, and its certificate has just been replaced as a whole.
                _clear_http01_challenges(root)
                _clear_issuance_receipt(root)
                _audit(plane, "tls_issuance_superseded", hostname=host, mode=MODE_USER_CERTIFICATE)
            return state
    except LockTimeout as exc:
        raise McpTlsError(str(exc), failure_class="TLS_LOCK_TIMEOUT") from exc


def _record_refused_renewal(plane, root, before, now, failure_class) -> None:
    """A renewal that was refused before its attempt began has not recorded anything itself."""
    try:
        with acquire_lifecycle_lock(root):
            state = load_state(plane)
            if state != before:
                return
            state["last_failure_class"] = failure_class
            state["last_failure_at"] = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
            save_state(plane, state)
            _audit(plane, "renewal_failed", hostname=state.get("hostname") or "", mode=state.get("mode") or "",
                   result="failed", failure_class=failure_class)
    except LockTimeout:
        _LOG.warning("MCP TLS renewal was refused (%s); another operation holds the state", failure_class)


def mcp_url(host, root) -> str:
    """The public address of the MCP service under its own hostname."""
    from frp_server_config import load_config
    try:
        port = int(load_config(Path(root) / "etc/drlink/config.json").get("frp_control_public_port") or 443)
    except (OSError, ValueError, TypeError):  # a ConfigError is a ValueError
        port = 443
    return "https://%s%s/mcp" % (host, "" if port == 443 else ":%d" % port)


def renew_if_due(
    plane,
    root=None,
    *,
    force: bool = False,
    reload: bool = True,
    health_port: Optional[int] = None,
    validate_proxy_cfg: Optional[Callable] = None,
    directory_url_override: Optional[str] = None,
    now: Optional[datetime] = None,
) -> dict:
    """Renew before expiry. On failure keep current valid certificate."""
    root = _root(root)
    state = load_state(plane)
    # Recovery precedes renewal eligibility/backoff. An interrupted first
    # issue or changed mode must not strand a challenge route indefinitely.
    receipt_path = _issuance_receipt_path(root)
    if receipt_path.exists() or receipt_path.is_symlink() or state.get("pending_intent"):
        try:
            with acquire_tls_issuance_lock(root):
                with acquire_lifecycle_lock(root):
                    _recover_abandoned_issuance(plane, root, reload=reload)
                    state = load_state(plane)
        except (LockTimeout, McpTlsError) as exc:
            return {"renewed": False, "reason": "failed",
                    "failure_class": getattr(exc, "failure_class", "TLS_LOCK_TIMEOUT"), "detail": str(exc),
                    "state": load_state(plane)}
    deployment_mode = explicit_deployment_mode(root)
    if deployment_mode is None:
        return {
            "renewed": False,
            "reason": "deployment_mode_unavailable",
            "failure_class": "MCP_DEPLOYMENT_MODE_UNKNOWN",
            "state": state,
        }
    if deployment_mode and deployment_mode not in ("single443", "enterprise", "enterprisesingle443"):
        return {
            "renewed": False,
            "reason": "frontend_required",
            "failure_class": "MCP_FRONTEND_REQUIRED",
            "state": state,
        }
    mode = state.get("mode") or ""
    if mode not in (MODE_AUTO_ACME, MODE_PRIVATE_CA):
        return {"renewed": False, "reason": "renewal_not_applicable", "state": state}
    if not state.get("renewal_enabled") and not force:
        return {"renewed": False, "reason": "renewal_disabled", "state": state}

    now = now or datetime.now(timezone.utc)
    next_after = str(state.get("next_renewal_after") or "").strip()
    if next_after and not force:
        try:
            # Accept Z
            ts = datetime.fromisoformat(next_after.replace("Z", "+00:00"))
            if now < ts:
                return {"renewed": False, "reason": "backoff", "state": state}
        except (TypeError, ValueError) as exc:
            _LOG.warning("Invalid MCP TLS renewal backoff timestamp (%s); retrying renewal", type(exc).__name__)
            pass

    days = state.get("days_remaining")
    active = read_active_material(root)
    if active:
        days = active.get("days_remaining")
    hostname_mismatch = bool(active and state.get("hostname")
                             and active.get("hostname") != state.get("hostname"))
    due = (force or hostname_mismatch or days is None or int(days) <= RENEWAL_DAYS_BEFORE_EXPIRY
           or bool(active) and mode == MODE_PRIVATE_CA and _lacks_authority_key(Path(active["cert_path"]).read_bytes()))
    if not due:
        return {"renewed": False, "reason": "not_due", "state": state}

    try:
        new_state = issue_and_activate(
            plane, root, reload=reload, health_port=health_port,
            validate_proxy_cfg=validate_proxy_cfg,
            directory_url_override=directory_url_override,
            _expected_state=state, _renewal_now=now,
        )
        return {"renewed": True, "state": new_state}
    except McpTlsError as exc:
        # The attempt owner records its outcome before releasing lifecycle.
        # A busy/superseded attempt must not write stale backoff or cert state.
        if exc.failure_class not in ("TLS_LOCK_TIMEOUT", "TLS_ISSUANCE_SUPERSEDED"):
            _record_refused_renewal(plane, root, state, now, exc.failure_class)
        return {"renewed": False, "reason": "failed", "failure_class": exc.failure_class, "detail": str(exc),
                "state": load_state(plane)}


def _disable_tls_frontend(root):
    snapshot=refresh_frontend_config(root,enabled=False)
    try:
        if snapshot:
            _assert_ordinary_frontend_candidate(root,snapshot)
            reload_frontend(root)
            _assert_ordinary_frontend_candidate(root,snapshot)
            verify_external_frontend_after_reload(root,snapshot)
    except Exception:
        if snapshot:
            _restore_ordinary_frontend(root,snapshot,reload=True)
        raise
    return snapshot


def clear_tls(plane, root=None, *, purge_secrets: bool = False) -> dict:
    if plane.conn.in_transaction:
        raise McpTlsError('TLS removal requires autonomous transaction',
                          failure_class='PROXY_CONFIG_INVALID')
    root = _root(root)
    def clear():
        frontend_snapshot = _disable_tls_frontend(root)
        try:
            state = default_state()
            save_state(plane, state)
        except Exception:
            if frontend_snapshot:
                _restore_ordinary_frontend(root,frontend_snapshot,reload=True)
            raise
        if purge_secrets:
            tree = tls_tree(root)
            if tree.is_dir():
                shutil.rmtree(tree)
        _audit(plane, "certificate_removed", result="ok")
        return state
    if purge_secrets:
        try:
            with acquire_tls_issuance_lock(root):
                return _with_tls_lock(root, clear)
        except LockTimeout as exc:
            raise McpTlsError("TLS issuance in progress; retry certificate purge",
                              failure_class="TLS_LOCK_TIMEOUT") from exc
    return _with_tls_lock(root, clear)


RENEWAL_TIMER = "drlink-mcp-tls-renew.timer"


def renewal_scheduled(root=None):
    """Whether systemd has a next renewal run; None when that cannot be observed here."""
    if _root(root) != Path("/") or not Path("/run/systemd/system").is_dir():
        return None
    try:
        shown = subprocess.run(
            ["systemctl", "show", RENEWAL_TIMER, "-p", "ActiveState",
             "-p", "NextElapseUSecRealtime", "-p", "NextElapseUSecMonotonic"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=5, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    fields = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    return fields.get("ActiveState") == "active" and (
        bool(fields.get("NextElapseUSecRealtime"))
        or fields.get("NextElapseUSecMonotonic", "") not in ("", "0", "infinity"))


def _auto_renewal_text(enabled, root) -> str:
    if not enabled:
        return "DISABLED"
    if renewal_scheduled(root) is False:
        return "ENABLED, BUT NOT SCHEDULED (fix: sudo systemctl restart %s)" % RENEWAL_TIMER
    return "ENABLED"


def status_view(plane, root=None) -> dict:
    root = _root(root)
    state = load_state(plane)
    active = read_active_material(root)
    if active:
        state["fingerprint_sha256"] = active.get("fingerprint_sha256") or state.get("fingerprint_sha256")
        state["issuer"] = active.get("issuer") or state.get("issuer")
        state["not_before"] = active.get("not_before") or state.get("not_before")
        state["not_after"] = active.get("not_after") or state.get("not_after")
        state["days_remaining"] = active.get("days_remaining")
        state["status"] = compute_status(state, active)
    else:
        state["status"] = compute_status(state)
    mode = state.get("mode") or ""
    host = state.get("hostname") or ""
    deployment_mode = explicit_deployment_mode(root)
    frontend_available = deployment_mode is not None and (
        not deployment_mode or deployment_mode in ("single443", "enterprise", "enterprisesingle443")
    )
    if host and frontend_available:
        url = mcp_url(host, root)
    elif deployment_mode is None:
        url = "Unable to determine (deployment mode unavailable)"
    elif host:
        url = "Not available (requires single443)"
    else:
        url = "Not configured"
    return {
        "url": url,
        "frontend_available": frontend_available,
        "deployment_mode": deployment_mode or "unknown",
        "mode": mode or "Not configured",
        "hostname": host or "Not configured",
        "certificate": state.get("status") or STATUS_ABSENT,
        "issuer": state.get("issuer") or "—",
        "expires": state.get("not_after") or "—",
        "days_remaining": state.get("days_remaining"),
        "auto_renewal": _auto_renewal_text(state.get("renewal_enabled"), root),
        "fingerprint_sha256": state.get("fingerprint_sha256") or "",
        "acme_environment": state.get("acme_environment") or "",
        "cloud_compatible": cloud_compatible_for_mode(mode) if mode else None,
        "private_ca_warning": mode == MODE_PRIVATE_CA,
        "last_failure_class": state.get("last_failure_class") or "",
        "last_renewal_at": state.get("last_renewal_at") or "",
        "raw": state,
        "active_cert_path": str(active_dir(root) / "fullchain.pem") if active else "",
        "active_key_path": str(active_dir(root) / "privkey.pem") if active else "",
    }


def format_status(view: dict) -> str:
    lines = [
        "MCP Public Access",
        "",
        "URL:",
        "  %s" % view.get("url"),
        "",
        "TLS mode:",
        "  %s" % view.get("mode"),
        "",
        "Certificate:",
        "  %s" % view.get("certificate"),
        "",
        "Issuer:",
        "  %s" % view.get("issuer"),
        "",
        "Expires:",
        "  %s" % view.get("expires"),
        "",
        "Auto renewal:",
        "  %s" % view.get("auto_renewal"),
    ]
    if not view.get("frontend_available", True):
        lines.extend(
            [
                "",
                "Warning:",
                "  MCP public access is unavailable in Direct deployment mode.",
                "",
                "Next action:",
                "  %s" % single443_recovery_guidance(),
            ]
        )
    if view.get("private_ca_warning"):
        lines.extend(
            [
                "",
                "Warning:",
                "  This certificate is signed by the Data Relay Link private CA.",
                "  Cloud-hosted Remote MCP clients that do not trust this CA may reject it.",
            ]
        )
    if view.get("last_failure_class"):
        lines.extend(["", "Last failure class:", "  %s" % view.get("last_failure_class")])
    lines.append("")
    return "\n".join(lines)


def doctor_checks(plane, root=None) -> list[dict]:
    """Read-only doctor facts for MCP public TLS."""
    view = status_view(plane, root)
    checks = []
    mode = view.get("mode") or ""
    if mode in ("", "Not configured"):
        checks.append(
            {
                "id": "mcp_tls_configured",
                "status": "INFO",
                "summary": "MCP public TLS is not configured",
                "detail": "Configure with: set mcp-server hostname <fqdn> && set mcp-server mode auto-acme",
            }
        )
        return checks
    checks.append(
        {
            "id": "mcp_tls_mode",
            "status": "PASS",
            "summary": "MCP TLS mode is %s" % mode,
            "detail": "hostname=%s cloud_compatible=%s" % (view.get("hostname"), view.get("cloud_compatible")),
        }
    )
    if mode == MODE_AUTO_ACME:
        acme_status = acme_runtime_status()
        checks.append(
            {
                "id": "mcp_tls_acme_dependency",
                "status": "PASS" if acme_status.get("ok") else "FAIL",
                "summary": (
                    "AUTO_ACME runtime dependency is available"
                    if acme_status.get("ok")
                    else "AUTO_ACME runtime dependency is missing"
                ),
                "detail": "%s package=%s version=%s"
                % (
                    acme_status.get("detail") or "",
                    acme_status.get("package"),
                    acme_status.get("version") or "absent",
                ),
            }
        )
    cert_status = view.get("certificate")
    if cert_status == STATUS_VALID:
        st = "PASS"
    elif cert_status in (STATUS_RENEWAL_DUE, STATUS_RENEWAL_FAILED, STATUS_PENDING):
        st = "WARN"
    elif cert_status in (STATUS_EXPIRED, STATUS_INVALID, STATUS_ABSENT):
        st = "FAIL"
    else:
        st = "WARN"
    checks.append(
        {
            "id": "mcp_tls_certificate",
            "status": st,
            "summary": "MCP certificate status is %s" % cert_status,
            "detail": "issuer=%s expires=%s days_remaining=%s fingerprint=%s"
            % (view.get("issuer"), view.get("expires"), view.get("days_remaining"), (view.get("fingerprint_sha256") or "")[:16]),
        }
    )
    if view.get("private_ca_warning"):
        checks.append(
            {
                "id": "mcp_tls_private_ca_warning",
                "status": "WARN",
                "summary": "PRIVATE_CA is not suitable for cloud-hosted Remote MCP by default",
                "detail": "Use AUTO_ACME or USER_CERTIFICATE with a publicly trusted chain for ChatGPT/Claude cloud connectors",
            }
        )
    key_path = view.get("active_key_path") or ""
    if key_path and Path(key_path).is_file():
        mode_bits = stat.S_IMODE(Path(key_path).stat().st_mode)
        if mode_bits & 0o077:
            checks.append(
                {
                    "id": "mcp_tls_key_permissions",
                    "status": "FAIL",
                    "summary": "MCP TLS private key permissions are too open",
                    "detail": "expected 0600 or stricter",
                }
            )
        else:
            checks.append(
                {
                    "id": "mcp_tls_key_permissions",
                    "status": "PASS",
                    "summary": "MCP TLS private key permissions are restrictive",
                    "detail": "mode=%04o" % mode_bits,
                }
            )
    return checks


def support_bundle_public_meta(plane, root=None) -> dict:
    view = status_view(plane, root)
    return {
        "mode": view.get("mode"),
        "hostname": view.get("hostname"),
        "certificate_status": view.get("certificate"),
        "issuer": view.get("issuer"),
        "fingerprint_sha256": view.get("fingerprint_sha256"),
        "not_after": view.get("expires"),
        "days_remaining": view.get("days_remaining"),
        "auto_renewal": view.get("auto_renewal"),
        "acme_environment": view.get("acme_environment"),
        "last_failure_class": view.get("last_failure_class"),
        "cloud_compatible": view.get("cloud_compatible"),
    }
