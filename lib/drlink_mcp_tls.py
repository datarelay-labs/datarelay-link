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

ACME_CHALLENGE_SUPPORTED = ("HTTP-01",)
ACME_DEFAULT_CHALLENGE = "HTTP-01"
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
STATUS_RENEWING = "RENEWING"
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


def native_web_acme_root(root,hostname):
    from frp_hostname import normalize_public_hostname
    if not isinstance(hostname,str) or not hostname or normalize_public_hostname(hostname)!=hostname:
        raise ValueError("canonical native HTTP-01 hostname required")
    return acme_webroot(root)/"native-web"/hashlib.sha256(hostname.encode("ascii")).hexdigest()


def _native_web_challenges(root,hostname,*,create=False):
    """Dedicated exact-host directory, refusing symlinks and writable parents."""
    base=_root(root).resolve()
    webroot=acme_webroot(base)
    path=native_web_acme_root(base,hostname)/".well-known"/"acme-challenge"
    if create:
        ensure_http01_publish_permissions(base)
    # Existing standard ancestors are owned by the TLS tree. Check the
    # dedicated webroot and every descendant without following links.
    for directory in reversed([p for p in (path,*path.parents) if p==webroot or webroot in p.parents]):
        if create and directory!=webroot:
            directory.mkdir(mode=0o755,exist_ok=True)
        try:
            info=directory.lstat()
        except FileNotFoundError:
            if not create:
                return None
            raise
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid()
                or info.st_mode&0o022):
            raise ValueError("unsafe native HTTP-01 directory")
        if create and directory!=webroot:
            os.chmod(directory,0o755)
    return path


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
            "certificate hostname does not match intended MCP hostname %s" % host,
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
    fields={"hostname","publication_id","server_epoch","directory","contact_email",
            "failures","retry_after"}
    if (not isinstance(policy,dict) or set(policy)!=fields or names!=[policy["hostname"]]
            or any(not isinstance(policy[k],str) or not policy[k] or len(policy[k])>2048
                   for k in ("hostname","publication_id","server_epoch","directory"))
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
        pending_fields = {"pending_replacement"} if record["version"] == 3 else set()
        if (record["version"] not in (2,3) or set(record)-{"acme_renewal"} != pending_fields | {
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
        if record["version"] == 3:
            pending=record["pending_replacement"]
            if (revoked or not isinstance(pending,dict) or set(pending)-{"live_selection","acme_renewal"}!={"base_revision","revision","current"}
                    or pending["base_revision"]!=record["revision"]
                    or not isinstance(pending["revision"],str) or not re.fullmatch(r"[0-9a-f]{64}",pending["revision"])
                    or pending["revision"]==record["revision"]):
                raise ValueError("invalid retained certificate successor")
            pending_names,_,_=_remote_service_cert_identity(pending["current"],scope)
            if "acme_renewal" in pending:
                _validate_remote_acme_renewal(pending["acme_renewal"],pending_names)
            if "live_selection" in pending:
                selection=_validate_live_certificate_selection(pending["live_selection"])
                if (selection["scope_id"]!=scope or selection["base_revision"]!=record["revision"]
                        or selection["candidate_revision"]!=pending["revision"]):
                    raise ValueError("live certificate selection candidate identity changed")
                if (selection["operation"]=="rollback"
                        and pending["current"]!=record["previous"]):
                    raise ValueError("live rollback material differs from retained prior")
        return record
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise McpTlsError("invalid staged certificate record", failure_class="INVALID_CERT") from exc


def _remote_service_record_material(path: Path, *, expected_revision):
    record = _read_remote_service_record(path)
    if record["revision"] != expected_revision:
        raise McpTlsError("reviewed certificate changed; regenerate candidate",
                          failure_class="CERT_SCOPE_CONFLICT")
    if record["state"] == "REVOKED":
        raise McpTlsError("Remote Service certificate scope withdrawn",
                          failure_class="CERT_REVOKED")
    scope = path.stem
    names, host, cert = _remote_service_cert_identity(record["current"], scope)
    return scope, names, host, cert, record["current"]["key_pem"]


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
    if "pending_replacement" in record:
        view["pending_replacement"]=_pending_remote_service_view(scope,record["pending_replacement"])
    return view


def _pending_remote_service_view(scope,pending):
    """A successor is never selectable by the canonical ingress planner."""
    try:
        view=_remote_service_record_view(scope,{"version":2,"revision":pending["revision"],
            "state":"STAGED","current":pending["current"],"previous":None})
    except (McpTlsError,ValueError,TypeError):
        view={"scope_id":scope,"revision":pending["revision"],"state":"INVALID","activation":"NOT_ACTIVE"}
    result={**view,"material_state":view["state"],"state":"PENDING_REPLACEMENT",
            "base_revision":pending["base_revision"]}
    if "live_selection" in pending:
        result["live_selection"]=dict(pending["live_selection"])
    if "acme_renewal" in pending:
        result["renewal_mode"]="AUTO_ACME"
    return result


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


def _read_retained_certificate_successor(root,scope,revision,candidate_revision):
    """Read and validate one exact retained record; no implicit selection."""
    if any(not isinstance(v,str) or not re.fullmatch(r"[0-9a-f]{64}",v)
            for v in (scope,revision,candidate_revision)):
        raise McpTlsError("invalid certificate candidate identity",failure_class="INVALID_CERT")
    store=_remote_service_store(root)
    _check_remote_service_store(store)
    record=_read_remote_service_record(store/(scope+".json"))
    pending=record.get("pending_replacement")
    if (record["state"]!="STAGED" or record["revision"]!=revision or pending is None
            or pending["base_revision"]!=revision or pending["revision"]!=candidate_revision):
        raise McpTlsError("certificate candidate revision changed; review status again",failure_class="CERT_SCOPE_CONFLICT")
    return record,pending


_LIVE_CERTIFICATE_SELECTION_SECONDS=600


def _validate_live_certificate_selection(selection):
    fields={"schema_version","operation","request_id","boot_id","prior_sha256",
            "resource_digest","prior_plan_digest","scope_id","base_revision","candidate_revision","created_ns","deadline_ns"}
    if (not isinstance(selection,dict) or set(selection)!=fields
            or type(selection["schema_version"]) is not int or selection["schema_version"]!=1
            or selection["operation"] not in ("promote","rollback")
            or not isinstance(selection["request_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",selection["request_id"])
            or not isinstance(selection["boot_id"],str) or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",selection["boot_id"])
            or any(not isinstance(selection[k],str) or not re.fullmatch(r"[0-9a-f]{64}",selection[k])
                   for k in ("prior_sha256","resource_digest","prior_plan_digest","scope_id","base_revision","candidate_revision"))
            or selection["base_revision"]==selection["candidate_revision"]
            or type(selection["created_ns"]) is not int or type(selection["deadline_ns"]) is not int
            or selection["created_ns"]<=0
            or selection["deadline_ns"]-selection["created_ns"]!=_LIVE_CERTIFICATE_SELECTION_SECONDS*10**9):
        raise ValueError("invalid live certificate selection request")
    return selection


def _live_certificate_selection_current(root,scope,pending,*,allow_transition=False):
    """An operator request is bound to the exact existing native generation.

    Not a serving grant. During its own journaled transition the previous
    resource and intent must match. Cold recovery never reconstructs it.
    """
    selection=_validate_live_certificate_selection(pending["live_selection"])
    now=time.monotonic_ns()
    if (selection["scope_id"]!=scope or selection["base_revision"]!=pending["base_revision"]
            or selection["candidate_revision"]!=pending["revision"]):
        raise ValueError("live certificate selection candidate identity changed")
    if (selection["boot_id"]!=_native_boot_id()
            or not selection["created_ns"]<=now<selection["deadline_ns"]):
        raise ValueError("live certificate selection expired or previous boot")
    base=_root(root)
    journal=_read_private_relay_frontend_journal(base)
    if journal is None or journal.get("schema_version")!=3:
        raise ValueError("live certificate selection native generation unavailable")
    raw=(base/"etc/drlink/frontend.conf").read_bytes()
    if journal["resource_phase"]=="ACTIVE" and journal["candidate_sha256"]==selection["prior_sha256"]:
        snapshot=journal["resource_record"]
        web=journal["current_web_review"]
        if (raw!=journal["candidate"]
                or _read_web_resource_record(base,snapshot["transaction_id"])!=snapshot
                or "certificate_successor" in snapshot and "certificate_commit" not in journal):
            raise ValueError("live certificate selection active resource changed")
    elif allow_transition and journal["resource_phase"] in ("APPLYING","ACTIVE"):
        intent=journal.get("certificate_transition") or {}
        predecessor=journal.get("web_predecessor") or {}
        if (journal["previous_sha256"]!=selection["prior_sha256"]
                or intent.get("scope_id")!=scope or intent.get("base_revision")!=pending["base_revision"]
                or intent.get("candidate_revision")!=pending["revision"]
                or raw not in (journal["previous"],journal["candidate"])
                or predecessor.get("reaped") is not False):
            raise ValueError("live certificate selection transition changed")
        snapshot=predecessor["resource_record"]
        web=predecessor["review"]
    else:
        raise ValueError("live certificate selection generation changed")
    if (snapshot["digest"]!=selection["resource_digest"] or web["plan_digest"]!=selection["prior_plan_digest"]
            or not any((r.get("certificate") or {}).get("scope_id")==scope for r in web["routes"])):
        raise ValueError("live certificate selection serving scope changed")
    return selection


def _live_certificate_selection_is_current(root,scope,pending,*,allow_transition=False):
    """Boolean form of _live_certificate_selection_current.

    A ValueError there means "this selection is no longer current"; callers that
    only branch on that answer use this instead of swallowing the exception.
    """
    try:
        _live_certificate_selection_current(root,scope,pending,allow_transition=allow_transition)
    except ValueError:
        return False
    return True


def _guard_live_certificate_candidate_resolution(root,scope,pending):
    """Pending key material still belongs to its journaled transition."""
    if "live_selection" not in pending:
        return
    try:
        journal=_read_private_relay_frontend_journal(_root(root))
    except (OSError,ValueError,McpTlsError) as exc:
        raise McpTlsError("certificate transition recovery evidence unavailable",
                          failure_class="CERT_SCOPE_CONFLICT") from exc
    intent=(journal or {}).get("certificate_transition")
    if intent and (intent["scope_id"],intent["base_revision"],intent["candidate_revision"])==(
            scope,pending["base_revision"],pending["revision"]):
        raise McpTlsError("certificate transition owns this candidate; resolve native recovery first",
                          failure_class="CERT_SCOPE_CONFLICT")


def _request_live_certificate_selection(root,scope,record,pending,operation):
    """Called only by the confirmed local operator, under lifecycle/registry locks."""
    base=_root(root)
    if "live_selection" in pending:
        try:
            selection=_live_certificate_selection_current(base,scope,pending,allow_transition=True)
        except (OSError,ValueError,McpTlsError):
            _guard_live_certificate_candidate_resolution(base,scope,pending)
        else:
            if selection["operation"]!=operation:
                raise ValueError("live certificate selection operation changed")
            _confirm_remote_service_record(_remote_service_store(base)/(scope+".json"),record,sync_directory=True)
            return _pending_remote_service_view(scope,pending)
    journal=_read_private_relay_frontend_journal(base)
    if journal is None or journal.get("schema_version")!=3 or journal.get("resource_phase")!="ACTIVE":
        raise ValueError("verified Relay retirement or active native generation required")
    now=time.monotonic_ns()
    selection={"schema_version":1,"operation":operation,"request_id":secrets.token_hex(16),
               "boot_id":_native_boot_id(),"prior_sha256":journal["candidate_sha256"],
               "resource_digest":journal["resource_record"]["digest"],
               "prior_plan_digest":journal["current_web_review"]["plan_digest"],
               "scope_id":scope,"base_revision":pending["base_revision"],"candidate_revision":pending["revision"],
               "created_ns":now,"deadline_ns":now+_LIVE_CERTIFICATE_SELECTION_SECONDS*10**9}
    candidate={**pending,"live_selection":selection}
    _live_certificate_selection_current(base,scope,candidate)
    for item in remote_service_certificate_status(base):
        other=item.get("pending_replacement",{})
        if item["scope_id"]==scope or "live_selection" not in other:
            continue
        if not _live_certificate_selection_is_current(base,item["scope_id"],other):
            continue
        raise McpTlsError("another live certificate selection is pending",failure_class="CERT_SCOPE_CONFLICT")
    _selected_retained_certificate_record(base,scope,record,candidate)
    updated={**record,"version":3,"pending_replacement":candidate}
    _write_remote_service_record(_remote_service_store(base)/(scope+".json"),updated)
    return _pending_remote_service_view(scope,candidate)


def review_retained_web_certificate_successor(plane, *, scope, revision, candidate_revision):
    """Detached non-secret review for the future native generation owner."""
    from frp_frontend import review_web_certificate_successor, _web_ingress_digest
    from frp_server_config import load_config
    if not plane.conn.in_transaction:
        raise McpTlsError("certificate successor requires owned policy snapshot",failure_class="CERT_SCOPE_CONFLICT")
    base=_root(plane.root)
    config=base/"etc/drlink/config.json"
    before=_web_ingress_digest(load_config(config))
    inventory=remote_service_certificate_status(base)
    record,pending=_read_retained_certificate_successor(base,scope,revision,candidate_revision)
    current=_current_remote_service_view(scope,record)
    if current not in inventory:
        raise McpTlsError("certificate inventory changed during review",failure_class="CERT_SCOPE_CONFLICT")
    candidate=_remote_service_record_view(scope,{"version":2,"state":"STAGED","revision":candidate_revision,
                                               "current":pending["current"],"previous":None})
    review=review_web_certificate_successor(plane,inventory=inventory,candidate=candidate,base_revision=revision)
    if before!=_web_ingress_digest(load_config(config)) or inventory!=remote_service_certificate_status(base):
        raise McpTlsError("certificate authority changed during review",failure_class="CERT_SCOPE_CONFLICT")
    if "live_selection" in pending:
        review["live_selection"]=_live_certificate_selection_current(base,scope,pending,allow_transition=True)
    elif base.resolve()==Path("/"):
        raise McpTlsError("live certificate selection requires confirmed operator request",failure_class="CERT_SCOPE_CONFLICT")
    if "acme_renewal" in pending:
        review["renewal_policy_digest"]=_web_ingress_digest(pending["acme_renewal"])
    review["config_digest"]=before
    review["digest"]=_web_ingress_digest(review)
    return review


def assert_retained_web_certificate_successor_current(plane,review):
    """Re-observe a detached review on an owned read snapshot, not a lease grant."""
    autonomous=not plane.conn.in_transaction
    if autonomous:
        plane.conn.execute("BEGIN")
    try:
        fresh=review_retained_web_certificate_successor(plane,scope=review["scope_id"],
            revision=review["base_revision"],candidate_revision=review["candidate_revision"])
        if fresh!=review:
            raise McpTlsError("certificate successor review changed",failure_class="CERT_SCOPE_CONFLICT")
        return fresh
    finally:
        if autonomous:
            plane._rollback_open_transaction()


def _reviewed_retained_certificate_material(plane,review,hostname):
    """Materialize only an exact re-reviewed affected route, never ordinary selection."""
    fresh=assert_retained_web_certificate_successor_current(plane,review)
    matches=[r for r in fresh["successor"]["routes"] if r["hostname"]==hostname
             and r["id"] in fresh["affected_publications"]]
    if len(matches)!=1:
        raise McpTlsError("hostname outside reviewed certificate successor",failure_class="CERT_SCOPE_CONFLICT")
    _,pending=_read_retained_certificate_successor(plane.root,review["scope_id"],review["base_revision"],review["candidate_revision"])
    material=pending["current"]
    meta=validate_remote_service_certificate(material["fullchain_pem"],material["key_pem"],hostname=hostname)
    expected=matches[0]["certificate"]
    if (meta["fingerprint_sha256"]!=expected["fingerprint_sha256"]
            or hashlib.sha256(meta["fullchain_pem"]).hexdigest()!=expected["chain_sha256"]):
        raise McpTlsError("certificate successor material changed",failure_class="CERT_SCOPE_CONFLICT")
    return meta["fullchain_pem"],material["key_pem"].encode("ascii")


def _selected_retained_certificate_record(root,scope,record,pending):
    """Material-only projection; callers own the exact promotion authority."""
    if os.path.lexists(_issuance_receipt_path(_root(root))):
        raise McpTlsError("TLS issuance recovery required before certificate promotion",
                          failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
    names,host,cert=_remote_service_cert_identity(pending["current"],scope)
    validate_remote_service_certificate(cert,pending["current"]["key_pem"],hostname=host)
    for item in remote_service_certificate_status(root):
        if item["scope_id"]!=scope and (item["state"]=="INVALID" or set(item.get("sans",()))&set(names)):
            raise McpTlsError("conflicting or invalid staged certificate scope",failure_class="CERT_SCOPE_CONFLICT")
    rollback=pending.get("live_selection",{}).get("operation")=="rollback"
    result={"version":2,"revision":pending["revision"],"state":"STAGED",
            "current":pending["current"],"previous":None if rollback else record["current"]}
    if not rollback and "acme_renewal" in pending:
        result["acme_renewal"]=pending["acme_renewal"]
    return result


def resolve_remote_service_certificate_candidate(root, *, scope, revision, candidate_revision, operation):
    """Explicit dual-CAS resolution or short-lived live selection request; never direct activation."""
    from frp_frontend import assert_web_relay_quiescent
    if (any(not isinstance(value,str) or not re.fullmatch(r"[0-9a-f]{64}",value)
            for value in (scope,revision,candidate_revision)) or operation not in ("promote","discard")):
        raise McpTlsError("invalid certificate candidate operation",failure_class="INVALID_CERT")
    base=_root(root)
    store=_remote_service_store(base)
    try:
        with acquire_lifecycle_lock(base,timeout=30), _remote_certificate_registry_lock(base):
            _check_remote_service_store(store)
            path=store/(scope+".json")
            record,pending=_read_retained_certificate_successor(base,scope,revision,candidate_revision)
            if operation=="promote":
                try:
                    assert_web_relay_quiescent(base)
                except ValueError as exc:
                    try:
                        return _request_live_certificate_selection(base,scope,record,pending,
                            pending.get("live_selection",{}).get("operation","promote"))
                    except (ValueError,OSError) as unavailable:
                        raise McpTlsError("certificate promotion requires verified Relay retirement or exact active native generation",
                                          failure_class="CERT_SCOPE_CONFLICT") from unavailable
                _guard_live_certificate_candidate_resolution(base,scope,pending)
                updated=_selected_retained_certificate_record(base,scope,record,pending)
            else:
                _guard_live_certificate_candidate_resolution(base,scope,pending)
                updated={k:v for k,v in record.items() if k!="pending_replacement"}
                updated["version"]=2
            view=_remote_service_record_view(scope,updated)
            _write_remote_service_record(path,updated)
            return view
    except (OSError,ValueError,LockTimeout) as exc:
        raise McpTlsError("unable to resolve staged certificate candidate",failure_class="STAGING_FAILED") from exc


def change_remote_service_certificate(root, *, scope, revision, operation):
    """CAS one staged SAN scope. Withdrawal is local, not CA revocation.

    The current plan/lease verifier sees a changed or unavailable certificate
    on the next authority check. Never claim live ingress or seamless reload.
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
                from frp_frontend import assert_web_relay_quiescent
                try:
                    assert_web_relay_quiescent(_root(root))
                    live=False
                except ValueError:
                    live=True
                pending=record.get("pending_replacement")
                if pending is not None:
                    if live and pending.get("live_selection",{}).get("operation")=="rollback":
                        return _request_live_certificate_selection(root,scope,record,pending,"rollback")
                    raise McpTlsError("resolve retained certificate candidate before rollback; live rollback requires verified Relay retirement or exact active native generation",failure_class="CERT_SCOPE_CONFLICT")
                if os.path.lexists(_issuance_receipt_path(_root(root))):
                    raise McpTlsError("TLS issuance recovery required before certificate rollback",
                                      failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
                previous = record["previous"]
                if record["state"] != "STAGED" or previous is None:
                    raise McpTlsError("no retained certificate rollback candidate",
                                      failure_class="CERT_SCOPE_CONFLICT")
                _, host, cert = _remote_service_cert_identity(previous, scope)
                validate_remote_service_certificate(cert, previous["key_pem"], hostname=host)
                if live:
                    pending={"base_revision":revision,"revision":secrets.token_hex(32),"current":previous}
                    try:
                        return _request_live_certificate_selection(root,scope,record,pending,"rollback")
                    except (ValueError,OSError) as unavailable:
                        raise McpTlsError("certificate rollback requires verified Relay retirement or exact active native generation",
                                          failure_class="CERT_SCOPE_CONFLICT") from unavailable
                updated = {"state": "STAGED", "current": previous, "previous": None}
            updated.update(version=2, revision=secrets.token_hex(32))
            view = _remote_service_record_view(scope, updated)
            _write_remote_service_record(path, updated)
            return view
    except (OSError, ValueError, LockTimeout) as exc:
        raise McpTlsError("unable to change staged Remote Service certificate",
                          failure_class="STAGING_FAILED") from exc



def _reviewed_remote_service_material(root, hostname, expected):
    """Internal candidate-only accessor. Public status never receives PEMs."""
    if (not isinstance(expected,dict) or not isinstance(expected.get("scope_id"),str)
            or not re.fullmatch(r"[0-9a-f]{64}",expected["scope_id"])
            or not isinstance(expected.get("revision"),str)
            or not re.fullmatch(r"[0-9a-f]{64}",expected["revision"])):
        raise McpTlsError("invalid reviewed certificate scope", failure_class="INVALID_CERT")
    selected = select_remote_service_certificate(root,hostname)
    if not selected or any(selected.get(k)!=expected.get(k) for k in ("scope_id","fingerprint_sha256","chain_sha256","not_after","revision")):
        raise McpTlsError("reviewed certificate changed; regenerate candidate", failure_class="CERT_SCOPE_CONFLICT")
    store = _remote_service_store(root)
    _check_remote_service_store(store)
    scope, names, _, cert, key = _remote_service_record_material(
        store/(expected["scope_id"]+".json"), expected_revision=expected["revision"])
    meta = validate_remote_service_certificate(cert,key,hostname=hostname)
    if (scope != expected["scope_id"] or meta["fingerprint_sha256"] != expected["fingerprint_sha256"]
            or hashlib.sha256(meta["fullchain_pem"]).hexdigest() != expected["chain_sha256"]):
        raise McpTlsError("reviewed certificate changed; regenerate candidate", failure_class="CERT_SCOPE_CONFLICT")
    return meta["fullchain_pem"], key.encode("ascii")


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
                           "activation": "NOT_ACTIVE", "browser_trust": "NOT_TESTED"})
    return result


def select_remote_service_certificate(root, hostname: str) -> Optional[dict]:
    """Select only verified staged metadata, exact SAN before wildcard.

    A damaged record may have lost its scope, so it prevents selection.
    An expired or ambiguous higher-priority match is never silently replaced
    by a lower-priority certificate. This does not authorize active ingress.
    """
    from frp_hostname import normalize_public_hostname
    try:
        host = normalize_public_hostname(hostname)
    except ValueError as exc:
        raise McpTlsError("invalid Remote Service hostname", failure_class="HOSTNAME_INVALID") from exc
    if not host:
        raise McpTlsError("Remote Service hostname required", failure_class="HOSTNAME_INVALID")
    return _select_remote_service_certificate_from_records(host, remote_service_certificate_status(root))


def _select_remote_service_certificate_from_records(host: str, records: list[dict]) -> Optional[dict]:
    """Evaluate one canonical name against a single verified inventory snapshot."""
    if any(record["state"] == "INVALID" for record in records):
        raise McpTlsError("invalid staged certificate inventory", failure_class="INVALID_CERT")
    exact = [record for record in records if host in record.get("sans", ())]
    wildcard = [record for record in records if any(
        name.startswith("*.") and _remote_service_san_matches(host, name)
        for name in record.get("sans", ()))]
    matches = exact or wildcard
    if not matches:
        return None
    if len(matches) != 1:
        raise McpTlsError("ambiguous Remote Service certificate scope", failure_class="CERT_SCOPE_CONFLICT")
    selected = matches[0]
    if selected["state"] != "STAGED":
        raise McpTlsError("selected Remote Service certificate is not valid",
                          failure_class={"EXPIRED": "CERT_EXPIRED", "REVOKED": "CERT_REVOKED"}.get(
                              selected["state"], "INVALID_CERT"))
    return selected


_UNREAD_CERTIFICATE_INVENTORY = object()


def remote_service_certificate_scope_coverage(plane, *, records=_UNREAD_CERTIFICATE_INVENTORY) -> dict:
    """Evaluate current FQDN termination intent without modifying any state.

    Wildcard coverage for the automatic domain is useful, but it is not proof
    that every assigned hostname is covered. Explicit names can be outside the
    domain, exact SANs take precedence, and passthrough/HTTP require no frontend
    certificate. Read the certificate inventory once per evaluation.
    """
    from frp_hostname import normalize_public_hostname

    entries = []
    if records is _UNREAD_CERTIFICATE_INVENTORY:
        try:
            records = remote_service_certificate_status(plane.root)
        except (McpTlsError, OSError):
            records = None
    rows = plane.conn.execute(
        "SELECT name,public_hostname,publication_intent_json FROM published_services "
        "WHERE publication_mode='fqdn' AND released=0 ORDER BY public_hostname,name"
    )
    for row in rows:
        entry = {"name": row["name"], "hostname": row["public_hostname"], "coverage": "INVALID"}
        try:
            intent = json.loads(row["publication_intent_json"])
            scheme, mode = intent["public_scheme"], intent["tls_mode"]
            app = intent["application"]
            host = normalize_public_hostname(row["public_hostname"])
            if not host or host != row["public_hostname"] or app not in ("http", "https"):
                raise ValueError("invalid publication intent")
            if ((scheme == "http" and mode is None) or
                    (scheme == "https" and mode == "passthrough" and app == "https")):
                entry["coverage"] = "NOT_REQUIRED"
            elif scheme == "https" and mode == "server":
                if records is None:
                    raise McpTlsError("staged inventory unavailable", failure_class="INVALID_CERT")
                selected = _select_remote_service_certificate_from_records(host, records)
                entry["coverage"] = "STAGED" if selected else "MISSING"
                if selected:
                    entry["scope_id"] = selected["scope_id"]
            else:
                raise ValueError("invalid publication scheme or TLS mode")
        except McpTlsError as exc:
            entry["coverage"] = {"CERT_EXPIRED": "EXPIRED", "CERT_REVOKED": "REVOKED"}.get(
                exc.failure_class, "INVALID")
        except (KeyError, TypeError, ValueError):
            entry["coverage"] = "INVALID"
        entries.append(entry)
    counts = {state: sum(e["coverage"] == state for e in entries)
              for state in ("STAGED", "MISSING", "EXPIRED", "REVOKED", "INVALID", "NOT_REQUIRED")}
    return {"publications": entries, "counts": counts,
            "inventory": "INVALID" if records is None or any(r["state"] == "INVALID" for r in records) else "READABLE"}


def remote_service_certificate_preflight(root=None, *, plane=None) -> dict:
    """Read-only staged coverage diagnostics; never report ingress ready."""
    from frp_server_config import load_config, publication_domain, ConfigError
    if root is None and plane is not None:
        root=plane.root
    result = {"state": "NOT_READY", "publication_domain": "NOT_CONFIGURED",
              "deployment_mode": explicit_deployment_mode(root) or "NOT_CONFIGURED",
              "wildcard_coverage": "MISSING", "ingress": "NOT_QUALIFIED",
              "dns": "NOT_TESTED", "browser_trust": "NOT_TESTED",
              "next_action": "Set Server publication-domain; qualify shared ingress before activation."}
    records = _UNREAD_CERTIFICATE_INVENTORY
    if plane is not None:
        try:
            records = remote_service_certificate_status(root)
        except (McpTlsError, OSError):
            records = None
        result["assigned_scope_coverage"] = remote_service_certificate_scope_coverage(plane, records=records)
        if result["assigned_scope_coverage"]["publications"]:
            # Candidate planning is independent of installed listener activation.
            # Do not expose backend identities, key material or raw configuration.
            from frp_frontend import plan_pending_web_ingress
            from drlink_control_db import ControlPlaneError
            try:
                plan = plan_pending_web_ingress(plane, records=records)
                result["ingress_candidates"] = {"state":"NOT_ACTIVE",
                    "transport":plan["transport"],"digest":plan["digest"],
                    "publications":[{key:row[key] for key in ("name","hostname","state","blockers")}
                                    for row in plan["routes"]]}
            except (ControlPlaneError, OSError, ValueError, TypeError, KeyError):
                result["ingress_candidates"] = {"state":"REVIEW_UNAVAILABLE",
                    "next_action":"Review Server authority, publication metadata and certificate inventory."}
    try:
        cfg = load_config(_root(root) / "etc/drlink/config.json")
        domain = publication_domain(cfg)
    except (ConfigError, OSError, ValueError):
        result["publication_domain"] = "INVALID"
        result["next_action"] = "Correct Server publication-domain configuration."
        return result
    # Topology is independent of certificate coverage. In Direct, FRPS
    # owns its existing control listener, not the project-owned Nginx.
    # Report this explicitly instead of suggesting certificate import
    # alone can activate HTTPS or changing the existing control endpoint.
    from frp_frontend import normalize_deployment_mode, relay_installed_http_port
    from frp_infrastructure_ports import (cfg_frp_control_listen_port,
        cfg_allocator_listen_port,coerce_port,service_port_range,tcp_relay_port_range)
    mode=normalize_deployment_mode(cfg.get('deployment_mode'))
    if mode=='direct':
        control_port=cfg_frp_control_listen_port(cfg)
        result["topology_readiness"]={
            "state":"DIRECT_SHARED_FRONTEND_UNAVAILABLE",
            "control_listen_port":control_port,
            "control_public_port":coerce_port(cfg.get('frp_control_public_port')) or control_port,
            "management_listen_port":cfg_allocator_listen_port(cfg),
            "management_public_port":coerce_port(cfg.get('allocator_public_port')) or cfg_allocator_listen_port(cfg),
            "https_port":443,
            "conflict":"FRPS_OWNS_443" if control_port==443 else "NO_SHARED_FRONTEND",
            "next_action":"Preserve existing Direct control; reviewed compatible topology required."}
    else:
        try:
            selection=relay_installed_http_port(cfg)
            result["topology_readiness"]={
                "state":"PUBLIC_CANDIDATE_NOT_QUALIFIED" if selection==80 else
                        "HIGH_PORT_QUALIFICATION_ONLY" if selection is not None else "NOT_SELECTED"}
        except ValueError:
            result["topology_readiness"]={"state":"INVALID_SELECTION"}
    topology=result["topology_readiness"]
    topology["range_conflicts"]=[
        {"port":port,"source":source} for port in (80,443)
        for source,(lo,hi) in (("SERVICE_PORT_RANGE",service_port_range(cfg)),
                              ("FIXED_TCP_RANGE",tcp_relay_port_range(cfg))) if lo<=port<=hi]
    if plane is not None:
        from frp_frontend import review_public_web_port_ownership
        from sqlite3 import Error as SqliteError
        try:
            topology["port_ownership"]=review_public_web_port_ownership(plane,cfg)
        except (OSError,ValueError,TypeError,KeyError,SqliteError):
            topology["port_ownership"]={"state":"REVIEW_UNAVAILABLE",
                "conflicts":[],"live_listener_proof":"NOT_TESTED"}
    else:
        topology["port_ownership"]={"state":"NOT_REVIEWED",
            "conflicts":[],"live_listener_proof":"NOT_TESTED"}
    if not domain:
        return result
    result["publication_domain"] = domain
    if records is _UNREAD_CERTIFICATE_INVENTORY:
        try:
            records = remote_service_certificate_status(root)
        except (McpTlsError, OSError):
            records = None
    if records is None:
        result["wildcard_coverage"] = "INVALID"
        result["next_action"] = "Repair staged certificate inventory before activation."
        return result
    matches = [record for record in records if "*." + domain in record.get("sans", ())]
    if any(record["state"] == "INVALID" for record in records) or len(matches) > 1:
        result["wildcard_coverage"] = "INVALID"
        result["next_action"] = "Repair conflicting or invalid staged certificate scope."
    elif matches:
        record = matches[0]
        result["wildcard_coverage"] = record["state"]
        result["wildcard_scope_id"] = record["scope_id"]
        result["next_action"] = ("Qualify shared ingress before activation." if record["state"] == "STAGED"
                                 else "Import a valid replacement certificate.")
    else:
        result["next_action"] = "Import a covering wildcard or exact-name certificate; automatic coverage is missing."
    return result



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


def stage_remote_service_certificate(root, *, cert_path, key_path, chain_path=None) -> dict:
    """Validate and atomically replace one *staged* SAN scope, never activate it.

    A single secret record makes current and previous key/chain replacement
    atomic. Exact SAN equality permits manual renewal/rotation; overlapping
    identical SANs in distinct sets reject. A withdrawn exact scope is a
    tombstone and cannot silently fall back to a covering wildcard.
    """
    cert = _read_remote_service_material(cert_path)
    key = _read_remote_service_material(key_path, secret=True)
    chain = _read_remote_service_material(chain_path) if chain_path is not None else None
    return _stage_remote_service_material(root,cert,key,chain)


_UNREVIEWED_REMOTE_CERT_REVISION=object()


def _stage_remote_service_material(root,cert,key,chain=None,*,expected_revision=_UNREVIEWED_REMOTE_CERT_REVISION,
                                   renewal_policy=None):
    """Operator import: retain serving authority until safe promotion."""
    try:
        with acquire_lifecycle_lock(_root(root),timeout=30), _remote_certificate_registry_lock(root):
            return _stage_remote_service_material_owned(root,cert,key,chain,
                expected_revision=expected_revision,renewal_policy=renewal_policy,retain_successor=True)
    except (OSError,ValueError,LockTimeout) as exc:
        raise McpTlsError("unable to store staged Remote Service certificate",failure_class="STAGING_FAILED") from exc


def _stage_remote_service_material_owned(root,cert,key,chain=None,*,expected_revision=_UNREVIEWED_REMOTE_CERT_REVISION,
                                         renewal_policy=None,review_candidate=None,retain_successor=False,
                                         live_issuance=None):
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
            inventory = remote_service_certificate_status(root)
            for current in inventory:
                if current["scope_id"] == scope:
                    continue
                if current["state"] == "INVALID" or set(current.get("sans", ())) & set(names):
                    raise McpTlsError("conflicting or invalid staged certificate scope",
                                      failure_class="CERT_SCOPE_CONFLICT")
            path = store / (scope + ".json")
            previous = None
            exists=path.exists() or path.is_symlink()
            old=_read_remote_service_record(path) if exists else None
            if (expected_revision is not _UNREVIEWED_REMOTE_CERT_REVISION
                    and (old['revision'] if old else None)!=expected_revision):
                raise McpTlsError("Remote Service certificate changed during issuance",
                                  failure_class="CERT_SCOPE_CONFLICT")
            pending=old.get("pending_replacement") if old else None
            if live_issuance is not None:
                if (not isinstance(live_issuance,dict) or live_issuance.get("hostname")!=host
                        or old is None or old["state"]!="STAGED" or names!=[host]
                        or old["revision"]!=expected_revision or pending is not None
                        or review_candidate is None or old["current"]==current_material):
                    raise McpTlsError("live ACME successor authority changed",failure_class="CERT_SCOPE_CONFLICT")
                pending={"base_revision":old["revision"],"revision":secrets.token_hex(32),"current":current_material}
                if renewal_policy is not None:
                    pending["acme_renewal"]=renewal_policy
                candidate=_remote_service_record_view(scope,{"version":2,"revision":pending["revision"],
                    "state":"STAGED","current":current_material,"previous":None})
                review_candidate(inventory,candidate)
                _write_remote_service_record(path,{**old,"version":3,"pending_replacement":pending})
                return _pending_remote_service_view(scope,pending)
            if pending is not None:
                if not retain_successor or renewal_policy is not None:
                    raise McpTlsError("manual certificate successor awaits operator promotion",failure_class="CERT_SCOPE_CONFLICT")
                if pending["current"]==current_material:
                    _confirm_remote_service_record(path,old,sync_directory=True)
                    return _pending_remote_service_view(scope,pending)
                if old["current"]==current_material:
                    _confirm_remote_service_record(path,old,sync_directory=True)
                    return _remote_service_record_view(scope,old)
                _guard_live_certificate_candidate_resolution(root,scope,pending)
                if "live_selection" in pending and _live_certificate_selection_is_current(
                        root,scope,pending,allow_transition=True):
                    raise McpTlsError("discard the pending live certificate selection before importing replacement material",
                                      failure_class="CERT_SCOPE_CONFLICT")
                pending={"base_revision":old["revision"],"revision":secrets.token_hex(32),"current":current_material}
                updated={**old,"version":3,"pending_replacement":pending}
                view=_pending_remote_service_view(scope,pending)
                _write_remote_service_record(path,updated)
                return view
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
                            if review_candidate is not None:
                                review_candidate(inventory, view)
                            _confirm_remote_service_record(path,old,sync_directory=True)
                            return view
                        previous=old["previous"]
                    else:
                        previous = old["current"]
            from frp_frontend import assert_web_relay_quiescent
            try:
                assert_web_relay_quiescent(_root(root))
            except ValueError as exc:
                if not retain_successor or renewal_policy is not None or old is None or old["state"]!="STAGED":
                    raise McpTlsError("certificate change requires verified Relay retirement or an existing exact scope",
                                      failure_class="CERT_SCOPE_CONFLICT") from exc
                pending={"base_revision":old["revision"],"revision":secrets.token_hex(32),"current":current_material}
                updated={**old,"version":3,"pending_replacement":pending}
                view=_pending_remote_service_view(scope,pending)
                _write_remote_service_record(path,updated)
                return view
            updated = {"version": 2, "revision": secrets.token_hex(32), "state": "STAGED",
                       "current": current_material, "previous": previous}
            if renewal_policy is not None:
                updated["acme_renewal"]=renewal_policy
            view = _remote_service_record_view(scope, updated)
            if review_candidate is not None:
                review_candidate(inventory, view)
            _write_remote_service_record(path, updated)
            return view
    except (OSError, LockTimeout) as exc:
        raise McpTlsError("unable to store staged Remote Service certificate",
                          failure_class="STAGING_FAILED") from exc


def _review_native_http01_frontend(root,hostname,plan,route):
    """Bind live HTTP-01 to the canonical current resource, not a reload."""
    import frp_frontend as frontend
    base=_root(root)
    journal=_read_private_relay_frontend_journal(base)
    if (journal is None or journal.get("schema_version")!=3
            or journal["resource_phase"]!="ACTIVE"
            or not plan["topology"].get("public_http")
            or route["state"]!="REVIEWED_INTENT"):
        raise ValueError("active native HTTP-01 generation unavailable")
    web=journal["current_web_review"]
    resource=journal["resource_record"]
    if (not web.get("public_http") or web["plan_digest"]!=plan["digest"]
            or web["server_epoch"]!=plan["server_epoch"]
            or resource.get("boot_id")!=_native_boot_id()
            or _read_web_resource_inventory(base)!=_web_active_resource_inventory(journal)):
        raise ValueError("active native HTTP-01 ownership changed")
    matches=[r for r in web["routes"] if r["hostname"]==hostname]
    if (len(matches)!=1 or matches[0]["publication_id"]!=route["id"]
            or matches[0]["tls_mode"]!="server"
            or matches[0]["certificate"]!=route["certificate"]
            or matches[0]["selector_digest"]!=route["selector_digest"]):
        raise ValueError("native HTTP-01 exact publication unavailable")
    raw=journal["candidate"]
    if _issuance_digest(base/"etc/drlink/frontend.conf")!=journal["candidate_sha256"]:
        raise ValueError("native HTTP-01 frontend bytes changed")
    block=frontend.native_web_acme_http_block(base,hostname)
    expected=frontend._nginx_shape(frontend._nginx_nodes(block))[0]
    nodes=frontend._nginx_nodes(raw.decode("utf-8"))
    found=[]
    for kind,_,body,_,_ in nodes:
        if kind!="http" or body is None:
            continue
        for kind,args,server,_,_ in body:
            if kind!="server" or server is None:
                continue
            names=[frontend._nginx_literal(v) for k,a,c,_,_ in server if k=="server_name" and c is None for v in a]
            listens=[a for k,a,c,_,_ in server if k=="listen" and c is None]
            if hostname in names and any(a and a[0] in ("80","0.0.0.0:80","*:80") for a in listens):
                found.append((kind,args,frontend._nginx_shape(server)))
    if found!=[expected]:
        raise ValueError("native HTTP-01 challenge-only route unavailable")
    return {"hostname":hostname,"boot_id":_native_boot_id(),"resource_digest":resource["digest"],
            "frontend_sha256":journal["candidate_sha256"],"plan_digest":plan["digest"]}


def _assert_native_http01_lease_cohort(plane,live):
    """A durable frontend receipt alone is not proof of finalized leases."""
    import frp_frontend as frontend
    if plane.conn.in_transaction:
        raise ValueError("native HTTP-01 requires independent lease snapshot")
    plane.conn.execute("BEGIN")
    try:
        journal=_read_private_relay_frontend_journal(_root(plane.root))
        if (journal is None or journal.get("resource_phase")!="ACTIVE"
                or journal["resource_record"]["digest"]!=live["resource_digest"]
                or journal["candidate_sha256"]!=live["frontend_sha256"]
                or journal["current_web_review"]["plan_digest"]!=live["plan_digest"]):
            raise ValueError("native HTTP-01 serving generation changed")
        web=journal["current_web_review"]
        records,_=frontend._web_relay_leases_locked(plane)
        by_id={}
        for route in web["routes"]:
            by_id.setdefault(route["lease_id"],[]).append(route)
        if set(records)!=set(by_id):
            raise ValueError("native HTTP-01 requires exact settled serving cohort")
        now=int(time.time())
        for lid,lease in records.items():
            scope=lease["scope"]
            if (lease["phase"]!="RESERVED" or frontend._web_relay_role(records,lease)!="SERVING"
                    or "runtime_claim" not in lease or "control_review" not in lease.get("material_receipt",{})
                    or "direct_ingress" in lease
                    or "replacement" in lease and "promotion_anchor" not in lease
                    or not lease["created_at"]<=now<frontend.web_relay_operational_deadline(lease)
                    or frontend.web_relay_effective_plan_digest(lease)!=live["plan_digest"]
                    or scope["server_epoch"]!=web["server_epoch"]):
                raise ValueError("native HTTP-01 requires finalized serving leases")
            bindings=frontend._web_relay_publication_bindings(lease)
            if (set(bindings)!={r["publication_id"] for r in by_id[lid]}
                    or any(bindings[r["publication_id"]]!={
                        "owner_id":r["owner_id"],"generation":r["generation"],
                        "proxy_name":r["proxy_name"],"selector_digest":r["selector_digest"],
                        "address":"127.0.0.1","port":r["relay_port"]} for r in by_id[lid])):
                raise ValueError("native HTTP-01 serving bindings changed")
    finally:
        plane._rollback_open_transaction()


def _probe_native_http01(root,hostname):
    """Verify actual local HTTP response and missing-token/default denial."""
    import http.client
    token=secrets.token_hex(24)
    response=secrets.token_hex(32)
    path=_write_http01_challenge(root,token,response,native_hostname=hostname)
    def read(host,target):
        conn=http.client.HTTPConnection("127.0.0.1",80,timeout=3)
        try:
            conn.request("GET",target,headers={"Host":host,"Connection":"close"})
            reply=conn.getresponse()
            return reply.status,reply.read(256)
        finally:
            conn.close()
    target="/.well-known/acme-challenge/"+token
    try:
        if (read(hostname,target)!=(200,(response+"\n").encode("ascii"))
                or read(hostname,target+"-absent")[0]!=404
                or read(hostname,"/")[0]!=404
                or read("unassigned-"+token+".invalid",target)[0] not in (404,421)):
            raise ValueError("native HTTP-01 route proof failed")
    finally:
        path.unlink(missing_ok=True)


def review_remote_service_acme(plane,hostname,*,expected_revision=None,auto_renew=False):
    """Review one enabled exact HTTPS publication; never claim active TLS."""
    from frp_hostname import normalize_public_hostname
    from frp_frontend import plan_pending_web_ingress,relay_installed_http_port,_web_ingress_digest
    from frp_server_config import load_config
    try:
        if type(auto_renew) is not bool:
            raise ValueError("invalid automatic renewal selection")
        host=normalize_public_hostname(hostname)
        if not host or host!=hostname:
            raise ValueError("canonical exact hostname required")
        if plane.conn.in_transaction:
            raise ValueError("independent review required")
        cfg=load_config(_root(plane.root)/"etc/drlink/config.json")
        if relay_installed_http_port(cfg)!=80:
            raise ValueError("explicit public single443 selection required")
        records=remote_service_certificate_status(plane.root)
        if any(r["state"]=="INVALID" for r in records):
            raise ValueError("invalid certificate inventory")
        plan=plan_pending_web_ingress(plane,records=records)
        routes=[r for r in plan["routes"] if r["hostname"]==host]
        if len(routes)!=1:
            raise ValueError("unique assigned publication required")
        route=routes[0]
        if (route.get("public_scheme")!="https" or route.get("tls_mode")!="server"
                or route.get("desired_enabled") is not True or not route.get("selector_digest")
                or route["state"]!="REVIEWED_INTENT" and route["blockers"] not in (
                    ["covering staged certificate missing"],["selected Remote Service certificate is not valid"])):
            raise ValueError("publication not eligible for HTTP-01")
        matches=[r for r in records if any(_remote_service_san_matches(host,n) for n in r.get("sans",()))]
        exact=[r for r in matches if host in r["sans"]]
        selected=exact or matches
        if len(selected)>1:
            raise ValueError("ambiguous certificate coverage")
        current=selected[0] if selected else None
        if current is not None and (current["sans"]!=[host] or current["state"] not in ("STAGED","EXPIRED")
                or expected_revision is None or current["revision"]!=expected_revision):
            raise ValueError("existing scope requires exact-name renewal with observed revision; wildcard/multi-SAN/revoked scope requires manual management")
        if current is None and expected_revision is not None:
            raise ValueError("reviewed certificate scope no longer exists")
        if current is not None and current.get("pending_replacement") is not None:
            raise ValueError("manual certificate successor awaits operator promotion")
        state=load_state(plane)
        # Use the established ACME configuration/account and issuance lock,
        # but never replace the MCP certificate intent or active material.
        if state.get("pending_intent"):
            raise ValueError("MCP issuance recovery required")
        result={"hostname":host,"publication_id":route["id"],"plan_digest":plan["digest"],
                "server_epoch":plan["server_epoch"],"expected_revision":expected_revision,
                "config_digest":_web_ingress_digest(cfg),
                "auto_renew":auto_renew,
                "acme_environment":state.get("acme_environment") or ACME_ENV_PRODUCTION,
                "acme_directory_url":state.get("acme_directory_url") or "",
                "contact_email":state.get("contact_email") or ""}
        from frp_frontend import assert_web_relay_quiescent
        try:
            assert_web_relay_quiescent(_root(plane.root))
        except ValueError:
            if current is None or current["state"]!="STAGED":
                raise ValueError("live HTTP-01 requires existing exact serving certificate")
            result["live_frontend"]=_review_native_http01_frontend(plane.root,host,plan,route)
            _assert_native_http01_lease_cohort(plane,result["live_frontend"])
            for item in records:
                pending=item.get("pending_replacement",{})
                if "live_selection" not in pending:
                    continue
                if not _live_certificate_selection_is_current(plane.root,item["scope_id"],pending):
                    continue
                raise ValueError("another live certificate selection is pending")
        return result
    except (OSError,ValueError,TypeError,KeyError) as exc:
        raise McpTlsError(str(exc),failure_class="REMOTE_SERVICE_ACME_NOT_READY") from exc


def _remote_acme_policy(review):
    policy={k:review[k] for k in ("hostname","publication_id","server_epoch","contact_email")}
    policy.update(directory=acme_directory_for_env(review["acme_environment"],review["acme_directory_url"]),
                  failures=0,retry_after=0)
    return _validate_remote_acme_renewal(policy,[review["hostname"]])


def _review_remote_acme_candidate(plane,review,inventory,candidate):
    """Project one certificate successor without changing serving authority.

    Both plans use the same independent SQL snapshot and verified inventory.
    Never accept a changed selector, topology, other publication, or expired
    successor as a side effect of certificate issuance. The result is NOT_ACTIVE.
    """
    from frp_frontend import plan_pending_web_ingress, _web_ingress_digest
    from frp_server_config import load_config
    def conflict():
        raise McpTlsError("Remote Service certificate successor changed reviewed authority",
                          failure_class="CERT_SCOPE_CONFLICT")
    if not plane.conn.in_transaction:
        conflict()
    state=load_state(plane)
    if (state.get("pending_intent")
            or (state.get("acme_environment") or ACME_ENV_PRODUCTION)!=review["acme_environment"]
            or (state.get("acme_directory_url") or "")!=review["acme_directory_url"]
            or (state.get("contact_email") or "")!=review["contact_email"]):
        conflict()
    if (candidate.get("sans") != [review["hostname"]] or candidate.get("state") != "STAGED"
            or _web_ingress_digest(load_config(_root(plane.root)/"etc/drlink/config.json"))!=review["config_digest"]):
        conflict()
    prior=plan_pending_web_ingress(plane,records=inventory)
    if prior["digest"]!=review["plan_digest"] or prior["server_epoch"]!=review["server_epoch"]:
        conflict()
    previous=[r for r in inventory if r["scope_id"]==candidate["scope_id"]]
    if len(previous)>1 or (previous[0]["revision"] if previous else None)!=review["expected_revision"]:
        conflict()
    projected=[r for r in inventory if r["scope_id"]!=candidate["scope_id"]]+[candidate]
    successor=plan_pending_web_ingress(plane,records=projected)
    if ({k:v for k,v in prior.items() if k not in ("routes","digest")}!=
            {k:v for k,v in successor.items() if k not in ("routes","digest")}):
        conflict()
    before={r["id"]:r for r in prior["routes"]}
    after={r["id"]:r for r in successor["routes"]}
    rid=review["publication_id"]
    if set(before)!=set(after) or rid not in before or any(before[k]!=after[k] for k in before if k!=rid):
        conflict()
    old,new=before[rid],after[rid]
    stable=("id","generation","owner_id","name","hostname","application","public_scheme",
            "tls_mode","desired_enabled","proxy_name","selector","selector_digest","activation")
    if (any(old.get(k)!=new.get(k) for k in stable)
            or new["hostname"]!=review["hostname"] or new["state"]!="REVIEWED_INTENT" or new["blockers"]
            or new.get("certificate_revision")!=candidate["revision"]
            or new.get("certificate")!={k:candidate[k] for k in ("scope_id","fingerprint_sha256","chain_sha256","not_after")}):
        conflict()
    if old["state"]=="REVIEWED_INTENT" and (
            {k:v for k,v in old.items() if k not in ("certificate","certificate_revision")}!=
            {k:v for k,v in new.items() if k not in ("certificate","certificate_revision")}):
        conflict()
    if _web_ingress_digest(load_config(_root(plane.root)/"etc/drlink/config.json"))!=review["config_digest"]:
        conflict()
    return successor


def _validate_live_http01_receipt(receipt):
    from frp_hostname import normalize_public_hostname
    def digest(v):
        return isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) is not None
    if (not isinstance(receipt,dict) or set(receipt)!={"schema","attempt_id","active","frontend","live_frontend"}
            or type(receipt["schema"]) is not int or receipt["schema"]!=2
            or not isinstance(receipt["attempt_id"],str) or not re.fullmatch(r"[0-9a-f]{32}",receipt["attempt_id"])
            or not isinstance(receipt["active"],dict) or set(receipt["active"])!={"meta.json","fullchain.pem","privkey.pem"}
            or any(v is not None and not digest(v) for v in receipt["active"].values())):
        raise ValueError("invalid live HTTP-01 issuance receipt")
    live=receipt["live_frontend"]
    if (not isinstance(live,dict) or set(live)!={"hostname","boot_id","resource_digest","frontend_sha256","plan_digest"}
            or not isinstance(live["hostname"],str) or not live["hostname"]
            or normalize_public_hostname(live["hostname"])!=live["hostname"]
            or not isinstance(live["boot_id"],str) or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}",live["boot_id"])
            or not all(digest(live[k]) for k in ("resource_digest","frontend_sha256","plan_digest"))
            or receipt["frontend"]!=[live["frontend_sha256"]]):
        raise ValueError("invalid live HTTP-01 route receipt")
    return live


def _finish_live_http01(root,receipt):
    from frp_frontend import _unique_json
    live=_validate_live_http01_receipt(receipt)
    if (json.loads(_read_issuance_receipt_bytes(_issuance_receipt_path(root)),object_pairs_hook=_unique_json)!=receipt
            or _issuance_active_digests(root)!=receipt["active"]):
        raise McpTlsError("live HTTP-01 issuance ownership changed",failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
    _clear_http01_challenges(root,native_hostname=live["hostname"])
    _clear_issuance_receipt(root)


def _issue_reviewed_live_remote_service_acme(plane,review):
    """Issue via already-owned exact HTTP-01 vhost; never reload the frontend."""
    root=_root(plane.root)
    host=review["hostname"]
    policy=_remote_acme_policy(review) if review["auto_renew"] else None
    def assert_current():
        if review_remote_service_acme(plane,host,expected_revision=review["expected_revision"],
                auto_renew=review["auto_renew"])!=review:
            raise McpTlsError("live ACME review changed",failure_class="CERT_SCOPE_CONFLICT")
    try:
        with acquire_tls_issuance_lock(root):
            with acquire_lifecycle_lock(root),_remote_certificate_registry_lock(root):
                assert_current()
                if os.path.lexists(_issuance_receipt_path(root)):
                    from frp_frontend import _unique_json
                    abandoned=json.loads(_read_issuance_receipt_bytes(_issuance_receipt_path(root)),object_pairs_hook=_unique_json)
                    _validate_live_http01_receipt(abandoned)
                    _recover_abandoned_issuance(plane,root,reload=False)
                assert_current()
            if not preflight_hostname(host,require_public_dns=True)["ok"]:
                raise McpTlsError("Remote Service ACME DNS preflight failed",failure_class="ACME_PREFLIGHT_FAILED")
            with acquire_lifecycle_lock(root),_remote_certificate_registry_lock(root):
                assert_current()
                receipt={"schema":2,"attempt_id":secrets.token_hex(16),"active":_issuance_active_digests(root),
                         "frontend":[review["live_frontend"]["frontend_sha256"]],"live_frontend":review["live_frontend"]}
                _validate_live_http01_receipt(receipt)
                _store_issuance_receipt(root,receipt)
            try:
                _probe_native_http01(root,host)
                with acquire_lifecycle_lock(root):
                    assert_current()
                material=issue_acme_certificate(root,hostname=host,
                    directory_url=acme_directory_for_env(review["acme_environment"],review["acme_directory_url"]),
                    contact_email=review["contact_email"],native_http01=True)
                with acquire_lifecycle_lock(root),_remote_certificate_registry_lock(root):
                    assert_current()
                    if _issuance_active_digests(root)!=receipt["active"]:
                        raise McpTlsError("MCP material changed during issuance",failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
                    _,names,_=_remote_service_scope(_pem_first_cert(material["fullchain_pem"]))
                    if names!=[host]:
                        raise McpTlsError("issued certificate SAN differs from review",failure_class="HOSTNAME_MISMATCH")
                    plane.conn.execute("BEGIN IMMEDIATE")
                    try:
                        view=_stage_remote_service_material_owned(root,material["fullchain_pem"],material["key_pem"],
                            expected_revision=review["expected_revision"],renewal_policy=policy,
                            review_candidate=lambda inventory,candidate:_review_remote_acme_candidate(plane,review,inventory,candidate),
                            live_issuance=review["live_frontend"])
                    finally:
                        plane._rollback_open_transaction()
                    # Keep admission fenced until all challenge files are gone.
                    # If interrupted after staging, material remains unapproved;
                    # recovery never reconstructs a selection request.
                    _finish_live_http01(root,receipt)
                    record,pending=_read_retained_certificate_successor(root,view["scope_id"],
                        view["base_revision"],view["revision"])
                    view=_request_live_certificate_selection(root,view["scope_id"],record,pending,"promote")
                _audit(plane,"remote_service_live_acme_requested",hostname=host,mode=MODE_AUTO_ACME,
                       extra={"revision":view["revision"],"fingerprint":view["fingerprint_sha256"]},purpose="remote-service")
                return view
            finally:
                with acquire_lifecycle_lock(root):
                    if os.path.lexists(_issuance_receipt_path(root)):
                        _finish_live_http01(root,receipt)
    except (OSError,ValueError,LockTimeout) as exc:
        raise McpTlsError("live Remote Service ACME requires exact reviewed native HTTP-01 route",
                          failure_class="REMOTE_SERVICE_ACME_NOT_READY") from exc


def issue_reviewed_remote_service_acme(plane,review,*,reload=True):
    """Stage exact-name issuance. Existing receipt fences new Relay admission."""
    if "live_frontend" in review:
        return _issue_reviewed_live_remote_service_acme(plane,review)
    from frp_frontend import assert_web_relay_quiescent
    from frp_control_locks import registry_lock_path
    from frp_server_config import load_config
    root=_root(plane.root)
    def assert_current():
        if review_remote_service_acme(plane,review["hostname"],
                expected_revision=review["expected_revision"],auto_renew=review["auto_renew"])!=review:
            raise McpTlsError("Remote Service issuance review changed",failure_class="CERT_SCOPE_CONFLICT")
        assert_web_relay_quiescent(root)
    policy=_remote_acme_policy(review) if review["auto_renew"] else None
    try:
        with acquire_tls_issuance_lock(root):
            with acquire_lifecycle_lock(root):
                assert_current()
                _recover_abandoned_issuance(plane,root,reload=reload)
                assert_current()
            pre=preflight_hostname(review["hostname"],require_public_dns=True)
            if not pre["ok"]:
                raise McpTlsError("Remote Service ACME DNS preflight failed",failure_class="ACME_PREFLIGHT_FAILED")
            with acquire_lifecycle_lock(root):
                cfg=load_config(root/"etc/drlink/config.json")
                registry=Path(cfg.get("registry_file") or root/"var/lib/drlink/runtime/client-inventory.json")
                if not registry.is_absolute() or root!=Path("/") and root.resolve() not in registry.resolve().parents:
                    raise ValueError("invalid issuance registry authority")
                # Same registry lock as reservation, so receipt creation and
                # no-lease proof are atomic with admission, not a check/race.
                with ExclusiveFileLock(registry_lock_path(root,registry)):
                    assert_current()
                    receipt={"schema":1,"attempt_id":secrets.token_hex(16),
                             "active":_issuance_active_digests(root),
                             "frontend":[_issuance_digest(root/"etc/drlink/frontend.conf")]}
                    if receipt["frontend"][0] is None:
                        raise McpTlsError("installed frontend required",failure_class="PROXY_CONFIG_INVALID")
                    _store_issuance_receipt(root,receipt)
                def before_write(old,candidate):
                    receipt["frontend"]=[hashlib.sha256(old).hexdigest(),hashlib.sha256(candidate).hexdigest()]
                    _store_issuance_receipt(root,receipt)
                snapshot=prepare_acme_http01_frontend(root,review["hostname"],reload=reload,_before_write=before_write)
                if snapshot is None:
                    raise McpTlsError("HTTP-01 frontend unavailable",failure_class="PROXY_CONFIG_INVALID")
            compensated=False
            try:
                try:
                    directory=acme_directory_for_env(review["acme_environment"],review["acme_directory_url"])
                    material=issue_acme_certificate(root,hostname=review["hostname"],directory_url=directory,
                                                     contact_email=review["contact_email"])
                finally:
                    with acquire_lifecycle_lock(root):
                        restore_acme_http01_frontend(root,snapshot,reload=reload)
                        if _issuance_active_digests(root)!=receipt["active"]:
                            raise McpTlsError("MCP material changed during issuance",
                                              failure_class="TLS_ISSUANCE_RECOVERY_REQUIRED")
                        _clear_http01_challenges(root)
                        compensated=True
                with acquire_lifecycle_lock(root):
                    assert_current()
                    _,names,_=_remote_service_scope(_pem_first_cert(material["fullchain_pem"]))
                    if names!=[review["hostname"]]:
                        raise McpTlsError("issued certificate SAN differs from review",failure_class="HOSTNAME_MISMATCH")
                    # Keep the final review and atomic scope write on the
                    # same DB snapshot; no external ACME I/O in this section.
                    with ExclusiveFileLock(registry_lock_path(root,registry)):
                        assert_current()
                        plane.conn.execute("BEGIN IMMEDIATE")
                        try:
                            view=_stage_remote_service_material_owned(root,material["fullchain_pem"],material["key_pem"],
                                expected_revision=review["expected_revision"],renewal_policy=policy,
                                review_candidate=lambda inventory,candidate: _review_remote_acme_candidate(
                                    plane,review,inventory,candidate))
                        finally:
                            plane._rollback_open_transaction()
                    _audit(plane,"remote_service_acme_staged",hostname=review["hostname"],mode=MODE_AUTO_ACME,
                           extra={"revision":view["revision"],"fingerprint":view["fingerprint_sha256"]},
                           purpose="remote-service")
                    return view
            finally:
                # Keep admission fenced through the complete cert commit,
                # even after successful temporary frontend compensation.
                if compensated:
                    with acquire_lifecycle_lock(root):
                        _clear_issuance_receipt(root)
    except (OSError,ValueError,LockTimeout) as exc:
        raise McpTlsError("Remote Service ACME requires quiescent reviewed frontend",
                          failure_class="REMOTE_SERVICE_ACME_NOT_READY") from exc


def renew_remote_service_acme_if_due(plane,*,reload=True,now=None,max_orders=4):
    """Bounded timer batch, only explicitly opted-in exact ACME scopes.

    Never retire active Relay routes to renew, and never silently change CA,
    owner publication, epoch or opt-in. A failure retains the certificate.
    """
    root=_root(plane.root)
    timestamp=int(time.time() if now is None else now)
    if type(max_orders) is not int or not 1<=max_orders<=16:
        raise ValueError("invalid renewal batch bound")
    result={"renewed":0,"pending":0,"failed":0,"deferred":0,"attempted":0}
    try:
        # Recover live challenge-only work even when a staged candidate
        # prevents new orders. Never replay its operator selection.
        if os.path.lexists(_issuance_receipt_path(root)):
            from frp_frontend import _unique_json
            with acquire_tls_issuance_lock(root),acquire_lifecycle_lock(root):
                abandoned=json.loads(_read_issuance_receipt_bytes(_issuance_receipt_path(root)),object_pairs_hook=_unique_json)
                if isinstance(abandoned,dict) and abandoned.get("schema")==2:
                    _recover_abandoned_issuance(plane,root,reload=False)
        store=_remote_service_store(root)
        records=remote_service_certificate_status(root)
        if any(r["state"]=="INVALID" for r in records):
            raise ValueError("certificate inventory invalid")
        due=[r for r in records if r.get("renewal_mode")=="AUTO_ACME"
             and r["state"] in ("STAGED","EXPIRED") and r["days_remaining"]<=RENEWAL_DAYS_BEFORE_EXPIRY
             and r["renewal_retry_after"]<=timestamp]
        if not due:
            return result
    except (OSError,ValueError,McpTlsError,LockTimeout):
        result["deferred"]+=1
        return result
    for view in sorted(due,key=lambda r:(r["not_after"],r["scope_id"])):
        if result["attempted"]>=max_orders:
            result["deferred"]+=1
            continue
        path=store/(view["scope_id"]+".json")
        try:
            record=_read_remote_service_record(path)
            if record["revision"]!=view["revision"]:
                result["deferred"]+=1
                continue
            policy=record.get("acme_renewal")
            if not policy or policy["retry_after"]>timestamp or record.get("pending_replacement") is not None:
                result["deferred"]+=1
                continue
            review=review_remote_service_acme(plane,policy["hostname"],
                expected_revision=record["revision"],auto_renew=True)
            desired=_remote_acme_policy(review)
            if any(policy[k]!=desired[k] for k in desired if k not in ("failures","retry_after")):
                result["deferred"]+=1
                continue
        except (OSError,ValueError,KeyError,McpTlsError):
            result["deferred"]+=1
            continue
        result["attempted"]+=1
        try:
            issued=issue_reviewed_remote_service_acme(plane,review,reload=reload)
            if issued.get("state")=="PENDING_REPLACEMENT":
                result["pending"]+=1
            else:
                result["renewed"]+=1
        except (OSError,ValueError,McpTlsError):
            result["failed"]+=1
            # Only the exact still-current scope and policy may receive
            # backoff. No certificate revision change or material mutation.
            try:
                with acquire_lifecycle_lock(root), _remote_certificate_registry_lock(root):
                    latest=_read_remote_service_record(path)
                    # Manual successor staging preserves the serving revision.
                    # A stale timer must not mutate that newly reviewed record.
                    if latest==record and latest.get("pending_replacement") is None:
                        failures=min(policy["failures"]+1,100)
                        delay=RENEWAL_BACKOFF_SCHEDULE[min(failures-1,len(RENEWAL_BACKOFF_SCHEDULE)-1)]
                        latest["acme_renewal"]={**policy,"failures":failures,"retry_after":timestamp+delay}
                        _write_remote_service_record(path,latest)
            except (OSError,ValueError,KeyError,McpTlsError,LockTimeout):
                _LOG.warning("Remote Service renewal backoff could not be recorded")
    return result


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
    parsed = parse_cert_meta(cert_pem)
    parsed.update(meta)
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
            "days_remaining",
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


def _write_http01_challenge(root, token: str, validation: str, *, native_hostname=None) -> Path:
    ensure_tree(root)
    ensure_http01_publish_permissions(root)
    # ACME HTTP-01 token path is /.well-known/acme-challenge/<token>
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}",token):
        raise ValueError("invalid HTTP-01 token")
    directory=challenges_dir(root) if native_hostname is None else _native_web_challenges(root,native_hostname,create=True)
    dest = directory / token
    # Challenge responses are not private keys but must be world-readable for nginx.
    if native_hostname is None:
        _write_public_file(dest, validation + "\n", 0o644)
    else:
        raw=(validation+"\n").encode("ascii")
        fd,tmp=tempfile.mkstemp(prefix=token+".tmp.",dir=directory)
        try:
            with os.fdopen(fd,"wb") as handle:
                os.fchmod(handle.fileno(),0o644)
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            if not durable_replace(tmp,dest):
                raise McpTlsError("native HTTP-01 publication durability unconfirmed",failure_class="ACME_WEBROOT_PERMISSIONS")
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)
    return dest


def _unlink_http01_challenge(path: Path) -> Optional[OSError]:
    try:
        path.unlink()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return exc
    return None


def _clear_http01_challenges(root, *, primary_error: Optional[BaseException] = None, native_hostname=None) -> None:
    path = challenges_dir(root) if native_hostname is None else _native_web_challenges(root,native_hostname)
    if path is None or not path.is_dir():
        return
    failures = []
    for child in path.iterdir():
        if native_hostname is not None:
            info=child.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid()
                    or info.st_nlink!=1 or not re.fullmatch(r"[A-Za-z0-9_-]{1,256}(?:\.tmp\.[A-Za-z0-9_-]+)?",child.name)):
                raise ValueError("unexpected native HTTP-01 challenge entry")
        if child.is_file():
            failure = _unlink_http01_challenge(child)
            if failure is not None:
                failures.append(failure)
    if native_hostname is not None and (not fsync_dir(path) or any(path.iterdir())):
        raise McpTlsError("native HTTP-01 cleanup unconfirmed",failure_class="ACME_WEBROOT_CLEANUP")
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


def issue_acme_certificate(
    root,
    *,
    hostname: str,
    directory_url: str,
    contact_email: str = "",
    timeout_sec: int = 120,
    native_http01: bool = False,
) -> dict:
    """Perform ACME issuance using python3-acme (HTTP-01). No long DB txn here."""
    _require_acme()
    from acme import challenges, errors, messages
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes

    host = canonicalize_hostname(hostname)
    if is_private_only_hostname(host):
        raise McpTlsError("AUTO_ACME rejects private-only hostnames", failure_class="HOSTNAME_INVALID")
    ensure_http01_publish_permissions(root)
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
        for authz in order.authorizations:
            http_chall = None
            for challb in authz.body.challenges:
                if isinstance(challb.chall, challenges.HTTP01):
                    http_chall = challb
                    break
            if http_chall is None:
                raise McpTlsError("ACME server did not offer HTTP-01", failure_class="ACME_CHALLENGE_UNSUPPORTED")
            response, validation = http_chall.response_and_validation(account_key)
            chall_path = str(getattr(http_chall.chall, "path", "") or "")
            if not chall_path:
                raise McpTlsError("ACME HTTP-01 challenge path missing", failure_class="ACME_CHALLENGE_UNSUPPORTED")
            token_s = chall_path.rstrip("/").split("/")[-1]
            _write_http01_challenge(root, token_s, validation,**({"native_hostname":host} if native_http01 else {}))
            acme_client.answer_challenge(http_chall, response)

        deadline = datetime.now() + timedelta(seconds=timeout_sec)
        try:
            order = acme_client.poll_and_finalize(order, deadline=deadline)
        except errors.TimeoutError as exc:
            raise McpTlsError("ACME certificate issuance timed out", failure_class="ACME_TIMEOUT") from exc
        except errors.ValidationError as exc:
            raise McpTlsError(
                "ACME HTTP-01 challenge validation failed",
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
        _clear_http01_challenges(root, primary_error=sys.exc_info()[1],
            **({"native_hostname":host} if native_http01 else {}))

    fullchain = order.fullchain_pem
    if not fullchain:
        raise McpTlsError("ACME returned empty certificate chain", failure_class="ACME_ISSUANCE_FAILED")
    meta = validate_cert_key_pair(fullchain, key_pem, hostname=host)
    meta["mode"] = MODE_AUTO_ACME
    meta["hostname"] = host
    meta["fullchain_pem"] = fullchain.encode("utf-8") if isinstance(fullchain, str) else fullchain
    meta["key_pem"] = key_pem
    return meta


# ---------------------------------------------------------------------------
# PRIVATE_CA issuance (reuse DRLink PKI)
# ---------------------------------------------------------------------------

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

def reload_frontend(root: Optional[str | Path] = None) -> None:
    """Ordinary service reload with an independent new-worker receipt."""
    import frp_frontend
    base=_root(root).resolve()
    if base!=Path('/') and not (base/'run/drlink/frontend/nginx.pid').is_file():
        if (base/'etc/drlink/frontend.conf').is_file():
            raise McpTlsError('installed frontend PID is missing',failure_class='PROXY_RELOAD_FAILED')
        return
    try:
        frp_frontend.reload_frontend_generation(base)
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        raise McpTlsError(str(exc),failure_class='PROXY_RELOAD_FAILED') from exc


def _render_current_frontend_config(base, *, enabled=None, acme_challenge_hostname=None,
                                    relay_control_reviews=None, reviewed_web_ingress=None,
                                    installed_source_topology=None,installed_web_resources=None,
                                    relay_serving_anchors=None):
    """Canonical frontend rendering; no file replacement or reload.

    The installed Web review is internal resource-owner input only.
    No installed config or ordinary refresh selects it.
    """
    if reviewed_web_ingress is not None and (not relay_control_reviews
            or base==Path('/') and installed_web_resources is None):
        raise McpTlsError('shared web candidate requires exact relay control reviews and resource owner',
                          failure_class='PROXY_CONFIG_INVALID')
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
    service_sni_routes = {}
    stream_module_path = ''
    if (frontend.normalize_deployment_mode(cfg.get('deployment_mode')) == 'single443'
            and cfg.get('remote_service_sni_enabled') is True):
        service_sni_routes = frontend.service_sni_routes_from_db(str(base))
        if (installed_web_resources is not None
                and getattr(installed_web_resources,"port_finalization_review",None) is not None
                and getattr(installed_web_resources,"port_finalization_commit",None) is None):
            service_sni_routes=frontend.project_port_finalization_legacy_sni(
                installed_web_resources.port_finalization_review,service_sni_routes)
        if (installed_web_resources is not None
                and getattr(installed_web_resources,"rollback_publication_review",None) is not None
                and getattr(installed_web_resources,"rollback_publication_commit",None) is None):
            service_sni_routes=frontend.project_rollback_publication_legacy_sni(
                installed_web_resources.rollback_publication_review,service_sni_routes)
        if service_sni_routes:
            stream_module_path = frontend.find_stream_module_path()
    source_options={}
    if installed_source_topology is not None:
        if (base!=Path('/') or type(installed_source_topology) is not frontend.InstalledNativeSourceTopology
                or not installed_source_topology.current()
                or reviewed_web_ingress is not None and installed_web_resources is None):
            raise McpTlsError('installed control generation topology unavailable',
                              failure_class='PROXY_CONFIG_INVALID')
        if relay_control_reviews:
            source_options={'installed_source_topology':installed_source_topology}
    if relay_control_reviews:
        if base!=Path('/') and (cfg.get('isolated_source_socket_dir') is not None
                or cfg.get('isolated_source_worker') is not None):
            source_options={'isolated_source_socket_dir':cfg.get('isolated_source_socket_dir'),
                            'isolated_source_worker':cfg.get('isolated_source_worker')}
        if frontend.normalize_deployment_mode(cfg.get('deployment_mode')) != 'single443':
            raise McpTlsError('private relay requires single443', failure_class='PROXY_CONFIG_INVALID')
        stream_module_path = frontend.find_stream_module_path()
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
            service_sni_routes=service_sni_routes,
            relay_control_reviews=relay_control_reviews,
            relay_serving_anchors=relay_serving_anchors,
            reviewed_web_ingress=reviewed_web_ingress,
            installed_web_resources=installed_web_resources,
            **source_options,
            stream_module_path=stream_module_path,
            service_idle_timeout_seconds=(
                frontend.remote_service_idle_timeout_seconds(cfg)
                if service_sni_routes or relay_control_reviews
                else frontend.DEFAULT_REMOTE_SERVICE_IDLE_TIMEOUT_SECONDS
            ),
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
    """Reject retained Relay ownership before an ordinary frontend write."""
    if (_private_relay_frontend_journal_path(base).exists() or _private_relay_frontend_journal_path(base).is_symlink()
            or _web_resource_record_path(base).exists() or _web_resource_record_path(base).is_symlink()):
        raise McpTlsError('private relay frontend recovery required',failure_class='PROXY_CONFIG_INVALID')
    if path.is_symlink() or not path.is_file():
        raise McpTlsError('frontend configuration ownership unavailable',failure_class='PROXY_CONFIG_INVALID')
    raw=path.read_bytes()
    if _PRIVATE_RELAY_FRONTEND_MARKER in raw or _PRIVATE_WEB_FRONTEND_MARKER in raw:
        raise McpTlsError('private relay frontend transition owns this mapping',
                          failure_class='PROXY_CONFIG_INVALID')
    return raw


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


def converge_service_sni_frontend(root):
    """Apply committed legacy SNI intent through the ordinary frontend owner.

    Hold the lifecycle lock through the worker-generation proof and exact
    compensation. Do not overwrite an interrupted or in-flight ACME route.
    Even unchanged bytes need a reload: a previous attempt may have written
    the file but failed before the serving generation changed.
    """
    base = _root(root)
    with acquire_lifecycle_lock(base):
        receipt = _issuance_receipt_path(base)
        if receipt.exists() or receipt.is_symlink():
            raise McpTlsError('TLS issuance recovery required before SNI refresh',
                              failure_class='TLS_ISSUANCE_RECOVERY_REQUIRED')
        snapshot = refresh_frontend_config(root)
        if snapshot is None:
            return None
        try:
            _assert_ordinary_frontend_candidate(base, snapshot)
            reload_frontend(base)
            _assert_ordinary_frontend_candidate(base, snapshot)
            verify_external_frontend_after_reload(base, snapshot)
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



_PRIVATE_RELAY_FRONTEND_MARKER = b'# DRLINK_PRIVATE_RELAY_CONTROL_SHA256='
_PRIVATE_WEB_FRONTEND_MARKER = b'# DRLINK_PRIVATE_WEB_INGRESS_SHA256='
_PRIVATE_RELAY_ANCHOR_MARKER = b'# DRLINK_PRIVATE_RELAY_ANCHORS_SHA256='


def _web_frontend_review(web,control_reviews,*,promotion_pair=None,serving_anchors=None):
    """Durable non-secret identity; no PEMs or caller material paths."""
    import frp_frontend as frontend
    fields={'plan','relay_bindings','certificate_files','origin_trust_files','http_port','ipv6'}
    if not isinstance(web,dict) or set(web)-{'socket_generation'} not in (fields,fields|{'destinations'},fields|{'public_http'}):
        raise ValueError('invalid shared web generation input')
    plan=web['plan']
    selected=frontend.validate_web_ingress_relay_bindings(plan,web['relay_bindings'])
    owners=frontend.web_relay_serving_control_reviews(control_reviews,serving_anchors=serving_anchors)
    if promotion_pair is not None:
        # Explicit detached selection only. The signed control reviews are
        # immutable; a normal render still selects the serving predecessor.
        prior,candidate=promotion_pair
        owner=prior['scope']['owner_id']
        old_bindings=frontend._web_relay_publication_bindings(prior)
        new_bindings=frontend._web_relay_publication_bindings(candidate)
        observed=web['relay_bindings']
        if (owners.get(owner)!=prior['material_receipt']['control_review']
                or candidate['material_receipt']['control_review'] not in control_reviews
                or frontend.project_web_relay_promotion_bindings(
                    {**observed,**old_bindings},prior,candidate)!=observed
                or {rid:r for rid,r in observed.items() if r['owner_id']==owner}!=new_bindings):
            raise ValueError('detached Web promotion control or binding changed')
        owners[owner]=candidate['material_receipt']['control_review']
    if (set(owners)!={r['owner_id'] for r in selected}
            or any(r['server_epoch']!=plan['server_epoch'] for r in control_reviews)):
        raise ValueError('web generation control review mismatch')
    routes=[]
    for r in sorted(selected,key=lambda r:r['id']):
        b=web['relay_bindings'][r['id']]
        routes.append({'publication_id':r['id'],'hostname':r['hostname'],
            'owner_id':r['owner_id'],'proxy_name':r['proxy_name'],'generation':r['generation'],
            'selector_digest':r['selector_digest'],'relay_port':b['port'],
            'lease_id':owners[r['owner_id']]['lease_id'],'public_scheme':r['public_scheme'],
            'application':r['application'],'tls_mode':r['tls_mode'],
            'certificate':r.get('certificate'),'origin_tls_name':r.get('origin_tls_name'),
            'origin_trust_sha256':r.get('origin_trust_sha256')})
    result={'schema_version':1,'plan_digest':plan['digest'],'server_epoch':plan['server_epoch'],
            'http_port':web['http_port'],'ipv6':web['ipv6'],'routes':routes}
    if (web.get('public_http') is True)!=(plan['topology'].get('public_http') is True):
        raise ValueError('public Web review differs from canonical plan topology')
    if 'public_http' in web:
        result['public_http']=web['public_http']
    if 'destinations' in web:
        result['destinations']=frontend.validate_isolated_web_destinations(web['destinations'],web['ipv6'])
    if 'socket_generation' in web:
        result['socket_generation']=frontend._native_socket_generation(web['socket_generation'])
        if result['socket_generation'] is None:
            raise ValueError('missing Web socket generation')
    _web_frontend_review_digest(result)
    return result


def _web_frontend_review_digest(review):
    from frp_frontend import _web_ingress_digest,_web_ingress_name,_native_socket_generation
    if review is None:
        return None
    fields={'schema_version','plan_digest','server_epoch','http_port','ipv6','routes'}
    public=isinstance(review,dict) and review.get('public_http') is True
    if (not isinstance(review,dict) or set(review)-{'socket_generation'} not in (fields,fields|{'destinations'},fields|{'public_http'})
            or ('public_http' in review and not (public and review['http_port']==80 and review['ipv6'] is False))
            or type(review['schema_version']) is not int
            or review['schema_version']!=1 or not isinstance(review['plan_digest'],str)
            or not re.fullmatch(r'[0-9a-f]{64}',review['plan_digest'])
            or not isinstance(review['server_epoch'],str) or not review['server_epoch']
            or type(review['http_port']) is not int or not (public or 1024<review['http_port']<=65535)
            or type(review['ipv6']) is not bool or not isinstance(review['routes'],list)
            or not 1<=len(review['routes'])<=256):
        raise ValueError('invalid durable web generation review')
    if 'socket_generation' in review and _native_socket_generation(review['socket_generation']) is None:
        raise ValueError('missing durable Web socket generation')
    if 'destinations' in review:
        from frp_frontend import validate_isolated_web_destinations
        if validate_isolated_web_destinations(review['destinations'],review['ipv6'])!=review['destinations']:
            raise ValueError('noncanonical durable web destinations')
    names=set()
    ids=set()
    ports=set()
    route_fields={'publication_id','hostname','owner_id','proxy_name','generation','selector_digest',
                  'relay_port','lease_id','public_scheme','application','tls_mode','certificate',
                  'origin_tls_name','origin_trust_sha256'}
    for route in review['routes']:
        if not isinstance(route,dict) or set(route)!=route_fields:
            raise ValueError('invalid durable web route')
        if (not all(isinstance(route[k],str) and route[k] for k in (
                    'publication_id','owner_id','proxy_name','selector_digest','lease_id'))
                or _web_ingress_name(route['hostname'])!=route['hostname']
                or route['hostname'] in names or route['publication_id'] in ids
                or type(route['generation']) is not int or route['generation']<0
                or type(route['relay_port']) is not int or not 1024<route['relay_port']<=65535
                or route['relay_port'] in ports
                or not re.fullmatch(r'[0-9a-f]{64}',route['selector_digest'])
                or not re.fullmatch(r'[0-9a-f]{32}',route['lease_id'])
                or not re.fullmatch(r'[0-9a-f]{32}',route['owner_id'])
                or route['application'] not in ('http','https')
                or not ((route['public_scheme']=='http' and route['tls_mode'] is None)
                        or (route['public_scheme']=='https' and route['tls_mode']=='server')
                        or (route['public_scheme']=='https' and route['tls_mode']=='passthrough'
                            and route['application']=='https'))):
            raise ValueError('invalid durable web route identity')
        certificate=route['certificate']
        if route['tls_mode']=='server':
            if (not isinstance(certificate,dict) or set(certificate)!={
                    'scope_id','fingerprint_sha256','chain_sha256','not_after'}
                    or not all(isinstance(certificate[k],str) and re.fullmatch(r'[0-9a-f]{64}',certificate[k])
                               for k in ('scope_id','fingerprint_sha256','chain_sha256'))
                    or not isinstance(certificate['not_after'],str)):
                raise ValueError('invalid durable web certificate review')
        elif certificate is not None:
            raise ValueError('unexpected durable web certificate review')
        if route['application']=='https' and route['tls_mode']!='passthrough':
            if (not isinstance(route['origin_tls_name'],str) or
                    not isinstance(route['origin_trust_sha256'],str) or
                    not re.fullmatch(r'[0-9a-f]{64}',route['origin_trust_sha256'])):
                raise ValueError('invalid durable web origin trust review')
        elif route['origin_tls_name'] is not None or route['origin_trust_sha256'] is not None:
            raise ValueError('unexpected durable web origin trust review')
        names.add(route['hostname'])
        ids.add(route['publication_id'])
        ports.add(route['relay_port'])
    if [r['publication_id'] for r in review['routes']]!=sorted(ids):
        raise ValueError('unordered durable web route review')
    return _web_ingress_digest(review)


def _web_promotion_transport_change(previous,current,owner,predecessor_id,candidate_id):
    """One exact owner changes transport only; shared by ledger and journal."""
    previous_digest=_web_frontend_review_digest(previous)
    current_digest=_web_frontend_review_digest(current)
    if (previous_digest is None or current_digest is None
            or not previous.get('socket_generation') or not current.get('socket_generation')
            or previous['socket_generation']==current['socket_generation']
            or {k:v for k,v in previous.items() if k not in ('routes','socket_generation')}!={
                k:v for k,v in current.items() if k not in ('routes','socket_generation')}):
        raise ValueError('Web promotion changed logical generation')
    before={r['publication_id']:r for r in previous['routes']}
    after={r['publication_id']:r for r in current['routes']}
    changed={rid for rid,r in before.items() if r['owner_id']==owner}
    if set(before)!=set(after) or not changed:
        raise ValueError('Web promotion route coverage changed')
    for rid,old in before.items():
        new=after[rid]
        if rid not in changed:
            if old!=new:
                raise ValueError('Web promotion changed unrelated route')
        elif (old['lease_id']!=predecessor_id or new['lease_id']!=candidate_id
                or old['relay_port']==new['relay_port']
                or {k:v for k,v in old.items() if k not in ('lease_id','relay_port')}!={
                    k:v for k,v in new.items() if k not in ('lease_id','relay_port')}):
            raise ValueError('Web promotion route binding changed')
    return previous_digest,current_digest,changed


def _web_promotion_review_digests(previous,current,predecessor,candidate):
    """Additionally bind the transport change to exact durable lease scopes."""
    import frp_frontend as frontend
    link=frontend._validate_web_relay_replacement(candidate.get('replacement'))
    if (not frontend._web_relay_predecessor_matches(predecessor,link)
            or not frontend._web_relay_same_replacement_scope(predecessor,candidate)):
        raise ValueError('Web promotion changed logical generation')
    owner=predecessor['scope']['owner_id']
    previous_digest,current_digest,changed=_web_promotion_transport_change(
        previous,current,owner,predecessor['lease_id'],candidate['lease_id'])
    if (previous['server_epoch']!=predecessor['scope']['server_epoch']
            or previous['plan_digest']!=frontend.web_relay_effective_plan_digest(predecessor)):
        raise ValueError('Web promotion plan differs from lease')
    binding=('publication_id','owner_id','proxy_name','generation','selector_digest','relay_port')
    for review,lease in ((previous,predecessor),(current,candidate)):
        routes={r['publication_id']:r for r in frontend._web_relay_effective_scope(lease)['routes'].values()}
        if set(routes)!=changed:
            raise ValueError('Web promotion route coverage changed')
        if any(r['publication_id'] in changed and any(
                r[k]!=routes[r['publication_id']][k] for k in binding) for r in review['routes']):
            raise ValueError('Web promotion route binding changed')
    return previous_digest,current_digest


def _relay_anchor_digest(reviews,anchors):
    """Canonical bounded anchor projection; signed control reviews stay intact."""
    import frp_frontend as frontend
    if anchors is None:
        return None
    if not isinstance(anchors,list) or not anchors:
        raise ValueError('invalid journal serving anchor collection')
    frontend._web_relay_reviewed_anchors(reviews,anchors)
    if anchors!=sorted(anchors,key=lambda a:a['material_receipt']['control_review']['lease_id']):
        raise ValueError('noncanonical journal serving anchor order')
    return frontend._web_ingress_digest(anchors)


def _relay_anchor_marker(raw):
    lines=[line for line in raw.splitlines() if line.startswith(_PRIVATE_RELAY_ANCHOR_MARKER)]
    if not lines:
        return None
    if len(lines)!=1:
        raise ValueError('ambiguous relay serving anchor marker')
    value=lines[0][len(_PRIVATE_RELAY_ANCHOR_MARKER):].decode('ascii')
    if not re.fullmatch(r'[0-9a-f]{64}',value):
        raise ValueError('invalid relay serving anchor marker')
    return value


def _journal_serving_anchors(record,side):
    return record.get(side+'_serving_anchors')


def _validate_committed_removal_journal(record):
    """Bind removal to the exact earlier promoted generation, not retirement.

    The receipt survives cold cleanup, where either side may have been
    observed. It carries no authority to release a lease or replay a reload.
    """
    import frp_frontend as frontend
    receipt=record['committed_removal']
    fields={'selection','prior_controls','prior_anchors','candidate_sha256','web_digest'}
    if (record['schema_version']!=3 or not isinstance(receipt,dict)
            or set(receipt)!=fields or 'promotion_intent' in record
            or not isinstance(receipt['candidate_sha256'],str)
            or not re.fullmatch(r'[0-9a-f]{64}',receipt['candidate_sha256'])):
        raise ValueError('invalid committed relay removal journal')
    selection=receipt['selection']
    prior,candidate=frontend._validate_web_relay_committed_selection(selection)
    controls=receipt['prior_controls']
    anchors=receipt['prior_anchors']
    _relay_anchor_digest(controls,anchors)
    current=[r for r in controls if r!=prior]
    current_anchors=[a for a in anchors or []
        if a['material_receipt']['control_review']['owner_id']!=candidate['owner_id']]+[selection]
    current_anchors.sort(key=lambda a:a['material_receipt']['control_review']['lease_id'])
    if not frontend.web_relay_committed_removal_reviews(controls,current,
            previous_anchors=anchors,current_anchors=current_anchors,selection=selection):
        raise ValueError('committed relay removal controls changed')
    intent=selection['promotion_intent']
    before=record['web_predecessor']['review']
    snapshot=record['resource_record']
    if (intent['candidate_sha256']!=snapshot['prior_sha256']
            or receipt['candidate_sha256']!=snapshot['candidate_sha256']
            or intent['current_web_digest']!=_web_frontend_review_digest(before)):
        raise ValueError('committed relay removal generation changed')
    if record['resource_phase'] in ('APPLYING','ACTIVE'):
        after=record['current_web_review']
        if (record['previous_sha256']!=intent['candidate_sha256']
                or record['candidate_sha256']!=receipt['candidate_sha256']
                or record['previous_reviews']!=controls or record['current_reviews']!=current
                or _journal_serving_anchors(record,'previous')!=anchors
                or _journal_serving_anchors(record,'current')!=current_anchors
                or record['previous_web_review']!=before):
            raise ValueError('committed relay removal journal controls changed')
    elif record['resource_phase']=='RETIRING':
        matches=[w for w in record['retired_web_reviews']
                 if _web_frontend_review_digest(w)==receipt['web_digest']]
        if len(matches)!=1 or before not in record['retired_web_reviews']:
            raise ValueError('committed relay removal recovery review missing')
        after=matches[0]
        observed=record['previous_web_review']
        if observed is None:
            if record['previous_reviews'] or _journal_serving_anchors(record,'previous') is not None:
                raise ValueError('committed relay removal recovery clean side changed')
        elif not ((observed==before and record['previous_reviews']==controls
                   and _journal_serving_anchors(record,'previous')==anchors
                   and record['previous_sha256']==intent['candidate_sha256'])
                or (observed==after and record['previous_reviews']==current
                    and _journal_serving_anchors(record,'previous')==current_anchors
                    and record['previous_sha256']==receipt['candidate_sha256'])):
            raise ValueError('committed relay removal recovery observed side changed')
        if record['current_reviews'] or record['current_web_review'] is not None:
            raise ValueError('committed relay removal recovery target is not clean')
    else:
        raise ValueError('invalid committed relay removal phase')
    if (_web_frontend_review_digest(after)!=receipt['web_digest']
            or after.get('socket_generation')!=snapshot['transaction_id']
            or before.get('socket_generation')==after.get('socket_generation')
            or {k:v for k,v in before.items() if k!='socket_generation'}!={
                k:v for k,v in after.items() if k!='socket_generation'}):
        raise ValueError('committed relay removal changed serving Web routes')
    owners=frontend.web_relay_serving_control_reviews(current,serving_anchors=current_anchors)
    if ({(r['owner_id'],r['lease_id'],r['server_epoch']) for r in owners.values()}!=
            {(r['owner_id'],r['lease_id'],before['server_epoch']) for r in before['routes']}
            or any(r['server_epoch']!=before['server_epoch'] for r in controls)):
        raise ValueError('committed relay removal serving ownership changed')
    return before,after,owners


def _journal_same_serving_controls(record):
    if 'committed_removal' in record:
        _validate_committed_removal_journal(record)
        return True
    if "rollback_publication_transition" in record:
        from frp_frontend import rollback_publication_native_controls
        intent=record["rollback_publication_transition"]
        return (record["previous_reviews"]==intent["control_reviews"]
            and _journal_serving_anchors(record,"previous")==intent["serving_anchors"]
            and (record["current_reviews"],_journal_serving_anchors(record,"current"))==rollback_publication_native_controls(intent))
    from frp_frontend import web_relay_control_successor_reviews
    prior=_journal_serving_anchors(record,'previous')
    current=_journal_serving_anchors(record,'current')
    return prior==current and web_relay_control_successor_reviews(
        record['previous_reviews'],record['current_reviews'],serving_anchors=prior)


def _web_frontend_marker(raw):
    lines=[line for line in raw.splitlines() if line.startswith(_PRIVATE_WEB_FRONTEND_MARKER)]
    if not lines:
        return None
    if len(lines)!=1:
        raise ValueError('ambiguous private web frontend marker')
    value=lines[0][len(_PRIVATE_WEB_FRONTEND_MARKER):].decode('ascii')
    if not re.fullmatch(r'[0-9a-f]{64}',value):
        raise ValueError('invalid private web frontend marker')
    return value


def _retired_web_reviews(*reviews):
    result={}
    for review in reviews:
        if review is not None:
            result[_web_frontend_review_digest(review)]=review
    return [result[k] for k in sorted(result)]


def _expected_relay_generation(raw,reviews,web=None,retired_web=()):
    result={'config_sha256':hashlib.sha256(raw).hexdigest(),
            'review_digest':_relay_frontend_review_digest(reviews),'reviews':reviews}
    if web is not None or retired_web:
        result.update(web_review=web,web_review_digest=_web_frontend_review_digest(web),
                      retired_web_reviews=list(retired_web))
    return result



def _relay_frontend_review_digest(reviews):
    import frp_frontend as frontend
    if not isinstance(reviews,(list,tuple)) or any(not isinstance(r,dict) for r in reviews):
        raise ValueError('invalid private relay frontend reviews')
    return frontend._web_ingress_digest(sorted(reviews,key=lambda r:r['lease_id']))


def _relay_frontend_marker(raw):
    lines=[line for line in raw.splitlines() if line.startswith(_PRIVATE_RELAY_FRONTEND_MARKER)]
    if not lines:
        return None
    if len(lines)!=1:
        raise ValueError('ambiguous private relay frontend marker')
    value=lines[0][len(_PRIVATE_RELAY_FRONTEND_MARKER):].decode('ascii')
    if not re.fullmatch(r'[0-9a-f]{64}',value):
        raise ValueError('invalid private relay frontend marker')
    return value



def _private_relay_frontend_journal_path(base):
    # Non-secret derived config bytes and review metadata only. Same directory
    # as the configuration so durability does not depend on ephemeral /run.
    return base/'etc/drlink/private-relay-frontend-transition.json'


def _write_private_relay_frontend_file(path,raw):
    from frp_control_locks import fsync_dir
    fd,tmp=tempfile.mkstemp(prefix='.relay-frontend-',dir=str(path.parent))
    try:
        with os.fdopen(fd,'wb') as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp,path)
        if not fsync_dir(path.parent):
            raise OSError('private relay frontend directory durability unavailable')
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _web_resource_record_path(base):
    return base/'etc/drlink/private-web-resource-ownership.json'


# A bounded sequence of independently owned Web resource generations.
# Four covers the initial Web owner, linked control publication, serving
# promotion and control removal, without unbounded native state growth.
_WEB_GENERATION_LIMIT=4
_WEB_RETAINED_LIMIT=3
_WEB_INVENTORY_BYTES=_WEB_GENERATION_LIMIT*1024*1024


def _validate_web_resource_inventory(base,records):
    """Validate a single, non-branching generation chain, not a resource pool."""
    if not isinstance(records,dict) or not 1<=len(records)<=_WEB_GENERATION_LIMIT:
        raise ValueError('invalid web generation inventory size')
    occupied=set()
    material_dirs=[]
    by_candidate={}
    topology=None
    for generation,record in records.items():
        _validate_web_resource_record(base,record)
        if len(json.dumps(record,sort_keys=True,separators=(',',':')).encode('ascii'))>1024*1024:
            raise ValueError('web generation resource record exceeds bound')
        if generation!=record['transaction_id']:
            raise ValueError('web generation inventory key mismatch')
        paths={record['material_dir'],*record['files'],*record['sockets'],
               _record_web_tls_socket(record)}
        if record['pending'] is not None:
            paths.add(record['pending']['path'])
        if occupied&paths:
            raise ValueError('overlapping web generation resources')
        occupied.update(paths)
        material=Path(record['material_dir'])
        if any(material in other.parents or other in material.parents for other in material_dirs):
            raise ValueError('overlapping web generation material directories')
        material_dirs.append(material)
        candidate=record['candidate_sha256']
        if candidate is not None:
            if candidate in by_candidate or candidate==record['prior_sha256']:
                raise ValueError('invalid web generation predecessor binding')
            by_candidate[candidate]=generation
        observed=tuple(record.get(k) for k in ('directory','directory_identity','worker_uid','boot_id'))
        if topology is None:
            topology=observed
        elif topology!=observed:
            raise ValueError('web generations require the same source topology')
    if len(records)>1:
        if any(not r.get('socket_generation') for r in records.values()):
            raise ValueError('overlap requires independent socket generations')
        roots=[]
        successors={}
        for generation,record in records.items():
            prior=by_candidate.get(record['prior_sha256'])
            if prior is None:
                roots.append(generation)
            elif prior in successors or records[prior]['phase']!='STAGED':
                raise ValueError('invalid web generation predecessor binding')
            else:
                successors[prior]=generation
        if len(roots)!=1:
            raise ValueError('invalid web generation predecessor binding')
        visited=set()
        current=roots[0]
        while current is not None and current not in visited:
            visited.add(current)
            current=successors.get(current)
        if current is not None or visited!=set(records):
            raise ValueError('invalid web generation predecessor binding')
    return records


def _read_web_resource_inventory(base):
    """Read the existing owner-controlled ledger, including legacy singletons."""
    from frp_frontend import _unique_json,_web_ingress_digest
    path=_web_resource_record_path(base)
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600:
            raise ValueError('unsafe web resource ownership record')
        raw=stream.read(_WEB_INVENTORY_BYTES+1)
    if len(raw)>_WEB_INVENTORY_BYTES:
        raise ValueError('web resource ownership record exceeds bound')
    record=json.loads(raw,object_pairs_hook=_unique_json)
    if isinstance(record,dict) and record.get('schema_version')==2:
        if (set(record)!={'schema_version','records','digest'}
                or record['digest']!=_web_ingress_digest({k:v for k,v in record.items() if k!='digest'})):
            raise ValueError('invalid web generation inventory digest')
        return _validate_web_resource_inventory(base,record['records'])
    _validate_web_resource_record(base,record)
    return _validate_web_resource_inventory(base,{record['transaction_id']:record})


def _read_web_resource_record(base,generation_id=None):
    records=_read_web_resource_inventory(base)
    if generation_id is not None:
        return records.get(generation_id)
    if len(records)>1:
        # A legacy single-owner caller cannot select or retire arbitrarily.
        raise ValueError('multiple web generations require exact ownership selection')
    return next(iter(records.values()),None)


def _write_web_resource_inventory(base,records):
    from frp_control_locks import fsync_dir
    from frp_frontend import _web_ingress_digest
    path=_web_resource_record_path(base)
    if path.is_symlink():
        raise ValueError('unsafe web resource record path')
    if not records:
        path.unlink()
        if not fsync_dir(path.parent):
            raise OSError('web resource record clearance durability unavailable')
    else:
        _validate_web_resource_inventory(base,records)
        # Preserve existing single-record disk format, including downgrade
        # readability when no overlapping generations remain.
        record=next(iter(records.values()))
        if len(records)>1:
            record={'schema_version':2,'records':records}
            record['digest']=_web_ingress_digest(record)
        raw=json.dumps(record,sort_keys=True,separators=(',',':')).encode('ascii')
        if len(raw)>_WEB_INVENTORY_BYTES:
            raise ValueError('web resource ownership record exceeds bound')
        _write_private_relay_frontend_file(path,raw)
    if _read_web_resource_inventory(base)!=records:
        raise ValueError('web resource ownership persistence unconfirmed')


def _native_boot_id():
    value=Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip()
    if not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}',value) or value=='00000000-0000-0000-0000-000000000000':
        raise ValueError('native boot identity unavailable')
    return value


def allocator_service_invocation():
    """Invocation of the running Allocator unit, once it alone owns the unit.

    systemd ends every process of a stopped invocation. A changed KillMode or
    a process that survived it stays in the same control group, so each member
    must descend from this exact main process before an earlier invocation
    can be called ended.
    """
    unit='drlink-allocator.service'
    result=subprocess.run(['/usr/bin/systemctl','--system','show',unit,'--no-pager',
        '--property=MainPID','--property=InvocationID','--property=ControlGroup'],
        check=True,capture_output=True,text=True,timeout=5)
    fields=dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)
    group='/system.slice/'+unit
    if (set(fields)!={'MainPID','InvocationID','ControlGroup'} or fields['MainPID']!=str(os.getpid())
            or fields['ControlGroup']!=group
            or not re.fullmatch(r'[0-9a-f]{32}',fields['InvocationID'])
            or fields['InvocationID']=='0'*32):
        raise ValueError('Allocator service invocation unavailable')
    members=[path for path in (Path('/sys/fs/cgroup'+group+'/cgroup.procs'),
                               Path('/sys/fs/cgroup/systemd'+group+'/cgroup.procs'),
                               Path('/sys/fs/cgroup/unified'+group+'/cgroup.procs')) if path.is_file()]
    pids={int(value) for path in members for value in path.read_text().split()}
    if os.getpid() not in pids:
        raise ValueError('Allocator service membership unavailable')
    for pid in pids:
        current=pid
        for _ in range(64):
            if current==os.getpid():
                break
            try:
                stat_line=(Path('/proc')/str(current)/'stat').read_text()
            except FileNotFoundError:
                current=os.getpid()  # exited while it was being read
                break
            current=int(stat_line.rpartition(')')[2].split()[1])
            if current<=1:
                raise ValueError('Allocator unit still holds a process of an earlier invocation')
        else:
            raise ValueError('Allocator service ancestry unavailable')
    return fields['InvocationID']


def _validate_web_resource_record(base,record):
    from frp_frontend import _web_ingress_digest
    fields={'schema_version','transaction_id','plan_digest','prior_sha256','candidate_sha256',
            'phase','directory','directory_identity','material_dir','material_identity',
            'worker_uid','files','sockets','pending','digest'}
    if isinstance(record,dict) and 'socket_generation' in record:
        fields.add('socket_generation')
        if (not isinstance(record['socket_generation'],str)
                or record['socket_generation']!=record.get('transaction_id')):
            raise ValueError('Web resource socket generation mismatch')
    if isinstance(record,dict) and 'certificate_successor' in record:
        fields.add('certificate_successor')
        proof=record['certificate_successor']
        if (not isinstance(proof,dict) or set(proof) not in ({'review_digest','prior_plan_digest'},
                    {'review_digest','prior_plan_digest','lease_set_digest'})
                or any(not isinstance(v,str) or not re.fullmatch(r'[0-9a-f]{64}',v) for v in proof.values())
                or proof['prior_plan_digest']==record.get('plan_digest') or not record.get('socket_generation')):
            raise ValueError('invalid detached certificate resource identity')
    if isinstance(record,dict) and "port_finalization_successor" in record:
        from frp_frontend import valid_port_finalization_candidate
        fields.add("port_finalization_successor")
        proof=record["port_finalization_successor"]
        if ("certificate_successor" in record or not valid_port_finalization_candidate(proof)
                or proof["successor_plan_digest"]!=record.get("plan_digest")
                or not record.get("socket_generation")):
            raise ValueError("invalid detached Port finalization resource identity")
    if isinstance(record,dict) and "rollback_publication_successor" in record:
        from frp_frontend import valid_rollback_publication_candidate
        fields.add("rollback_publication_successor")
        proof=record["rollback_publication_successor"]
        if ({"certificate_successor","port_finalization_successor"}&set(record) or not valid_rollback_publication_candidate(proof)
                or proof["successor_plan_digest"]!=record.get("plan_digest")
                or not record.get("socket_generation")):
            raise ValueError("invalid detached rollback publication resource identity")
    # Old installed receipts remain readable for quarantine, but cannot
    # establish reboot absence. New installed writers must bind a boot ID.
    if base==Path('/') and isinstance(record,dict) and 'boot_id' in record:
        fields.add('boot_id')
        if (not isinstance(record['boot_id'],str) or not re.fullmatch(
                r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}',record['boot_id'])
                or record['boot_id']=='00000000-0000-0000-0000-000000000000'):
            raise ValueError('invalid installed web resource boot identity')
    if (not isinstance(record,dict) or set(record)!=fields or type(record['schema_version']) is not int
            or record['schema_version']!=1
            or record['digest']!=_web_ingress_digest({k:v for k,v in record.items() if k!='digest'})
            or record['phase'] not in ('STAGING','STAGED')
            or not re.fullmatch(r'[0-9a-f]{32}',record['transaction_id'])
            or not all(re.fullmatch(r'[0-9a-f]{64}',record[k]) for k in ('plan_digest','prior_sha256'))
            or record['candidate_sha256'] is not None and not re.fullmatch(r'[0-9a-f]{64}',record['candidate_sha256'])
            or type(record['worker_uid']) is not int or record['worker_uid']<=0):
        raise ValueError('invalid web resource ownership record')
    def identity(value,length):
        return isinstance(value,list) and len(value)==length and all(type(v) is int and v>=0 for v in value)
    for field in ('directory','material_dir'):
        value=Path(record[field])
        if not value.is_absolute() or base not in value.parents or '..' in value.parts:
            raise ValueError('web resource path outside isolated root')
    directory=Path(record['directory'])
    material=Path(record['material_dir'])
    if base==Path('/'):
        from frp_frontend import InstalledNativeSourceTopology
        if (directory!=InstalledNativeSourceTopology.DIRECTORY
                or material!=Path('/run/drlink/allocator')/('shared-web-'+record['transaction_id'])):
            raise ValueError('installed web resource path is not canonical')
    if (not identity(record['directory_identity'],2)
            or record['material_identity'] is not None and not identity(record['material_identity'],2)
            or not isinstance(record['files'],dict) or not isinstance(record['sockets'],dict)
            or len(record['files'])>768 or len(record['sockets'])>256):
        raise ValueError('invalid web resource identity')
    def installed_file_name(name):
        return bool(re.fullmatch(r'(?:[0-9a-f]{64}\.(?:crt|key)|trust-[0-9a-f]{64}\.pem)',Path(name).name))
    for name,value in record['files'].items():
        if (base==Path('/') and not installed_file_name(name)):
            raise ValueError('installed web resource file name is not canonical')
        if (Path(name).parent!=material or not isinstance(value,list) or len(value)!=3
                or not identity(value[:2],2) or not re.fullmatch(r'[0-9a-f]{64}',value[2])):
            raise ValueError('invalid web resource file identity')
    for name,value in record['sockets'].items():
        if Path(name).parent!=directory or not re.fullmatch(r'web-[0-9a-f]{24}\.sock',Path(name).name) or not identity(value,2):
            raise ValueError('invalid web resource socket identity')
    pending=record['pending']
    if pending is not None and (not isinstance(pending,dict) or set(pending)!={'kind','path'}
            or pending['kind'] not in ('directory','file','socket')
            or (Path(pending['path'])!=material if pending['kind']=='directory' else
                Path(pending['path']).parent!=(material if pending['kind']=='file' else directory))):
        raise ValueError('invalid web resource creation intent')
    if base==Path('/') and pending is not None:
        if (pending['kind']=='file' and not installed_file_name(pending['path'])
                or pending['kind']=='socket' and not re.fullmatch(
                    r'web-[0-9a-f]{24}\.sock',Path(pending['path']).name)):
            raise ValueError('installed web resource creation path is not canonical')
    if record['phase']=='STAGED' and (pending is not None or record['material_identity'] is None
            or record['candidate_sha256'] is None or not record['sockets']):
        raise ValueError('incomplete staged web resource record')
    return record


def _installed_web_resource_owner(base,record,generation):
    # Installed writes require the same captured generation as the
    # allocator. Reading durable records must still work when the
    # runtime/account has disappeared, to preserve maintenance quarantine.
    if base!=Path('/'):
        if generation is not None:
            raise ValueError('installed web owner cannot bind isolated resources')
        return
    if type(generation) is not NativeInstalledRelayFrontendGeneration:
        raise ValueError('installed web resources require exact native owner')
    _installed_control_transaction_owner(base,generation.reload_exact,generation.verify_exact)
    if 'boot_id' in record and record['boot_id']!=_native_boot_id():
        raise ValueError('installed web resource belongs to prior boot')
    directory,uid,inode=generation._source_topology()
    if (Path(record['directory'])!=directory or record['worker_uid']!=uid
            or record['directory_identity']!=list(inode)):
        raise ValueError('installed web resource directory identity changed')


def _store_web_resource_record(base,record,*,previous_digest,installed_generation=None,
                               predecessor_digest=None):
    from frp_frontend import _web_ingress_digest
    from frp_control_locks import ExclusiveFileLock
    if base==Path('/') and type(installed_generation) is not NativeInstalledRelayFrontendGeneration:
        raise ValueError('installed web resources require exact native owner')
    path=_web_resource_record_path(base)
    if path.is_symlink():
        raise ValueError('unsafe web resource record path')
    record=dict(record)
    record.pop('digest',None)
    if base==Path('/') and record.get('boot_id')!=_native_boot_id():
        raise ValueError('installed web resource receipt requires current boot identity')
    record['digest']=_web_ingress_digest(record)
    _validate_web_resource_record(base,record)
    _installed_web_resource_owner(base,record,installed_generation)
    # Lifecycle callers already own the outer lifecycle lock. This narrow
    # ledger lock serializes the per-generation CAS without acquiring it
    # in reverse order or blocking ordinary registry readers.
    with ExclusiveFileLock(path.with_suffix('.json.lock')):
        records=_read_web_resource_inventory(base)
        generation=record['transaction_id']
        existing=records.get(generation)
        if existing is None and previous_digest is not None:
            if any(r['digest']==previous_digest for r in records.values()):
                raise ValueError('Web resource socket generation cannot change ownership')
            raise ValueError('web resource record changed independently')
        if (existing['digest'] if existing else None)!=previous_digest:
            raise ValueError('web resource record changed independently')
        if existing is None and records:
            if predecessor_digest is None or len(records)>=_WEB_GENERATION_LIMIT:
                raise ValueError('web generation predecessor authority required')
            predecessor=next((r for r in records.values() if r['digest']==predecessor_digest),None)
            _assert_web_candidate_predecessor(base,predecessor,record,predecessor_digest,
                                             installed_generation=installed_generation)
            if _web_active_resource_inventory(_read_private_relay_frontend_journal(base))!=records:
                raise ValueError('web generation predecessor inventory changed')
        elif predecessor_digest is not None or existing is None and ({'certificate_successor','port_finalization_successor','rollback_publication_successor'}&set(record)):
            raise ValueError('unexpected or missing web generation predecessor')
        if existing is not None and len(records)>1 and existing['phase']!='STAGED':
            journal=_read_private_relay_frontend_journal(base)
            predecessor=journal['resource_record'] if journal is not None else None
            _assert_web_candidate_predecessor(base,predecessor,record,
                predecessor['digest'] if predecessor else None,installed_generation=installed_generation)
            if _web_active_resource_inventory(journal)!={k:v for k,v in records.items() if k!=generation}:
                raise ValueError('web generation predecessor inventory changed')
        if existing is not None and record.get('socket_generation')!=existing.get('socket_generation'):
            raise ValueError('Web resource socket generation cannot change ownership')
        if existing is not None and (base==Path('/') or record.get('socket_generation') is not None):
            # The stage advances its own receipt; it cannot take ownership
            # of another transaction or rewrite already captured inodes.
            immutable=('transaction_id','plan_digest','prior_sha256','directory',
                       'directory_identity','material_dir','worker_uid')
            if (record.get('boot_id')!=existing.get('boot_id')
                    or record.get('certificate_successor')!=existing.get('certificate_successor')
                    or record.get('port_finalization_successor')!=existing.get('port_finalization_successor')
                    or record.get('rollback_publication_successor')!=existing.get('rollback_publication_successor')
                    or any(record[k]!=existing[k] for k in immutable)
                    or existing['material_identity'] is not None
                        and record['material_identity']!=existing['material_identity']
                    or existing['candidate_sha256'] is not None
                        and record['candidate_sha256']!=existing['candidate_sha256']
                    or any(record[k].get(name)!=value
                           for k in ('files','sockets') for name,value in existing[k].items())
                    or existing['phase']=='STAGED' and record!=existing):
                raise ValueError('web resource receipt cannot change ownership')
        _installed_web_resource_owner(base,record,installed_generation)
        _write_web_resource_inventory(base,{**records,generation:record})
    return record['digest']


def _assert_web_candidate_predecessor(base,predecessor,candidate,expected_digest,*,installed_generation=None):
    journal=_read_private_relay_frontend_journal(base)
    observed=(base/'etc/drlink/frontend.conf').read_bytes()
    if (journal is None or journal['schema_version']!=3 or journal['resource_phase']!='ACTIVE'
            or predecessor is None or journal['resource_record']!=predecessor
            or predecessor['digest']!=expected_digest
            or observed!=journal['candidate']
            or candidate['prior_sha256']!=journal['candidate_sha256']
            or candidate['transaction_id']==predecessor['transaction_id']
            or not predecessor.get('socket_generation') or not candidate.get('socket_generation')
            or (candidate.get('certificate_successor') is not None and
                candidate['certificate_successor']['prior_plan_digest']!=predecessor['plan_digest'])
            or (candidate.get('port_finalization_successor') is not None and
                candidate['port_finalization_successor']['prior_plan_digest']!=predecessor['plan_digest'])
            or (candidate.get('rollback_publication_successor') is not None and
                candidate['rollback_publication_successor']['prior_plan_digest']!=predecessor['plan_digest'])):
        raise ValueError('web generation predecessor authority changed')
    if base==Path('/'):
        _require_installed_web_transaction(installed_generation,journal,predecessor)
        _installed_web_resource_owner(base,candidate,installed_generation)


def _clear_web_resource_record(base,expected_digest,*,generation_id=None,installed_generation=None):
    from frp_control_locks import ExclusiveFileLock
    path=_web_resource_record_path(base)
    with ExclusiveFileLock(path.with_suffix('.json.lock')):
        records=_read_web_resource_inventory(base)
        if generation_id is None:
            if len(records)>1:
                raise ValueError('multiple web generations require exact ownership selection')
            record=next(iter(records.values()),None)
        else:
            record=records.get(generation_id)
        if record is None or record['digest']!=expected_digest:
            raise ValueError('web resource ownership changed before clearance')
        remaining={k:v for k,v in records.items() if k!=record['transaction_id']}
        if len(records)>1:
            journal=_read_private_relay_frontend_journal(base)
            predecessor=journal['resource_record'] if journal is not None else None
            # Only an unpublished successor is removable in this path.
            _assert_web_candidate_predecessor(base,predecessor,record,
                predecessor['digest'] if predecessor else None,installed_generation=installed_generation)
            if _web_active_resource_inventory(journal)!=remaining:
                raise ValueError('unpublished successor predecessor inventory changed')
            if not _web_resource_paths_absent(record):
                raise ValueError('unpublished successor resource absence unconfirmed')
        _write_web_resource_inventory(base,remaining)


def _discard_unpublished_web_candidate(base,record,observed,*,installed_generation=None):
    """Recover a staged successor without retiring its serving predecessor."""
    from frp_control_locks import ExclusiveFileLock,lifecycle_lock_path
    with ExclusiveFileLock(lifecycle_lock_path(base),timeout=30):
        inventory=_read_web_resource_inventory(base)
        others={k:v for k,v in inventory.items() if k!=record['transaction_id']}
        journal=_read_private_relay_frontend_journal(base)
        if (inventory.get(record['transaction_id'])!=record
                or _web_active_resource_inventory(journal)!=others):
            raise ValueError('unpublished successor ownership changed')
        predecessor=journal['resource_record']
        _assert_web_candidate_predecessor(base,predecessor,record,predecessor['digest'],
                                         installed_generation=installed_generation)
        path=base/'etc/drlink/frontend.conf'
        if path.read_bytes()!=observed or hashlib.sha256(observed).hexdigest()!=record['prior_sha256']:
            raise ValueError('unpublished successor frontend changed')
        if base==Path('/'):
            _installed_web_resource_owner(base,record,installed_generation)
        _remove_retired_web_resources(base,record,observed)
        _assert_web_candidate_predecessor(base,predecessor,record,predecessor['digest'],
                                         installed_generation=installed_generation)
        if _read_web_resource_inventory(base)!=inventory or path.read_bytes()!=observed:
            raise ValueError('unpublished successor cleanup ownership changed')
        _clear_web_resource_record(base,record['digest'],generation_id=record['transaction_id'],
                                   installed_generation=installed_generation)


def _recovery_web_resource_pair(base,journal,inventory,observed):
    """Select current journal owner and at most one genuinely unpublished stage."""
    if journal is not None and journal['schema_version']==3:
        current=journal['resource_record']
        records={current['transaction_id']:current}
        records.update({p['resource_record']['transaction_id']:p['resource_record']
                        for p in _retained_web_snapshots(journal)})
        if observed not in (journal['previous'],journal['candidate']):
            raise ValueError('applied Web predecessor recovery evidence changed')
        if any(k in records and records[k]!=v for k,v in inventory.items()):
            raise ValueError('applied Web predecessor recovery evidence changed')
        extras={k:v for k,v in inventory.items() if k not in records}
        if not extras:
            return inventory.get(current['transaction_id']),None
        if (len(extras)!=1 or journal['resource_phase']!='ACTIVE'
                or observed!=journal['candidate']
                or inventory.get(current['transaction_id'])!=current
                or _web_active_resource_inventory(journal)!={k:v for k,v in inventory.items() if k not in extras}):
            raise ValueError('overlapping Web recovery lacks exact ACTIVE predecessor')
        successor=next(iter(extras.values()))
        if (successor['prior_sha256']!=journal['candidate_sha256']
                or successor['candidate_sha256']==journal['candidate_sha256']
                or ('certificate_successor' in successor and successor['certificate_successor']['prior_plan_digest']!=current['plan_digest'])
                or ('port_finalization_successor' in successor and successor['port_finalization_successor']['prior_plan_digest']!=current['plan_digest'])
                or ('rollback_publication_successor' in successor and successor['rollback_publication_successor']['prior_plan_digest']!=current['plan_digest'])
                or any(os.fsencode(p) in observed for p in _web_resource_paths(successor))):
            raise ValueError('overlapping Web recovery successor is not proven unpublished')
        return current,successor
    if len(inventory)<=1:
        return next(iter(inventory.values()),None),None
    raise ValueError('overlapping Web recovery lacks exact ACTIVE predecessor')


def _web_resource_paths(record):
    paths={record['material_dir'],*record['files'],*record['sockets'],
           _record_web_tls_socket(record)}
    if record['pending'] is not None:
        paths.add(record['pending']['path'])
    return paths


def _web_resource_paths_absent(record):
    paths=_web_resource_paths(record)
    with open('/proc/net/unix',encoding='ascii') as table:
        live={parts[7] for parts in (line.split() for line in table) if len(parts)==8}
    return not paths&live and not any(os.path.lexists(p) for p in paths)


def _recover_unpublished_web_successor_locked(base,journal,inventory,observed,*,
                                                installed_generation=None,prestart_identity=None):
    """Reduce an interrupted unpublished stage under the existing lifecycle lock.

    This does not resume the predecessor or release any lease. Installed
    prestart may discard a proven unpublished stage before the master starts;
    live recovery requires the exact current native owner. Across reboot,
    absence is evidence only: never unlink a newly created resource.
    """
    from frp_control_locks import ExclusiveFileLock
    predecessor,successor=_recovery_web_resource_pair(base,journal,inventory,observed)
    if successor is None:
        return inventory
    path=(NativeSystemdFrontendIdentity.CONFIG if base==Path('/') else
          base/'etc/drlink/frontend.conf')
    prior_boot=base==Path('/') and successor.get('boot_id')!=_native_boot_id()
    def current():
        if (_read_web_resource_inventory(base)!=inventory
                or _read_private_relay_frontend_journal(base)!=journal
                or path.read_bytes()!=observed):
            raise ValueError('overlapping Web recovery evidence changed')
        if base==Path('/'):
            if prestart_identity is not None:
                if installed_generation is not None or _installed_frontend_prestart_identity()!=prestart_identity:
                    raise ValueError('overlapping Web prestart identity changed')
            else:
                if type(installed_generation) is not NativeInstalledRelayFrontendGeneration:
                    raise ValueError('overlapping Web recovery requires native owner')
                _installed_control_transaction_owner(base,installed_generation.reload_exact,
                                                     installed_generation.verify_exact)
            if prior_boot:
                if not _installed_reboot_resources_absent(successor):
                    raise ValueError('prior-boot successor absence unconfirmed')
            elif installed_generation is not None:
                _installed_web_resource_owner(base,successor,installed_generation)
        elif prestart_identity is not None or installed_generation is not None:
            raise ValueError('isolated Web recovery cannot use installed authority')
    # Serialize the complete cleanup and ledger CAS against resource writers.
    with ExclusiveFileLock(_web_resource_record_path(base).with_suffix('.json.lock')):
        current()
        if not prior_boot:
            _remove_retired_web_resources(base,successor,observed)
        current()
        if not _web_resource_paths_absent(successor):
            raise ValueError('unpublished successor resource absence unconfirmed')
        remaining={k:v for k,v in inventory.items() if k!=successor['transaction_id']}
        _write_web_resource_inventory(base,remaining)
    return remaining


def _record_web_tls_socket(record):
    from frp_frontend import native_web_tls_socket_path
    return native_web_tls_socket_path(record['directory'],socket_generation=record.get('socket_generation'))


def _installed_reboot_resources_absent(record):
    """Only prior-boot ephemeral resources with independently proven absence.

    Missing old inodes are not sufficient on the same boot. Never remove a
    path to manufacture absence, even if the new inode resembles the old one.
    """
    _validate_web_resource_record(Path('/'),record)
    boot=_native_boot_id()
    if not record.get('boot_id') or record['boot_id']==boot:
        return False
    directory=Path(record['directory'])
    material=Path(record['material_dir'])
    paths={material,*(Path(name) for name in record['files']),
           *(Path(name) for name in record['sockets']),Path(_record_web_tls_socket(record))}
    if record['pending'] is not None:
        paths.add(Path(record['pending']['path']))
    for path in paths:
        if path.resolve(strict=False)!=path:
            return False
        from frp_control_locks import lstat_if_present
        if lstat_if_present(path) is not None:
            return False
    with open('/proc/net/unix',encoding='ascii') as table:
        live={parts[7] for parts in (line.split() for line in table) if len(parts)==8}
    return not ({str(p) for p in paths}&live) and _native_boot_id()==boot


def _recover_unapplied_web_resource_record(base,record,observed,*,installed_generation=None):
    """Reap an unpublished stage only; never infer ownership of an intent.

    Called under the existing lifecycle lock after lease quarantine. A
    missing pending path is harmless; a present unreceipted path is not
    safe to remove. Applied/unknown configurations remain quarantined.
    """
    from frp_control_locks import fsync_dir
    prior_boot=False
    if base==Path('/'):
        if type(installed_generation) is not NativeInstalledRelayFrontendGeneration:
            raise ValueError('unpublished recovery requires exact installed owner')
        prior_boot=bool(record.get('boot_id') and _installed_reboot_resources_absent(record))
        if prior_boot:
            _installed_control_transaction_owner(base,installed_generation.reload_exact,installed_generation.verify_exact)
        else:
            _installed_web_resource_owner(base,record,installed_generation)
        if installed_generation.path.read_bytes()!=observed:
            raise ValueError('installed unpublished generation changed')
    if (_read_private_relay_frontend_journal(base) is not None
            or hashlib.sha256(observed).hexdigest()!=record['prior_sha256']
            or _web_frontend_marker(observed) is not None
            or _read_web_resource_record(base)!=record):
        raise ValueError('web resource generation is not proven unpublished')
    if not prior_boot:
        _remove_retired_web_resources(base,record,observed)
    if base==Path('/'):
        if prior_boot:
            if not _installed_reboot_resources_absent(record):
                raise ValueError('prior boot resource absence changed')
            _installed_control_transaction_owner(base,installed_generation.reload_exact,installed_generation.verify_exact)
        else:
            _installed_web_resource_owner(base,record,installed_generation)
    _clear_web_resource_record(base,record['digest'])


def _remove_retired_web_resources(base,record,observed):
    # Only called under lifecycle lock after unpublished proof or exact
    # non-Web generation retirement. This helper never clears evidence.
    from frp_control_locks import fsync_dir
    _validate_web_resource_record(base,record)
    directory=Path(record['directory'])
    material=Path(record['material_dir'])
    def lookup(path):
        try:
            return path.lstat()
        except FileNotFoundError:
            return None
    def exact_dir(path,identity,uid):
        info=lookup(path)
        return (info is not None and stat.S_ISDIR(info.st_mode)
                and path.resolve(strict=True)==path and [info.st_dev,info.st_ino]==identity
                and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700)
    if not exact_dir(directory,record['directory_identity'],record['worker_uid']):
        raise ValueError('web resource socket directory changed')
    pending=record['pending']
    if pending is not None and lookup(Path(pending['path'])) is not None:
        raise ValueError('unreceipted web resource creation; quarantine retained')
    # The prior config must not name any staged material or sockets,
    # including the exact future Nginx-owned TLS termination listener.
    termination=Path(_record_web_tls_socket(record))
    if any(os.fsencode(path) in observed for path in (str(material),*record['sockets'],str(termination))):
        raise ValueError('prior frontend references staged web resource')
    if lookup(termination) is not None:
        raise ValueError('unreceipted web termination socket; quarantine retained')
    with open('/proc/net/unix',encoding='ascii') as table:
        live={parts[7] for parts in (line.split() for line in table) if len(parts)==8}
    pending_socket={pending['path']} if pending is not None and pending['kind']=='socket' else set()
    if (set(record['sockets'])|pending_socket|{str(termination)})&live:
        raise ValueError('staged web kernel listener still live')
    material_info=lookup(material)
    if material_info is not None:
        if not exact_dir(material,record['material_identity'],os.geteuid()):
            raise ValueError('web resource material directory changed')
        if {str(p) for p in material.iterdir()}-set(record['files']):
            raise ValueError('unreceipted web material entry; quarantine retained')
    def assert_owned(path,identity,kind):
        info=lookup(path)
        if info is None:
            return False
        if (not kind(info.st_mode) or [info.st_dev,info.st_ino]!=identity
                or path.resolve(strict=True)!=path):
            raise ValueError('web resource path replaced')
        return True
    # Validate every retained object before removing any of them. Missing
    # objects are allowed for restart after a partially completed cleanup.
    for name,identity in record['sockets'].items():
        assert_owned(Path(name),identity,stat.S_ISSOCK)
    for name,identity in record['files'].items():
        path=Path(name)
        if assert_owned(path,identity[:2],stat.S_ISREG):
            info=path.lstat()
            if (info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600
                    or hashlib.sha256(path.read_bytes()).hexdigest()!=identity[2]):
                raise ValueError('web resource material changed')
    for name,identity in record['sockets'].items():
        path=Path(name)
        if assert_owned(path,identity,stat.S_ISSOCK):
            path.unlink()
    for name,identity in record['files'].items():
        path=Path(name)
        if assert_owned(path,identity[:2],stat.S_ISREG):
            path.unlink()
    if material_info is not None:
        if not exact_dir(material,record['material_identity'],os.geteuid()):
            raise ValueError('web resource material directory replaced')
        material.rmdir()
    if not fsync_dir(directory) or not fsync_dir(material.parent):
        raise OSError('web resource cleanup durability unavailable')
    if (lookup(material) is not None or any(lookup(Path(p)) is not None for p in record['sockets'])
            or _read_web_resource_record(base,record['transaction_id']) not in (None,record)):
        raise ValueError('web resource cleanup unconfirmed')


def _store_private_relay_frontend_journal(base,record):
    path=_private_relay_frontend_journal_path(base)
    raw=json.dumps(record,sort_keys=True,separators=(',',':')).encode('utf-8')
    if len(raw)>8*1024*1024:
        raise ValueError('private relay frontend recovery journal exceeds bound')
    if path.is_symlink():
        raise ValueError('unsafe private relay frontend recovery journal')
    _write_private_relay_frontend_file(path,raw)


def _validate_web_worker_receipt(receipt):
    """Validate a cohort receipt independently of its journal position."""
    if (not isinstance(receipt,dict) or set(receipt)!={
                'boot_id','prior_sha256','candidate_sha256','workers','started_ns','deadline_ns'}
            or not all(isinstance(receipt[k],str) and re.fullmatch(r'[0-9a-f]{64}',receipt[k])
                       for k in ('prior_sha256','candidate_sha256'))
            or receipt['prior_sha256']==receipt['candidate_sha256']
            or not isinstance(receipt['boot_id'],str)
            or not re.fullmatch(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}',receipt['boot_id'])
            or receipt['boot_id']=='00000000-0000-0000-0000-000000000000'
            or type(receipt['started_ns']) is not int or type(receipt['deadline_ns']) is not int
            or not 0<receipt['started_ns']<receipt['deadline_ns']
            or not isinstance(receipt['workers'],list) or not 1<=len(receipt['workers'])<=256):
        raise ValueError('invalid Web worker predecessor receipt')
    from frp_frontend import remote_service_idle_timeout_seconds
    duration,remainder=divmod(receipt['deadline_ns']-receipt['started_ns'],10**9)
    if remainder:
        raise ValueError('invalid Web worker drain duration')
    remote_service_idle_timeout_seconds({'remote_service_idle_timeout_seconds':duration})
    workers=receipt['workers']
    if (any(not isinstance(w,list) or len(w)!=2 or type(w[0]) is not int or w[0]<=1
            or not isinstance(w[1],str) or not re.fullmatch(r'[0-9]+',w[1])
            for w in workers)
            or len({w[0] for w in workers})!=len(workers) or workers!=sorted(workers)):
        raise ValueError('invalid Web worker predecessor identity')
    return receipt


def _validate_web_promotion_journal(record):
    """Exact paired transport change, not a lease or scheduler grant.

    Retiring journals retain the original intent and both control reviews
    for negative proof; neither recovery branch can manufacture a new
    serving selection.
    """
    import frp_frontend as frontend
    intent=record['promotion_intent']
    frontend._validate_web_relay_promotion_intent_shape(intent)
    snapshot=record['resource_record']
    prior=record['web_predecessor']
    before=prior['review']
    if (record['schema_version']!=3
            or intent['transaction_id']!=snapshot['transaction_id']
            or intent['prior_sha256']!=snapshot['prior_sha256']
            or intent['candidate_sha256']!=snapshot['candidate_sha256']
            or intent['previous_web_digest']!=_web_frontend_review_digest(before)):
        raise ValueError('Web promotion journal resource intent mismatch')
    phase=record['resource_phase']
    if phase in ('APPLYING','ACTIVE'):
        after=record['current_web_review']
        controls=record['current_reviews']
        if (record['previous_web_review']!=before or record['previous_reviews']!=controls
                or record['previous_sha256']!=intent['prior_sha256']
                or record['candidate_sha256']!=intent['candidate_sha256']):
            raise ValueError('Web promotion journal predecessor mismatch')
    elif phase=='RETIRING':
        matches=[w for w in record['retired_web_reviews']
                 if _web_frontend_review_digest(w)==intent['current_web_digest']]
        if len(matches)!=1 or before not in record['retired_web_reviews']:
            raise ValueError('Web promotion retirement review missing')
        after=matches[0]
        # A repeated recovery may already have clean bytes. Preserve the
        # original paired controls even then, with no live authority.
        controls=record['promotion_controls']
        if record['previous_web_review'] is not None and (
                record['previous_reviews']!=controls or
                record['previous_web_review'] not in (before,after)):
            raise ValueError('Web promotion retirement controls changed')
    else:
        raise ValueError('invalid Web promotion journal phase')
    if (record['promotion_controls']!=controls or not controls
            or after.get('socket_generation')!=intent['transaction_id']):
        raise ValueError('Web promotion journal review changed')
    anchors=record.get('promotion_serving_anchors')
    _relay_anchor_digest(controls,anchors)
    if phase in ('APPLYING','ACTIVE') and (
            anchors!=_journal_serving_anchors(record,'previous')
            or anchors!=_journal_serving_anchors(record,'current')):
        raise ValueError('Web promotion journal serving anchors changed')
    frontend.validate_web_relay_control_routes(controls,public_host=controls[0]['control_host'],
                                              frontend_port=controls[0]['control_port'],
                                              serving_anchors=anchors)
    owners=frontend.web_relay_serving_control_reviews(controls,serving_anchors=anchors)
    linked=[r for r in controls if 'replacement' in r and r not in owners.values()]
    if len(linked)!=1:
        raise ValueError('Web promotion journal pair unavailable')
    candidate=linked[0]
    owner=candidate['owner_id']
    predecessor=owners[owner]
    if _web_promotion_transport_change(before,after,owner,predecessor['lease_id'],
            candidate['lease_id'])[:2]!=(intent['previous_web_digest'],intent['current_web_digest']):
        raise ValueError('Web promotion journal review digest changed')
    def exact_owners(web,selected):
        return ({(r['owner_id'],r['lease_id'],r['server_epoch']) for r in selected.values()}==
            {(r['owner_id'],r['lease_id'],web['server_epoch']) for r in web['routes']}
            and all(r['server_epoch']==web['server_epoch'] for r in controls))
    if not exact_owners(before,owners):
        raise ValueError('Web promotion predecessor owner coverage changed')
    owners[owner]=candidate
    if not exact_owners(after,owners):
        raise ValueError('Web promotion candidate owner coverage changed')
    return before,after,owners


def _validate_web_worker_overlap(record):
    receipt=_validate_web_worker_receipt(record['worker_predecessor'])
    if (record['schema_version']!=3 or record['resource_phase'] not in ('APPLYING','ACTIVE')
            or (record['previous_web_review'] is not None)!=('web_predecessor' in record)
            or record['retired_web_reviews']
            or not record['previous_reviews'] or not _journal_same_serving_controls(record)
            or record['current_web_review'] is None
            or receipt['prior_sha256']!=record['previous_sha256']
            or receipt['candidate_sha256']!=record['candidate_sha256']
            or record['resource_record'].get('boot_id',receipt['boot_id'])!=receipt['boot_id']):
        raise ValueError('invalid Web worker predecessor receipt')
    return receipt


def _web_certificate_transition_intent(review,cohort,consents,before,after,snapshot,*,
                                       control_reviews,serving_anchors=None):
    """Exact non-secret journal identity for one authorized certificate change.

    Construct from the existing detached resource and complete live-owner
    consent set, not from an HTTP request or a replacement transport pair.
    The receipt is recovery evidence, not a serving lease or an ACTIVE proof.
    """
    import frp_frontend as frontend
    from copy import deepcopy
    if (review['digest']!=frontend._web_ingress_digest({k:v for k,v in review.items() if k!='digest'})
            or review['prior']['digest']!=before['plan_digest']
            or review['successor']['digest']!=after['plan_digest']
            or cohort['certificate_review_digest']!=review['digest']):
        raise ValueError('certificate transition detached review changed')
    authority={'lease_set':cohort,'candidate_sha256':snapshot['candidate_sha256']}
    authorization=frontend.assert_web_certificate_successor_consents(authority,consents)
    result={'schema_version':1,'scope_id':review['scope_id'],'base_revision':review['base_revision'],
        'candidate_revision':review['candidate_revision'],'affected_publications':review['affected_publications'],
        'cohort':cohort,'consents':consents,'authorization':authorization,
        'control_reviews':control_reviews,'serving_anchors':serving_anchors,
        'prior_web_review':before,'current_web_digest':_web_frontend_review_digest(after),
        'transaction_id':snapshot['transaction_id'],'prior_sha256':snapshot['prior_sha256'],
        'candidate_sha256':snapshot['candidate_sha256']}
    result=deepcopy(result)
    result['digest']=frontend._web_ingress_digest(result)
    _validate_web_certificate_transition_intent(result,snapshot,after)
    return result


def _validate_web_certificate_transition_intent(intent,snapshot,web):
    """Validate a self-contained exact certificate journal receipt.

    This also works for a retained predecessor during cold retirement. No
    replay, authorization reconstruction, key material or live DB access.
    """
    import frp_frontend as frontend
    fields={'schema_version','scope_id','base_revision','candidate_revision','affected_publications',
        'cohort','consents','authorization','control_reviews','serving_anchors',
        'prior_web_review','current_web_digest',
        'transaction_id','prior_sha256','candidate_sha256','digest'}
    def digest(v):
        return isinstance(v,str) and re.fullmatch(r'[0-9a-f]{64}',v) is not None
    if (not isinstance(intent,dict) or set(intent)!=fields
            or type(intent['schema_version']) is not int or intent['schema_version']!=1
            or not all(digest(intent[k]) for k in ('scope_id','base_revision','candidate_revision',
                'prior_sha256','candidate_sha256','current_web_digest','digest'))
            or intent['digest']!=frontend._web_ingress_digest({k:v for k,v in intent.items() if k!='digest'})
            or intent['base_revision']==intent['candidate_revision']
            or any(intent[k]!=snapshot[k] for k in ('transaction_id','prior_sha256','candidate_sha256'))
            or not isinstance(snapshot.get('certificate_successor'),dict)
            or not isinstance(intent['affected_publications'],list) or not intent['affected_publications']
            or len(intent['affected_publications'])>256):
        raise ValueError('invalid certificate transition journal intent')
    cohort=intent['cohort']
    cohort_fields={'schema_version','state','certificate_review_digest','prior_plan_digest',
        'successor_plan_digest','lease_digests','lease_identities','binding_digest','digest'}
    if (not isinstance(cohort,dict) or set(cohort)!=cohort_fields
            or type(cohort['schema_version']) is not int or cohort['schema_version']!=1
            or cohort['state']!='NOT_ACTIVE'
            or not all(digest(cohort[k]) for k in ('certificate_review_digest','prior_plan_digest',
                'successor_plan_digest','binding_digest','digest'))
            or cohort['digest']!=frontend._web_ingress_digest({k:v for k,v in cohort.items() if k!='digest'})
            or cohort['prior_plan_digest']==cohort['successor_plan_digest']
            or not isinstance(cohort['lease_identities'],dict) or not isinstance(cohort['lease_digests'],dict)
            or not 1<=len(cohort['lease_digests'])<=256
            or set(cohort['lease_identities'])!=set(cohort['lease_digests'])
            or any(not isinstance(lid,str) or not re.fullmatch(r'[0-9a-f]{32}',lid) or not digest(d)
                   for lid,d in cohort['lease_digests'].items())
            or snapshot['certificate_successor']!={'review_digest':cohort['certificate_review_digest'],
                'prior_plan_digest':cohort['prior_plan_digest'],'lease_set_digest':cohort['digest']}
            or snapshot['plan_digest']!=cohort['successor_plan_digest']):
        raise ValueError('certificate transition cohort identity changed')
    before=intent['prior_web_review']
    _web_frontend_review_digest(before)
    if (_web_frontend_review_digest(web)!=intent['current_web_digest']
            or before['plan_digest']!=cohort['prior_plan_digest']
            or web['plan_digest']!=cohort['successor_plan_digest']
            or web.get('socket_generation')!=snapshot['transaction_id']
            or not before.get('socket_generation') or before['socket_generation']==web['socket_generation']
            or {k:v for k,v in before.items() if k not in ('plan_digest','socket_generation','routes')}!=
               {k:v for k,v in web.items() if k not in ('plan_digest','socket_generation','routes')}):
        raise ValueError('certificate transition changed Web topology')
    old={r['publication_id']:r for r in before['routes']}
    new={r['publication_id']:r for r in web['routes']}
    if set(old)!=set(new):
        raise ValueError('certificate transition changed Web publication set')
    affected=[]
    owners={}
    bindings={}
    for rid,prior in old.items():
        successor=new[rid]
        lid=prior['lease_id']
        owner=prior['owner_id']
        if lid in owners and owners[lid]!=owner:
            raise ValueError('certificate transition conflicting lease owner')
        owners[lid]=owner
        bindings[rid]={'owner_id':owner,'generation':prior['generation'],'proxy_name':prior['proxy_name'],
            'selector_digest':prior['selector_digest'],'address':'127.0.0.1','port':prior['relay_port']}
        cert=prior['certificate']
        if cert is None or cert['scope_id']!=intent['scope_id']:
            if prior!=successor:
                raise ValueError('certificate transition changed unrelated route')
            continue
        if (successor['certificate'] is None or successor['certificate']['scope_id']!=intent['scope_id']
                or {k:v for k,v in prior.items() if k!='certificate'}!=
                   {k:v for k,v in successor.items() if k!='certificate'}):
            raise ValueError('certificate transition changed route authority')
        affected.append(rid)
    if (sorted(affected)!=intent['affected_publications'] or not affected
            or frontend._web_ingress_digest(bindings)!=cohort['binding_digest']
            or set(owners)!=set(cohort['lease_identities']) or len(set(owners.values()))!=len(owners)):
        raise ValueError('certificate transition incomplete serving authority')
    for lid,owner in owners.items():
        identity=cohort['lease_identities'][lid]
        if (not isinstance(identity,dict) or set(identity)!={'owner_id','scope_digest','server_epoch'}
                or identity['owner_id']!=owner or identity['server_epoch']!=web['server_epoch']
                or not digest(identity['scope_digest'])):
            raise ValueError('certificate transition lease identity changed')
    controls=intent['control_reviews']
    anchors=intent['serving_anchors']
    _relay_frontend_review_digest(controls)
    _relay_anchor_digest(controls,anchors)
    selected=frontend.web_relay_serving_control_reviews(controls,serving_anchors=anchors)
    if (len(controls)!=len(selected) or len(selected)!=len(owners)
            or {r['lease_id']:{k:r[k] for k in ('owner_id','server_epoch','scope_digest')}
                for r in selected.values()}!=cohort['lease_identities']):
        raise ValueError('certificate transition settled control authority changed')
    expected=frontend.assert_web_certificate_successor_consents(
        {'lease_set':cohort,'candidate_sha256':snapshot['candidate_sha256']},intent['consents'])
    if intent['authorization']!=expected:
        raise ValueError('certificate transition complete authorization changed')
    return intent


def _validate_web_certificate_transition_commit(commit,intent):
    from frp_frontend import _validate_web_relay_promotion_commit
    return _validate_web_relay_promotion_commit(commit,intent)


def _validate_port_finalization_snapshot_commit(record,snapshot):
    import frp_frontend as frontend
    if "port_finalization_successor" not in snapshot:
        if "port_finalization_transition" in record or "port_finalization_commit" in record:
            raise ValueError("unexpected Port finalization journal authority")
        return None
    transition=record.get("port_finalization_transition")
    if not isinstance(transition,dict):
        raise ValueError("Port finalization journal intent missing")
    frontend._validate_port_finalization_native_intent(transition,transition["review"],transition["consents"],
        snapshot=snapshot)
    commit=frontend._validate_web_relay_commit_receipt(record.get("port_finalization_commit"),transition["digest"])
    if commit["boot_id"]!=transition["absence"]["boot_id"]:
        raise ValueError("Port finalization commit boot changed")
    return commit


def _validate_rollback_publication_snapshot_commit(record,snapshot):
    import frp_frontend as frontend
    if "rollback_publication_successor" not in snapshot:
        if "rollback_publication_transition" in record or "rollback_publication_commit" in record:
            raise ValueError("unexpected rollback publication journal authority")
        return None
    transition=record.get("rollback_publication_transition")
    if not isinstance(transition,dict):
        raise ValueError("rollback publication journal intent missing")
    frontend._validate_rollback_publication_native_intent(transition,transition["review"],transition["consents"],
        snapshot=snapshot)
    commit=frontend._validate_web_relay_commit_receipt(record.get("rollback_publication_commit"),transition["digest"])
    if commit["boot_id"]!=transition["native_proof"]["boot_id"]:
        raise ValueError("rollback publication commit boot changed")
    return commit


def _web_resource_review_matches(snapshot,web,certificate_transition=None,port_finalization_transition=None,
                                 rollback_publication_transition=None):
    from frp_frontend import native_ingress_socket_path
    if web is None:
        return False
    if 'certificate_successor' in snapshot:
        if certificate_transition is None:
            return False
        if _web_frontend_review_digest(web)!=certificate_transition['current_web_digest']:
            return False
        _validate_web_certificate_transition_intent(certificate_transition,snapshot,web)
    elif certificate_transition is not None:
        return False
    if "port_finalization_successor" in snapshot:
        if port_finalization_transition is None or web!=port_finalization_transition.get("after"):
            return False
        import frp_frontend as frontend
        frontend._validate_port_finalization_native_intent(port_finalization_transition,
            port_finalization_transition["review"],port_finalization_transition["consents"],snapshot=snapshot)
    elif port_finalization_transition is not None:
        return False
    if "rollback_publication_successor" in snapshot:
        if rollback_publication_transition is None or web!=rollback_publication_transition.get("after"):
            return False
        import frp_frontend as frontend
        frontend._validate_rollback_publication_native_intent(rollback_publication_transition,
            rollback_publication_transition["review"],rollback_publication_transition["consents"],snapshot=snapshot)
    elif rollback_publication_transition is not None:
        return False
    return (web['plan_digest']==snapshot['plan_digest']
            and web.get('socket_generation')==snapshot.get('socket_generation')
            and set(snapshot['sockets'])=={native_ingress_socket_path(snapshot['directory'],r,
                socket_generation=web.get('socket_generation')) for r in web['routes']})


def _validate_web_termination_receipt(web,identity,*,required):
    needs=any(r['tls_mode']=='server' for r in web['routes'])
    if (identity is None and needs and required or identity is not None and (
            not needs or not isinstance(identity,list) or len(identity)!=2
            or any(type(v) is not int or v<0 for v in identity))):
        raise ValueError('invalid web termination socket receipt')


def _validate_web_journal_predecessor(base,record,snapshot):
    """Bind a published predecessor independently of its successor."""
    prior=record['web_predecessor']
    if (not isinstance(prior,dict) or set(prior)-{'scheduler_drained','certificate_transition','certificate_commit','port_finalization_transition','port_finalization_commit','rollback_publication_transition','rollback_publication_commit'}!={
            'resource_record','review','termination_identity','reaped'}
            or type(prior['reaped']) is not bool
            or 'scheduler_drained' in prior and prior['scheduler_drained'] is not True):
        raise ValueError('invalid Web predecessor journal receipt')
    old=_validate_web_resource_record(base,prior['resource_record'])
    web=prior['review']
    _web_frontend_review_digest(web)
    if (old['phase']!='STAGED' or old['pending'] is not None
            or not _web_resource_review_matches(old,web,prior.get('certificate_transition'),prior.get('port_finalization_transition'),prior.get('rollback_publication_transition'))
            or old['candidate_sha256']!=snapshot['prior_sha256']
            or old['transaction_id']==snapshot['transaction_id']):
        raise ValueError('invalid Web predecessor journal binding')
    _validate_web_resource_inventory(base,{old['transaction_id']:old,
                                            snapshot['transaction_id']:snapshot})
    if 'certificate_successor' in old:
        _validate_web_certificate_transition_commit(prior.get('certificate_commit'),prior['certificate_transition'])
    elif 'certificate_transition' in prior or 'certificate_commit' in prior:
        raise ValueError('unexpected certificate predecessor authority')
    _validate_port_finalization_snapshot_commit(prior,old)
    _validate_rollback_publication_snapshot_commit(prior,old)
    _validate_web_termination_receipt(web,prior['termination_identity'],required=True)
    actual=_read_web_resource_record(base,old['transaction_id'])
    phase=record['resource_phase']
    if (actual is not None and actual!=old
            or actual is None and not prior['reaped'] and phase!='RETIRING'
            or prior['reaped'] and not _web_resource_paths_absent(old)):
        raise ValueError('Web predecessor durable resource binding mismatch')
    if phase in ('APPLYING','ACTIVE'):
        current=record['current_web_review']
        if (record['previous_web_review']!=web or record['previous_sha256']!=old['candidate_sha256']
                or not record['previous_reviews'] or not _journal_same_serving_controls(record)
                or current is None or current.get('socket_generation')==web.get('socket_generation')
                or ('promotion_intent' not in record and 'certificate_transition' not in record
                    and 'port_finalization_transition' not in record and 'rollback_publication_transition' not in record and
                    {k:v for k,v in current.items() if k!='socket_generation'}!={
                    k:v for k,v in web.items() if k!='socket_generation'})
                or record['retired_web_reviews'] or phase=='APPLYING' and prior['reaped']):
            raise ValueError('Web successor changed predecessor scope')
    elif phase!='RETIRING' or web not in record['retired_web_reviews']:
        raise ValueError('Web predecessor retirement review missing')
    return prior


def _retained_web_snapshots(record):
    """Published resource snapshots, including the immediate predecessor."""
    history=[entry['web'] for entry in record.get('retained_predecessors',[])
             if entry['web'] is not None]
    if 'web_predecessor' in record:
        history.append(record['web_predecessor'])
    return history


def _web_active_resource_inventory(journal):
    if journal is None or journal['schema_version']!=3 or journal['resource_phase']!='ACTIVE':
        raise ValueError('Web successor requires exact ACTIVE journal')
    current=journal['resource_record']
    if 'certificate_successor' in current and 'certificate_commit' not in journal:
        raise ValueError('certificate generation requires committed serving authority')
    if "port_finalization_successor" in current and "port_finalization_commit" not in journal:
        raise ValueError("Port finalization generation requires committed serving authority")
    if "rollback_publication_successor" in current and "rollback_publication_commit" not in journal:
        raise ValueError("rollback publication generation requires committed serving authority")
    records={current['transaction_id']:current}
    for prior in _retained_web_snapshots(journal):
        if prior['reaped']:
            continue
        if prior.get('scheduler_drained') is not True:
            raise ValueError('Web predecessor scheduler has not drained')
        old=prior['resource_record']
        if old['transaction_id'] in records:
            raise ValueError('duplicate Web predecessor ownership')
        records[old['transaction_id']]=old
    return records


def _web_worker_receipts(journal):
    return [entry['worker'] for entry in journal.get('retained_predecessors',[])] + (
        [journal['worker_predecessor']] if 'worker_predecessor' in journal else [])


def _web_next_retained_chain(journal,generation):
    """Carry the exact historical chain, not an arbitrary live process set."""
    from copy import deepcopy
    from drlink_frpc_supervisor import process_start
    receipts=_web_worker_receipts(journal)
    all_reaped=all(p['reaped'] for p in _retained_web_snapshots(journal))
    if all_reaped and not any(frontend_worker_live(tuple(w)) for r in receipts for w in r['workers']):
        return []
    if not receipts or 'worker_predecessor' not in journal:
        raise ValueError('retained Web ownership lacks worker receipt')
    if ('web_predecessor' in journal and not journal['web_predecessor']['reaped']
            and journal['web_predecessor'].get('scheduler_drained') is not True):
        raise ValueError('Web predecessor scheduler has not drained')
    entries=deepcopy(journal.get('retained_predecessors',[]))
    entries.append({'worker':deepcopy(journal['worker_predecessor']),
                    'web':deepcopy(journal.get('web_predecessor'))})
    if len(entries)>_WEB_RETAINED_LIMIT:
        raise ValueError('retained Web generation capacity exhausted')
    live={tuple(w) for r in receipts for w in r['workers']
          if frontend_worker_live(tuple(w))}
    if live and (generation._worker_overlap!=journal.get('worker_predecessor')
                 or getattr(generation,'_retained_worker_overlaps',[])!=receipts[:-1]
                 or not live<=generation.previous_workers):
        raise ValueError('retained Web runtime ownership unavailable')
    return entries


def _validate_retained_predecessors(base,record):
    """Historical cohorts are immutable recovery evidence, not admission grants.

    Old control-only workers can have no Web snapshot (first receipt only).
    Web snapshots bind the exact prior generation and its distinct paths.
    A historical generation must never alias a later PID/start or resource.
    """
    entries=record['retained_predecessors']
    if (not isinstance(entries,list) or not 1<=len(entries)<=_WEB_RETAINED_LIMIT
            or 'web_predecessor' not in record
            or record['resource_phase'] in ('APPLYING','ACTIVE') and 'worker_predecessor' not in record):
        raise ValueError('invalid retained Web generation chain')
    previous=None
    workers=set()
    boot=None
    snapshots={}
    immediate=record['web_predecessor']
    for index,entry in enumerate(entries):
        if not isinstance(entry,dict) or set(entry)!={'worker','web'}:
            raise ValueError('invalid retained Web cohort entry')
        receipt=_validate_web_worker_receipt(entry['worker'])
        identities={tuple(w) for w in receipt['workers']}
        if (workers&identities or boot is not None and receipt['boot_id']!=boot
                or previous is not None and (previous['candidate_sha256']!=receipt['prior_sha256']
                    or previous['started_ns']>=receipt['started_ns'])):
            raise ValueError('invalid retained Web cohort chain')
        workers.update(identities)
        boot=receipt['boot_id']
        prior_receipt=previous
        previous=receipt
        web=entry['web']
        if web is None:
            if index!=0:
                raise ValueError('control-only cohort must precede Web generations')
            continue
        if (not isinstance(web,dict) or set(web)-{'scheduler_drained','certificate_transition','certificate_commit','port_finalization_transition','port_finalization_commit','rollback_publication_transition','rollback_publication_commit'}!={
                'resource_record','review','termination_identity','reaped'}
                or type(web['reaped']) is not bool
                or web.get('scheduler_drained') is not True and not web['reaped']):
            raise ValueError('invalid retained Web resource receipt')
        snapshot=_validate_web_resource_record(base,web['resource_record'])
        _web_frontend_review_digest(web['review'])
        _validate_web_termination_receipt(web['review'],web['termination_identity'],required=True)
        if (snapshot['phase']!='STAGED' or snapshot['pending'] is not None
                or snapshot['candidate_sha256']!=receipt['prior_sha256']
                or prior_receipt is not None and snapshot['prior_sha256']!=prior_receipt['prior_sha256']
                or snapshot.get('boot_id',boot)!=boot
                or not _web_resource_review_matches(snapshot,web['review'],web.get('certificate_transition'),web.get('port_finalization_transition'),web.get('rollback_publication_transition'))
                or snapshot['transaction_id'] in snapshots):
            raise ValueError('invalid retained Web resource binding')
        if 'certificate_successor' in snapshot:
            _validate_web_certificate_transition_commit(web.get('certificate_commit'),web['certificate_transition'])
        elif 'certificate_transition' in web or 'certificate_commit' in web:
            raise ValueError('unexpected retained certificate authority')
        _validate_port_finalization_snapshot_commit(web,snapshot)
        _validate_rollback_publication_snapshot_commit(web,snapshot)
        actual=_read_web_resource_record(base,snapshot['transaction_id'])
        if (actual is not None and actual!=snapshot
                or actual is None and not web['reaped'] and record['resource_phase']!='RETIRING'
                or web['reaped'] and not _web_resource_paths_absent(snapshot)
                or record['resource_phase']=='RETIRING' and web['review'] not in record['retired_web_reviews']):
            raise ValueError('retained Web resource ownership changed')
        snapshots[snapshot['transaction_id']]=snapshot
    old=immediate['resource_record']
    current=record['resource_record']
    if (previous['candidate_sha256']!=old['candidate_sha256']
            or previous['prior_sha256']!=old['prior_sha256']
            or old.get('boot_id',boot)!=boot or current.get('boot_id',boot)!=boot):
        raise ValueError('retained Web chain does not reach immediate predecessor')
    if 'worker_predecessor' in record:
        last=record['worker_predecessor']
        if (last['boot_id']!=boot or previous['started_ns']>=last['started_ns']
                or workers&{tuple(w) for w in last['workers']}):
            raise ValueError('retained Web cohort overlaps current transition')
    for snapshot in (old,current):
        if snapshot['transaction_id'] in snapshots:
            raise ValueError('duplicate retained Web resource generation')
        snapshots[snapshot['transaction_id']]=snapshot
    _validate_web_resource_inventory(base,snapshots)
    return entries


def _read_private_relay_frontend_journal(base):
    import base64
    from frp_frontend import _unique_json
    path=_private_relay_frontend_journal_path(base)
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd,'rb') as handle:
        info=os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)!=0o600:
            raise ValueError('unsafe private relay frontend recovery journal')
        raw=handle.read(8*1024*1024+1)
    if len(raw)>8*1024*1024:
        raise ValueError('private relay frontend recovery journal exceeds bound')
    record=json.loads(raw,object_pairs_hook=_unique_json)
    fields={'schema_version','previous','candidate','previous_sha256','candidate_sha256',
            'previous_reviews','current_reviews'}
    if not isinstance(record,dict) or type(record.get('schema_version')) is not int:
        raise ValueError('invalid private relay frontend recovery journal')
    version=record['schema_version']
    if version in (2,3):
        fields|={'previous_web_review','current_web_review','retired_web_reviews'}
    if version==3:
        fields|={'resource_record','resource_phase','termination_identity'}
        if 'worker_predecessor' in record:
            fields.add('worker_predecessor')
        if 'web_predecessor' in record:
            fields.add('web_predecessor')
        if 'retained_predecessors' in record:
            fields.add('retained_predecessors')
        if 'promotion_intent' in record:
            fields|={'promotion_intent','promotion_controls'}
            if 'promotion_serving_anchors' in record:
                fields.add('promotion_serving_anchors')
        if 'committed_removal' in record:
            fields.add('committed_removal')
        if 'certificate_transition' in record:
            fields.add('certificate_transition')
        if 'certificate_commit' in record:
            fields.add('certificate_commit')
        if "port_finalization_transition" in record:
            fields.add("port_finalization_transition")
        if "port_finalization_commit" in record:
            fields.add("port_finalization_commit")
        if "rollback_publication_transition" in record:
            fields.add("rollback_publication_transition")
        if "rollback_publication_commit" in record:
            fields.add("rollback_publication_commit")
        for side in ('previous','current'):
            key=side+'_serving_anchors'
            if key in record:
                fields.add(key)
                _relay_anchor_digest(record[side+'_reviews'],record[key])
    if version not in (1,2,3) or set(record)!=fields:
        raise ValueError('invalid private relay frontend recovery journal')
    promotion=(_validate_web_promotion_journal(record) if 'promotion_intent' in record else None)
    removal=(_validate_committed_removal_journal(record) if 'committed_removal' in record else None)
    if 'worker_predecessor' in record:
        _validate_web_worker_overlap(record)
    if version in (2,3):
        if version==3:
            snapshot=_validate_web_resource_record(base,record['resource_record'])
            resources=_read_web_resource_record(base,snapshot['transaction_id'])
            if (snapshot['phase']!='STAGED' or snapshot['pending'] is not None
                    or record['resource_phase'] not in ('APPLYING','ACTIVE','RETIRING')
                    or (resources!=snapshot and not (
                        resources is None and record['resource_phase']=='RETIRING'))):
                raise ValueError('web journal durable resource binding mismatch')
            predecessor=(_validate_web_journal_predecessor(base,record,snapshot)
                         if 'web_predecessor' in record else None)
            if 'retained_predecessors' in record:
                _validate_retained_predecessors(base,record)
            certificate_transition=record.get('certificate_transition')
            if 'certificate_successor' in snapshot:
                if (certificate_transition is None or predecessor is None
                        or 'promotion_intent' in record or 'committed_removal' in record
                        or predecessor['review']!=certificate_transition['prior_web_review']):
                    raise ValueError('detached certificate journal requires exact separate authority')
                if record['resource_phase'] in ('APPLYING','ACTIVE'):
                    if ('worker_predecessor' not in record
                            or record['previous_reviews']!=certificate_transition['control_reviews']
                            or record['current_reviews']!=certificate_transition['control_reviews']
                            or _journal_serving_anchors(record,'previous')!=certificate_transition['serving_anchors']
                            or _journal_serving_anchors(record,'current')!=certificate_transition['serving_anchors']):
                        raise ValueError('certificate transition journal control or worker authority changed')
                elif record['previous_reviews'] and (
                        record['previous_reviews']!=certificate_transition['control_reviews']
                        or _journal_serving_anchors(record,'previous')!=certificate_transition['serving_anchors']):
                    raise ValueError('certificate transition retirement control authority changed')
                if 'certificate_commit' in record:
                    if record['resource_phase']=='APPLYING':
                        raise ValueError('certificate commit before native ACTIVE proof')
                    commit=_validate_web_certificate_transition_commit(record['certificate_commit'],certificate_transition)
                    worker=record.get('worker_predecessor')
                    if (snapshot.get('boot_id',commit['boot_id'])!=commit['boot_id']
                            or record['resource_phase']=='ACTIVE' and (worker is None
                                or worker['boot_id']!=commit['boot_id']
                                or {tuple(w) for w in worker['workers']}&{tuple(w) for w in commit['workers']})):
                        raise ValueError('certificate commit native cohort changed')
            elif certificate_transition is not None or 'certificate_commit' in record:
                raise ValueError('unexpected certificate journal authority')
            finalization=record.get("port_finalization_transition")
            if "port_finalization_successor" in snapshot:
                import frp_frontend as frontend
                if (not isinstance(finalization,dict) or predecessor is None
                        or 'promotion_intent' in record or 'committed_removal' in record
                        or predecessor['review']!=finalization.get("before")):
                    raise ValueError("Port finalization journal requires exact predecessor")
                frontend._validate_port_finalization_native_intent(finalization,finalization["review"],
                    finalization["consents"],predecessor=predecessor["resource_record"],snapshot=snapshot)
                if record["resource_phase"] in ("APPLYING","ACTIVE"):
                    if ("worker_predecessor" not in record
                            or record["previous_reviews"]!=finalization["control_reviews"]
                            or record["current_reviews"]!=finalization["control_reviews"]
                            or _journal_serving_anchors(record,"previous")!=finalization["serving_anchors"]
                            or _journal_serving_anchors(record,"current")!=finalization["serving_anchors"]):
                        raise ValueError("Port finalization native control or worker authority changed")
                elif record["previous_reviews"] and (
                        record["previous_reviews"]!=finalization["control_reviews"]
                        or _journal_serving_anchors(record,"previous")!=finalization["serving_anchors"]):
                    raise ValueError("Port finalization retirement control authority changed")
                if "port_finalization_commit" in record:
                    if record["resource_phase"]=="APPLYING":
                        raise ValueError("Port finalization commit before ACTIVE proof")
                    commit=_validate_port_finalization_snapshot_commit(record,snapshot)
                    worker=record.get("worker_predecessor")
                    if (snapshot.get("boot_id",commit["boot_id"])!=commit["boot_id"]
                            or record["resource_phase"]=="ACTIVE" and (worker is None
                                or worker["boot_id"]!=commit["boot_id"]
                                or {tuple(w) for w in worker["workers"]}&{tuple(w) for w in commit["workers"]})):
                        raise ValueError("Port finalization native commit cohort changed")
            elif finalization is not None or "port_finalization_commit" in record:
                raise ValueError("unexpected Port finalization journal authority")
            rollback=record.get("rollback_publication_transition")
            if "rollback_publication_successor" in snapshot:
                import frp_frontend as frontend
                if (not isinstance(rollback,dict) or predecessor is None
                        or any(k in record for k in ('promotion_intent','committed_removal','certificate_transition','port_finalization_transition'))
                        or predecessor['review']!=rollback.get("before")):
                    raise ValueError("rollback publication journal requires exact predecessor")
                frontend._validate_rollback_publication_native_intent(rollback,rollback["review"],
                    rollback["consents"],predecessor=predecessor["resource_record"],snapshot=snapshot)
                if record["resource_phase"] in ("APPLYING","ACTIVE"):
                    if ("worker_predecessor" not in record
                            or record["previous_reviews"]!=rollback["control_reviews"]
                            or _journal_serving_anchors(record,"previous")!=rollback["serving_anchors"]
                            or (record["current_reviews"],_journal_serving_anchors(record,"current"))!=
                                frontend.rollback_publication_native_controls(rollback)):
                        raise ValueError("rollback publication native control or worker authority changed")
                elif record["previous_reviews"]:
                    prior_control=(rollback["control_reviews"],rollback["serving_anchors"])
                    if record["previous_web_review"]==rollback["after"]:
                        prior_control=frontend.rollback_publication_native_controls(rollback)
                    if (record["previous_reviews"],_journal_serving_anchors(record,"previous"))!=prior_control:
                        raise ValueError("rollback publication retirement control authority changed")
                if "rollback_publication_commit" in record:
                    if record["resource_phase"]=="APPLYING":
                        raise ValueError("rollback publication commit before ACTIVE proof")
                    commit=_validate_rollback_publication_snapshot_commit(record,snapshot)
                    worker=record.get("worker_predecessor")
                    if (snapshot.get("boot_id",commit["boot_id"])!=commit["boot_id"]
                            or record["resource_phase"]=="ACTIVE" and (worker is None
                                or worker["boot_id"]!=commit["boot_id"]
                                or {tuple(w) for w in worker["workers"]}&{tuple(w) for w in commit["workers"]})):
                        raise ValueError("rollback publication native commit cohort changed")
            elif rollback is not None or "rollback_publication_commit" in record:
                raise ValueError("unexpected rollback publication journal authority")
            if record['resource_phase'] in ('APPLYING','ACTIVE'):
                web=record['current_web_review']
                if (not _web_resource_review_matches(snapshot,web,certificate_transition,finalization,rollback)
                        or snapshot['prior_sha256']!=record['previous_sha256']
                        or snapshot['candidate_sha256']!=record['candidate_sha256']
                        or (record['previous_web_review'] is not None)!=(predecessor is not None)):
                    raise ValueError('web journal initial generation mismatch')
            else:
                if (record['current_web_review'] is not None
                        or not any(_web_resource_review_matches(snapshot,w,certificate_transition,finalization,rollback)
                                   for w in record['retired_web_reviews'])):
                    raise ValueError('web journal retirement identity mismatch')
            all_reviews=[w for w in (record['previous_web_review'],record['current_web_review'],
                                      *record['retired_web_reviews']) if w is not None]
            matching=[w for w in all_reviews if _web_resource_review_matches(snapshot,w,certificate_transition,finalization,rollback)]
            if (not matching or any(
                    not _web_resource_review_matches(snapshot,w,certificate_transition,finalization,rollback)
                    and not any(w==old['review'] for old in _retained_web_snapshots(record))
                    for w in all_reviews if predecessor is not None
                    or w['plan_digest']==snapshot['plan_digest'])):
                raise ValueError('web journal resource route set mismatch')
            termination=record['termination_identity']
            if record['resource_phase']=='ACTIVE' and record['retired_web_reviews']:
                raise ValueError('active web journal lacks exact generation receipt')
            for web in matching:
                _validate_web_termination_receipt(web,termination,
                    required=record['resource_phase']=='ACTIVE')
        else:
            resources=_read_web_resource_record(base)
            if resources is not None:
                web=record['current_web_review']
                if ('certificate_successor' in resources or 'port_finalization_successor' in resources or 'rollback_publication_successor' in resources or resources['phase']!='STAGED' or resources['pending'] is not None
                        or resources['prior_sha256']!=record['previous_sha256']
                        or resources['candidate_sha256']!=record['candidate_sha256']
                        or web is None or resources['plan_digest']!=web['plan_digest']
                        or resources.get('socket_generation')!=web.get('socket_generation')):
                    raise ValueError('web journal/resource generation mismatch')
        retired=record['retired_web_reviews']
        if (not isinstance(retired,list) or len(retired)>_WEB_GENERATION_LIMIT or retired!=_retired_web_reviews(*retired)
                or any(w.get('public_http') and (base!=Path('/') or version!=3) for w in retired)):
            raise ValueError('invalid retired web generation reviews')
    for name,reviews in (('previous','previous_reviews'),('candidate','current_reviews')):
        content=base64.b64decode(record[name],validate=True)
        if (hashlib.sha256(content).hexdigest()!=record[name+'_sha256']
                or _relay_frontend_marker(content)!=(
                    _relay_frontend_review_digest(record[reviews]) if record[reviews] else None)):
            raise ValueError('private relay frontend recovery journal identity mismatch')
        side='previous' if name=='previous' else 'current'
        anchors=_journal_serving_anchors(record,side)
        if _relay_anchor_marker(content)!=_relay_anchor_digest(record[reviews],anchors):
            raise ValueError('private relay journal serving anchor identity mismatch')
        web=record.get(side+'_web_review')
        if (_web_frontend_marker(content)!=_web_frontend_review_digest(web)
                or web is not None and not record[reviews]):
            raise ValueError('private web frontend recovery journal identity mismatch')
        if any('replacement' in r for r in record[reviews]):
            from frp_frontend import validate_web_relay_control_routes
            first=record[reviews][0]
            validate_web_relay_control_routes(record[reviews],public_host=first['control_host'],
                frontend_port=first['control_port'],serving_anchors=anchors)
        if web is not None:
            if web.get('public_http') and (base!=Path('/') or version!=3):
                raise ValueError('public Web review requires installed resource journal')
            from frp_frontend import web_relay_serving_control_reviews
            serving=(promotion[2] if promotion is not None and web==promotion[1]
                     else removal[2] if removal is not None and web in removal[:2]
                     else web_relay_serving_control_reviews(record[reviews],serving_anchors=anchors))
            owners={(r['owner_id'],r['lease_id'],r['server_epoch']) for r in serving.values()}
            # A reviewed reverse transition may leave a now route-empty
            # control lane alive solely for drain/retirement. Only the exact
            # committed resource review may subtract that owner from Web
            # coverage; every control mapping is still bound and verified.
            if version==3:
                reverse=record.get('rollback_publication_transition')
                if reverse is None or web!=reverse.get('after'):
                    reverse=next((p.get('rollback_publication_transition')
                        for p in _retained_web_snapshots(record) if p['review']==web),None)
                if reverse is not None and web==reverse['after']:
                    retiring={lid for lid,lane in reverse['review']['lanes'].items() if lane['action']=='RETIRE'}
                    from frp_frontend import rollback_publication_native_controls
                    if (record[reviews],_journal_serving_anchors(record,side))!=rollback_publication_native_controls(reverse):
                        raise ValueError('rollback publication retained control authority changed')
                    owners={owner for owner in owners if owner[1] not in retiring}
            if (any(r['server_epoch']!=web['server_epoch'] for r in record[reviews])
                    or owners!={(r['owner_id'],r['lease_id'],web['server_epoch']) for r in web['routes']}):
                raise ValueError('private web frontend journal lease mismatch')
        record[name]=content
    return record


def _clear_private_relay_frontend_journal(base):
    from frp_control_locks import fsync_dir
    path=_private_relay_frontend_journal_path(base)
    path.unlink()
    if not fsync_dir(path.parent):
        raise OSError('private relay journal deletion durability unavailable')




def _native_probe_remaining(deadline,cap=2):
    remaining=cap if deadline is None else min(cap,deadline-time.monotonic())
    if remaining<=0:
        raise TimeoutError('native generation proof deadline exceeded')
    return remaining


class _NativeProbeReader(io.RawIOBase):
    """Recompute the absolute budget on every buffered HTTP/IPC read.

    Socket inactivity timeouts alone allow a slow trickle of bytes to
    extend the total probe indefinitely. Do not transfer socket ownership.
    """
    def __init__(self,conn,deadline):
        super().__init__()
        self.conn=conn
        self.deadline=deadline

    def readable(self):
        return True

    def readinto(self,buffer):
        self.conn.settimeout(_native_probe_remaining(self.deadline))
        count=self.conn.recv_into(buffer)
        _native_probe_remaining(self.deadline)
        return count


class _NativeProbeHTTPTransport:
    def __init__(self,conn,deadline):
        self.conn=conn
        self.deadline=deadline

    def makefile(self,mode):
        if mode!='rb':
            raise ValueError('native HTTP probe requires read-only transport')
        return io.BufferedReader(_NativeProbeReader(self.conn,self.deadline))


def _native_probe_deadline(timeout,deadline):
    own=time.monotonic()+timeout
    return min(own,deadline) if deadline is not None else own


def _probe_private_relay_tls(port,hostname,ca_pem,fingerprint,*,timeout=2,deadline=None):
    """Observe the exact TLS 1.3 peer without possessing an Agent credential.

    Only certificate routing is verified here. No FRP Login, token, client
    certificate or work connection is sent. The server must reject the
    unauthenticated client after presenting its verified certificate.
    """
    if not isinstance(fingerprint,str) or not re.fullmatch(r'[0-9a-f]{64}',fingerprint):
        return False
    deadline=_native_probe_deadline(timeout,deadline)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cadata=ca_pem)
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=_native_probe_remaining(deadline,timeout)) as raw:
            raw.settimeout(_native_probe_remaining(deadline,timeout))
            with ctx.wrap_socket(raw,server_hostname=hostname) as tls:
                if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=fingerprint:
                    return False
                try:
                    # TLS 1.3 can expose the server certificate before the
                    # peer's required-client-certificate alert is consumed.
                    tls.settimeout(_native_probe_remaining(deadline,timeout))
                    tls.recv(1)
                except ssl.SSLError as exc:
                    return (_native_probe_remaining(deadline,timeout)>0
                            and exc.reason=='TLSV13_ALERT_CERTIFICATE_REQUIRED')
                return False
    except (OSError,ValueError):
        return False


def _probe_absent_relay_sni(port,hostname,*,timeout=2,address='127.0.0.1',deadline=None):
    """Demand immediate EOF/reset before any TLS response, not a timeout.

    Send a standard ClientHello from a memory BIO, without credentials.
    No unverified TLS session is established and no application data is sent.
    """
    deadline=_native_probe_deadline(timeout,deadline)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    incoming,outgoing=ssl.MemoryBIO(),ssl.MemoryBIO()
    tls=ctx.wrap_bio(incoming,outgoing,server_side=False,server_hostname=hostname)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        hello=outgoing.read()
    else:
        return False
    if not hello:
        return False
    try:
        with socket.create_connection((address,port),timeout=_native_probe_remaining(deadline,timeout)) as raw:
            raw.settimeout(_native_probe_remaining(deadline,timeout))
            raw.sendall(hello)
            raw.settimeout(_native_probe_remaining(deadline,timeout))
            try:
                return raw.recv(1)==b'' and _native_probe_remaining(deadline,timeout)>0
            except ConnectionResetError:
                return _native_probe_remaining(deadline,timeout)>0
    except OSError:
        return False


def _probe_retired_relay_default_peer(port,hostname,management,*,timeout=2,address='127.0.0.1',deadline=None):
    """Observe the legacy HTTPS default only for a negative SNI probe.

    With no stream routes the pre-existing HTTPS listener may present its
    default certificate for an unknown name. Require the same trusted CA and
    exact leaf pin as the independently hostname-verified management health
    probe. Do not send credentials/application bytes or accept this as an
    authenticated connection to the retired identity.
    """
    deadline=_native_probe_deadline(timeout,deadline)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname=False  # Deliberately different SNI; exact known leaf pin below.
    ctx.load_verify_locations(cadata=management['ca_pem'])
    try:
        with socket.create_connection((address,port),timeout=_native_probe_remaining(deadline,timeout)) as raw:
            raw.settimeout(_native_probe_remaining(deadline,timeout))
            with ctx.wrap_socket(raw,server_hostname=hostname) as tls:
                return (_native_probe_remaining(deadline,timeout)>0 and
                        hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()==management['fingerprint'])
    except (OSError,ValueError):
        return False


def _native_source_address(value):
    """An assigned non-loopback IPv4 can prove original-source preservation.

    A Server may hold only a public address, so private scope is not needed;
    192.0.2.77 is the forged source the probes themselves send.
    """
    address=ipaddress.ip_address(value)
    if (address.version!=4 or address.is_loopback or address.is_unspecified
            or address.is_multicast or address.is_link_local or address.is_reserved
            or str(address)=='192.0.2.77'):
        raise ValueError('source proof requires an assigned non-loopback IPv4 address')
    return address


def _native_probe_authority(host,port):
    """HTTP authority for a DNS name or IP literal control host."""
    literal='[%s]'%host if ':' in host else host
    return literal if port==443 else '%s:%d'%(literal,port)


def _probe_relay_management_health(port,hostname,ca_pem,fingerprint,*,timeout=2,deadline=None):
    """Check the existing allocator HTTPS route with its exact trusted leaf."""
    import http.client
    deadline=_native_probe_deadline(timeout,deadline)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=ca_pem)
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=_native_probe_remaining(deadline,timeout)) as raw:
            raw.settimeout(_native_probe_remaining(deadline,timeout))
            with ctx.wrap_socket(raw,server_hostname=hostname) as tls:
                if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=fingerprint:
                    return False
                tls.settimeout(_native_probe_remaining(deadline,timeout))
                tls.sendall(('GET /healthz HTTP/1.1\r\nHost: '+_native_probe_authority(hostname,443)+
                             '\r\nConnection: close\r\n\r\n').encode('ascii'))
                response=http.client.HTTPResponse(_NativeProbeHTTPTransport(tls,deadline))
                response.begin()
                data=response.read(16385)
                if response.status!=200 or len(data)>16384:
                    return False
                result=json.loads(data)
                return (_native_probe_remaining(deadline,timeout)>0 and
                        isinstance(result,dict) and result.get('status')=='ok')
    except (OSError,ValueError,http.client.HTTPException):
        return False




_INSTALLED_MCP_CONTROL_SOCKET=Path('/run/drlink-mcp-control/mcp-control.sock')
_INSTALLED_SOURCE_PATHS={
    'drlink-allocator.service':'/healthz',
    'drlink-mcp-bridge.service':'/.well-known/oauth-protected-resource/mcp',
}


def installed_native_source_peer_current(pid,unit):
    """Read-only canonical systemd membership; no authority to change it."""
    from drlink_frpc_supervisor import process_start
    if (sys.platform!='linux' or unit not in _INSTALLED_SOURCE_PATHS
            or type(pid) is not int or pid<=1):
        return False
    start=process_start(pid)
    group='/system.slice/'+unit
    return (bool(start) and NativeSystemdFrontendIdentity._root_master(pid)
            and NativeSystemdFrontendIdentity._cgroup_matches(pid,group)
            and process_start(pid)==start)


def _require_installed_source_service(unit):
    if os.geteuid()!=0 or not installed_native_source_peer_current(os.getpid(),unit):
        raise ValueError('installed source observation requires canonical service identity')


def _installed_mcp_control_parent(path):
    """Use existing root-owned control socket ancestry, without chmod/chown."""
    if path!=_INSTALLED_MCP_CONTROL_SOCKET:
        raise ValueError('installed MCP observation requires canonical socket')
    for parent in path.parents:
        info=parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
                or parent.resolve(strict=True)!=parent):
            raise ValueError('installed MCP control socket ancestry untrusted')


class NativeManagementSourceObserver:
    """One-use, in-process observation of the existing backend trust rule.

    No HTTP diagnostic endpoint, credential or policy exception. The native
    owner arms a nonce before sending the exact read-only probe. Only an
    instrumented backend request can record a source; the caller never
    supplies the expected address as the recorded value.
    """
    def __init__(self,root,*,installed_service=None):
        import threading
        self.root=_root(root).resolve(strict=True)
        self.installed_service=installed_service
        if self.root==Path('/'):
            _require_installed_source_service(installed_service)
            self.paths=frozenset((_INSTALLED_SOURCE_PATHS[installed_service],))
        else:
            if installed_service is not None:
                raise ValueError('isolated source observation cannot select installed service')
            self.paths=frozenset(_INSTALLED_SOURCE_PATHS.values())
        self.lock=threading.Lock()
        self.pending={}

    def arm(self,nonce,path,*,deadline=None):
        if (not isinstance(nonce,str) or not re.fullmatch(r'[0-9a-f]{32}',nonce)
                or path not in self.paths):
            raise ValueError('invalid native source observation probe')
        if not self.lock.acquire(timeout=_native_probe_remaining(deadline)):
            raise TimeoutError('native source observer lock deadline exceeded')
        try:
            now=time.monotonic()
            self.pending={k:v for k,v in self.pending.items() if v['deadline']>now}
            if nonce in self.pending or len(self.pending)>=64:
                raise ValueError('native source observation capacity unavailable')
            self.pending[nonce]={'path':path,'deadline':min(now+10,deadline) if deadline is not None else now+10,
                                 'source':None,'observed':False}
        finally:
            self.lock.release()

    def observe(self,peer,headers,path):
        from frp_client_registry import request_source_ip
        values=headers.get_all('X-DRLink-Native-Probe') or []
        if len(values)!=1:
            return
        with self.lock:
            item=self.pending.get(values[0])
            if item is None or item['path']!=path or item['deadline']<=time.monotonic():
                return
            if item['observed']:
                item['source']=None
                return
            item['source']=request_source_ip(peer,headers)
            item['observed']=True

    def __call__(self,nonce,path,*,deadline=None):
        if not self.lock.acquire(timeout=_native_probe_remaining(deadline)):
            raise TimeoutError('native source observer lock deadline exceeded')
        try:
            item=self.pending.pop(nonce,None)
            if (item is None or item['path']!=path or item['deadline']<=time.monotonic()
                    or not item['observed']):
                return None
            return item['source']
        finally:
            self.lock.release()



class NativeMcpSourceObserverClient:
    """Bounded private IPC to the explicitly selected MCP source observer.

    No public metadata response carries the observation. The existing
    private control socket retains its normal ownership and peer checks.
    Installed selection additionally requires the canonical service peers.
    """
    def __init__(self,root,control_socket,*,installed=False):
        self.root=_root(root).resolve(strict=True)
        self.path=Path(control_socket)
        self.installed=installed
        if self.root==Path('/'):
            if installed is not True:
                raise ValueError('installed MCP source observation requires explicit selection')
            _require_installed_source_service('drlink-allocator.service')
            _installed_mcp_control_parent(self.path)
        elif (installed or not self.path.is_absolute()
                or self.path.parent.resolve(strict=True)!=self.path.parent
                or self.root not in self.path.parent.parents):
            raise ValueError('native MCP source observer requires isolated socket')
        self.identity=self._socket_identity()

    def _socket_identity(self):
        if self.installed:
            _require_installed_source_service('drlink-allocator.service')
            _installed_mcp_control_parent(self.path)
        parent=self.path.parent.stat()
        info=self.path.lstat()
        if (parent.st_uid!=os.geteuid() or (not self.installed and stat.S_IMODE(parent.st_mode)!=0o700)
                or not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.geteuid()
                or stat.S_IMODE(info.st_mode)!=0o600):
            raise ValueError('native MCP source observer socket is not owner-only')
        return info.st_dev,info.st_ino

    def _call(self,op,nonce,path,*,deadline=None):
        import struct
        from frp_frontend import _unique_json
        if (path!='/.well-known/oauth-protected-resource/mcp'
                or not isinstance(nonce,str) or not re.fullmatch(r'[0-9a-f]{32}',nonce)
                or self._socket_identity()!=self.identity):
            raise ValueError('native MCP source observation scope mismatch')
        deadline=_native_probe_deadline(2,deadline)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(_native_probe_remaining(deadline))
            conn.connect(str(self.path))
            pid,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if (uid!=os.geteuid() or self._socket_identity()!=self.identity
                    or self.installed and not installed_native_source_peer_current(pid,'drlink-mcp-bridge.service')):
                raise ValueError('native MCP source observer peer changed')
            conn.settimeout(_native_probe_remaining(deadline))
            conn.sendall(json.dumps({'op':op,'nonce':nonce,'path':path}).encode()+b'\n')
            conn.shutdown(socket.SHUT_WR)
            with io.BufferedReader(_NativeProbeReader(conn,deadline)) as stream:
                raw=stream.readline(4097)
            if len(raw)>4096 or not raw.endswith(b'\n'):
                raise ValueError('invalid native MCP source observation response')
            reply=json.loads(raw,object_pairs_hook=_unique_json)
            if not isinstance(reply,dict) or reply.get('ok') is not True:
                raise ValueError('native MCP source observation unavailable')
            if self.installed and (self._socket_identity()!=self.identity
                    or not installed_native_source_peer_current(pid,'drlink-mcp-bridge.service')):
                raise ValueError('installed MCP source observer peer changed')
            _native_probe_remaining(deadline)
            return reply

    def arm(self,nonce,path,*,deadline=None):
        if self._call('native_source_arm',nonce,path,deadline=deadline)!={'ok':True}:
            raise ValueError('native MCP source observation arm rejected')

    def __call__(self,nonce,path,*,deadline=None):
        reply=self._call('native_source_read',nonce,path,deadline=deadline)
        if set(reply)!={'ok','source'} or not isinstance(reply['source'],str):
            return None
        return reply['source']


class NativeManagementSourceObservers:
    """Select the exact backend observation by the fixed read-only path."""
    def __init__(self,allocator,mcp):
        if (not isinstance(allocator,NativeManagementSourceObserver)
                or not isinstance(mcp,NativeMcpSourceObserverClient)
                or allocator.root!=mcp.root
                or (allocator.root==Path('/') and (
                    allocator.installed_service!='drlink-allocator.service' or mcp.installed is not True))):
            raise ValueError('native management source observers require common owned root')
        self.root=allocator.root
        self.allocator=allocator
        self.mcp=mcp

    def _backend(self,path):
        if path=='/healthz':
            return self.allocator
        if path=='/.well-known/oauth-protected-resource/mcp':
            return self.mcp
        raise ValueError('unknown native management observation path')

    def arm(self,nonce,path,*,deadline=None):
        self._backend(path).arm(nonce,path,deadline=deadline)

    def __call__(self,nonce,path,*,deadline=None):
        return self._backend(path)(nonce,path,deadline=deadline)


class NativeRelayManagementContract:
    """Independent isolated WSS, MCP metadata and source-preservation probes.

    source_observer is an isolated backend observation adapter, not a request
    header or a caller assertion. It returns the source resolved by the
    existing backend trust rules for the exact one-use probe ID and path.
    A distinct local test address is necessary to expose stream-hop source
    collapse. No login, session creation or OAuth mutation is performed.
    """
    def __init__(self,*,port,control,mcp,source_address,source_observer):
        from copy import deepcopy
        from frp_hostname import canonical_control_host
        if type(port) is not int or not 1<=port<=65535 or not callable(source_observer):
            raise ValueError('invalid native management contract authority')
        # The existing trusted-peer contract deliberately discards loopback
        # hops. A 127/8 alias cannot prove original-source preservation.
        address=_native_source_address(source_address)
        for peer in (control,mcp):
            if (not isinstance(peer,dict) or set(peer)!={'hostname','ca_pem','fingerprint'}
                    or canonical_control_host(peer['hostname'])!=peer['hostname']
                    or not isinstance(peer['fingerprint'],str) or not re.fullmatch(r'[0-9a-f]{64}',peer['fingerprint'])):
                raise ValueError('invalid native management peer')
        self.port=port
        self.control=deepcopy(control)
        self.mcp=deepcopy(mcp)
        self.source_address=str(address)
        self.source_observer=source_observer

    def _request(self,peer,path,*,websocket=False,deadline=None):
        import base64
        import http.client
        deadline=_native_probe_deadline(2,deadline)
        nonce=secrets.token_hex(16)
        key=base64.b64encode(secrets.token_bytes(16)).decode('ascii')
        host=peer['hostname']
        authority=_native_probe_authority(host,self.port)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=peer['ca_pem'])
        # These deliberately conflicting headers must not become trusted source.
        headers=['GET '+path+' HTTP/1.1','Host: '+authority,
                 'X-DRLink-Native-Probe: '+nonce,'X-Forwarded-For: 192.0.2.77',
                 'X-Real-IP: 192.0.2.77','Forwarded: for=192.0.2.77']
        if websocket:
            # frps refuses an upgrade without an Origin (403), as frpc sends one.
            headers+=['Origin: http://'+authority,'Connection: Upgrade','Upgrade: websocket',
                      'Sec-WebSocket-Version: 13','Sec-WebSocket-Key: '+key]
        else:
            headers+=['Connection: close','Accept: application/json']
        if not websocket and isinstance(self.source_observer,(
                NativeManagementSourceObserver,NativeManagementSourceObservers,NativeMcpSourceObserverClient)):
            self.source_observer.arm(nonce,path,deadline=deadline)
        with socket.create_connection(('127.0.0.1',self.port),timeout=_native_probe_remaining(deadline),
                                      source_address=(self.source_address,0)) as raw:
            if raw.getsockname()[0]!=self.source_address:
                return False
            raw.settimeout(_native_probe_remaining(deadline))
            with ctx.wrap_socket(raw,server_hostname=host) as tls:
                if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()!=peer['fingerprint']:
                    return False
                tls.settimeout(_native_probe_remaining(deadline))
                tls.sendall(('\r\n'.join(headers)+'\r\n\r\n').encode('ascii'))
                response=http.client.HTTPResponse(_NativeProbeHTTPTransport(tls,deadline))
                response.begin()
                if websocket:
                    accept=base64.b64encode(hashlib.sha1((key+
                        '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode('ascii')).digest()).decode('ascii')
                    # Stock FRP WSS handshake is only transport compatibility;
                    # it is not an authoritative original-source receipt.
                    return (_native_probe_remaining(deadline)>0 and response.status==101
                        and response.getheader('Upgrade','').lower()=='websocket'
                        and 'upgrade' in {v.strip().lower() for v in response.getheader('Connection','').split(',')}
                        and response.getheader('Sec-WebSocket-Accept')==accept)
                raw=response.read(65537)
                if response.status!=200 or len(raw)>65536:
                    return False
                body=json.loads(raw)
                if not isinstance(body,dict):
                    return False
        if path=='/healthz':
            valid=body.get('status')=='ok'
        else:
            from urllib.parse import urlsplit
            resource=urlsplit(body.get('resource') or '')
            servers=body.get('authorization_servers')
            valid=(resource.scheme=='https' and resource.hostname==host
                   and (resource.port or 443)==self.port and resource.path in ('','/mcp')
                   and not resource.username and not resource.password
                   and isinstance(servers,list) and bool(servers)
                   and all(isinstance(v,str) and urlsplit(v).scheme=='https' for v in servers))
        if not valid:
            return False
        _native_probe_remaining(deadline)
        if isinstance(self.source_observer,(NativeManagementSourceObserver,NativeManagementSourceObservers,NativeMcpSourceObserverClient)):
            source=self.source_observer(nonce,path,deadline=deadline)
        else:
            source=self.source_observer(nonce,path)
        return _native_probe_remaining(deadline)>0 and source==self.source_address

    def __call__(self,expected,*,deadline=None):
        try:
            _native_probe_remaining(deadline)
            return (self._request(self.control,'/healthz',deadline=deadline)
                    and self._request(self.control,'/~!frp',websocket=True,deadline=deadline)
                    and self._request(self.mcp,'/.well-known/oauth-protected-resource/mcp',deadline=deadline))
        except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException):
            return False


def _native_assigned_addresses(*,timeout=2):
    """Read actual local interface addresses without changing networking."""
    binary=next((p for p in ('/usr/sbin/ip','/usr/bin/ip','/sbin/ip') if Path(p).is_file()),None)
    if binary is None:
        raise ValueError('local interface inventory unavailable')
    result=subprocess.run([binary,'-j','address','show'],capture_output=True,
                          check=True,timeout=timeout)
    inventory=json.loads(result.stdout)
    assigned=set()
    for interface in inventory:
        for item in interface.get('addr_info',[]):
            if item.get('family') not in ('inet','inet6') or item.get('tentative') or item.get('dadfailed'):
                continue
            if {'tentative','dadfailed'}&set(item.get('flags',[])):
                continue
            assigned.add(str(ipaddress.ip_address(item['local'])))
    return assigned


def _assert_local_web_destinations(destinations,*,timeout=2):
    """Require actual assigned addresses, not merely a successful route lookup."""
    if destinations and not set(destinations.values())<=_native_assigned_addresses(timeout=timeout):
        raise ValueError('web destination is not assigned to a local interface')


def _installed_management_source():
    # Select deterministically from the actual assigned non-loopback
    # addresses, using the same admissibility rule as the route probe.
    candidates=[]
    for raw in _native_assigned_addresses():
        try:
            candidates.append(_native_source_address(raw))
        except ValueError:
            continue
    if not candidates:
        raise ValueError('installed management source proof requires an assigned non-loopback IPv4')
    return str(min(candidates,key=lambda address:(not address.is_private,address)))


def _read_installed_public_certificate(path):
    """Read only exact, root-controlled public PEM material (never keys)."""
    path=Path(path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError('installed certificate path is not canonical')
    for parent in path.parents:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('installed certificate ancestry untrusted')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as handle:
        info=os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
                or info.st_size>1024*1024):
            raise ValueError('installed public certificate is not root controlled')
        raw=handle.read(1024*1024+1)
    if len(raw)>1024*1024 or b'PRIVATE KEY' in raw:
        raise ValueError('installed public certificate material unavailable')
    return raw


def _certificate_names(raw,name):
    """SAN values of the same kind as name: DNS names or IP addresses."""
    x509,*_=_load_cryptography()
    try:
        address=ipaddress.ip_address(name)
    except ValueError:
        return parse_cert_meta(raw)['sans'],name
    try:
        san=x509.load_pem_x509_certificate(raw).extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [],address
    return san.get_values_for_type(x509.IPAddress),address


def _installed_management_peer_specs(plane,cfg):
    """Derive peers from the same config and TLS state as the frontend."""
    from urllib.parse import urlsplit
    from frp_server_config import control_host
    from frp_frontend import normalize_deployment_mode
    from frp_hostname import canonical_control_host
    if normalize_deployment_mode(cfg.get('deployment_mode'))!='single443':
        raise ValueError('installed relay proof requires existing single443 topology')
    host=canonical_control_host(control_host(cfg))
    port=cfg.get('frp_control_public_port',443)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError('installed relay proof requires canonical control port')
    read=_read_installed_public_certificate
    ca=read(cfg.get('tls_ca_cert') or '/etc/drlink/pki/ca.crt').decode('ascii')
    leaf=read(cfg.get('tls_server_cert') or '/etc/drlink/pki/server.crt')
    def peer(name,raw,trust):
        meta=parse_cert_meta(raw)
        names,expected=_certificate_names(raw,name)
        if meta['expired'] or meta['not_yet_valid'] or expected not in names:
            raise ValueError('installed management leaf identity or validity mismatch')
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cadata=trust)
        return {'hostname':name,'ca_pem':trust,'fingerprint':meta['fingerprint_sha256']}
    control=peer(host,leaf,ca)
    state=load_state(plane)
    if state.get('pending_intent'):
        raise ValueError('installed management TLS issuance pending')
    url=urlsplit(plane.mcp_public_url(cfg))
    mcp_host=url.hostname
    if (url.scheme!='https' or not mcp_host or url.username or url.password
            or url.query or url.fragment or url.path!='/mcp' or (url.port or 443)!=port):
        raise ValueError('installed MCP authority does not match frontend port')
    if state.get('mode'):
        if state.get('hostname')!=mcp_host:
            raise ValueError('installed MCP TLS intent does not match public authority')
        active=read(active_dir('/')/'fullchain.pem')
        if fingerprint_pem(active)!=state.get('fingerprint_sha256'):
            raise ValueError('installed MCP leaf differs from committed TLS state')
        if state['mode']==MODE_PRIVATE_CA:
            trust=ca
        elif state['mode'] in (MODE_AUTO_ACME,MODE_USER_CERTIFICATE):
            # Existing platform trust, not an untrusted leaf or supplied chain
            # promoted to an independent CA. Exact leaf pin checked on wire.
            trust=''.join(ssl.DER_cert_to_PEM_cert(item) for item in
                          ssl.create_default_context().get_ca_certs(binary_form=True))
            if not trust:
                raise ValueError('installed public CA trust unavailable')
        else:
            raise ValueError('installed MCP certificate mode unavailable')
        mcp=peer(mcp_host,active,trust)
        if mcp_host==host and mcp['fingerprint']!=control['fingerprint']:
            raise ValueError('shared control hostname would replace existing FRP trust identity')
    else:
        if mcp_host!=host:
            raise ValueError('distinct MCP hostname requires committed TLS material')
        mcp=dict(control)
    return port,control,mcp


def installed_relay_management_contract(observer):
    """Read-only construction from canonical installed authority.

    No public request/config override, login, listener, permission or
    certificate change. Actual route probes still have to succeed.
    """
    from drlink_control_plane import ControlPlane
    from frp_server_config import load_config
    if (type(observer) is not NativeManagementSourceObserver
            or observer.root!=Path('/')
            or observer.installed_service!='drlink-allocator.service'):
        raise ValueError('installed management proof requires canonical allocator observer')
    _require_installed_source_service('drlink-allocator.service')
    cfg=load_config(Path('/etc/drlink/config.json'))
    plane=ControlPlane('/',read_only=True)
    try:
        port,control,mcp=_installed_management_peer_specs(plane,cfg)
    finally:
        plane.close()
    source=_installed_management_source()
    observers=NativeManagementSourceObservers(observer,NativeMcpSourceObserverClient(
        '/',_INSTALLED_MCP_CONTROL_SOCKET,installed=True))
    _require_installed_source_service('drlink-allocator.service')
    return NativeRelayManagementContract(port=port,control=control,mcp=mcp,
        source_address=source,source_observer=observers)


class NativeWebRouteProof:
    """Pre-admission observation on the exact isolated frontend generation.

    Probe connections terminate at owned Unix listeners, never at FRPS or
    the application. This proves routing and source framing, not policy
    ALLOW, origin availability, or application E2E. No scheduler may own
    the listener set concurrently with this one-shot proof.
    """
    def __init__(self,generation,peer,*,source_address,port,ipv6_source=None,destinations=None):
        import frp_frontend as frontend
        from frp_server_config import load_config
        if (not isinstance(generation,NativeRelayFrontendGeneration)
                or not isinstance(peer,frontend.NativeWebIngressFrontendPeer)
                or peer.generation is not generation
                or type(port) is not int or not 1<=port<=65535):
            raise ValueError('native web probe authority unavailable')
        installed=generation.base==Path('/')
        if installed and (type(generation) is not NativeInstalledRelayFrontendGeneration
                or type(peer) is not frontend.NativeWebIngressFrontendPeer
                or not peer._installed_receipt_current()
                or peer.installed_resources.transferred):
            raise ValueError('installed web probe requires exact staged resource owner')
        address=_native_source_address(source_address)
        cfg=load_config(generation.base/'etc/drlink/config.json')
        if port!=int(cfg.get('frp_control_public_port') or frontend.DEFAULT_FRONTEND_PORT):
            raise ValueError('web probe port differs from reviewed frontend')
        if installed:
            contract=generation.verify_routes.management_contract
            directory,uid,identity=generation._source_topology()
            if (source_address!=contract.source_address or port!=contract.port
                    or (peer.directory,peer.uid,peer.identity)!=(directory,uid,identity)):
                raise ValueError('installed web probe differs from canonical management authority')
        else:
            import pwd
            if (str(peer.directory)!=cfg.get('isolated_source_socket_dir')
                    or pwd.getpwnam(cfg['isolated_source_worker']).pw_uid!=peer.uid):
                raise ValueError('web probe socket directory or worker differs from reviewed frontend')
        self.generation=generation
        self.peer=peer
        self.source=str(address)
        self.sources=[self.source]
        if ipv6_source is not None:
            self.sources.append(self.validate_ipv6_source(ipv6_source))
        self.destinations=frontend.validate_isolated_web_destinations(destinations,ipv6_source is not None) if destinations is not None else {}
        if set(self.sources)&set(self.destinations.values()):
            raise ValueError('web proof source and nonloopback destination must differ')
        _assert_local_web_destinations(self.destinations)
        if installed and not set(self.sources)<=_native_assigned_addresses():
            raise ValueError('installed web proof source is not assigned locally')
        self.destination=None
        self.port=port
        self.used=False
        self.deadline=None

    @staticmethod
    def validate_ipv6_source(value):
        if not isinstance(value,str) or '%' in value:
            raise ValueError('web probe requires an unscoped IPv6 ULA')
        address=ipaddress.ip_address(value)
        if address.version!=6 or address not in ipaddress.ip_network('fc00::/7'):
            raise ValueError('web probe requires assigned nonloopback IPv6 ULA')
        return str(address)

    def _budget(self):
        deadline=getattr(self,'deadline',None)
        remaining=2 if deadline is None else min(2,deadline-time.monotonic())
        if remaining<=0:
            raise ValueError('web probe total deadline exceeded')
        return remaining

    def _open(self,port):
        destination=getattr(self,'destination',None) or ('::1' if ipaddress.ip_address(self.source).version==6 else '127.0.0.1')
        conn=socket.create_connection((destination,port),timeout=self._budget(),
                                      source_address=(self.source,0))
        if (ipaddress.ip_address(conn.getsockname()[0])!=ipaddress.ip_address(self.source)
                or ipaddress.ip_address(conn.getpeername()[0])!=ipaddress.ip_address(destination)
                or conn.getpeername()[1]!=port):
            conn.close()
            raise ValueError('web probe source bind changed')
        return conn

    @staticmethod
    def _hello(host):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        incoming,outgoing=ssl.MemoryBIO(),ssl.MemoryBIO()
        tls=ctx.wrap_bio(incoming,outgoing,server_side=False,server_hostname=host)
        try:
            tls.do_handshake()
        except ssl.SSLWantReadError:
            return outgoing.read()
        raise ValueError('web probe ClientHello unavailable')

    # Published names are public: visitors arrive while a generation is being
    # proven. Their connections are told apart by the probe's own random
    # payload, kept unread and handed to the scheduler, never answered here.
    VISITORS=64

    def _marked(self,conn,mark):
        """Whether this connection carries the probe payload; reads nothing."""
        deadline=time.monotonic()+min(0.5,self._budget())
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                return False
            conn.settimeout(remaining)
            try:
                data=conn.recv(16384,socket.MSG_PEEK)
            except OSError:
                return False
            head,ended,rest=data.partition(b'\r\n')
            if ended and head.startswith(b'PROXY '):
                if rest[:len(mark)]==mark:
                    return True
                if rest and not mark.startswith(rest[:len(mark)]):
                    return False
            elif ended:
                return mark in head
            if not data or len(data)>=16384:
                return False
            time.sleep(0.002)

    def _take(self,listener):
        """One pending connection of the exact worker owner, or None."""
        import struct
        conn,_=listener.accept()
        try:
            uid=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]
            if uid==self.peer.uid:
                return conn
        except OSError as exc:
            _LOG.debug('web probe peer unavailable: %s',type(exc).__name__)
        conn.close()
        return None

    def _keep_visitor(self,publication_id,conn):
        visitors=vars(self).setdefault('visitors',[])
        if len(visitors)<self.VISITORS:
            visitors.append((publication_id,conn))
        else:
            conn.close()

    def _leaked(self,mark):
        """True when a payload that must be refused reached any listener."""
        import select
        owners={item[0]:rid for rid,item in self.peer.listeners.items()}
        while True:
            ready,_,_=select.select(list(owners),[],[],0)
            if not ready:
                return False
            for listener in ready:
                conn=self._take(listener)
                if conn is None:
                    continue
                if self._marked(conn,mark):
                    conn.close()
                    return True
                self._keep_visitor(owners[listener],conn)

    def _accept(self,route,workers,expected,mark):
        import select
        import struct
        from drlink_frpc_supervisor import process_start
        import frp_frontend as frontend
        owners={item[0]:rid for rid,item in self.peer.listeners.items()}
        listener=self.peer.listeners[route['publication_id']][0]
        binding={**route,'server_epoch':expected['web_review']['server_epoch']}
        if (self.generation.base==Path('/') and not self.peer._installed_receipt_current()
                or not self.peer._route_listener_current(binding,listener)):
            raise ValueError('web probe listener changed')
        conn=None
        deadline=time.monotonic()+self._budget()
        while conn is None:
            ready,_,_=select.select(list(owners),[],[],max(0,deadline-time.monotonic()))
            if not ready:
                raise ValueError('web probe route missing')
            for candidate in ready:
                taken=self._take(candidate)
                if taken is None:
                    continue
                if not self._marked(taken,mark):
                    self._keep_visitor(owners[candidate],taken)
                elif candidate is not listener:
                    taken.close()
                    raise ValueError('web probe route ambiguous')
                else:
                    conn=taken
                    break
        try:
            pid,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if (uid!=self.peer.uid or (pid,process_start(pid)) not in workers
                    or self.generation.base==Path('/') and not self.peer._installed_receipt_current()
                    or conn.getsockname()!=frontend.native_ingress_socket_path(self.peer.directory,route,
                        socket_generation=expected['web_review'].get('socket_generation'))
                    or self.generation._admission_workers()!=workers
                    or hashlib.sha256(self.generation.path.read_bytes()).hexdigest()!=expected['config_sha256']):
                raise ValueError('web probe worker identity changed')
            conn.settimeout(self._budget())
            return conn
        except BaseException:
            conn.close()
            raise

    @staticmethod
    def _read_exact(conn,size,*,deadline=None):
        data=bytearray()
        deadline=min(time.monotonic()+2,deadline) if deadline is not None else time.monotonic()+2
        while len(data)<size:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise ValueError('web probe payload deadline')
            conn.settimeout(remaining)
            chunk=conn.recv(size-len(data))
            if not chunk:
                raise ValueError('web probe incomplete payload')
            data.extend(chunk)
        return bytes(data)

    def _termination_client(self,raw,route):
        # The durable review names the certificate by scope, fingerprint and
        # chain digest. During a rotation the reviewed one can be the stored
        # current, the pending replacement or the retained previous material.
        reviewed=route['certificate']
        record=_read_remote_service_record(_remote_service_store(self.generation.base)/(reviewed['scope_id']+'.json'))
        stored=[record['current'],(record.get('pending_replacement') or {}).get('current'),record.get('previous')]
        chains=[_strict_remote_service_chain(m['fullchain_pem']) for m in stored if m and m.get('fullchain_pem')]
        cert=next((b''.join(c) for c in chains
            if hashlib.sha256(b''.join(c)).hexdigest()==reviewed['chain_sha256']
            and fingerprint_pem(c[0])==reviewed['fingerprint_sha256']),None)
        if cert is None:
            raise ValueError('web termination certificate is no longer stored')
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cadata=cert.decode('ascii'))
        if hasattr(ssl,'VERIFY_X509_PARTIAL_CHAIN'):
            ctx.verify_flags|=ssl.VERIFY_X509_PARTIAL_CHAIN
        raw.settimeout(self._budget())
        client=ctx.wrap_socket(raw,server_hostname=route['hostname'])
        if hashlib.sha256(client.getpeercert(binary_form=True)).hexdigest()!=route['certificate']['fingerprint_sha256']:
            client.close()
            raise ValueError('web termination peer certificate changed')
        return client

    def _positive(self,route,expected,workers):
        import frp_frontend as frontend
        from contextlib import ExitStack
        host=route['hostname']
        review=expected['web_review']
        passthrough=route['tls_mode']=='passthrough'
        port=review['http_port'] if route['public_scheme']=='http' else self.port
        with ExitStack() as stack:
            raw=stack.enter_context(self._open(port))
            if passthrough:
                hello=self._hello(host)
                raw.settimeout(self._budget())
                raw.sendall(hello)
                with self._accept(route,workers,expected,hello) as conn:
                    return (frontend._read_native_ingress_source(conn,'TLS_PASSTHROUGH',deadline=getattr(self,'deadline',None))==self.source
                            and self._read_exact(conn,len(hello),deadline=getattr(self,'deadline',None))==hello)
            client=raw
            if route['tls_mode']=='server':
                client=stack.enter_context(self._termination_client(raw,route))
            nonce=secrets.token_hex(16)
            path='/__drlink_native_probe/'+nonce
            client.settimeout(self._budget())
            client.sendall(('GET '+path+' HTTP/1.1\r\nHost: '+host+
                '\r\nConnection: close\r\nX-Real-IP: 192.0.2.77\r\n'
                'X-Forwarded-For: 192.0.2.77\r\nForwarded: for=192.0.2.77\r\n\r\n').encode('ascii'))
            with self._accept(route,workers,expected,path.encode('ascii')) as conn:
                if frontend._read_native_ingress_source(conn,'HTTP',deadline=getattr(self,'deadline',None))!=self.source:
                    return False
                data=bytearray()
                deadline=time.monotonic()+self._budget()
                while b'\r\n\r\n' not in data and len(data)<16384:
                    remaining=deadline-time.monotonic()
                    if remaining<=0:
                        return False
                    conn.settimeout(remaining)
                    chunk=conn.recv(min(4096,16384-len(data)))
                    if not chunk:
                        return False
                    data.extend(chunk)
                if b'\r\n\r\n' not in data:
                    return False
                lines=bytes(data).split(b'\r\n\r\n',1)[0].split(b'\r\n')
                if lines[0]!=('GET '+path+' HTTP/1.1').encode('ascii'):
                    return False
                forwarded=[v.strip() for line in lines[1:] for k,_,v in [line.partition(b':')]
                           if k.lower()==b'x-forwarded-for']
                if forwarded!=[self.source.encode('ascii')] or any(
                        line.lower().startswith(b'forwarded:') for line in lines[1:]):
                    return False
                # Never generate an origin response or connect a backend.
                return True

    _refused_path='/'

    def _reject_host(self,client,host):
        client.settimeout(self._budget())
        client.sendall(('GET '+self._refused_path+' HTTP/1.1\r\nHost: '+host+
                        '\r\nConnection: close\r\n\r\n').encode('ascii'))
        status=bytearray()
        while len(status)<256 and not status.endswith(b'\r\n'):
            client.settimeout(self._budget())
            byte=client.recv(1)
            if not byte:
                self.refused='an unreviewed Host was answered with nothing'
                return False
            status.extend(byte)
        if re.fullmatch(rb'HTTP/1\.[01] 421 [^\r\n]*\r\n',bytes(status)) is not None:
            return True
        self.refused='an unreviewed Host was answered with '+(re.sub(rb'[^ -~]',b'',bytes(status)).decode('ascii')[:40] or 'nothing')
        return False

    def _negative(self,review):
        # Random unregistered name cannot be a reviewed or reserved FQDN.
        host='unregistered-'+secrets.token_hex(16)+'.invalid'
        self._refused_path='/__drlink_native_refused/'+secrets.token_hex(16)
        mark=self._refused_path.encode('ascii')
        hello=self._hello(host)
        with self._open(self.port) as raw:
            raw.settimeout(self._budget())
            raw.sendall(hello)
            try:
                response=raw.recv(1)
            except ConnectionResetError:
                response=b''  # reset is a valid negative transport proof
            if response!=b'':
                return False
        if self._leaked(hello):
            return False
        if any(r['public_scheme']=='http' for r in review['routes']):
            with self._open(review['http_port']) as raw:
                if not self._reject_host(raw,host):
                    return False
            if self._leaked(mark):
                return False
        for route in review['routes']:
            if route['tls_mode']=='server':
                # Valid reviewed SNI with a different Host must never reach
                # the selected publication, including another reviewed name.
                alternatives=[r['hostname'] for r in review['routes']
                              if r['hostname']!=route['hostname'] and r['tls_mode']=='server']
                for mismatch in [host]+alternatives[:1]:
                    with self._open(self.port) as raw:
                        with self._termination_client(raw,route) as client:
                            if not self._reject_host(client,mismatch):
                                return False
                    if self._leaked(mark):
                        return False
        return True

    def observe(self,expected,*,deadline=None):
        """Single-use receipt. No arbitrary callback or policy exception."""
        confirmed=False
        self.visitors=[]
        try:
            confirmed=self._observe(expected,deadline=deadline)
            return confirmed
        finally:
            visitors,self.visitors=self.visitors,[]
            if confirmed:
                self.peer.visitors=visitors
            else:
                for _,conn in visitors:
                    conn.close()

    def _observe(self,expected,*,deadline=None):
        import frp_frontend as frontend
        try:
            review=expected['web_review']
            if (self.used or _web_frontend_review_digest(review)!=expected['web_review_digest']
                    or review['plan_digest']!=self.peer.plan_digest
                    or review.get('socket_generation')!=getattr(self.peer,'socket_generation',None)
                    or expected['config_sha256']!=self.peer.digest
                    or review['ipv6']!=(len(self.sources)==2)
                    or review.get('destinations',{})!=self.destinations or hashlib.sha256(
                        self.generation.path.read_bytes()).hexdigest()!=self.peer.digest):
                return False
            self.used=True
            self.deadline=min(time.monotonic()+self.generation.timeout,deadline) if deadline is not None else time.monotonic()+self.generation.timeout
            if self.generation.base==Path('/') and (
                    not self.peer._installed_receipt_current()
                    or self.peer.installed_resources.transferred
                    or not set(self.sources)<=_native_assigned_addresses(timeout=self._budget())):
                return False
            _assert_local_web_destinations(self.destinations,timeout=self._budget())
            info=self.peer.directory.lstat()
            if ((info.st_dev,info.st_ino)!=self.peer.identity or info.st_uid!=self.peer.uid
                    or stat.S_IMODE(info.st_mode)!=0o700 or not stat.S_ISDIR(info.st_mode)):
                return False
            if review.get('public_http') and (
                    self.generation.base!=Path('/') or self.port!=443
                    or frontend.installed_relay_selection()!=80
                    or not _installed_http_listener_owned(self.generation,
                        require_listener=any(r['public_scheme']=='http' for r in review['routes']))):
                return False
            workers=self.generation._admission_workers()
            if not workers or self.generation.previous_workers&workers:
                return False
            routes={r['publication_id']:(r['owner_id'],r['proxy_name'],r['generation'],
                        r['selector_digest'],r['relay_port'],review['server_epoch']) for r in review['routes']}
            if routes!=self.peer.routes or set(routes)!=set(self.peer.listeners):
                return False
            for source in self.sources:
                self.source=source
                family=ipaddress.ip_address(source).version
                destinations=['::1' if family==6 else '127.0.0.1']
                extra=self.destinations.get('ipv%d'%family)
                if extra is not None:
                    destinations.append(extra)
                for destination in destinations:
                    self.destination=destination
                    for route in review['routes']:
                        self.refused='%s was not delivered to its listener'%route['hostname']
                        if not self._positive(route,expected,workers):
                            return False
                    self.refused='an unreviewed name reached a listener or was answered'
                    if not self._negative(review):
                        return False
                    self.refused=None
            self._budget()
            return (self.generation._admission_workers()==workers
                    and (self.generation.base!=Path('/') or self.peer._installed_receipt_current())
                    and hashlib.sha256(self.generation.path.read_bytes()).hexdigest()==self.peer.digest)
        except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as exc:
            self.refused='%s: %s'%(self.refused or 'web probe',type(exc).__name__)
            return False


def _installed_http_listener_owned(generation, *, require_listener=False):
    """Only the canonical nginx master may already own shared TCP/80.

    A free port is acceptable before apply, never evidence of a running
    HTTP generation. This is a point-in-time check; actual bind/reload and
    independent route proof remain mandatory.
    """
    try:
        if (type(generation) is not NativeInstalledRelayFrontendGeneration
                or not generation._master_current()):
            return False
        def listeners():
            result=set()
            for table in ('/proc/net/tcp','/proc/net/tcp6'):
                with open(table,encoding='ascii') as stream:
                    next(stream)
                    for line in stream:
                        parts=line.split()
                        if len(parts)<10:
                            raise ValueError('invalid listener inventory')
                        if parts[3]=='0A' and int(parts[1].rsplit(':',1)[1],16)==80:
                            result.add('socket:['+str(int(parts[9]))+']')
            return result
        before=listeners()
        if require_listener and not before:
            return False
        owned=set()
        with os.scandir('/proc/%d/fd'%generation.owner.pid) as entries:
            for entry in entries:
                from frp_control_locks import readlink_if_present
                target=readlink_if_present(entry.path)
                if target is not None and target in before:
                    owned.add(target)
        return (owned==before and listeners()==before and generation._master_current())
    except (OSError,ValueError,AttributeError,TypeError,StopIteration):
        return False


def _retired_public_http_route_absent(generation,hostname,address,*,deadline=None):
    """After worker retirement, preserve ACME while proving a retired Host
    cannot reach an old Web route. Never issue an ACME token request.
    """
    import errno
    try:
        if not _installed_http_listener_owned(generation):
            return False
        own_deadline=_native_probe_deadline(2,deadline)
        try:
            conn=socket.create_connection((address,80),timeout=_native_probe_remaining(own_deadline))
        except OSError as exc:
            return exc.errno==errno.ECONNREFUSED and _installed_http_listener_owned(generation)
        with conn:
            if not _installed_http_listener_owned(generation,require_listener=True):
                return False
            conn.settimeout(_native_probe_remaining(own_deadline))
            conn.sendall(('GET /__drlink_retired/'+secrets.token_hex(16)+' HTTP/1.1\r\nHost: '+hostname+
                          '\r\nConnection: close\r\n\r\n').encode('ascii'))
            status=bytearray()
            while len(status)<256 and not status.endswith(b'\r\n'):
                conn.settimeout(_native_probe_remaining(own_deadline))
                chunk=conn.recv(1)
                if not chunk:
                    return False
                status.extend(chunk)
            return (re.fullmatch(rb'HTTP/1\.[01] (404|421) [^\r\n]*\r\n',bytes(status)) is not None
                    and _installed_http_listener_owned(generation,require_listener=True)
                    and _native_probe_remaining(own_deadline)>0)
    except (OSError,ValueError,TypeError):
        return False


def _retired_web_routes_absent(generation,expected,management,port,*,deadline=None):
    """Cold retirement proof: no old owned socket path or kernel listener.

    High-port HTTP must be gone; a shared public HTTP listener may retain
    ACME but must reject retired Hosts. HTTPS must reject SNI or present
    the exact pre-existing management peer without sending application data.
    """
    import errno
    import frp_frontend as frontend
    from frp_server_config import load_config
    def budget():
        remaining=2 if deadline is None else min(2,deadline-time.monotonic())
        if remaining<=0:
            raise ValueError('retired web route proof deadline exceeded')
        return remaining
    try:
        reviews=expected['retired_web_reviews']
        if expected.get('web_review') is not None or not reviews:
            return False
        cfg=load_config(generation.base/'etc/drlink/config.json')
        installed=generation.base==Path('/')
        if installed:
            if type(generation) is not NativeInstalledRelayFrontendGeneration:
                return False
            record=_read_private_relay_frontend_journal(generation.base)
            if (record is None or record['schema_version']!=3
                    or record['resource_phase']!='RETIRING'
                    or expected!=_expected_relay_generation(record['candidate'],
                        record['current_reviews'],retired_web=record['retired_web_reviews'])):
                return False
            _require_installed_web_transaction(generation,record,_read_web_resource_record(
                generation.base,record['resource_record']['transaction_id']))
            directory,uid,identity=generation._source_topology()
            if port!=generation.verify_routes.management_contract.port:
                return False
        else:
            directory=Path(cfg['isolated_source_socket_dir'])
            import pwd
            uid=pwd.getpwnam(cfg['isolated_source_worker']).pw_uid
        info=directory.lstat()
        if (directory.resolve(strict=True)!=directory or generation.base not in directory.parents
                or not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or uid==0
                or stat.S_IMODE(info.st_mode)!=0o700
                or port!=int(cfg.get('frp_control_public_port') or frontend.DEFAULT_FRONTEND_PORT)):
            return False
        paths=set()
        for review in reviews:
            _web_frontend_review_digest(review)
            addresses=['127.0.0.1','::1'] if review['ipv6'] else ['127.0.0.1']
            _assert_local_web_destinations(review.get('destinations',{}),timeout=budget())
            addresses.extend(review.get('destinations',{}).values())
            for route in review['routes']:
                paths.add(frontend.native_ingress_socket_path(directory,route,
                    socket_generation=review.get('socket_generation')))
                if route['tls_mode']=='server':
                    paths.add(frontend.native_web_tls_socket_path(directory,
                        socket_generation=review.get('socket_generation')))
                for address in addresses:
                    if address!='127.0.0.1':
                        try:
                            with socket.create_connection((address,port),timeout=budget()):
                                pass
                        except OSError as exc:
                            if exc.errno==errno.ECONNREFUSED:
                                continue
                            return False
                    if not (_probe_absent_relay_sni(port,route['hostname'],address=address,timeout=budget(),deadline=deadline)
                            or not expected['reviews'] and _probe_retired_relay_default_peer(
                                port,route['hostname'],management,address=address,timeout=budget(),deadline=deadline)):
                        return False
            for address in addresses:
                if review.get('public_http'):
                    if not installed or any(not _retired_public_http_route_absent(
                            generation,r['hostname'],address,deadline=deadline) for r in review['routes']):
                        return False
                else:
                    try:
                        with socket.create_connection((address,review['http_port']),timeout=budget()):
                            return False
                    except OSError as exc:
                        if exc.errno!=errno.ECONNREFUSED:
                            return False
        for path in paths:
            from frp_control_locks import lstat_if_present
            if lstat_if_present(path) is not None:
                return False
        with open('/proc/net/unix',encoding='ascii') as table:
            if any(len(parts)==8 and parts[7] in paths
                   for parts in (line.split() for line in table)):
                return False
        budget()
        return not installed or generation._source_topology()==(directory,uid,identity)
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,McpTlsError):
        return False


def relay_failure_reason(exc):
    """Name the failed relay check for the operator's journal, never its operands.

    Only this project's own fixed ValueError texts are repeated. Any other
    exception may carry a path, key material or remote text and is reported
    by type and source position.
    """
    import traceback
    # Wrappers copy the text of what they wrap; report the original failure.
    while exc.__cause__ is not None:
        exc=exc.__cause__
    frames=traceback.extract_tb(exc.__traceback__)
    where='%s:%d'%(Path(frames[-1].filename).name,frames[-1].lineno) if frames else ''
    text=str(exc) if type(exc) in (ValueError,RelayBaselineUnconfirmed,McpTlsError) else ''
    if not re.fullmatch(r"[A-Za-z0-9 ,;:.'/()_-]{1,160}",text):
        text=type(exc).__name__
    return text+(' at '+where if where else '')


class RelayBaselineUnconfirmed(ValueError):
    """The unchanged frontend did not pass its read-only proof in time.

    Nothing was reserved, written or started, so the same check may run again.
    """


class NativeRelayRouteProof:
    """Independent route observation for the isolated frontend generation.

    Live peer material is supplied from exact supervisor-owned issued lanes,
    never from HTTP requests. Retired names remain negative probes throughout
    rollback/recovery. The management contract includes a separate trusted
    WSS/MCP/source-address observation; allocator health alone is insufficient.
    """
    def __init__(self,*,port,management,relay_peers,retired_names,management_contract):
        if (type(port) is not int or not 1<=port<=65535
                or not isinstance(management,dict) or set(management)!={
                    'hostname','ca_pem','fingerprint'}
                or not all(callable(fn) for fn in (relay_peers,retired_names,management_contract))):
            raise ValueError('incomplete native relay route proof authority')
        from copy import deepcopy
        from frp_hostname import canonical_control_host
        if canonical_control_host(management['hostname'])!=management['hostname']:
            raise ValueError('invalid native management hostname')
        self.port=port
        self.management=deepcopy(management)
        self.relay_peers=relay_peers
        self.retired_names=retired_names
        self.management_contract=management_contract

    def __call__(self,expected,*,deadline=None):
        return self._observe(expected,deadline=deadline)

    def verify_removal_prior(self,expected,retiring,current,*,deadline=None,serving_anchors=None,
                             committed_selection=None,current_anchors=None):
        """Prove surviving controls in the *unchanged* prior configuration.

        A retired preparation may already be dead. Do not require its
        positive TLS probe, nor claim its SNI absent before reload.
        All retained and unrelated control/management checks still apply.
        """
        from frp_frontend import web_relay_control_successor_reviews,web_relay_committed_removal_reviews
        previous=expected['reviews']
        if committed_selection is not None:
            valid=web_relay_committed_removal_reviews(previous,current,
                previous_anchors=serving_anchors,current_anchors=current_anchors,selection=committed_selection)
        else:
            valid=('replacement' in retiring and current_anchors is None
                   and web_relay_control_successor_reviews(previous,current,serving_anchors=serving_anchors))
        if (retiring not in previous or current!=[r for r in previous if r!=retiring]
                or len(previous)!=len(current)+1 or not valid):
            return False
        return self._observe(expected,deadline=deadline,retiring=retiring)

    def _observe(self,expected,*,deadline=None,retiring=None):
        try:
            _native_probe_remaining(deadline)
            reviews=expected['reviews']
            # Control-only proof cannot qualify public web routes or absence.
            if expected.get('web_review') is not None or expected.get('retired_web_reviews'):
                return False
            if _relay_frontend_review_digest(reviews)!=expected['review_digest']:
                return False
            names={r['control_tls_name'] for r in reviews}
            if len(names)!=len(reviews):
                return False
            peers=self.relay_peers()
            if not isinstance(peers,dict) or not names<=set(peers):
                return False
            retired=set(self.retired_names())|set(peers)
            retired-=names
            if self.management['hostname'] in names|retired:
                return False
            for r in reviews:
                _native_probe_remaining(deadline)
                if r['control_port']!=self.port:
                    return False
                name=r['control_tls_name']
                peer=peers[name]
                if (peer['review']!=r or r!=retiring and not _probe_private_relay_tls(self.port,name,
                    peer['ca_pem'],peer['fingerprint'],deadline=deadline)):
                    return False
            _native_probe_remaining(deadline)
            if not _probe_relay_management_health(self.port,**self.management,deadline=deadline):
                return False
            for name in sorted(retired):
                _native_probe_remaining(deadline)
                if not _probe_absent_relay_sni(self.port,name,deadline=deadline):
                    if names or not _probe_retired_relay_default_peer(self.port,name,self.management,deadline=deadline):
                        return False
            _native_probe_remaining(deadline)
            if isinstance(self.management_contract,NativeRelayManagementContract):
                result=self.management_contract(expected,deadline=deadline)
            else:
                result=self.management_contract(expected)
            return result is True and _native_probe_remaining(deadline)>0
        except (OSError,ValueError,KeyError,TypeError):
            return False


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


def _unix_socket_peers():
    """Kernel view of every Unix socket: inode -> (bound path, peer inode).

    /proc/net/unix shows no peer, so an unbound connecting end cannot be
    attributed there. sock_diag(7) reports both ends of the same connection.
    """
    # SOCK_DIAG_BY_FAMILY=20; NLM_F_REQUEST|NLM_F_DUMP; UDIAG_SHOW_NAME|PEER.
    body=struct.pack('=BBHIII2I',socket.AF_UNIX,0,0,0xffffffff,0,1|4,0xffffffff,0xffffffff)
    result={}
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,4) as diag:
        diag.settimeout(2)
        diag.sendto(struct.pack('=IHHII',16+len(body),20,0x301,1,0)+body,(0,0))
        while True:
            data=diag.recv(1<<18)
            while len(data)>=16:
                size,kind=struct.unpack_from('=IH',data)
                if size<16 or size>len(data):
                    raise ValueError('Unix socket observation truncated')
                if kind==3:
                    return result
                if kind!=20 or size<32:
                    raise ValueError('Unix socket observation unavailable')
                inode=struct.unpack_from('=I',data,20)[0]
                path,peer,offset='',0,32
                while offset+4<=size:
                    length,attribute=struct.unpack_from('=HH',data,offset)
                    if length<4 or offset+length>size:
                        raise ValueError('Unix socket attribute truncated')
                    value=data[offset+4:offset+length]
                    if attribute==0:
                        path=os.fsdecode(value.split(b'\0',1)[0])
                    elif attribute==2:
                        peer=struct.unpack('=I',value[:4])[0]
                    offset+=(length+3)&~3
                result[inode]=(path,peer)
                data=data[(size+3)&~3:]


def _worker_carries_web(pid):
    """Whether a draining worker still holds a connection of a published route.

    Every published route passes exactly one Unix socket of the source
    directory whose name starts with web-, in this worker or in the scheduler
    it connects to. The other two sockets there carry the management traffic
    of connected Agents and the Relay control streams. A control stream ends
    at its lane's private FRPS process, which the supervisor owns and stops,
    and can reach no published route without the scheduler.
    """
    from frp_server_config import load_config
    from frp_frontend import InstalledNativeSourceTopology
    proc=Path('/proc')/str(pid)
    parent=[line.split()[1] for line in (proc/'status').read_text().splitlines() if line.startswith('PPid:')]
    args=(Path('/proc')/parent[0]/'cmdline').read_bytes().split(b'\0')
    args=args[0].split(b' ') if args[0].startswith(b'nginx: master process ') else args
    config=Path(os.fsdecode(args[args.index(b'-c')+1]))
    if config.name!='frontend.conf' or not config.is_absolute():
        raise ValueError('frontend worker owner unavailable')
    directory=(InstalledNativeSourceTopology.DIRECTORY if config==NativeSystemdFrontendIdentity.CONFIG
               else Path(load_config(config.parent/'config.json')['isolated_source_socket_dir']))
    held=set()
    with os.scandir(proc/'fd') as entries:
        for entry in entries:
            target=os.readlink(entry.path)
            if target.startswith('socket:['):
                held.add(int(target[8:-1]))
    unix=_unix_socket_peers()
    return any(name and Path(name).parent==directory and Path(name).name not in ('management.sock','relay.sock')
               for inode in held&set(unix)
               for name in (unix[inode][0],unix.get(unix[inode][1],('',0))[0]))


_RELEASED_WORKERS=set()


def frontend_worker_live(worker):
    """Whether an exact nginx worker can still serve a published route.

    Agents keep one management connection open for days, so a worker replaced
    by a reload may never exit. Once such a worker is shutting down it accepts
    nothing, and once it holds no published connection it is gone for every
    relay lifecycle decision. The decision is permanent, so a late connection
    from it is refused as an unknown worker. Any doubt keeps the worker live.
    """
    from drlink_frpc_supervisor import process_start
    pid,start=worker
    if process_start(pid)!=start:
        _RELEASED_WORKERS.discard((pid,start))
        return False
    if (pid,start) in _RELEASED_WORKERS:
        return False
    try:
        title=(Path('/proc')/str(pid)/'cmdline').read_bytes().split(b'\0',1)[0]
        if title!=b'nginx: worker process is shutting down' or _worker_carries_web(pid):
            return True
    except (OSError,ValueError,KeyError,IndexError,TypeError,struct.error):
        return True
    if process_start(pid)!=start:
        return False
    _RELEASED_WORKERS.add((pid,start))
    return False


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
                if frontend_worker_live((child,start)):
                    workers.add((child,start))
            else:
                raise ValueError('unrecognized native frontend child')
        except FileNotFoundError:
            # Child exited during observation; never include its old identity.
            _LOG.debug('Native frontend child disappeared during snapshot')
    return workers


class NativeRelayFrontendGeneration:
    """Fence the exact isolated nginx master and worker generation.

    verify_routes must independently observe native route behavior; a config
    digest and successful HUP alone are never sufficient. The caller owns
    the direct Popen child. No mutable PID file or production master is used.
    """
    def __init__(self,root,process,*,executable,verify_routes,timeout=15):
        import signal
        from drlink_frpc_supervisor import process_start
        self.base=_root(root).resolve(strict=True)
        self.path=self.base/'etc/drlink/frontend.conf'
        if (sys.platform!='linux' or self.base==Path('/') or not isinstance(process,subprocess.Popen)
                or not callable(verify_routes) or not hasattr(os,'pidfd_open')
                or not hasattr(signal,'pidfd_send_signal')
                or type(timeout) not in (int,float) or not 0<timeout<=60):
            raise ValueError('isolated native frontend generation authority unavailable')
        binary=Path(executable)
        info=binary.stat()
        if (not binary.is_absolute() or binary.resolve(strict=True)!=binary
                or not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022
                or process.poll() is not None):
            raise ValueError('untrusted native frontend master')
        self.process=process
        self.binary_identity=(info.st_dev,info.st_ino)
        self.start=process_start(process.pid)
        self._initialize_generation_state(verify_routes,timeout)
        self.pidfd=os.pidfd_open(process.pid)
        try:
            if not self._master_current():
                raise ValueError('native frontend master identity mismatch')
        except BaseException:
            self.close()
            raise

    def _initialize_generation_state(self,verify_routes,timeout):
        self.verify_routes=verify_routes
        self.timeout=timeout
        self.previous_workers=set()
        self._worker_overlap=None
        self._retained_worker_overlaps=[]
        self.reload_pending=False
        self.verified_generation=None
        self.verified_web_review=None
        self.verified_web_peer=None
        self.web_probe=None

    def close(self):
        if self.pidfd is not None:
            os.close(self.pidfd)
            self.pidfd=None

    def _master_current(self):
        return (self.pidfd is not None and self.process.poll() is None
                and _native_frontend_process_matches(self.process.pid,self.start,
                    self.binary_identity,self.path))

    def _workers(self):
        if not self._master_current():
            raise ValueError('native frontend master no longer owned')
        workers=_native_frontend_workers(self.process.pid,self.binary_identity)
        if not self._master_current():
            raise ValueError('native frontend master changed during worker observation')
        return workers

    def _worker_title(self,worker):
        from drlink_frpc_supervisor import process_start
        pid,start=worker
        if process_start(pid)!=start:
            return None
        try:
            title=(Path('/proc')/str(pid)/'cmdline').read_bytes().split(b'\0',1)[0]
        except FileNotFoundError:
            return None
        return title if process_start(pid)==start else None

    def prepare_worker_overlap(self,journal,*,idle_seconds):
        """Capture only the exact verified predecessor before changing bytes."""
        from frp_frontend import remote_service_idle_timeout_seconds
        if (self.reload_pending or self.verified_web_review!=journal['previous_web_review']
                or not self._master_current()):
            raise ValueError('Web worker predecessor is not quiescent')
        entries=journal.get('retained_predecessors',[])
        prior=_read_private_relay_frontend_journal(self.base)
        if entries:
            if prior is None or entries!=_web_next_retained_chain(prior,self):
                raise ValueError('Web retained predecessor chain changed')
        elif self._worker_overlap is not None or self.previous_workers:
            raise ValueError('Web worker predecessor is not quiescent')
        workers=self._admission_workers()
        if (not workers or self.verified_generation!=(journal['previous_sha256'],frozenset(workers))
                or hashlib.sha256(self.path.read_bytes()).hexdigest()!=journal['previous_sha256']
                or any(self._worker_title(w)!=b'nginx: worker process' for w in workers)):
            raise ValueError('Web worker predecessor ownership changed')
        idle=remote_service_idle_timeout_seconds({'remote_service_idle_timeout_seconds':idle_seconds})
        now=time.monotonic_ns()
        receipt={'boot_id':_native_boot_id(),'prior_sha256':journal['previous_sha256'],
            'candidate_sha256':journal['candidate_sha256'],'workers':[list(w) for w in sorted(workers)],
            'started_ns':now,'deadline_ns':now+idle*10**9}
        _validate_web_worker_overlap({**journal,'worker_predecessor':receipt})
        return receipt

    def _arm_worker_overlap(self,receipt):
        from copy import deepcopy
        journal=_read_private_relay_frontend_journal(self.base)
        workers={tuple(w) for w in receipt['workers']}
        retained=[e['worker'] for e in (journal or {}).get('retained_predecessors',[])]
        if (journal is None or journal.get('worker_predecessor')!=receipt
                or journal['resource_phase']!='APPLYING'
                or receipt['boot_id']!=_native_boot_id()
                or self.verified_generation!=(receipt['prior_sha256'],frozenset(workers))
                or self.reload_pending
                or hashlib.sha256(self.path.read_bytes()).hexdigest()!=receipt['prior_sha256']
                or not self._pre_reload_cohorts_current(workers,retained)):
            raise ValueError('durable Web worker overlap authority changed')
        self._worker_overlap=deepcopy(receipt)
        self._retained_worker_overlaps=deepcopy(retained)

    def _pre_reload_cohorts_current(self,current,retained):
        from drlink_frpc_supervisor import process_start
        previous={tuple(w) for r in retained for w in r['workers']}
        if not current or current&previous or self.previous_workers-previous:
            return False
        known=[*self._retained_worker_overlaps]
        if self._worker_overlap is not None:
            known.append(self._worker_overlap)
        known_workers={tuple(w) for r in known for w in r['workers']}
        for _ in range(3):
            live={w for w in previous if frontend_worker_live(w)}
            observed=self._workers()
            if (live<=known_workers and live<=self.previous_workers and observed==current|live
                    and all(self._worker_title(w)==b'nginx: worker process' for w in current)
                    and all(self._worker_title(w)==b'nginx: worker process is shutting down' for w in live)
                    and self._workers()==observed and self._master_current()):
                return True
        return False

    def _admission_workers(self):
        """Current cohort only; exclude every exact draining predecessor.

        A paired ACTIVE Web transition has a separate bounded scheduler drain:
        expiry fences old application sockets, not the proven current cohort.
        Residual control streams retain their worker/resource ownership until
        strict retirement proves absence. A cold owner cannot inherit this
        runtime admission receipt from disk. Strict retirement uses _workers.
        """
        from drlink_frpc_supervisor import process_start
        # Read retained state before the immediate overlap. A verified
        # retirement clears the immediate receipt first; an already running
        # admission observation may still use its immutable old snapshot.
        retained_memory=getattr(self,'_retained_worker_overlaps',[])
        receipt=getattr(self,'_worker_overlap',None)
        workers=self._workers()
        if receipt is None:
            return workers
        journal=_read_private_relay_frontend_journal(self.base)
        observed_sha=hashlib.sha256(self.path.read_bytes()).hexdigest()
        if (journal is None or journal['resource_phase'] not in ('APPLYING','ACTIVE')
                or receipt['boot_id']!=_native_boot_id()
                or observed_sha!=receipt['candidate_sha256']):
            raise ValueError('Web worker overlap authority changed')
        retained=[e['worker'] for e in journal.get('retained_predecessors',[])]
        prior_pending=(journal['resource_phase']=='APPLYING'
                and journal['previous_sha256']==observed_sha
                and retained==[*retained_memory,receipt]
                and self.verified_generation is not None
                and self.verified_generation[0]==observed_sha)
        if not prior_pending:
            if journal.get('worker_predecessor')!=receipt:
                raise ValueError('Web worker overlap authority changed')
            if retained!=retained_memory:
                raise ValueError('retained Web worker overlap authority changed')
        else:
            # The new durable intent precedes the scheduler admission fence.
            # Until that fence and the HUP, only the unchanged, independently
            # verified old configuration and its exact cohort remain valid.
            retained=retained_memory
        predecessor={tuple(w) for r in [*retained,receipt] for w in r['workers']}
        immediate={tuple(w) for w in receipt['workers']}
        # A normal old-worker exit may race procfs observation. Retry only
        # the bounded read; never accept a live predecessor missing from
        # the owned master, or a changed current cohort.
        for attempt in range(3):
            live={w for w in predecessor if frontend_worker_live(w)}
            if live!=workers&predecessor:
                # Membership and process-start observations can straddle a
                # genuine exit. Re-read both, not just the member list. A
                # persistent discrepancy still fails closed at the bound.
                if attempt==2:
                    raise ValueError('Web predecessor worker membership changed')
                workers=self._workers()
                continue
            # A paired ACTIVE journal is committed only after the old Web
            # scheduler was fenced and the new cohort independently proven.
            # Its scheduler still checks deadline_ns on every admitted old
            # connection. A lingering FRP control TCP stream is not evidence
            # against the new cohort, and never authorizes resource reaping.
            active=(journal['resource_phase']=='ACTIVE' or prior_pending)
            if live and ((not active and live&immediate and time.monotonic_ns()>=receipt['deadline_ns'])
                    or any(self._worker_title(w)!=b'nginx: worker process is shutting down' for w in live)):
                latest=self._workers()
                if latest==workers:
                    return set()
                workers=latest
                continue
            current=workers-predecessor
            if any(self._worker_title(w)!=b'nginx: worker process' for w in current):
                return set()
            latest=self._workers()
            if latest==workers and self._master_current():
                return current
            if latest-predecessor!=current:
                return set()
            workers=latest
        return set()

    def _source_topology(self):
        import pwd
        from frp_server_config import load_config
        cfg=load_config(self.base/'etc/drlink/config.json')
        raw_dir=cfg.get('isolated_source_socket_dir')
        user=cfg.get('isolated_source_worker')
        if not isinstance(raw_dir,str) or not isinstance(user,str):
            raise ValueError('isolated source topology unavailable')
        directory=Path(raw_dir)
        if (not directory.is_absolute() or directory.resolve(strict=True)!=directory
                or self.base not in directory.parents):
            raise ValueError('isolated source socket outside owned root')
        uid=pwd.getpwnam(user).pw_uid
        info=directory.lstat()
        if (uid==0 or not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid
                or stat.S_IMODE(info.st_mode)!=0o700):
            raise ValueError('isolated source socket directory not worker-only')
        return directory,uid,(info.st_dev,info.st_ino)

    def _source_boundary_current(self,workers,expected):
        """Confirm private Unix listeners are held by the exact generation.

        Filesystem socket inode and kernel socket inode differ. Resolve the
        exact listening paths through procfs, then require each verified
        worker to hold both listener descriptors. No privilege changes,
        process injection, or scanning unrelated process descriptors.
        """
        from drlink_frpc_supervisor import process_start
        try:
            if not expected['reviews']:
                # Empty mappings can use the ordinary direct HTTPS listener.
                # Previous-worker retirement and negative SNI probes provide
                # the independent absence proof.
                return True
            directory,uid,identity=self._source_topology()
            paths={str(directory/name) for name in ('management.sock','relay.sock')}
            web=expected.get('web_review')
            if web is not None and any(r['tls_mode']=='server' for r in web['routes']):
                from frp_frontend import native_web_tls_socket_path
                paths.add(native_web_tls_socket_path(directory,socket_generation=web.get('socket_generation')))
            sockets={}
            for name in paths:
                info=Path(name).lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid not in (0,uid):
                    return False
            # /proc/net/unix: Num RefCount Protocol Flags Type St Inode Path.
            # Only accept listening stream sockets, not accepted connections.
            with open('/proc/net/unix',encoding='ascii') as table:
                for line in table:
                    parts=line.split()
                    if len(parts)!=8 or parts[7] not in paths:
                        continue
                    if parts[4]!='0001' or not (int(parts[3],16)&0x10000):
                        continue
                    if parts[7] in sockets or not parts[6].isdigit():
                        return False
                    sockets[parts[7]]='socket:['+parts[6]+']'
            if set(sockets)!=paths or len(set(sockets.values()))!=len(paths):
                return False
            targets=set(sockets.values())
            for pid,start in workers:
                proc=Path('/proc')/str(pid)
                if process_start(pid)!=start:
                    return False
                uids=[line.split()[1:] for line in (proc/'status').read_text().splitlines()
                      if line.startswith('Uid:')]
                if uids!=[[str(uid)]*4]:
                    return False
                found=set()
                with os.scandir(proc/'fd') as entries:
                    for entry in entries:
                        from frp_control_locks import readlink_if_present
                        target=readlink_if_present(entry.path)
                        if target is not None and target in targets:
                            found.add(target)
                if found!=targets or process_start(pid)!=start:
                    return False
            return (self._admission_workers()==workers
                    and self._source_topology()==(directory,uid,identity))
        except (OSError,ValueError,KeyError,TypeError,IndexError):
            return False

    def reload_exact(self):
        import signal
        workers=self._workers()
        if not workers:
            raise ValueError('native frontend has no verified prior workers')
        overlap=getattr(self,'_worker_overlap',None)
        if overlap is not None:
            journal=_read_private_relay_frontend_journal(self.base)
            if (journal is not None and journal['schema_version']==3
                    and journal['resource_phase']=='RETIRING'
                    and journal['resource_record']['candidate_sha256']==overlap['candidate_sha256']
                    and self.path.read_bytes()==journal['candidate']):
                # Compensation/retirement must still wait for *all* prior
                # workers, including draining ones, and prove route absence.
                self._worker_overlap=None
                self._retained_worker_overlaps=[]
            elif (journal is None or journal.get('worker_predecessor')!=overlap
                    or journal['resource_phase']!='APPLYING'
                    or self.path.read_bytes()!=journal['candidate']
                    or self.reload_pending
                    or [e['worker'] for e in journal.get('retained_predecessors',[])]!=self._retained_worker_overlaps
                    or not self._pre_reload_cohorts_current(
                        {tuple(w) for w in overlap['workers']},self._retained_worker_overlaps)):
                raise ValueError('Web worker overlap cannot be replayed')
        self.previous_workers.update(workers)
        self.verified_generation=None
        self.verified_web_review=None
        self.verified_web_peer=None
        self.reload_pending=True
        if not self._master_current():
            raise ValueError('native frontend master changed before reload')
        signal.pidfd_send_signal(self.pidfd,signal.SIGHUP)

    def prepare_web_probe(self,peer,*,source_address,port,ipv6_source=None,destinations=None):
        # The owner must provision and exclusively hold the listener set.
        # The probe is never a substitute for canonical policy admission.
        if (not isinstance(self.verify_routes,NativeRelayRouteProof)
                or self.web_probe is not None or self.verified_web_review is not None):
            raise ValueError('native web probe already owned or unavailable')
        self.web_probe_refused=False
        self.web_probe=NativeWebRouteProof(self,peer,source_address=source_address,port=port,ipv6_source=ipv6_source,destinations=destinations)

    def _verify_route_behavior(self,expected,*,deadline=None):
        web=expected.get('web_review')
        retired=expected.get('retired_web_reviews')
        if web is None and not retired:
            if isinstance(self.verify_routes,NativeRelayRouteProof):
                return self.verify_routes(expected,deadline=deadline) is True
            return self.verify_routes(expected) is True
        proof=self.verify_routes
        if not isinstance(proof,NativeRelayRouteProof) or web is not None and retired:
            return False
        control={k:expected[k] for k in ('config_sha256','review_digest','reviews')}
        if proof(control,deadline=deadline) is not True:
            return False
        if web is not None:
            probe=self.web_probe
            if probe is None:
                # Same immutable worker generation only. Scheduler owns
                # accepts; never compete for its listeners with a probe.
                peer=self.verified_web_peer
                return (self.verified_web_review==web and peer is not None
                        and peer.digest==expected['config_sha256'] and peer.current()
                        and all(peer._route_listener_current(
                            {**r,'server_epoch':web['server_epoch']})
                            for r in web['routes']))
            if not isinstance(probe,NativeWebRouteProof) or probe.generation is not self:
                return False
            self.web_probe=None
            if not probe.observe(expected,deadline=deadline):
                _LOG.warning('web publication probe failed: %s',
                             getattr(probe,'refused',None) or 'reviewed generation changed')
                # The probe is single use: this generation can never be
                # confirmed any more, so do not wait for the full timeout.
                self.web_probe_refused=True
                return False
            self.verified_web_peer=probe.peer
            return True
        return _retired_web_routes_absent(self,expected,proof.management,proof.port,deadline=deadline)

    def verify_control_removal_prior(self,expected,retiring,current,*,committed_selection=None,current_anchors=None):
        """Reobserve an already-proven prior cohort for exact control removal.

        Unlike verify_exact, this cannot establish or refresh an unverified
        generation, consume a candidate probe, or certify the removed SNI.
        The successor still requires the complete ordinary native proof.
        """
        confirmed=False
        deadline=time.monotonic()+self.timeout
        try:
            record=_read_private_relay_frontend_journal(self.base)
            web=expected.get('web_review')
            proof=self.verify_routes
            peer=self.verified_web_peer
            workers=self._admission_workers()
            identity=(expected['config_sha256'],frozenset(workers))
            if (record is None or record['schema_version']!=3 or record['resource_phase']!='ACTIVE'
                    or expected!=_expected_relay_generation(record['candidate'],record['current_reviews'],
                                                           record['current_web_review'])
                    or self.path.read_bytes()!=record['candidate'] or web is None
                    or not workers or self.reload_pending or self.web_probe is not None
                    or self.verified_generation!=identity or self.verified_web_review!=web
                    or not isinstance(proof,NativeRelayRouteProof) or peer is None
                    or peer.digest!=identity[0] or not peer.current()
                    or not self._source_boundary_current(workers,expected)
                    or any(not peer._route_listener_current({**r,'server_epoch':web['server_epoch']})
                           for r in web['routes'])
                    or self.base==Path('/') and (
                        not isinstance(self,NativeInstalledRelayFrontendGeneration)
                        or not self._web_generation_owned(expected))):
                return False
            control={k:expected[k] for k in ('config_sha256','review_digest','reviews')}
            anchors=_journal_serving_anchors(record,'current')
            options={'serving_anchors':anchors} if anchors is not None else {}
            if committed_selection is not None:
                from frp_frontend import _validate_web_relay_committed_selection
                prior,candidate=_validate_web_relay_committed_selection(committed_selection)
                if (retiring!=prior or candidate not in current
                        or record.get('promotion_intent')!=committed_selection['promotion_intent']
                        or committed_selection['promotion_commit']['boot_id']!=_native_boot_id()
                        or frozenset(tuple(w) for w in committed_selection['promotion_commit']['workers'])!=identity[1]):
                    return False
                options.update(committed_selection=committed_selection,current_anchors=current_anchors)
            elif current_anchors is not None:
                return False
            if proof.verify_removal_prior(control,retiring,current,deadline=deadline,**options) is not True:
                return False
            confirmed=(self._source_boundary_current(workers,expected)
                and self._admission_workers()==workers and self.verified_generation==identity
                and self.verified_web_review==web and self.verified_web_peer is peer
                and peer.current() and self.path.read_bytes()==record['candidate']
                and _read_private_relay_frontend_journal(self.base)==record
                and time.monotonic()<=deadline)
            return confirmed
        finally:
            if not confirmed:
                self.verified_generation=None
                self.verified_web_review=None
                self.verified_web_peer=None

    def verify_exact(self,expected):
        from drlink_frpc_supervisor import process_start
        confirmed=False
        deadline=time.monotonic()+self.timeout
        try:
            web=expected.get('web_review')
            if web is not None and not isinstance(self.verify_routes,NativeRelayRouteProof):
                return False
            if (_web_frontend_marker(self.path.read_bytes())!=_web_frontend_review_digest(web)
                    or expected.get('web_review_digest')!=_web_frontend_review_digest(web)):
                return False
            while time.monotonic()<deadline:
                if hashlib.sha256(self.path.read_bytes()).hexdigest()!=expected['config_sha256']:
                    return False
                overlap=getattr(self,'_worker_overlap',None)
                if overlap is not None and (web is None or expected.get('retired_web_reviews')):
                    return False
                workers=self._admission_workers()
                identity=(expected['config_sha256'],frozenset(workers))
                # A same-generation recheck must not briefly invalidate the
                # already verified ingress scheduler. New or changed workers
                # receive no inherited proof; failure clears the receipt.
                if self.reload_pending or self.verified_generation!=identity:
                    self.verified_generation=None
                    self.verified_web_review=None
                    self.verified_web_peer=None
                retired=not any(frontend_worker_live(w) for w in self.previous_workers)
                if workers and (not self.reload_pending or (retired or overlap is not None)
                                and not workers&self.previous_workers):
                    if (self._source_boundary_current(workers,expected)
                            and self._verify_route_behavior(expected,deadline=deadline) is True
                            and self._source_boundary_current(workers,expected)
                            and self._admission_workers()==workers
                            and hashlib.sha256(self.path.read_bytes()).hexdigest()==expected['config_sha256']
                            and time.monotonic()<=deadline):
                        if retired:
                            self.previous_workers.clear()
                            # A completed drain cannot re-enter the overlap.
                            # Return to the ordinary exact-cohort fast path;
                            # the durable receipt remains recovery evidence.
                            self._worker_overlap=None
                            self._retained_worker_overlaps=[]
                        self.reload_pending=False
                        from copy import deepcopy
                        self.verified_web_review=deepcopy(web)
                        self.verified_generation=identity
                        confirmed=True
                        return True
                    self.verified_generation=None
                    self.verified_web_review=None
                    self.verified_web_peer=None
                    if getattr(self,'web_probe_refused',False):
                        self.web_probe_refused=False
                        return False
                time.sleep(0.05)
            return False
        finally:
            if not confirmed:
                self.verified_generation=None
                self.verified_web_review=None
                self.verified_web_peer=None



class NativeInstalledRelayFrontendGeneration(NativeRelayFrontendGeneration):
    """Canonical installed control generation; never selected implicitly.

    Reuse the exact reload/worker retirement/route proof implementation, but
    capture the systemd-owned master instead of launching a second nginx.
    No service start, account/directory provisioning, or public admission.
    Installed Web apply and retirement require the exact durable resource journal.
    """
    def __init__(self,*,verify_routes,timeout=15):
        import signal
        from frp_frontend import InstalledNativeSourceTopology
        if (not isinstance(verify_routes,NativeRelayRouteProof)
                or not isinstance(verify_routes.management_contract,NativeRelayManagementContract)
                or not isinstance(verify_routes.management_contract.source_observer,NativeManagementSourceObservers)
                or verify_routes.management_contract.source_observer.root!=Path('/')
                or type(timeout) not in (int,float) or not 0<timeout<=60
                or not hasattr(signal,'pidfd_send_signal')):
            raise ValueError('installed relay requires canonical native observation contract')
        _require_installed_source_service('drlink-allocator.service')
        self.base=Path('/')
        self.path=NativeSystemdFrontendIdentity.CONFIG
        self.topology=InstalledNativeSourceTopology()
        self._initialize_generation_state(verify_routes,timeout)
        self.owner=NativeSystemdFrontendIdentity()
        self.pidfd=self.owner.pidfd
        try:
            if not self._master_current():
                raise ValueError('installed relay frontend generation unavailable')
        except BaseException:
            self.close()
            raise

    def close(self):
        self.owner.close()
        self.pidfd=None
        self.verified_generation=None
        self.verified_web_review=None
        self.verified_web_peer=None

    MASTER_PROOF_SECONDS=0.25

    def _master_current(self):
        # One web connection asks this many times. The pidfd proves on every
        # call that the exact master still runs; the complete proof of its
        # unit, files and source directory is renewed four times a second.
        until=getattr(self,'_master_proof_until',0)
        if (self.pidfd is not None and self.pidfd==self.owner.pidfd and time.monotonic()<until
                and self.owner._pidfd_live(self.pidfd)):
            return True
        self._master_proof_until=0
        started=time.monotonic()
        current=(self.pidfd is not None and self.pidfd==self.owner.pidfd
                and installed_native_source_peer_current(os.getpid(),'drlink-allocator.service')
                and self.topology.current() and self.owner.current())
        if current:
            self._master_proof_until=started+self.MASTER_PROOF_SECONDS
        return current

    def _admission_workers(self):
        # Every relayed connection compares its peer with this cohort several
        # times. Outside a transition the proven cohort is reused for a
        # quarter of a second; a transition clears verified_generation first.
        proven=self.verified_generation
        known=getattr(self,'_admission_proof',None)
        if (known is not None and proven is not None and not self.reload_pending
                and known[0]==proven and known[1] is self._worker_overlap
                and time.monotonic()<known[2] and self._master_current()):
            return set(proven[1])
        self._admission_proof=None
        started=time.monotonic()
        overlap=self._worker_overlap
        workers=super()._admission_workers()
        if (proven is not None and not self.reload_pending and self.verified_generation==proven
                and frozenset(workers)==proven[1]):
            self._admission_proof=(proven,overlap,started+self.MASTER_PROOF_SECONDS)
        return workers

    def _workers(self):
        if not self._master_current():
            raise ValueError('installed relay frontend owner changed')
        workers=self.owner.workers()
        if not self._master_current():
            raise ValueError('installed relay frontend owner changed during worker observation')
        return workers

    def _source_topology(self):
        if not self._master_current():
            raise ValueError('installed relay source topology changed')
        return (self.topology.DIRECTORY,self.topology.uid,self.topology.identity[2:])

    def render_candidate(self,control_reviews,web_input=None,*,web_resources=None,promotion_pair=None,serving_anchors=None):
        if not self._master_current():
            raise ValueError('installed relay frontend owner changed')
        options={}
        if web_input is not None or web_resources is not None:
            import frp_frontend as frontend
            if (web_input is None or type(web_resources) is not frontend.NativeWebIngressResources
                    or web_resources.installed_generation is not self):
                raise ValueError('installed Web candidate requires exact resource owner')
            web_resources.assert_installed_render_input(self.topology,web_input)
            options={'installed_web_resources':web_resources,'web_input':web_input}
        if promotion_pair is not None:
            if web_input is None:
                raise ValueError('detached Web promotion requires staged resources')
            options['promotion_pair']=promotion_pair
        if serving_anchors is not None:
            options['serving_anchors']=serving_anchors
        result=render_reviewed_relay_generation(self.base,control_reviews,
                                               installed_source_topology=self.topology,**options)
        if not self._master_current():
            raise ValueError('installed relay frontend owner changed during render')
        return result

    def verify_exact(self,expected):
        # A Web proof is eligible only when the exact durable generation
        # journal owns this candidate (or the exact retirement target).
        web_owned=expected.get('web_review') is not None or bool(expected.get('retired_web_reviews'))
        if web_owned and not self._web_generation_owned(expected):
            self.verified_generation=None
            self.verified_web_review=None
            self.verified_web_peer=None
            return False
        confirmed=super().verify_exact(expected)
        if confirmed and web_owned and not self._web_generation_owned(expected):
            # A proof never survives loss of the exact journal authority
            # while waiting for workers or testing the route behavior.
            self.verified_generation=None
            self.verified_web_review=None
            self.verified_web_peer=None
            return False
        return confirmed

    def _web_generation_owned(self,expected):
        try:
            if not self._master_current():
                return False
            record=_read_private_relay_frontend_journal(self.base)
            if record is None or record['schema_version']!=3:
                return False
            resources=_read_web_resource_record(self.base,record['resource_record']['transaction_id'])
            _require_installed_web_transaction(self,record=record,resources=resources)
            web=expected.get('web_review')
            if web is not None:
                peer=self.web_probe.peer if isinstance(self.web_probe,NativeWebRouteProof) else self.verified_web_peer
                if (record['resource_phase'] not in ('APPLYING','ACTIVE') or resources is None
                        or peer is None or peer.generation is not self
                        or peer.digest!=record['candidate_sha256']
                        or not peer._installed_receipt_current()):
                    return False
            elif record['resource_phase']!='RETIRING':
                return False
            return expected==_expected_relay_generation(record['candidate'],
                record['current_reviews'],record['current_web_review'],record['retired_web_reviews'])
        except (OSError,ValueError,TypeError,KeyError,AttributeError,McpTlsError):
            return False

    def prepare_web_probe(self,peer,*,source_address=None,port=None,ipv6_source=None,destinations=None):
        import frp_frontend as frontend
        if (type(peer) is not frontend.NativeWebIngressFrontendPeer
                or peer.generation is not self or not peer._installed_receipt_current()
                or peer.installed_resources.transferred or not self._master_current()):
            raise ValueError('installed web probe requires exact staged resource owner')
        # Preparation alone does not authorize apply or retirement.
        return super().prepare_web_probe(peer,source_address=source_address,port=port,
            ipv6_source=ipv6_source,destinations=destinations)


def _retire_bound_web_resources(base,record,target,generation,reviews):
    """After exact clean generation proof, remove only receipted resources.

    The journal snapshot survives an interrupted deletion/record clearance.
    A stale unreceipted Nginx termination socket is never auto-unlinked.
    """
    from frp_control_locks import fsync_dir
    if (not isinstance(generation,NativeRelayFrontendGeneration)
            or generation.base!=base or record['schema_version']!=3
            or record['resource_phase']!='RETIRING'
            or generation.path.read_bytes()!=target or _web_frontend_marker(target) is not None
            or generation.verify_exact(_expected_relay_generation(target,reviews)) is not True):
        raise ValueError('clean native generation retirement unconfirmed')
    resources=record['resource_record']
    inventory=_read_web_resource_inventory(base)
    if base==Path('/'):
        _require_installed_web_transaction(generation,record,inventory.get(resources['transaction_id']))
    snapshots={resources['transaction_id']:(resources,record['termination_identity'])}
    for prior in _retained_web_snapshots(record):
        old=prior['resource_record']
        snapshots[old['transaction_id']]=(old,prior['termination_identity'])
    if any(k not in snapshots or snapshots[k][0]!=v for k,v in inventory.items()):
        raise ValueError('retired resource record changed')
    for snapshot,termination in snapshots.values():
        if base==Path('/') and _installed_reboot_resources_absent(snapshot):
            # Prior-boot absence never authorizes deletion.
            if generation.path.read_bytes()!=target:
                raise ValueError('frontend changed during reboot retirement')
            continue
        _remove_bound_web_snapshot(base,snapshot,termination,target)
        if generation.path.read_bytes()!=target:
            raise ValueError('frontend changed during resource retirement')


def _remove_bound_web_snapshot(base,resources,termination_identity,target):
    """Remove only the exact retired snapshot; caller owns lifecycle."""
    from frp_control_locks import fsync_dir
    directory=Path(resources['directory'])
    info=directory.lstat()
    if (directory.resolve(strict=True)!=directory or not stat.S_ISDIR(info.st_mode)
            or [info.st_dev,info.st_ino]!=resources['directory_identity']
            or info.st_uid!=resources['worker_uid'] or stat.S_IMODE(info.st_mode)!=0o700):
        raise ValueError('retired web socket directory changed')
    path=Path(_record_web_tls_socket(resources))
    if os.fsencode(path) in target:
        raise ValueError('clean generation references web termination socket')
    with open('/proc/net/unix',encoding='ascii') as table:
        live={parts[7] for parts in (line.split() for line in table) if len(parts)==8}
    if str(path) in live:
        raise ValueError('retired web termination socket remains live')
    from frp_control_locks import lstat_if_present
    info=lstat_if_present(path)
    if info is not None:
        if (termination_identity!=[info.st_dev,info.st_ino]
                or not stat.S_ISSOCK(info.st_mode) or path.resolve(strict=True)!=path):
            raise ValueError('unreceipted or replaced web termination socket')
        path.unlink()
        if not fsync_dir(directory):
            raise OSError('web termination retirement durability unavailable')
    _remove_retired_web_resources(base,resources,target)



def _installed_control_transaction_owner(base, reload_exact, verify_exact):
    """Internal construction authority, not a public feature switch."""
    if base != Path('/'):
        return None
    owner = getattr(verify_exact, '__self__', None)
    try:
        if (type(owner) is not NativeInstalledRelayFrontendGeneration
                or owner.base != base
                or owner.path != NativeSystemdFrontendIdentity.CONFIG
                or verify_exact != owner.verify_exact
                or reload_exact != owner.reload_exact
                or not isinstance(owner.verify_routes, NativeRelayRouteProof)
                or not isinstance(owner.verify_routes.management_contract,
                                  NativeRelayManagementContract)
                or not isinstance(owner.verify_routes.management_contract.source_observer,
                                  NativeManagementSourceObservers)
                or owner.verify_routes.management_contract.source_observer.root != base
                or not owner._master_current()):
            raise ValueError('installed relay owner unavailable')
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise McpTlsError('installed private relay requires exact current native control authority',
                          failure_class='PROXY_CONFIG_INVALID') from exc
    return owner


def _require_installed_control_only(owner, record=None, resources=None):
    if owner is not None and (not owner._master_current() or resources is not None
            or record is not None and record['schema_version'] != 1):
        raise McpTlsError('installed control transition unavailable or Web recovery required',
                          failure_class='PROXY_CONFIG_INVALID')


def _installed_retiring_web_resources(owner,record):
    """Only RETIRING journal snapshots can use prior-boot absence proof."""
    snapshot=record['resource_record']
    if (record['resource_phase']=='RETIRING' and snapshot.get('boot_id')
            and _installed_reboot_resources_absent(snapshot)):
        _installed_control_transaction_owner(owner.base,owner.reload_exact,owner.verify_exact)
        return True
    return False


def _unapplied_web_journal_matches(record,resources):
    return (record is not None and resources is not None
            and record['schema_version']==1 and not record['current_reviews']
            and record['previous_sha256']==resources['prior_sha256']
            and _web_frontend_marker(record['previous']) is None
            and _web_frontend_marker(record['candidate']) is None
            and _relay_frontend_marker(record['candidate']) is None
            and resources['candidate_sha256'] not in (record['previous_sha256'],record['candidate_sha256'])
            and not any(os.fsencode(p) in record['candidate'] for p in
                        (resources['material_dir'],*resources['sockets'])))


def _require_installed_web_transaction(owner,record=None,resources=None,stage=None):
    if owner is None:
        return
    if record is None and resources is None:
        return _require_installed_control_only(owner)
    if record is not None and record['schema_version']==1 and resources is None:
        return _require_installed_control_only(owner,record)
    try:
        if stage is None and resources is not None and (
                record is None or _unapplied_web_journal_matches(record,resources)):
            # Recovery of an unpublished stage, never admission.
            if resources.get('boot_id') and _installed_reboot_resources_absent(resources):
                _installed_control_transaction_owner(owner.base,owner.reload_exact,owner.verify_exact)
            else:
                _installed_web_resource_owner(owner.base,resources,owner)
            return
        if record is not None:
            if record['schema_version']!=3:
                raise ValueError('installed Web transaction requires bound resource journal')
            snapshot=record['resource_record']
            if resources!=snapshot and not (resources is None and record['resource_phase']=='RETIRING'):
                raise ValueError('installed Web journal resource binding changed')
        else:
            snapshot=resources
        if not (record is not None and stage is None and
                _installed_retiring_web_resources(owner,record)):
            _installed_web_resource_owner(owner.base,snapshot,owner)
        for prior in _retained_web_snapshots(record or {}):
            old=prior['resource_record']
            if prior['reaped']:
                if not _web_resource_paths_absent(old):
                    raise ValueError('reaped Web predecessor reappeared')
            elif not (record['resource_phase']=='RETIRING' and old.get('boot_id')
                      and _installed_reboot_resources_absent(old)):
                _installed_web_resource_owner(owner.base,old,owner)
        if stage is not None:
            from frp_frontend import NativeWebIngressResources
            if (type(stage) is not NativeWebIngressResources
                    or stage.installed_generation is not owner
                    or stage.transferred or stage.record_digest!=snapshot['digest']
                    or stage.peer is None or not stage.peer._installed_receipt_current()):
                raise ValueError('installed Web stage identity changed')
    except (OSError,ValueError,TypeError,KeyError,AttributeError,McpTlsError) as exc:
        raise McpTlsError('installed Web transaction ownership unconfirmed',
                          failure_class='PROXY_CONFIG_INVALID') from exc


def _installed_frontend_prestart_identity():
    """Observe the exact systemd ExecStartPre process, before any master."""
    from drlink_frpc_supervisor import process_start
    if sys.platform!='linux' or os.geteuid()!=0:
        raise ValueError('installed frontend prestart requires service identity')
    cls=NativeSystemdFrontendIdentity
    fields=('Id','ActiveState','SubState','Type','MainPID','ControlPID','InvocationID','ControlGroup')
    result=subprocess.run(['/usr/bin/systemctl','--system','show',cls.UNIT,
        '--no-pager',*['--property='+key for key in fields]],
        check=True,capture_output=True,text=True,timeout=5)
    values={}
    for line in result.stdout.splitlines():
        key,sep,value=line.partition('=')
        if not sep or key not in fields or key in values:
            raise ValueError('invalid frontend prestart identity response')
        values[key]=value
    pid=os.getpid()
    group='/system.slice/'+cls.UNIT
    start=process_start(pid)
    if (set(values)!=set(fields) or values['Id']!=cls.UNIT
            or values['ActiveState']!='activating' or values['SubState']!='start-pre'
            or values['Type']!='simple' or values['MainPID']!='0'
            or values['ControlPID']!=str(pid) or not start
            or not re.fullmatch(r'[0-9a-f]{32}',values['InvocationID'])
            or values['InvocationID']=='0'*32 or values['ControlGroup']!=group
            or not cls._root_master(pid) or not cls._cgroup_matches(pid,group)):
        raise ValueError('frontend is not in canonical prestart')
    return (pid,start,values['InvocationID'],_native_boot_id(),cls._installed_files())


def _plan_installed_reboot_web_retirement(observed,target,record,resources):
    """Convert a validated schema-3 journal to a recoverable clean target.

    This is not a running-generation receipt and never clears lease or
    resource evidence. Repeated prestart after interruption is idempotent.
    """
    import base64
    if (record is None or record['schema_version']!=3
            or resources!=record['resource_record'] and not (
                resources is None and record['resource_phase']=='RETIRING')):
        raise ValueError('cold Web recovery requires exact bound journal')
    snapshot=record['resource_record']
    if observed==record['previous']:
        reviews=record['previous_reviews']
        web=record['previous_web_review']
    elif observed==record['candidate']:
        reviews=record['current_reviews']
        web=record['current_web_review']
    else:
        raise ValueError('cold frontend configuration changed independently')
    retired=_retired_web_reviews(record['previous_web_review'],
        record['current_web_review'],*record['retired_web_reviews'],
        *(p['review'] for p in _retained_web_snapshots(record)))
    if (not retired or _relay_frontend_marker(target) is not None
            or _web_frontend_marker(target) is not None
            or any(os.fsencode(p) in target for p in (
                snapshot['material_dir'],*snapshot['sockets'],
                _record_web_tls_socket(snapshot)))):
        raise ValueError('cold recovery target is not clean')
    result={'schema_version':3,'previous':base64.b64encode(observed).decode('ascii'),
        'candidate':base64.b64encode(target).decode('ascii'),
        'previous_sha256':hashlib.sha256(observed).hexdigest(),
        'candidate_sha256':hashlib.sha256(target).hexdigest(),
        'previous_reviews':reviews,'current_reviews':[],
        'previous_web_review':web,'current_web_review':None,'retired_web_reviews':retired,
        'resource_record':snapshot,'resource_phase':'RETIRING',
        'termination_identity':record['termination_identity']}
    for prior in _retained_web_snapshots(record):
        if any(os.fsencode(p) in target for p in _web_resource_paths(prior['resource_record'])):
            raise ValueError('cold recovery target references Web predecessor')
    for key in ('web_predecessor','retained_predecessors','promotion_intent','promotion_controls',
                'promotion_serving_anchors','committed_removal','certificate_transition','certificate_commit','port_finalization_transition','port_finalization_commit','rollback_publication_transition','rollback_publication_commit'):
        if key in record:
            result[key]=record[key]
    anchors=_journal_serving_anchors(record,'previous' if observed==record['previous'] else 'current')
    if anchors is not None:
        result['previous_serving_anchors']=anchors
    if _relay_anchor_marker(target) is not None:
        raise ValueError('cold recovery target retains serving anchors')
    return result


def _last_route_retirement_journal(value,record,observed,target,planned):
    """Preserve the selected ACTIVE predecessor even after a clean-byte retry."""
    import base64
    import frp_frontend as frontend
    if record is None:
        raise ValueError("last-route rollback missing retirement journal")
    if record["resource_phase"]=="RETIRING":
        frontend._assert_last_route_retirement_journal(value,record)
        if observed not in (record["previous"],record["candidate"]) or target!=record["candidate"]:
            raise ValueError("last-route rollback retirement target changed")
        return {**record,"previous":base64.b64encode(record["previous"]).decode("ascii"),
                "candidate":base64.b64encode(record["candidate"]).decode("ascii")}
    frontend.assert_last_route_active_journal(value,record)
    if observed!=record["candidate"]:
        raise ValueError("last-route rollback selected frontend bytes changed")
    frontend._assert_last_route_retirement_journal(value,planned)
    return planned


def _plan_installed_control_prestart(observed,target,record,resources,retained_reviews):
    """Remove only an exactly reviewed control mapping; never clear leases."""
    import base64
    if _web_frontend_marker(observed) is not None or _web_frontend_marker(target) is not None or _relay_frontend_marker(target) is not None:
        raise ValueError('cold control recovery requires non-Web generation')
    previous=observed
    marker=_relay_frontend_marker(observed)
    if record is not None:
        if record['schema_version']!=1 or observed not in (record['previous'],record['candidate']):
            raise ValueError('cold control configuration changed independently')
        reviews=record['previous_reviews'] if observed==record['previous'] else record['current_reviews']
        if resources is not None:
            if not _unapplied_web_journal_matches(record,resources) or target!=record['candidate']:
                raise ValueError('cold unpublished stage journal changed')
            previous=record['previous']
            reviews=record['previous_reviews']
    else:
        reviews=retained_reviews if marker is not None else []
        if marker!=(_relay_frontend_review_digest(reviews) if reviews else None):
            raise ValueError('cold control mapping lacks exact durable review')
        if resources is not None and (
                hashlib.sha256(observed).hexdigest()!=resources['prior_sha256']
                or resources['candidate_sha256']==hashlib.sha256(observed).hexdigest()):
            raise ValueError('cold stage is not proven unpublished')
    journal={'schema_version':1,'previous':base64.b64encode(previous).decode('ascii'),
        'candidate':base64.b64encode(target).decode('ascii'),
        'previous_sha256':hashlib.sha256(previous).hexdigest(),
        'candidate_sha256':hashlib.sha256(target).hexdigest(),
        'previous_reviews':reviews,'current_reviews':[]}
    if resources is not None and not _unapplied_web_journal_matches(
            {**journal,'previous':previous,'candidate':target},resources):
        raise ValueError('cold unpublished resource binding unavailable')
    return journal


def _reconcile_ordinary_sni_prestart(root):
    """Rebuild a stopped frontend from committed SNI authority, not process flags.

    This is invoked only from the no-Relay-journal branch of the installed
    prestart path. A retained ACME transaction remains owned by its recovery
    procedure. No live reload or health claim is made here.
    """
    import frp_frontend as frontend
    from frp_server_config import load_config
    base = _root(root)
    cfg_path = base / 'etc/drlink/config.json'
    path = base / 'etc/drlink/frontend.conf'
    with acquire_lifecycle_lock(base):
        config_bytes = cfg_path.read_bytes()
        cfg = load_config(cfg_path)
        if (frontend.normalize_deployment_mode(cfg.get('deployment_mode')) != 'single443'
                or cfg.get('remote_service_sni_enabled') is not True):
            return {'state':'NO_JOURNAL','activation':'NOT_ACTIVE'}
        receipt = _issuance_receipt_path(base)
        if receipt.exists() or receipt.is_symlink():
            return {'state':'TLS_ISSUANCE_RECOVERY_REQUIRED','activation':'NOT_ACTIVE'}
        old = _ordinary_frontend_bytes(base, path)
        routes = frontend.service_sni_routes_from_db(base)
        rendered, _ = _render_current_frontend_config(base)
        candidate = rendered.encode('utf-8')
        if candidate == old:
            return {'state':'NO_JOURNAL','activation':'NOT_ACTIVE'}
        identity = _installed_frontend_prestart_identity() if base == Path('/') else None
        _validate_frontend_candidate(path, rendered)
        frontend.persist_external_include_migration(base, rendered)
        if (_ordinary_frontend_bytes(base, path) != old or cfg_path.read_bytes() != config_bytes
                or frontend.service_sni_routes_from_db(base) != routes
                or (identity is not None and _installed_frontend_prestart_identity() != identity)):
            raise McpTlsError('ordinary SNI prestart authority changed',failure_class='PROXY_CONFIG_INVALID')
        _write_public_file(path,candidate,0o600)
        return {'state':'PREPARED_SNI','activation':'NOT_ACTIVE'}


def recover_installed_web_before_start():
    """Service entrypoint: reconcile opted-in ordinary SNI or retained Relay
    evidence through the existing owner before nginx runs.
    """
    base=Path('/')
    path=NativeSystemdFrontendIdentity.CONFIG
    raw=path.read_bytes()
    if (not os.path.lexists(_private_relay_frontend_journal_path(base))
            and not os.path.lexists(_web_resource_record_path(base))
            and _relay_frontend_marker(raw) is None and _web_frontend_marker(raw) is None):
        return _reconcile_ordinary_sni_prestart(base)
    return prepare_installed_reboot_web_frontend()


def prepare_installed_reboot_web_frontend():
    """Internal prestart recovery for an exact retained Relay generation.

    No listener start, reload, ACL change, active journal clearance or port release.
    The subsequent live owner must independently prove retirement. Ordinary
    installs are unaffected. Active resource cleanup is deferred to the existing running-generation
    retirement proof. Only an unpublished successor may be reduced here.
    """
    from drlink_control_plane import ControlPlane
    from frp_control_locks import acquire_maintenance_locks
    from drlink_control_db import db_path
    import frp_frontend as frontend
    import frp_server_config as config
    base=Path('/')
    identity=_installed_frontend_prestart_identity()
    with acquire_maintenance_locks(base,timeout=30):
        path=NativeSystemdFrontendIdentity.CONFIG
        observed=path.read_bytes()
        record=_read_private_relay_frontend_journal(base)
        reversing=record is not None and ("rollback_publication_transition" in record or any(
            "rollback_publication_transition" in p for p in _retained_web_snapshots(record)))
        if reversing:
            frontend._rollback_recovery_snapshots(record)
        inventory=_read_web_resource_inventory(base)
        resources,successor=_recovery_web_resource_pair(base,record,inventory,observed)
        if record is None and resources is None and _relay_frontend_marker(observed) is None and _web_frontend_marker(observed) is None:
            return {'state':'NO_JOURNAL','activation':'NOT_ACTIVE'}
        if record is not None and record['schema_version'] not in (1,3):
            raise ValueError('cold frontend state requires bound recovery evidence')
        cfg_path=base/'etc/drlink/config.json'
        before=cfg_path.read_bytes()
        cfg=config.load_config(cfg_path)
        if (cfg.get('registry_file')!='/var/lib/drlink/runtime/client-inventory.json'
                or frontend.normalize_deployment_mode(cfg.get('deployment_mode'))!='single443'
                or Path(db_path('/')).resolve(strict=True)!=Path('/var/lib/drlink/drlink.db')):
            raise ValueError('cold recovery authority is not canonical')
        target,_=_render_current_frontend_config(base,relay_control_reviews=[])
        _validate_frontend_candidate(path,target)
        target=target.encode('utf-8')
        def current():
            return (_installed_frontend_prestart_identity()==identity
                    and cfg_path.read_bytes()==before and path.read_bytes()==observed
                    and _read_web_resource_inventory(base)==inventory)
        if not current() or _read_private_relay_frontend_journal(base)!=record:
            raise ValueError('cold recovery authority changed before quarantine')
        plane=ControlPlane('/')
        try:
            if record is not None and record['schema_version']==3:
                journal=_plan_installed_reboot_web_retirement(observed,target,record,resources)
            else:
                reviews=[]
                if record is None and _relay_frontend_marker(observed) is not None:
                    retained,_=frontend._web_relay_leases_locked(plane)
                    reviews=[lease['material_receipt']['control_review'] for lease in retained.values()
                             if 'control_review' in lease.get('material_receipt',{})]
                journal=_plan_installed_control_prestart(observed,target,record,resources,reviews)
            last=frontend.pending_last_route_publication(plane)
            if last is not None:
                journal=_last_route_retirement_journal(last[1],record,observed,target,journal)
            if reversing:
                frontend.quarantine_rollback_frontend(plane,record,boot_id=identity[3],prestart=True)
            else:
                frontend._recover_web_relay_leases_locked(plane)
        finally:
            plane.close()
        if not current() or _read_private_relay_frontend_journal(base)!=record:
            raise ValueError('cold recovery authority changed after quarantine')
        if successor is not None:
            inventory=_recover_unpublished_web_successor_locked(base,record,inventory,observed,
                                                                prestart_identity=identity)
            if not current() or _read_private_relay_frontend_journal(base)!=record:
                raise ValueError('cold successor recovery authority changed')
        # Persist the exact two-generation evidence before replacing bytes.
        _store_private_relay_frontend_journal(base,journal)
        written=_read_private_relay_frontend_journal(base)
        import base64
        expected={**journal,'previous':base64.b64decode(journal['previous']),'candidate':target}
        if (not current() or written!=expected
                or _render_current_frontend_config(base,relay_control_reviews=[])[0].encode('utf-8')!=target
                or not current()):
            raise ValueError('cold recovery journal commit unconfirmed')
        if observed!=target:
            _write_private_relay_frontend_file(path,target)
        if path.read_bytes()!=target or _installed_frontend_prestart_identity()!=identity:
            raise ValueError('cold recovery target commit unconfirmed')
        return {'state':'PREPARED_RETIREMENT','config_sha256':journal['candidate_sha256'],
                'activation':'NOT_ACTIVE'}


def recover_private_relay_frontend(root,*,quarantine,reload_exact,verify_exact,
                                   retained_reviews=None,port_recovery=None,local_retirement=None):
    """Remove interrupted private control mappings without resuming leases.

    A cold supervisor must retire all leases first. If prior routes exist,
    derive a fresh empty mapping from current canonical authority, never
    reload stale private endpoints. Only exact journal bytes or a matching
    durable review marker are eligible for recovery. Any unknown independent
    configuration remains quarantined.
    """
    import base64
    from frp_control_locks import lifecycle_lock_path
    base=_root(root).resolve(strict=True)
    if (not all(callable(fn) for fn in (quarantine,reload_exact,verify_exact))
            or retained_reviews is not None and not callable(retained_reviews)
            or local_retirement is not None and not callable(local_retirement)):
        raise McpTlsError('private relay recovery requires native authority',
                          failure_class='PROXY_CONFIG_INVALID')
    installed = _installed_control_transaction_owner(base,reload_exact,verify_exact)
    if installed is not None:
        record=_read_private_relay_frontend_journal(base)
        if port_recovery is not None:
            import frp_frontend as frontend
            plane,allocator=port_recovery
            with allocator.registry_lock():
                selected=frontend.pending_last_route_publication(plane)
                if selected is not None:
                    value=selected[1]
                    if record is None:
                        if value["state"]!="LAST_ROUTE_COLD_RETIRED":
                            raise ValueError("last-route rollback missing retirement journal")
                    elif record["resource_phase"]=="RETIRING":
                        frontend._assert_last_route_retirement_journal(value,record)
                    else:
                        frontend.assert_last_route_active_journal(value,record)
        if record is not None and ("rollback_publication_transition" in record or any(
                "rollback_publication_transition" in p for p in _retained_web_snapshots(record))):
            import frp_frontend as frontend
            if port_recovery is None:
                raise ValueError("rollback publication recovery requires dedicated durable data owner")
            frontend._rollback_recovery_snapshots(record)
        resources,_=_recovery_web_resource_pair(base,record,_read_web_resource_inventory(base),
                                                installed.path.read_bytes())
        _require_installed_web_transaction(installed,record,resources)
    if quarantine() is not True:
        raise McpTlsError('private relay quarantine unconfirmed',failure_class='PROXY_CONFIG_INVALID')
    with ExclusiveFileLock(lifecycle_lock_path(base),timeout=30):
        record=_read_private_relay_frontend_journal(base)
        reversing=installed is not None and record is not None and (
            "rollback_publication_transition" in record or any(
                "rollback_publication_transition" in p for p in _retained_web_snapshots(record)))
        if reversing:
            import frp_frontend as frontend
            if port_recovery is None:
                raise ValueError("rollback publication recovery requires dedicated durable data owner")
            frontend._rollback_recovery_snapshots(record)
        inventory=_read_web_resource_inventory(base)
        path=base/'etc/drlink/frontend.conf'
        if not path.is_file() or path.is_symlink() or path.resolve()!=path:
            raise McpTlsError('private relay recovery frontend unavailable',failure_class='PROXY_CONFIG_INVALID')
        observed=path.read_bytes()
        resources,successor=_recovery_web_resource_pair(base,record,inventory,observed)
        _require_installed_web_transaction(installed,record,resources)
        if successor is not None:
            _recover_unpublished_web_successor_locked(base,record,inventory,observed,
                                                       installed_generation=installed)
        if resources is not None and record is None:
            _recover_unapplied_web_resource_record(base,resources,observed,installed_generation=installed)
            resources=None
            if path.read_bytes()!=observed:
                raise McpTlsError('frontend changed during resource recovery; quarantine retained',
                                  failure_class='PROXY_RELOAD_FAILED')
        unpublished=(installed is not None and _unapplied_web_journal_matches(record,resources))
        if resources is not None and record is not None and record['schema_version']!=3 and not unpublished:
            raise McpTlsError('legacy journal lacks durable resource binding; quarantine retained',
                              failure_class='PROXY_RELOAD_FAILED')
        marker=_relay_frontend_marker(observed)
        web_marker=_web_frontend_marker(observed)
        if record is None and web_marker is not None:
            raise McpTlsError('web generation lacks durable journal; quarantine retained',
                              failure_class='PROXY_RELOAD_FAILED')
        if record is None and marker is None:
            return {'state':'NO_JOURNAL','activation':'NOT_ACTIVE'}
        if record is not None:
            if observed==record['previous']:
                reviews=record['previous_reviews']
            elif observed==record['candidate']:
                reviews=record['current_reviews']
            else:
                raise McpTlsError('private relay recovery configuration changed independently; quarantine retained',
                                  failure_class='PROXY_RELOAD_FAILED')
        else:
            reviews=retained_reviews() if retained_reviews is not None else []
            if not reviews or _relay_frontend_review_digest(reviews)!=marker:
                raise McpTlsError('private relay mapping lacks exact durable review; quarantine retained',
                                  failure_class='PROXY_RELOAD_FAILED')
        observed_web=None
        retired_web=[]
        if record is not None and record['schema_version'] in (2,3):
            observed_web=(record['previous_web_review'] if observed==record['previous']
                          else record['current_web_review'])
            retired_web=_retired_web_reviews(record['previous_web_review'],
                record['current_web_review'],*record['retired_web_reviews'],
                *(p['review'] for p in _retained_web_snapshots(record)))
        # Preserve exact empty prior bytes when available. Otherwise use the
        # current canonical renderer with no private control routes.
        external_before=None
        if installed is not None:
            import frp_frontend as frontend
            external_before=frontend.external_ingress_health_snapshot(base)
        if installed is not None:
            target,_=installed.render_candidate([])
            _validate_frontend_candidate(path,target.decode('utf-8'))
            state='REMOVED_PRIVATE_ROUTES'
        elif record is not None and not record['previous_reviews']:
            target=record['previous']
            state='RESTORED_PRIOR'
        elif record is not None and not record['current_reviews']:
            target=record['candidate']
            state='REMOVED_PRIVATE_ROUTES'
        else:
            rendered,_=_render_current_frontend_config(base,relay_control_reviews=[])
            target=rendered.encode('utf-8')
            _validate_frontend_candidate(path,rendered)
            state='REMOVED_PRIVATE_ROUTES'
        if (_relay_frontend_marker(target) is not None or _web_frontend_marker(target) is not None
                or path.read_bytes()!=observed or unpublished and target!=record['candidate']):
            raise McpTlsError('private relay recovery candidate conflict; quarantine retained',
                              failure_class='PROXY_CONFIG_INVALID')
        digest=hashlib.sha256(target).hexdigest()
        # Keep a recoverable exact two-generation journal even if recovery
        # itself is interrupted. The retained lease ledger separately owns
        # all retired names and ports; never release them from this function.
        journal={'schema_version':1,'previous':base64.b64encode(observed).decode('ascii'),
            'candidate':base64.b64encode(target).decode('ascii'),
            'previous_sha256':hashlib.sha256(observed).hexdigest(),
            'candidate_sha256':digest,'previous_reviews':reviews,'current_reviews':[]}
        if unpublished:
            # Preserve original prior hash across a restart after config
            # replacement. It is the immutable unpublished-stage binding.
            journal.update(previous=base64.b64encode(record['previous']).decode('ascii'),
                previous_sha256=record['previous_sha256'],previous_reviews=record['previous_reviews'])
        if retired_web:
            journal.update(schema_version=2,previous_web_review=observed_web,
                           current_web_review=None,retired_web_reviews=retired_web)
        bound=record is not None and record['schema_version']==3
        generation=getattr(verify_exact,'__self__',None)
        if bound:
            if (not isinstance(generation,NativeRelayFrontendGeneration)
                    or generation.base!=base or reload_exact!=generation.reload_exact):
                raise McpTlsError('bound web retirement requires native generation authority',
                                  failure_class='PROXY_RELOAD_FAILED')
            journal.update(schema_version=3,resource_record=record['resource_record'],
                           resource_phase='RETIRING',termination_identity=record['termination_identity'])
            for key in ('web_predecessor','retained_predecessors','promotion_intent','promotion_controls',
                        'promotion_serving_anchors','committed_removal','certificate_transition','certificate_commit','port_finalization_transition','port_finalization_commit','rollback_publication_transition','rollback_publication_commit'):
                if key in record:
                    journal[key]=record[key]
            anchors=_journal_serving_anchors(record,
                'previous' if observed==record['previous'] else 'current')
            if anchors is not None:
                journal['previous_serving_anchors']=anchors
            if _relay_anchor_marker(target) is not None:
                raise ValueError('private relay recovery target retains serving anchors')
        _require_installed_web_transaction(installed,record,resources)
        last=None
        if installed is not None and port_recovery is not None:
            import frp_frontend as frontend
            plane,allocator=port_recovery
            with allocator.registry_lock():
                last=frontend.pending_last_route_publication(plane)
                if last is not None:
                    journal=_last_route_retirement_journal(last[1],record,observed,target,journal)
        if reversing:
            plane,allocator=port_recovery
            with allocator.registry_lock():
                workers=installed._workers()
                if not workers or installed.path.read_bytes()!=observed or _read_private_relay_frontend_journal(base)!=record:
                    raise ValueError("rollback recovery native cohort changed before quarantine")
                frontend.quarantine_rollback_frontend(plane,record,boot_id=_native_boot_id(),running_workers=workers)
                if installed._workers()!=workers or installed.path.read_bytes()!=observed or _read_private_relay_frontend_journal(base)!=record:
                    raise ValueError("rollback recovery native cohort changed after quarantine")
        _store_private_relay_frontend_journal(base,journal)
        if installed is not None:
            _require_installed_web_transaction(installed,_read_private_relay_frontend_journal(base),resources)
        if installed is not None and path.read_bytes()!=observed:
            raise McpTlsError('installed recovery frontend changed after journal commit',
                              failure_class='PROXY_RELOAD_FAILED')
        if observed!=target:
            _write_private_relay_frontend_file(path,target)
        reload_exact()
        if bound:
            _retire_bound_web_resources(base,_read_private_relay_frontend_journal(base),target,generation,[])
        if path.read_bytes()!=target or verify_exact(
                _expected_relay_generation(target,[],retired_web=retired_web)) is not True:
            raise McpTlsError('private relay recovery generation unconfirmed; quarantine retained',
                              failure_class='PROXY_RELOAD_FAILED')
        if external_before is not None:
            frontend.verify_external_ingress_after(base,external_before)
        if unpublished:
            _require_installed_web_transaction(installed,_read_private_relay_frontend_journal(base),resources)
            if not (resources.get('boot_id') and _installed_reboot_resources_absent(resources)):
                _remove_retired_web_resources(base,resources,target)
            if path.read_bytes()!=target or _read_web_resource_record(base)!=resources:
                raise ValueError('unpublished retirement ownership changed')
            _clear_web_resource_record(base,resources['digest'])
        if bound:
            if 'web_predecessor' in journal:
                _clear_retired_web_pair(base,generation,target)
            else:
                resources=_read_web_resource_record(base)
                if resources is not None:
                    _clear_web_resource_record(base,journal['resource_record']['digest'])
        if installed is not None and bound and "port_finalization_transition" in record:
            if port_recovery is None:
                raise ValueError("Port finalization cold recovery requires exact data owner")
            import frp_frontend as frontend
            plane,allocator=port_recovery
            frontend.record_port_finalization_cold_retirement(plane,allocator,installed)
        if reversing:
            plane,allocator=port_recovery
            # Keep the journal until any still-owned private runtime teardown
            # has its durable local receipt. A cold owner has no such proof.
            if local_retirement is not None and local_retirement() is not True:
                raise ValueError("rollback local runtime retirement unconfirmed")
            frontend.record_rollback_frontend_retirement(plane,allocator,installed)
        if last is not None:
            plane,allocator=port_recovery
            if local_retirement is not None and local_retirement() is not True:
                raise ValueError("last-route rollback local runtime retirement unconfirmed")
            frontend.record_last_route_cold_retirement(plane,allocator,installed)
        _clear_private_relay_frontend_journal(base)
        return {'state':state,'config_sha256':digest,'activation':'NOT_ACTIVE'}


def _clear_retired_web_pair(base,generation,target):
    """Called after strict running and negative route proof, under lifecycle lock."""
    from frp_control_locks import ExclusiveFileLock
    with ExclusiveFileLock(_web_resource_record_path(base).with_suffix('.json.lock')):
        journal=_read_private_relay_frontend_journal(base)
        if (journal is None or journal['resource_phase']!='RETIRING'
                or 'web_predecessor' not in journal or journal['candidate']!=target
                or generation.path.read_bytes()!=target or generation.reload_pending
                or generation.verified_generation!=(journal['candidate_sha256'],frozenset(generation._workers()))):
            raise ValueError('retired Web pair running proof changed')
        current=journal['resource_record']
        snapshots={current['transaction_id']:current}
        snapshots.update({p['resource_record']['transaction_id']:p['resource_record']
                          for p in _retained_web_snapshots(journal)})
        inventory=_read_web_resource_inventory(base)
        if (any(snapshots.get(k)!=v for k,v in inventory.items())
                or not all(_web_resource_paths_absent(r) for r in snapshots.values())):
            raise ValueError('retired Web pair absence unconfirmed')
        if base==Path('/'):
            _require_installed_web_transaction(generation,journal,inventory.get(current['transaction_id']))
        if inventory:
            _write_web_resource_inventory(base,{})


def render_reviewed_relay_generation(base,control_reviews,web_input=None,*,installed_source_topology=None,
                                     installed_web_resources=None,promotion_pair=None,serving_anchors=None):
    """Canonical marked candidate bytes shared by staging and transaction.

    Settled anchors are explicit projection inputs. Installed lifecycle
    callers must bind them to the durable journal before applying bytes.
    """
    if (base==Path('/') and web_input is not None and
            (installed_source_topology is None or installed_web_resources is None)
            or installed_web_resources is not None and
            (base!=Path('/') or web_input is None or installed_source_topology is None)):
        raise ValueError('installed Web generation requires exact resource owner')
    if promotion_pair is not None and web_input is None:
        raise ValueError('detached Web promotion requires Web review')
    anchor_digest=_relay_anchor_digest(control_reviews,serving_anchors)
    if serving_anchors is not None:
        if web_input is None:
            raise ValueError('settled relay rendering requires exact Web review')
        from frp_frontend import web_relay_serving_control_reviews
        web_relay_serving_control_reviews(control_reviews,serving_anchors=serving_anchors)
    web=(_web_frontend_review(web_input,control_reviews,promotion_pair=promotion_pair,
                              serving_anchors=serving_anchors)
         if web_input is not None else None)
    if web is None:
        options=({'installed_source_topology':installed_source_topology}
                 if installed_source_topology is not None else {})
        rendered,port=_render_current_frontend_config(base,relay_control_reviews=control_reviews,
            **({'relay_serving_anchors':serving_anchors} if serving_anchors is not None else {}),**options)
    else:
        options=({'installed_source_topology':installed_source_topology,
                  'installed_web_resources':installed_web_resources}
                 if installed_web_resources is not None else {})
        rendered,port=_render_current_frontend_config(base,relay_control_reviews=control_reviews,
                                                       reviewed_web_ingress=web_input,
            **({'relay_serving_anchors':serving_anchors} if serving_anchors is not None else {}),**options)
    candidate=rendered.encode('utf-8')
    if control_reviews:
        candidate=(_PRIVATE_RELAY_FRONTEND_MARKER+
            _relay_frontend_review_digest(control_reviews).encode('ascii')+b'\n'+candidate)
    if anchor_digest is not None:
        candidate=_PRIVATE_RELAY_ANCHOR_MARKER+anchor_digest.encode('ascii')+b'\n'+candidate
    if web is not None:
        candidate=(_PRIVATE_WEB_FRONTEND_MARKER+
            _web_frontend_review_digest(web).encode('ascii')+b'\n'+candidate)
    return candidate,port


def transition_private_relay_frontend(root,*,expected_sha256,previous_reviews,current_reviews,
                                      review_current,reload_exact,verify_exact,
                                      reviewed_web_ingress=None,web_review_current=None,
                                      web_resources=None,predecessor_resources=None,
                                      successor_probe=None,fence_predecessor=None,
                                      promotion_pair=None,commit_promotion=None,
                                      retiring_control_review=None,serving_anchors=None,
                                      committed_removal=None,previous_serving_anchors=None,
                                      observe_committed_selection=None,certificate_owner=None,
                                      port_finalization_owner=None,rollback_publication_owner=None):
    """Apply a reviewed frontend generation and compensate on failure.

    The native lifecycle owns all three adapters, not an HTTP request.
    reload_exact must reload the exact supervised nginx instance.
    verify_exact must establish the running generation and retired-worker
    absence, including unchanged management routes, not just a config hash
    or successful signal. Installed control requires the exact native owner.
    Installed Web requires the exact staged resource owner; no default activation is enabled.
    This synchronous transaction cannot prove recovery after process crash;
    uncertainty must retain the lease/port quarantine.
    """
    from frp_control_locks import ExclusiveFileLock,lifecycle_lock_path
    from copy import deepcopy
    from frp_frontend import web_relay_control_successor_reviews,web_relay_committed_removal_reviews
    base=_root(root).resolve(strict=True)
    if (not all(callable(fn) for fn in
            (review_current,reload_exact,verify_exact))
            or not isinstance(expected_sha256,str) or not re.fullmatch(r'[0-9a-f]{64}',expected_sha256)):
        raise McpTlsError('private relay transition requires native authority',
                          failure_class='PROXY_CONFIG_INVALID')
    installed = _installed_control_transaction_owner(base,reload_exact,verify_exact)
    if installed is not None and (reviewed_web_ingress is not None
                                  or web_review_current is not None or web_resources is not None):
        from frp_frontend import NativeWebIngressResources
        if (reviewed_web_ingress is None or not callable(web_review_current)
                or type(web_resources) is not NativeWebIngressResources
                or web_resources.installed_generation is not installed
                or web_resources.peer is None or not web_resources.peer._installed_receipt_current()):
            raise McpTlsError('installed Web transition requires exact staged resource owner',
                              failure_class='PROXY_CONFIG_INVALID')
    path=base/'etc/drlink/frontend.conf'
    if not path.is_file() or path.is_symlink() or path.resolve()!=path:
        raise McpTlsError('private relay frontend configuration unavailable',failure_class='PROXY_CONFIG_INVALID')
    previous=deepcopy(list(previous_reviews))
    current=deepcopy(list(current_reviews))
    previous_digest=_relay_frontend_review_digest(previous)
    current_digest=_relay_frontend_review_digest(current)
    web_input=deepcopy(reviewed_web_ingress)
    certifying=certificate_owner is not None
    finalizing=port_finalization_owner is not None
    reversing=rollback_publication_owner is not None
    rollback_detached=web_resources is not None and getattr(web_resources,"rollback_publication_review",None) is not None
    if reversing or rollback_detached:
        from frp_frontend import NativeRollbackPublicationTransition
        if (not rollback_detached or type(rollback_publication_owner) is not NativeRollbackPublicationTransition
                or installed is None or rollback_publication_owner.resources is not web_resources
                or rollback_publication_owner.predecessor is not predecessor_resources
                or rollback_publication_owner.generation is not installed
                or certifying or finalizing or promotion_pair is not None or commit_promotion is not None
                or retiring_control_review is not None or committed_removal is not None
                or previous!=rollback_publication_owner.control_reviews or current!=rollback_publication_owner.current_controls):
            raise McpTlsError("detached rollback publication requires dedicated native transaction owner",
                failure_class="PROXY_CONFIG_INVALID")
    port_detached=web_resources is not None and getattr(web_resources,"port_finalization_review",None) is not None
    if finalizing or port_detached:
        from frp_frontend import NativePortFinalizationTransition
        if (not port_detached or type(port_finalization_owner) is not NativePortFinalizationTransition
                or installed is None or port_finalization_owner.resources is not web_resources
                or port_finalization_owner.predecessor is not predecessor_resources
                or port_finalization_owner.generation is not installed
                or certifying or promotion_pair is not None or commit_promotion is not None
                or retiring_control_review is not None or committed_removal is not None
                or previous!=current):
            raise McpTlsError("detached Port finalization requires dedicated native transaction owner",
                failure_class="PROXY_CONFIG_INVALID")
    detached=web_resources is not None and getattr(web_resources,'certificate_successor',None) is not None
    if detached or certifying:
        from frp_frontend import NativeWebCertificateTransition
        if (not detached or type(certificate_owner) is not NativeWebCertificateTransition
                or certificate_owner.resources is not web_resources
                or certificate_owner.predecessor is not predecessor_resources
                or certificate_owner.generation is not getattr(verify_exact,'__self__',None)
                or reload_exact!=certificate_owner.generation.reload_exact
                or promotion_pair is not None or commit_promotion is not None
                or retiring_control_review is not None or committed_removal is not None
                or previous!=current):
            raise McpTlsError('detached certificate generation requires separate authority commit',failure_class='PROXY_CONFIG_INVALID')
    promoting=promotion_pair is not None
    if promoting!=callable(commit_promotion) or promoting and (
            predecessor_resources is None or web_input is None):
        raise ValueError('Web serving promotion requires paired commit owner')
    promotion_pair=deepcopy(promotion_pair)
    render_options={'promotion_pair':promotion_pair} if promoting else {}
    serving_anchors=deepcopy(serving_anchors)
    if serving_anchors is not None:
        _relay_anchor_digest(current,serving_anchors)
        if predecessor_resources is None or web_input is None:
            raise ValueError('settled relay transition requires exact prior journal')
        render_options['serving_anchors']=serving_anchors
    removing=committed_removal is not None
    committed_removal=deepcopy(committed_removal)
    prior_anchors=(deepcopy(rollback_publication_owner.serving_anchors) if reversing
                   else deepcopy(previous_serving_anchors) if removing else serving_anchors)
    if reversing and serving_anchors!=rollback_publication_owner.current_anchors:
        raise ValueError("rollback publication successor anchors changed")
    if (removing!=callable(observe_committed_selection)
            or removing and (promoting or retiring_control_review is not None
                or predecessor_resources is None or web_input is None)
            or not removing and previous_serving_anchors is not None):
        raise ValueError('committed relay removal requires exact separate owner')
    def same_controls():
        if reversing:
            return (previous==rollback_publication_owner.control_reviews
                    and prior_anchors==rollback_publication_owner.serving_anchors
                    and current==rollback_publication_owner.current_controls
                    and serving_anchors==rollback_publication_owner.current_anchors)
        if removing:
            return web_relay_committed_removal_reviews(previous,current,
                previous_anchors=prior_anchors,current_anchors=serving_anchors,
                selection=committed_removal)
        return web_relay_control_successor_reviews(previous,current,serving_anchors=serving_anchors)
    if removing and not same_controls():
        raise ValueError('committed relay removal review changed')
    web=_web_frontend_review(web_input,current,**render_options) if web_input is not None else None
    web_digest=_web_frontend_review_digest(web)
    if web is not None and not callable(web_review_current):
        raise McpTlsError('shared web generation requires current review authority',
                          failure_class='PROXY_CONFIG_INVALID')
    generation=getattr(verify_exact,'__self__',None)
    native=isinstance(generation,NativeRelayFrontendGeneration)
    rolling=predecessor_resources is not None
    if retiring_control_review is not None and (
            not rolling or promoting or not native
            or 'replacement' not in retiring_control_review
            or current!=[r for r in previous if r!=retiring_control_review]
            or len(current)!=len(previous)-1
            or not same_controls()):
        raise ValueError('Web control removal requires exact preparation successor')
    if (rolling and (web is None or not native or not callable(fence_predecessor)
                     or not isinstance(successor_probe,NativeWebRouteProof)
                     or generation.web_probe is not None)
            or not rolling and (successor_probe is not None or fence_predecessor is not None)):
        raise McpTlsError('Web successor requires exact predecessor lifecycle',
                          failure_class='PROXY_CONFIG_INVALID')
    probe=successor_probe if rolling else getattr(generation,'web_probe',None)
    if web is not None and native:
        from frp_frontend import NativeWebIngressResources
        if (not isinstance(web_resources,NativeWebIngressResources)
                or web_resources.root!=base or web_resources.transferred
                or web_resources.peer is None or web_resources.peer.generation is not generation
                or reload_exact!=generation.reload_exact
                or not isinstance(probe,NativeWebRouteProof)
                or probe.peer is not web_resources.peer
                or probe.used or web['ipv6']!=(len(probe.sources)==2)
                or probe.destinations!=web.get('destinations',{})):
            raise McpTlsError('native web generation requires exact staged resource owner',
                              failure_class='PROXY_CONFIG_INVALID')
    elif web_resources is not None:
        raise McpTlsError('web resources require native generation authority',
                          failure_class='PROXY_CONFIG_INVALID')
    def current_matches():
        if certifying:
            certificate_owner.assert_current()
        if finalizing:
            port_finalization_owner.assert_current()
        if reversing:
            rollback_publication_owner.assert_current()
        if removing and observe_committed_selection()!=committed_removal:
            return False
        if _relay_frontend_review_digest(review_current())!=current_digest:
            return False
        if web is None:
            return True
        latest=web_review_current()
        return (latest==web_input and _web_frontend_review_digest(
            _web_frontend_review(latest,current,**render_options))==web_digest)
    def confirm(raw,reviews,web_review=None,retired_web=()):
        return verify_exact(_expected_relay_generation(raw,deepcopy(reviews),
            deepcopy(web_review),deepcopy(retired_web))) is True
    with ExclusiveFileLock(lifecycle_lock_path(base),timeout=30):
        prior_journal=_read_private_relay_frontend_journal(base)
        inventory=_read_web_resource_inventory(base)
        prior_web=None
        if rolling:
            from frp_frontend import NativeWebIngressResources
            if (type(predecessor_resources) is not NativeWebIngressResources
                    or predecessor_resources.root!=base or not predecessor_resources.transferred
                    or predecessor_resources.peer is not generation.verified_web_peer
                    or not predecessor_resources.peer.current()
                    or prior_journal is None or prior_journal['schema_version']!=3
                    or prior_journal['resource_phase']!='ACTIVE'
                    or prior_journal['candidate_sha256']!=expected_sha256
                    or prior_journal['current_reviews']!=previous
                    or _journal_serving_anchors(prior_journal,'current')!=prior_anchors
                    or not same_controls()
                    or prior_journal['resource_record']['digest']!=predecessor_resources.record_digest
                    or getattr(web_resources,'predecessor_digest',None)!=predecessor_resources.record_digest
                    or _web_active_resource_inventory(prior_journal)!={
                        k:v for k,v in inventory.items() if k!=web_resources.transaction_id}
                    or inventory.get(predecessor_resources.transaction_id)!=prior_journal['resource_record']
                    or probe.generation is not generation):
                raise McpTlsError('Web successor predecessor authority changed',
                                  failure_class='PROXY_CONFIG_INVALID')
            predecessor_resources.assert_record_current()
            prior_web=prior_journal['current_web_review']
            if removing:
                intent=committed_removal['promotion_intent']
                commit=committed_removal['promotion_commit']
                if (prior_journal.get('promotion_intent')!=intent
                        or intent['candidate_sha256']!=expected_sha256
                        or _web_frontend_review_digest(prior_web)!=intent['current_web_digest']
                        or commit['boot_id']!=_native_boot_id()
                        or generation.verified_generation!=(expected_sha256,
                            frozenset(tuple(w) for w in commit['workers']))
                        or observe_committed_selection()!=committed_removal):
                    raise McpTlsError('committed relay removal requires exact promoted generation',
                                      failure_class='PROXY_CONFIG_INVALID')
            if promoting:
                from frp_frontend import _validate_web_relay_promotion_intent
                old_lease,new_lease=promotion_pair
                intent=_validate_web_relay_promotion_intent(new_lease.get('promotion_intent'),
                                                           old_lease,new_lease)
                before_digest,after_digest=_web_promotion_review_digests(prior_web,web,old_lease,new_lease)
                if (prior_journal.get('promotion_intent') is not None or previous!=current
                        or intent['prior_sha256']!=expected_sha256
                        or intent['transaction_id']!=web_resources.transaction_id
                        or intent['previous_web_digest']!=before_digest
                        or intent['current_web_digest']!=after_digest):
                    raise McpTlsError('Web promotion intent changed',failure_class='PROXY_CONFIG_INVALID')
            elif not certifying and not finalizing and not reversing and (not prior_web or not web.get('socket_generation')
                    or prior_web.get('socket_generation')==web.get('socket_generation')
                    or {k:v for k,v in prior_web.items() if k!='socket_generation'}!={
                        k:v for k,v in web.items() if k!='socket_generation'}):
                raise McpTlsError('Web successor scope changed',failure_class='PROXY_CONFIG_INVALID')
            resources=inventory.get(web_resources.transaction_id)
            _require_installed_web_transaction(installed,prior_journal,prior_journal['resource_record'])
        else:
            if prior_journal is not None or len(inventory)>1:
                raise McpTlsError('private relay frontend recovery required',failure_class='PROXY_CONFIG_INVALID')
            resources=next(iter(inventory.values()),None)
        if web_resources is not None:
            web_resources.assert_record_current()
            if (resources is None or resources['phase']!='STAGED'
                    or resources['digest']!=web_resources.record_digest
                    or resources['plan_digest']!=web['plan_digest']
                    or resources['prior_sha256']!=expected_sha256):
                raise McpTlsError('native web staged ownership changed',failure_class='PROXY_CONFIG_INVALID')
        elif resources is not None:
            raise McpTlsError('private relay frontend recovery required',failure_class='PROXY_CONFIG_INVALID')
        certificate_intent=(certificate_owner.build_intent(prior_web,web,resources,current,serving_anchors)
                            if certifying else None)
        port_intent=(port_finalization_owner.build_intent(prior_web,web,resources,current,serving_anchors)
                     if finalizing else None)
        rollback_intent=(rollback_publication_owner.build_intent(prior_web,web,resources,current,serving_anchors)
                         if reversing else None)
        old=path.read_bytes()
        if (hashlib.sha256(old).hexdigest()!=expected_sha256
                or _relay_frontend_marker(old)!=(previous_digest if previous else None)
                or _web_frontend_marker(old)!=_web_frontend_review_digest(prior_web)
                or rolling and old!=prior_journal['candidate']):
            raise McpTlsError('private relay prior frontend changed',failure_class='PROXY_CONFIG_INVALID')
        if removing:
            prior_confirmed=generation.verify_control_removal_prior(
                _expected_relay_generation(old,previous,prior_web),
                committed_removal['predecessor_material']['control_review'],current,
                committed_selection=committed_removal,current_anchors=serving_anchors)
        else:
            prior_confirmed=(generation.verify_control_removal_prior(
                _expected_relay_generation(old,previous,prior_web),retiring_control_review,current)
                if retiring_control_review is not None else confirm(old,previous,prior_web))
        if not prior_confirmed:
            raise McpTlsError('private relay prior running frontend unconfirmed',
                              failure_class='PROXY_CONFIG_INVALID')
        if not current_matches():
            raise McpTlsError('private relay frontend review stale',failure_class='PROXY_CONFIG_INVALID')
        external_before=None
        if installed is not None:
            import frp_frontend as frontend
            external_before=frontend.external_ingress_health_snapshot(base)
        _require_installed_web_transaction(installed,resources=resources,stage=web_resources)
        if installed is not None:
            candidate,port=installed.render_candidate(current,web_input,web_resources=web_resources,
                                                       **render_options)
        else:
            candidate,port=render_reviewed_relay_generation(base,current,web_input,**render_options)
        if promoting and hashlib.sha256(candidate).hexdigest()!=intent['candidate_sha256']:
            raise McpTlsError('Web promotion candidate hash changed',failure_class='PROXY_CONFIG_INVALID')
        if resources is not None:
            if (hashlib.sha256(candidate).hexdigest()!=resources['candidate_sha256']
                    or probe.peer.digest!=resources['candidate_sha256']
                    or probe.port!=port):
                raise McpTlsError('native web staged candidate changed',failure_class='PROXY_CONFIG_INVALID')
            termination=Path(_record_web_tls_socket(resources))
            # Never adopt a stale socket as our future Nginx listener.
            from frp_control_locks import lstat_if_present
            if lstat_if_present(termination) is not None:
                raise McpTlsError('prior web termination path exists',failure_class='PROXY_CONFIG_INVALID')
            with open('/proc/net/unix',encoding='ascii') as table:
                if any(len(parts)==8 and parts[7]==str(termination)
                       for parts in (line.split() for line in table)):
                    raise McpTlsError('prior web termination listener exists',failure_class='PROXY_CONFIG_INVALID')
        _validate_frontend_candidate(path,candidate.decode('utf-8'))
        if path.read_bytes()!=old or not current_matches():
            raise McpTlsError('private relay frontend changed before replacement',
                              failure_class='PROXY_CONFIG_INVALID')
        import base64
        journal={'schema_version':1,'previous':base64.b64encode(old).decode('ascii'),
            'candidate':base64.b64encode(candidate).decode('ascii'),
            'previous_sha256':hashlib.sha256(old).hexdigest(),
            'candidate_sha256':hashlib.sha256(candidate).hexdigest(),
            'previous_reviews':previous,'current_reviews':current}
        if web is not None:
            journal.update(schema_version=2,previous_web_review=prior_web,
                           current_web_review=web,retired_web_reviews=[])
        if resources is not None:
            journal.update(schema_version=3,resource_record=resources,
                           resource_phase='APPLYING',termination_identity=None)
        if rolling:
            journal['web_predecessor']={'resource_record':prior_journal['resource_record'],
                'review':prior_web,'termination_identity':prior_journal['termination_identity'],
                'reaped':False}
            for key in ('certificate_transition','certificate_commit','port_finalization_transition','port_finalization_commit','rollback_publication_transition','rollback_publication_commit'):
                if key in prior_journal:
                    journal['web_predecessor'][key]=deepcopy(prior_journal[key])
            retained=_web_next_retained_chain(prior_journal,generation)
            if retained:
                journal['retained_predecessors']=retained
        if prior_anchors is not None:
            journal['previous_serving_anchors']=deepcopy(prior_anchors)
        if serving_anchors is not None:
            journal['current_serving_anchors']=deepcopy(serving_anchors)
        if removing:
            journal['committed_removal']={'selection':deepcopy(committed_removal),
                'prior_controls':deepcopy(previous),'prior_anchors':deepcopy(prior_anchors),
                'candidate_sha256':journal['candidate_sha256'],'web_digest':web_digest}
            _validate_committed_removal_journal(journal)
        if certifying:
            journal['certificate_transition']=deepcopy(certificate_intent)
        if finalizing:
            journal["port_finalization_transition"]=deepcopy(port_intent)
        if reversing:
            journal["rollback_publication_transition"]=deepcopy(rollback_intent)
        if promoting:
            journal.update(promotion_intent=deepcopy(intent),promotion_controls=deepcopy(current))
            if serving_anchors is not None:
                journal['promotion_serving_anchors']=deepcopy(serving_anchors)
            _validate_web_promotion_journal(journal)
        _require_installed_web_transaction(installed,resources=resources,stage=web_resources)
        if (resources is not None and type(generation) in (
                NativeRelayFrontendGeneration,NativeInstalledRelayFrontendGeneration)
                and previous and same_controls()
                and web_input['plan'].get('topology',{}).get('idle_timeout_seconds') is not None):
            journal['worker_predecessor']=generation.prepare_worker_overlap(journal,
                idle_seconds=web_input['plan']['topology']['idle_timeout_seconds'])
        if rolling and 'worker_predecessor' not in journal:
            raise McpTlsError('Web successor requires bounded worker overlap',
                              failure_class='PROXY_CONFIG_INVALID')
        _store_private_relay_frontend_journal(base,journal)
        try:
            if rolling:
                # Fence old accepts only after durable paired intent. The
                # old verified peer remains selected during prior proof.
                if fence_predecessor(deepcopy(journal['worker_predecessor'])) is not True:
                    raise ValueError('Web predecessor admission fence unconfirmed')
                generation.web_probe=probe
            if 'worker_predecessor' in journal:
                generation._arm_worker_overlap(journal['worker_predecessor'])
            _require_installed_web_transaction(installed,journal,resources,stage=web_resources)
            if installed is not None and path.read_bytes()!=old:
                raise ValueError('installed frontend changed after journal commit')
            _write_private_relay_frontend_file(path,candidate)
            reload_exact()
            if path.read_bytes()!=candidate or not confirm(candidate,current,web):
                raise McpTlsError('private relay running frontend unconfirmed',
                                  failure_class='PROXY_RELOAD_FAILED')
            if external_before is not None:
                frontend.verify_external_ingress_after(base,external_before)
            if resources is not None and any(r['tls_mode']=='server' for r in web['routes']):
                # verify_exact established worker ownership of this exact
                # termination listener. Persist its filesystem receipt.
                info=termination.lstat()
                workers=generation._admission_workers()
                if (generation.verified_generation!=(resources['candidate_sha256'],frozenset(workers))
                        or not stat.S_ISSOCK(info.st_mode)
                        or not generation._source_boundary_current(workers,
                            _expected_relay_generation(candidate,current,web))):
                    raise ValueError('web termination ownership unconfirmed')
                journal['termination_identity']=[info.st_dev,info.st_ino]
                _store_private_relay_frontend_journal(base,journal)
            if not current_matches():
                raise McpTlsError('private relay running frontend review changed',
                                  failure_class='PROXY_RELOAD_FAILED')
            if resources is not None:
                # The candidate journal is recoverable but not transferable.
                # Promote only the exact proven worker cohort and resource
                # owner, while still holding the lifecycle transaction lock.
                web_resources.assert_record_current()
                expected_record={**journal,'previous':old,'candidate':candidate}
                workers=generation._admission_workers()
                if (not workers or generation.reload_pending
                        or generation.verified_generation!=(resources['candidate_sha256'],frozenset(workers))
                        or generation.verified_web_review!=web
                        or generation.verified_web_peer is not web_resources.peer
                        or not generation._master_current()
                        or path.read_bytes()!=candidate
                        or _read_web_resource_inventory(base)!=inventory
                        or _read_private_relay_frontend_journal(base)!=expected_record):
                    raise ValueError('web candidate promotion authority changed')
                journal['resource_phase']='ACTIVE'
                _store_private_relay_frontend_journal(base,journal)
                if (_read_private_relay_frontend_journal(base)!=
                        {**expected_record,'resource_phase':'ACTIVE'}):
                    raise ValueError('active web journal commit unconfirmed')
                if certifying:
                    # No new scheduler or credential authority exists until
                    # selected material, the full SQLite cohort and the same
                    # native journal commit are all confirmed. Any ambiguity
                    # enters the existing paired retirement path.
                    commit=certificate_owner.commit_generation()
                    journal['certificate_commit']=deepcopy(commit)
                    _store_private_relay_frontend_journal(base,journal)
                    if (_read_private_relay_frontend_journal(base)!=
                            {**expected_record,'resource_phase':'ACTIVE','certificate_commit':commit}
                            or certificate_owner.confirm_journal_commit() is not True):
                        raise ValueError('certificate generation commit unconfirmed')
                if finalizing:
                    commit=port_finalization_owner.commit_generation()
                    journal["port_finalization_commit"]=deepcopy(commit)
                    _store_private_relay_frontend_journal(base,journal)
                    if (_read_private_relay_frontend_journal(base)!=
                            {**expected_record,"resource_phase":"ACTIVE","port_finalization_commit":commit}
                            or port_finalization_owner.confirm_journal_commit() is not True):
                        raise ValueError("Port finalization generation commit unconfirmed")
                if reversing:
                    commit=rollback_publication_owner.commit_generation()
                    journal["rollback_publication_commit"]=deepcopy(commit)
                    _store_private_relay_frontend_journal(base,journal)
                    if (_read_private_relay_frontend_journal(base)!=
                            {**expected_record,"resource_phase":"ACTIVE","rollback_publication_commit":commit}
                            or rollback_publication_owner.confirm_journal_commit() is not True):
                        raise ValueError("rollback publication generation commit unconfirmed")
                if promoting:
                    # The exact ACTIVE frontend proof precedes the ledger
                    # commit. Failure retains both generations; no scheduler
                    # receives ownership from this transaction on uncertainty.
                    if commit_promotion() is not True:
                        raise ValueError('Web serving ledger commit unconfirmed')
        except Exception as exc:
            _LOG.warning('private relay frontend transition failed (%s)',relay_failure_reason(exc))
            if rolling:
                # Cannot safely restore a published peer by writing old
                # bytes or discarding the successor. Retain paired journal
                # and both ownership snapshots for exact cold retirement.
                generation.web_probe=None
                generation.verified_generation=None
                generation.verified_web_peer=None
                generation.verified_web_review=None
                raise McpTlsError('Web successor transition unconfirmed; paired quarantine required',
                                  failure_class='PROXY_RELOAD_FAILED') from None
            try:
                # Never overwrite an independent writer's configuration.
                observed=path.read_bytes()
                if observed not in (old,candidate):
                    raise ValueError('frontend replaced by another writer')
                _require_installed_web_transaction(installed,journal,resources)
                if resources is not None:
                    # Stop local acceptance before rollback. Retain the
                    # original resource snapshot across journal rewrites.
                    web_resources.close_untransferred()
                    generation.web_probe=None
                    journal.pop('worker_predecessor',None)
                    journal.update(previous=base64.b64encode(observed).decode('ascii'),
                        candidate=base64.b64encode(old).decode('ascii'),
                        previous_sha256=hashlib.sha256(observed).hexdigest(),
                        candidate_sha256=hashlib.sha256(old).hexdigest(),
                        previous_reviews=current if observed==candidate else previous,
                        current_reviews=previous,
                        previous_web_review=web if observed==candidate else None,
                        current_web_review=None,retired_web_reviews=_retired_web_reviews(web),
                        resource_phase='RETIRING')
                    _store_private_relay_frontend_journal(base,journal)
                if observed!=old:
                    _write_private_relay_frontend_file(path,old)
                reload_exact()
                if resources is not None:
                    _retire_bound_web_resources(base,_read_private_relay_frontend_journal(base),old,generation,previous)
                if path.read_bytes()!=old or not confirm(old,previous,retired_web=_retired_web_reviews(web)):
                    raise ValueError('prior running frontend unconfirmed')
                if external_before is not None:
                    frontend.verify_external_ingress_after(base,external_before,rollback=True)
                if resources is not None:
                    _clear_web_resource_record(base,resources['digest'])
                _clear_private_relay_frontend_journal(base)
            except Exception as exc:
                _LOG.warning('private relay frontend rollback failed (%s)',relay_failure_reason(exc))
                raise McpTlsError('private relay frontend rollback unconfirmed; quarantine required',
                                  failure_class='PROXY_RELOAD_FAILED') from None
            raise McpTlsError('private relay frontend transition failed; previous generation restored',
                              failure_class='PROXY_RELOAD_FAILED') from None
        result={'config_sha256':hashlib.sha256(candidate).hexdigest(),
                'review_digest':current_digest,'port':port,'activation':'NOT_ACTIVE'}
        if web is None:
            _clear_private_relay_frontend_journal(base)
        else:
            # Keep exact web recovery evidence throughout its lifetime.
            # Ordinary transitions cannot erase it; quarantine and negative
            # route proof are required before a new generation.
            result.update(web_review_digest=web_digest,web_review=web)
        return result


def _closed_web_predecessor_owner(generation,predecessor):
    from frp_frontend import NativeWebIngressResources
    if (type(generation) not in (NativeRelayFrontendGeneration,NativeInstalledRelayFrontendGeneration)
            or type(predecessor) is not NativeWebIngressResources
            or predecessor.root!=generation.base or not predecessor.transferred
            or predecessor.peer is None or predecessor.peer.generation is not generation
            or any(listener.fileno()!=-1 for listener in predecessor.listeners.values())):
        raise ValueError('Web predecessor scheduler teardown unconfirmed')


def _web_journal_disk(record):
    import base64
    from copy import deepcopy
    disk=deepcopy(record)
    for key in ('previous','candidate'):
        disk[key]=base64.b64encode(record[key]).decode('ascii')
    return disk


def _web_predecessor_owner_matches(prior,resource):
    old=prior['resource_record']
    return (old['digest']==resource.record_digest
            and old['transaction_id']==resource.transaction_id
            and old['candidate_sha256']==resource.peer.digest)


def mark_web_predecessor_scheduler_drained(generation,predecessor):
    """The scheduler owner has joined every accepted Web socket and worker.

    Retain all Nginx resources and exact PID/start receipts; this is NOT
    worker absence, negative-route proof, lease retirement or port release.
    """
    from frp_control_locks import ExclusiveFileLock,lifecycle_lock_path
    _closed_web_predecessor_owner(generation,predecessor)
    base=generation.base
    with ExclusiveFileLock(lifecycle_lock_path(base),timeout=30):
        record=_read_private_relay_frontend_journal(base)
        if (record is None or record['resource_phase']!='ACTIVE'
                or 'web_predecessor' not in record or 'worker_predecessor' not in record
                or not _web_predecessor_owner_matches(record['web_predecessor'],predecessor)
                or record['worker_predecessor']['boot_id']!=_native_boot_id()
                or generation.path.read_bytes()!=record['candidate']):
            raise ValueError('Web predecessor drain authority changed')
        current=record['resource_record']
        expected=_expected_relay_generation(record['candidate'],record['current_reviews'],
                                            record['current_web_review'])
        if not generation.verify_exact(expected):
            raise ValueError('Web successor running proof unconfirmed')
        if (_read_private_relay_frontend_journal(base)!=record
                or generation.verified_web_peer is None
                or generation.verified_web_peer is predecessor.peer
                or generation.verified_web_peer.digest!=record['candidate_sha256']
                or generation.path.read_bytes()!=record['candidate']):
            raise ValueError('Web predecessor drain receipt changed')
        if base==Path('/'):
            _require_installed_web_transaction(generation,record,current)
        if record['web_predecessor'].get('scheduler_drained') is not True:
            disk=_web_journal_disk(record)
            disk['web_predecessor']['scheduler_drained']=True
            _store_private_relay_frontend_journal(base,disk)
            record['web_predecessor']['scheduler_drained']=True
            if _read_private_relay_frontend_journal(base)!=record:
                raise ValueError('Web predecessor scheduler drain persistence unconfirmed')
        return True


def reap_web_generation_predecessor(generation,predecessor,*,retained=()):
    """Retire the drained Web chain after *all* exact old workers are absent.

    Keeping the bounded contiguous chain until all old control streams have
    exited avoids a gap in crash recovery. Every supplied resource has an
    independently closed scheduler; no current listener is touched.
    """
    from copy import deepcopy
    from drlink_frpc_supervisor import process_start
    from frp_control_locks import ExclusiveFileLock,lifecycle_lock_path
    owners=[*retained,predecessor]
    for owner in owners:
        _closed_web_predecessor_owner(generation,owner)
    if len({owner.transaction_id for owner in owners})!=len(owners):
        raise ValueError('duplicate Web predecessor owner')
    base=generation.base
    with ExclusiveFileLock(lifecycle_lock_path(base),timeout=30):
        record=_read_private_relay_frontend_journal(base)
        if (record is None or record['resource_phase']!='ACTIVE'
                or 'web_predecessor' not in record or 'worker_predecessor' not in record):
            raise ValueError('Web predecessor retirement journal unavailable')
        priors=_retained_web_snapshots(record)
        current=record['resource_record']
        inventory=_read_web_resource_inventory(base)
        snapshots={current['transaction_id']:current}
        snapshots.update({p['resource_record']['transaction_id']:p['resource_record'] for p in priors})
        if (len(priors)!=len(owners)
                or any(not _web_predecessor_owner_matches(p,o) for p,o in zip(priors,owners))
                or any(snapshots.get(k)!=v for k,v in inventory.items())
                or inventory.get(current['transaction_id'])!=current
                or any(not p['reaped'] and inventory.get(p['resource_record']['transaction_id'])
                       !=p['resource_record'] for p in priors)):
            raise ValueError('Web predecessor retirement ownership changed')
        receipts=_web_worker_receipts(record)
        workers={tuple(w) for r in receipts for w in r['workers']}
        def prior_absent():
            return (all(r['boot_id']==_native_boot_id() for r in receipts)
                    and generation._master_current()
                    and not workers&generation._workers()
                    and not any(frontend_worker_live(w) for w in workers))
        if not prior_absent():
            return False
        expected=_expected_relay_generation(record['candidate'],record['current_reviews'],
                                            record['current_web_review'])
        if not generation.verify_exact(expected):
            raise ValueError('Web successor running proof unconfirmed')
        def current_proof():
            live=generation._workers()
            return (bool(live) and prior_absent() and not generation.reload_pending
                    and not generation.previous_workers and generation._worker_overlap is None
                    and not getattr(generation,'_retained_worker_overlaps',[])
                    and generation.path.read_bytes()==record['candidate']
                    and generation.verified_generation==(record['candidate_sha256'],frozenset(live))
                    and generation.verified_web_review==record['current_web_review']
                    and all(generation.verified_web_peer is not owner.peer for owner in owners)
                    and generation.verified_web_peer is not None
                    and generation.verified_web_peer.digest==record['candidate_sha256']
                    and _read_private_relay_frontend_journal(base)==record)
        with ExclusiveFileLock(_web_resource_record_path(base).with_suffix('.json.lock')):
            if not current_proof() or _read_web_resource_inventory(base)!=inventory:
                raise ValueError('Web predecessor retirement proof changed')
            if base==Path('/'):
                _require_installed_web_transaction(generation,record,current)
            if any(not p['reaped'] for p in priors):
                for prior in priors:
                    if not prior['reaped']:
                        _remove_bound_web_snapshot(base,prior['resource_record'],
                            prior['termination_identity'],record['candidate'])
                    if not current_proof() or not _web_resource_paths_absent(prior['resource_record']):
                        raise ValueError('Web predecessor resource absence unconfirmed')
                disk=_web_journal_disk(record)
                for prior in _retained_web_snapshots(disk):
                    prior['reaped']=True
                _store_private_relay_frontend_journal(base,disk)
                record=deepcopy(record)
                for prior in _retained_web_snapshots(record):
                    prior['reaped']=True
            if not current_proof() or not all(_web_resource_paths_absent(p['resource_record']) for p in priors):
                raise ValueError('Web predecessor clearance proof changed')
            if _read_web_resource_inventory(base)!=inventory:
                raise ValueError('Web predecessor ledger changed')
            if inventory!={current['transaction_id']:current}:
                _write_web_resource_inventory(base,{current['transaction_id']:current})
        return True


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
    """Verify configured SNI and exact leaf on loopback with TLS checks intact."""
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=str(active_dir(root) / 'fullchain.pem'))
    deadline = time.monotonic() + 5
    while True:
        try:
            with socket.create_connection(('127.0.0.1', int(port)), timeout=1) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as tls:
                    actual = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            if actual == fingerprint:
                return
        except (ssl.SSLError, OSError):
            pass
        if time.monotonic() >= deadline:
            raise McpTlsError('frontend did not serve the activated certificate for the MCP hostname', failure_class='HTTPS_CERT_VERIFY_FAILED')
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
        state["acme_directory_url"] = str(acme_directory_url).strip()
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
                      _renewal: bool = False) -> dict:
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
        frontend_snapshot = None
        reload_attempted=False
        try:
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
                if prior:
                    if not restore_previous_on_failure(root):
                        raise ValueError('previous certificate unavailable')
                else:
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
        if mode == MODE_AUTO_ACME:
            state["renewal_enabled"] = True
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


def _issuance_active_digests(root):
    return {name: _issuance_digest(active_dir(root) / name)
            for name in ("meta.json", "fullchain.pem", "privkey.pem")}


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
        if isinstance(receipt,dict) and receipt.get("schema")==2:
            if state.get("pending_intent"):
                raise ValueError("live HTTP-01 receipt conflicts with MCP issuance")
            _finish_live_http01(root,receipt)
            _audit(plane,"remote_service_live_acme_recovered",hostname=receipt["live_frontend"]["hostname"],
                   purpose="remote-service")
            return
        def digest(value):
            return value is None or (isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value))
        if (not isinstance(receipt, dict) or set(receipt) != {"schema", "attempt_id", "active", "frontend"}
                or type(receipt["schema"]) is not int or receipt["schema"] != 1
                or not isinstance(receipt["attempt_id"], str)
                or not re.fullmatch("[0-9a-f]{32}", receipt["attempt_id"])
                or not isinstance(receipt["active"], dict)
                or set(receipt["active"]) != {"meta.json", "fullchain.pem", "privkey.pem"}
                or not all(digest(v) for v in receipt["active"].values())
                or not isinstance(receipt["frontend"], list) or len(receipt["frontend"]) not in (1, 2)
                or not all(digest(v) for v in receipt["frontend"])):
            raise ValueError("invalid issuance receipt")
        pending = state.get("pending_intent")
        if pending is not None and (not isinstance(pending, dict)
                                    or pending.get("attempt_id") != receipt["attempt_id"]):
            raise ValueError("pending issuance ownership changed")
        if _issuance_active_digests(root) != receipt["active"]:
            raise ValueError("active material changed during interrupted issuance")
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
        if pending is not None:
            state["pending_intent"] = None
            state["last_failure_class"] = "TLS_ISSUANCE_INTERRUPTED"
            state["last_failure_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            state["status"] = compute_status(state)
            save_state(plane, state)
        _clear_issuance_receipt(root)
        _audit(plane, "tls_issuance_recovered", hostname=state.get("hostname") or "",
               mode=state.get("mode") or "")
    except (OSError, ValueError, TypeError, KeyError, McpTlsError) as exc:
        raise McpTlsError("interrupted TLS issuance requires verified recovery; previous evidence retained",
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
    return activate_material(
        plane,
        root,
        meta,
        reload=reload,
        health_port=health_port,
        health_ca=health_ca,
        validate_proxy_cfg=validate_proxy_cfg,
    )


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
                    "failure_class": getattr(exc, "failure_class", "TLS_LOCK_TIMEOUT"),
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
    due = force or days is None or int(days) <= RENEWAL_DAYS_BEFORE_EXPIRY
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
        return {"renewed": False, "reason": "failed", "failure_class": exc.failure_class,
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


def preflight_bundle_tls_clear(root):
    """Check retained frontend ownership before a real Bundle writer begins."""
    base=_root(root)
    path=base/'etc/drlink/frontend.conf'
    if path.exists() or path.is_symlink() or base==Path('/'):
        _ordinary_frontend_bytes(base,path)


def converge_bundle_tls_clear(plane, root=None):
    """Apply a committed absent intent; preview/SQLite writers cannot call it."""
    if plane.conn.in_transaction:
        raise McpTlsError('TLS removal requires committed intent',
                          failure_class='PROXY_CONFIG_INVALID')
    root=_root(root)
    def converge():
        if load_state(plane)!=default_state():
            raise McpTlsError('committed TLS intent changed before removal',
                              failure_class='PROXY_CONFIG_INVALID')
        _disable_tls_frontend(root)
        _audit(plane,'certificate_removed',result='ok')
    return _with_tls_lock(root,converge)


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
        url = "https://%s/mcp" % host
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


def bundle_intent_from_item(item: dict) -> dict:
    """Extract non-secret TLS intent from a ConfigurationBundle resource item."""
    if not isinstance(item, dict):
        raise McpTlsError("mcpTls resource must be a mapping", failure_class="BUNDLE_INVALID")
    # Reject secrets hard.
    for key in item.keys():
        lk = str(key).lower().replace("-", "_")
        if lk in (
            "privatekey",
            "private_key",
            "accountkey",
            "account_key",
            "certkey",
            "keypem",
            "key_pem",
            "fullchain",
            "privkey",
            "oauthsecret",
            "bearer",
            "staticbearer",
            "dnsapikey",
            "dns_api_key",
            "dnsapisecret",
        ):
            raise McpTlsError(
                "ConfigurationBundle must not contain TLS private material or secrets",
                failure_class="BUNDLE_TLS_SECRET_FORBIDDEN",
            )
    out = {}
    if "mode" in item:
        out["mode"] = normalize_mode(item["mode"])
    if "hostname" in item:
        out["hostname"] = canonicalize_hostname(item["hostname"]) if item["hostname"] else ""
    if "acmeEnvironment" in item or "acme_environment" in item:
        env = str(item.get("acmeEnvironment") or item.get("acme_environment") or "").upper()
        if env not in ACME_ENVIRONMENTS:
            raise McpTlsError("acmeEnvironment must be STAGING or PRODUCTION", failure_class="BUNDLE_INVALID")
        out["acme_environment"] = env
    if "contactEmail" in item or "contact_email" in item:
        out["contact_email"] = str(item.get("contactEmail") or item.get("contact_email") or "").strip()
    if "acmeDirectoryUrl" in item or "acme_directory_url" in item:
        out["acme_directory_url"] = str(item.get("acmeDirectoryUrl") or item.get("acme_directory_url") or "").strip()
    return out
