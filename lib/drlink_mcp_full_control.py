#!/usr/bin/env python3
"""Operator-selected Native MCP administration profile.

OAuth, AI Access and audit remain the Bridge's per-call responsibility. This
module provides the same general command/file capability as an Agent, running
as the locally configured OS account, with explicit opt-in for UID 0. Command
execution is administrative access, NOT a filesystem sandbox. Workspace rules
validate the initial cwd; they do not confine a shell's subsequent operations.
No settings here change the permissions of the tool used to deploy this code.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import base64
import hashlib
import json
import logging
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any

LIBRARY = Path(__file__).resolve().parent
if str(LIBRARY) not in sys.path:
    sys.path.insert(0, str(LIBRARY))
from drlink_ai_agent import LocalFileNotFound, execute_local

_LOG = logging.getLogger(__name__)
from drlink_control_plane import path_allowed
from drlink_mcp_runtime import (
    capture_process,
    drain_process,
    free_process_watch,
    native_output_append,
    native_output_free,
    native_output_new,
    native_output_page,
    native_process_io_available,
)

WINDOW = 1024 * 1024
PAGE = 65536
MAX_JOBS = 32
#: A grant sweep runs every 0.5 s; past this age the service is no longer enforcing withdrawals.
SWEEP_STALE_SECONDS = 5
FILE_ACTIONS = frozenset({"read_file", "write_file", "delete_file", "upload_file", "download_file", "list_processes"})


class FullControlDenied(Exception):
    pass


class FullControlFileNotFound(Exception):
    """An authorized file operation reached an absent regular-file operand."""


def _integer(value: Any, default: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise FullControlDenied("Invalid numeric execution option")
    return value


@dataclass(frozen=True)
class Account:
    name: str
    uid: int
    gid: int
    home: str
    roots: tuple[str, ...]
    default_directory: str | None = None
    approved_identity: str | None = None
    approved_administrative: bool = False

    def launch_options(self) -> dict:
        if self.approved_identity is not None:
            identity = _local_account_identity(self.name)
            if identity_digest(identity) != self.approved_identity:
                # Approvals recorded before account-scoped evidence bound the raw
                # passwd/group/nsswitch file metadata. Accept such a record only while
                # that exact legacy evidence still matches; any drift stays denied.
                legacy = _local_account_identity(self.name, legacy_source=True)
                if identity_digest(legacy) == self.approved_identity:
                    identity = legacy
            if (identity_digest(identity) != self.approved_identity or
                    identity['uid'] != self.uid or identity['gid'] != self.gid or
                    identity['home'] != self.home or
                    (identity['uid'] == 0 and not self.approved_administrative)):
                raise FullControlDenied("Approved execution account identity changed")
            if os.geteuid() != 0 and set(os.getgroups()) | {os.getegid()} != set(identity['groups']):
                raise FullControlDenied("Current process groups differ from approved execution account")
            if os.geteuid() == 0:
                return {"user": self.uid, "group": self.gid, "extra_groups": identity['groups']}
        if os.geteuid() == 0:
            return {"user": self.uid, "group": self.gid,
                    "extra_groups": os.getgrouplist(self.name, self.gid)}
        if self.uid != os.geteuid() or self.gid != os.getegid():
            raise FullControlDenied("Bridge cannot assume the configured OS account")
        return {}

    def environment(self) -> dict[str, str]:
        # No Bridge bearer tokens or process environment inherited by commands.
        return {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "HOME": self.home, "USER": self.name, "LOGNAME": self.name,
                "LANG": "C.UTF-8", "SHELL": "/bin/sh", "GIT_TERMINAL_PROMPT": "0"}


def identity_digest(value: dict) -> str:
    """Canonical identity evidence, not a credential or authentication token."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii")).hexdigest()


def _local_account_source():
    # Linux local account database only. File metadata is used to prove that the
    # databases are trusted and did not change while one identity was resolved; it is
    # NOT part of the persisted approval evidence (see _account_evidence). Never read
    # shadow/passwords.
    if not sys.platform.startswith("linux"):
        raise FullControlDenied("Local execution identity provider is not qualified")
    result = {}
    for name in ("passwd", "group", "nsswitch.conf"):
        path = Path("/etc") / name
        try:
            info = path.lstat()
        except OSError as exc:
            raise FullControlDenied("Local execution account source unavailable") from exc
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise FullControlDenied("Local execution account source is not trusted")
        result[name] = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    return result


def _home_identity(path: str) -> list:
    """Home directory lifecycle evidence: device, inode, owner and inode generation.

    The inode generation (FS_IOC_GETVERSION) changes when a freed inode number is reused,
    so deleting an account with its home and recreating it cannot look identical even if
    the allocator hands back the same inode number. Filesystems without the ioctl record
    None, which still binds device, inode and owner.
    """
    info = os.stat(path)
    generation = None
    try:
        import fcntl
        request = 0x80007601 | (struct.calcsize("l") << 16)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            generation = struct.unpack("l", fcntl.ioctl(fd, request, bytes(struct.calcsize("l"))))[0]
        finally:
            os.close(fd)
    except (ImportError, OSError, struct.error):
        generation = None
    return [info.st_dev, info.st_ino, info.st_uid, generation]


def _account_evidence(name: str, passwd_text: str, group_text: str, nss_text: str,
                      home_identity: list) -> str:
    """Digest only the local records that define one approved account.

    Creating or deleting an unrelated local account rewrites /etc/passwd and /etc/group
    but changes none of the inputs below, so it must not revoke this approval. Any change
    to this account's own passwd record, its primary or supplementary group membership,
    the NSS provider order for passwd/group/initgroups, or the identity of its home
    directory changes the digest. Deleting and recreating the account is denied while it is
    absent and, once recreated, whenever the recreated record or home directory differs.
    The password field and GECOS are never read into the evidence.
    """
    own = []
    for line in passwd_text.splitlines():
        fields = line.split(":")
        if fields and fields[0] == name:
            if len(fields) != 7:
                raise FullControlDenied("Execution account provider is not qualified")
            own.append([fields[0], fields[2], fields[3], fields[5], fields[6]])
    if len(own) != 1:
        raise FullControlDenied("Execution account provider is not qualified")
    gid = own[0][2]
    groups = []
    for line in group_text.splitlines():
        fields = line.split(":")
        if len(fields) != 4:
            continue
        members = [member for member in fields[3].split(",") if member]
        if fields[2] == gid or name in members:
            groups.append([fields[0], fields[2]])
    nss = []
    for line in nss_text.splitlines():
        line = line.split("#", 1)[0].strip()
        key, sep, value = line.partition(":")
        if sep and key.strip() in ("passwd", "group", "initgroups"):
            nss.append([key.strip(), " ".join(value.split())])
    return identity_digest({"version": 2, "passwd": own[0], "groups": sorted(groups),
                            "nss": sorted(nss), "home": home_identity})


def _local_account_identity(name: str, *, legacy_source: bool = False) -> dict:
    """Resolve actual local POSIX identity under one observed account-source snapshot."""
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}[$]?", name):
        raise FullControlDenied("Invalid execution account name")
    before = _local_account_source()
    try:
        entry = pwd.getpwnam(name)
        groups = sorted(set(os.getgrouplist(name, entry.pw_gid)) | {entry.pw_gid})
        # An NSS-provided name alone is not proof of local-account continuity.
        # Restrict this implementation to the local passwd record, never read
        # the password field into the persisted identity or disclose it.
        with open('/etc/passwd', encoding='utf-8') as source:
            passwd_text = source.read()
        records = [line.rstrip('\n').split(':') for line in passwd_text.splitlines()
                   if line.split(':', 1)[0] == name]
        if len(records) != 1 or len(records[0]) != 7:
            raise FullControlDenied("Execution account provider is not qualified")
        local = records[0]
        if (local[0], int(local[2]), int(local[3]), local[5], local[6]) != (
                entry.pw_name, entry.pw_uid, entry.pw_gid, entry.pw_dir, entry.pw_shell):
            raise FullControlDenied("Local execution account identity is ambiguous")
        if not Path(entry.pw_dir).is_absolute() or not Path(entry.pw_dir).is_dir():
            raise FullControlDenied("Execution account home is unavailable")
        with open('/etc/group', encoding='utf-8') as source:
            group_text = source.read()
        with open('/etc/nsswitch.conf', encoding='utf-8') as source:
            nss_text = source.read()
        evidence = _account_evidence(name, passwd_text, group_text, nss_text,
                                     _home_identity(entry.pw_dir))
    except (KeyError, OSError, ValueError, UnicodeError) as exc:
        raise FullControlDenied("Local execution account identity unavailable") from exc
    after = _local_account_source()
    if before != after:
        raise FullControlDenied("Local execution account source changed during resolution")
    return {"name": name, "uid": entry.pw_uid, "gid": entry.pw_gid,
            "home": entry.pw_dir, "groups": groups, "shell": entry.pw_shell,
            "source": identity_digest(after) if legacy_source else evidence}


def approve_execution_profile(default: str, accounts: dict) -> dict:
    """Create a versioned approval record for an already reviewed local setup.

    Internal operator-side contract, not a public MCP method. Persistence and
    replacement are owned by the existing local configuration transaction.
    Never infer an account from the service identity.
    """
    import drlink_v24 as v24
    if (not isinstance(default, str) or not isinstance(accounts, dict) or not accounts
            or len(accounts) > 128 or default not in accounts):
        raise FullControlDenied("Review one approved default execution account")
    selected = {}
    for name, spec in accounts.items():
        if (not isinstance(spec, dict) or set(spec) != {'administrative', 'roots', 'cwd'} or
                type(spec['administrative']) is not bool or not isinstance(spec['roots'], list) or
                not spec['roots'] or not isinstance(spec['cwd'], str)):
            raise FullControlDenied("Invalid reviewed execution account settings")
        evidence = _local_account_identity(name)
        if evidence['uid'] == 0 and not spec['administrative']:
            raise FullControlDenied("Administrative account requires explicit approval")
        try:
            roots = sorted(set(str(Path(root).resolve(strict=True)) for root in spec['roots']
                               if isinstance(root, str) and Path(root).is_absolute()))
            if len(roots) != len(set(spec['roots'])) or not all(Path(root).is_dir() for root in roots):
                raise FullControlDenied("Invalid local execution roots")
            if not Path(spec['cwd']).is_absolute():
                raise FullControlDenied("An absolute default directory is required")
            cwd = str(Path(spec['cwd']).resolve(strict=True))
            account = Account(name,evidence['uid'],evidence['gid'],evidence['home'],tuple(roots),cwd,
                              identity_digest(evidence),spec['administrative'])
            allowed_cwd(cwd,[root.rstrip('/')+'/**' for root in roots],account)
            account.launch_options()
        except (OSError, TypeError, ValueError) as exc:
            raise FullControlDenied("Invalid reviewed execution account directories") from exc
        selected[name] = {"identity": evidence, "administrative": spec['administrative'],
                          "roots": roots, "cwd": cwd}
    try:
        return v24.normalize_approved_execution_profile({"version":1,"generation":secrets.token_hex(32),
                                                         "default":default,"accounts":selected})
    except ControlPlaneError as exc:
        raise FullControlDenied(str(exc)) from exc


def approved_execution_account(profile: dict, name: str | None = None) -> Account:
    """Resolve an immutable reviewed approval, rejecting current identity drift."""
    import drlink_v24 as v24
    try:
        profile = v24.normalize_approved_execution_profile(profile)
    except ControlPlaneError as exc:
        raise FullControlDenied(str(exc)) from exc
    name = profile['default'] if name is None else name
    if not isinstance(name, str) or name not in profile['accounts']:
        raise FullControlDenied("Execution account not locally approved")
    spec = profile['accounts'][name]
    evidence = spec['identity']
    account = Account(name,evidence['uid'],evidence['gid'],evidence['home'],tuple(spec['roots']),
                      spec['cwd'],identity_digest(evidence),spec['administrative'])
    # Both resolution and the actual launch boundary re-observe identity.
    account.launch_options()
    allowed_cwd(spec['cwd'],[root.rstrip('/')+'/**' for root in spec['roots']],account)
    return account


def execution_profile_status(settings: dict | None) -> dict:
    """Non-mutating readiness projection. No account/path values are returned."""
    names = {"self": "SELF_ENABLED", "local": "LOCAL_EXEC_ENABLED",
             "full": "FULL_CONTROL_ENABLED", "admin": "ADMIN_ENABLED"}
    status = {key: (None if settings is None else settings.get("DRLINK_MCP_SERVER_" + suffix) == "1")
              for key, suffix in names.items()}
    def result(readiness, reason):
        return dict(status, readiness=readiness, reason=reason)
    if settings is None:
        return result("Unknown", "Running Bridge environment not verified")
    if not status["self"]:
        return result("Disabled", "Server-self is disabled")
    if not status["local"]:
        return result("Disabled", "Server-local executor is disabled")
    raw = settings.get("DRLINK_MCP_SERVER_ALLOWED_ROOTS", "")
    try:
        entries = _profile_accounts(settings)
    except FullControlDenied:
        return result("Not ready", "Execution account or allowed roots missing or invalid")
    if not raw:
        return result("Not ready", "Execution account or allowed roots missing")
    for name, spec in entries.items():
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            return result("Not ready", "Configured execution account does not exist")
        if spec["uid"] is not None and spec["uid"] != account.pw_uid:
            return result("Not ready", "Configured execution account UID changed")
        if account.pw_uid == 0 and (not status["full"] or not status["admin"]):
            return result("Not ready", "Administrative account requires explicit local opt-in")
    reader = settings.get("DRLINK_MCP_SERVER_READ_USER")
    if reader and (reader not in entries or pwd.getpwnam(reader).pw_uid == 0):
        return result("Not ready", "Invalid read-only execution account")
    try:
        if any(not p or not Path(p).is_absolute() or not Path(p).is_dir() for p in raw.split(os.pathsep)):
            return result("Not ready", "Configured root is missing or invalid")
    except OSError:
        return result("Not ready", "Configured root cannot be verified")
    if status["full"]:
        try:
            accounts = eligible_accounts(settings)
            if set(accounts) != set(entries):
                return result("Not ready", "An approved execution account or its local roots is unavailable")
            for account in accounts.values():
                allowed_cwd(default_cwd(account), ["/**"], account)
            legacy_execution_rule_ids(settings)
        except (FullControlDenied, OSError, ValueError, RuntimeError):
            return result("Not ready", "Configured default directory or legacy grant snapshot is invalid")
    return result("Configured", "Execution profile configured; effective AI Access and live operation must be verified")


def _profile_accounts(settings) -> dict:
    """Local, operator-selected accounts. Explicit maps pin the actual UID."""
    raw = settings.get("DRLINK_MCP_SERVER_EXEC_ACCOUNTS")
    if raw is None:
        name = settings.get("DRLINK_MCP_SERVER_EXEC_USER", "")
        if not name:
            raise FullControlDenied("Native execution account is not configured")
        return {name: {"uid": None, "cwd": settings.get("DRLINK_MCP_SERVER_DEFAULT_CWD") or None}}
    try:
        entries = json.loads(raw)
    except (ValueError, TypeError):
        raise FullControlDenied("Invalid local execution account profile") from None
    if not isinstance(entries, dict) or not entries or len(entries) > 128:
        raise FullControlDenied("Invalid local execution account profile")
    for name, entry in entries.items():
        if (not isinstance(name, str) or not name or not isinstance(entry, dict)
                or not {"uid"} <= set(entry) <= {"uid", "cwd", "roots"}
                or type(entry["uid"]) is not int or entry["uid"] < 0
                or ("cwd" in entry and (not isinstance(entry["cwd"], str)
                                        or not Path(entry["cwd"]).is_absolute()))
                or ("roots" in entry and (not isinstance(entry["roots"], list)
                    or not entry["roots"] or any(not isinstance(root, str) or not Path(root).is_absolute()
                                                  for root in entry["roots"])))):
            raise FullControlDenied("Invalid local execution account entry")
    return entries


def server_execution_approval(root) -> dict | None:
    """This Server's live approval record, or None when none was ever recorded.

    Once recorded it is the complete execution-account authority: the service
    environment can neither add an account nor outlive a withdrawal. root None
    is a library fixture without an installed Server.
    """
    if root is None:
        return None
    from frp_server_config import load_server_execution_record, ConfigError
    try:
        record = load_server_execution_record(root)
    except (ConfigError, OSError, ValueError) as exc:
        raise FullControlDenied("Local execution approval cannot be verified") from exc
    if record is not None and record["profile"] is None:
        raise FullControlDenied("Local execution approval was withdrawn on this Server")
    return record


def execution_authority(root=None) -> tuple[dict[str, Account], dict]:
    """Launchable accounts and the matching grant-resolver arguments."""
    record = server_execution_approval(root)
    if record is None:
        accounts = eligible_accounts()
        return accounts, {"legacy_account": legacy_execution_account(),
                          "legacy_rule_ids": legacy_execution_rule_ids(),
                          "reader_account": reader_execution_account(accounts)}
    accounts = {}
    for name in record["profile"]["accounts"]:
        try:
            accounts[name] = approved_execution_account(record["profile"], name)
        except (FullControlDenied, OSError) as exc:
            _LOG.debug("approved execution account unavailable (%s)", type(exc).__name__)
    return accounts, {"approved_profile": record["profile"]}


def legacy_execution_account(settings=None) -> str | None:
    settings = os.environ if settings is None else settings
    if "DRLINK_MCP_SERVER_EXEC_ACCOUNTS" in settings:
        name = settings.get("DRLINK_MCP_SERVER_LEGACY_ACCOUNT")
        return name if name and name in _profile_accounts(settings) else None
    return settings.get("DRLINK_MCP_SERVER_EXEC_USER") or None


def legacy_execution_rule_ids(settings=None) -> dict[str, str] | None:
    """Frozen legacy grants; None means the unchanged singleton runtime."""
    settings = os.environ if settings is None else settings
    if "DRLINK_MCP_SERVER_EXEC_ACCOUNTS" not in settings:
        return None
    try:
        ids = json.loads(settings.get("DRLINK_MCP_SERVER_LEGACY_RULE_IDS", "{}") or "{}")
        if (not isinstance(ids, dict) or len(ids) > 256 or
                any(not isinstance(key, str) or not key or not isinstance(value, str)
                    or (value and (len(value) != 64 or any(c not in "0123456789abcdef" for c in value)))
                    for key, value in ids.items())):
            raise ValueError("invalid legacy rule snapshot")
        return ids
    except (ValueError, TypeError):
        raise FullControlDenied("Invalid migrated execution rule scope") from None


def configured_account(name: str | None = None, *, settings=None, root=None) -> Account:
    record = server_execution_approval(root)
    if record is not None:
        return approved_execution_account(record["profile"], name)
    settings = os.environ if settings is None else settings
    required = ("DRLINK_MCP_SERVER_SELF_ENABLED", "DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED",
                "DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED")
    if any(settings.get(key) != "1" for key in required):
        raise FullControlDenied("Native full-control profile is not enabled")
    entries = _profile_accounts(settings)
    if name is None and "DRLINK_MCP_SERVER_EXEC_ACCOUNTS" not in settings:
        name = legacy_execution_account(settings)
    if name is None or name not in entries:
        raise FullControlDenied("Execution account not locally approved")
    spec = entries[name]
    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        raise FullControlDenied("Configured execution account does not exist") from None
    if spec["uid"] is not None and spec["uid"] != entry.pw_uid:
        raise FullControlDenied("Configured execution account UID changed")
    if entry.pw_uid == 0 and settings.get("DRLINK_MCP_SERVER_ADMIN_ENABLED") != "1":
        raise FullControlDenied("Administrative account requires explicit local operator opt-in")
    raw = settings.get("DRLINK_MCP_SERVER_ALLOWED_ROOTS", "")
    if not raw:
        raise FullControlDenied("Native allowed roots are not configured")
    roots = []
    for text in raw.split(os.pathsep):
        path = Path(text)
        if not text or not path.is_absolute() or not path.is_dir():
            raise FullControlDenied("Configured root must be an existing absolute directory")
        roots.append(str(path.resolve(strict=True)))
    if "roots" in spec:
        selected_roots = []
        for value in spec["roots"]:
            path = Path(value)
            if not path.is_dir():
                raise FullControlDenied("Configured account root is unavailable")
            canonical = str(path.resolve(strict=True))
            if not any(root == "/" or canonical == root or canonical.startswith(root + "/") for root in roots):
                raise FullControlDenied("Account root is outside local execution ceiling")
            selected_roots.append(canonical)
        roots = selected_roots
    account = Account(entry.pw_name, entry.pw_uid, entry.pw_gid,
                      entry.pw_dir, tuple(roots), spec.get("cwd"))
    account.launch_options()
    return account


def eligible_accounts(settings=None) -> dict[str, Account]:
    """Only locally configured, currently resolvable and launchable accounts."""
    settings = os.environ if settings is None else settings
    result = {}
    for name in _profile_accounts(settings):
        try:
            result[name] = configured_account(name, settings=settings)
        except (FullControlDenied, OSError):
            continue
    return result


def reader_execution_account(accounts: dict[str, Account], settings=None) -> str | None:
    settings = os.environ if settings is None else settings
    reader = settings.get("DRLINK_MCP_SERVER_READ_USER")
    if not reader and "DRLINK_MCP_SERVER_EXEC_ACCOUNTS" not in settings:
        reader = settings.get("DRLINK_MCP_SERVER_EXEC_USER")
    if reader in accounts and accounts[reader].uid != 0:
        return reader
    return None


def default_cwd(account: Account) -> str:
    return account.default_directory or account.home


def allowed_path(path: str, patterns: list[str], account: Account) -> str:
    if not isinstance(path, str) or not Path(path).is_absolute() or "\x00" in path:
        raise FullControlDenied("An absolute path is required")
    if not path_allowed(path, patterns):
        raise FullControlDenied("Path is outside the current AI Access rule")
    canonical = str(Path(path).resolve(strict=False))
    if not any(root == "/" or canonical == root or canonical.startswith(root + "/")
               for root in account.roots):
        raise FullControlDenied("Path is outside the operator-selected roots")
    return canonical


def allowed_cwd(path: str, patterns: list[str], account: Account) -> str:
    """Validate an initial command directory, not a file-operation operand.

    Only an explicitly filesystem-wide AI rule AND operator root permit
    resolving a directory alias. Scoped command grants and all direct file
    operations retain the existing no-symlink policy.
    """
    if not isinstance(path, str) or not Path(path).is_absolute() or "\x00" in path:
        raise FullControlDenied("An absolute working directory is required")
    if path_allowed(path, patterns):
        canonical = allowed_path(path, patterns, account)
    elif "/**" in patterns and "/" in account.roots:
        # Do not reinterpret traversal or encoded path syntax in the fallback.
        if ".." in Path(path).parts or "%" in path:
            raise FullControlDenied("Invalid working directory path")
        try:
            canonical = str(Path(path).resolve(strict=True))
        except (OSError, RuntimeError):
            raise FullControlDenied("Working directory cannot be resolved") from None
        canonical = allowed_path(canonical, patterns, account)
    else:
        raise FullControlDenied(
            "Working directory is outside the current AI Access rule or contains "
            "a symbolic link; scoped execution requires a non-symlink path"
        )
    if not Path(canonical).is_dir():
        raise FullControlDenied("Command working directory does not exist or is not a directory")
    return canonical


@dataclass
class Output:
    data: bytearray = field(default_factory=bytearray)
    dropped: int = 0
    total: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)
    _native_handle: int | None = field(default=None, init=False, repr=False)

    def __post_init__(self):
        self._native_handle = native_output_new(WINDOW)

    def append(self, value: bytes) -> None:
        with self.lock:
            if self._native_handle is not None:
                native_output_append(self._native_handle, value)
                return
            self.data.extend(value)
            self.total += len(value)
            excess = max(0, len(self.data) - WINDOW)
            if excess:
                del self.data[:excess]
                self.dropped += excess

    def page(self, cursor: int) -> dict:
        with self.lock:
            if self._native_handle is not None:
                result = native_output_page(self._native_handle, cursor, PAGE)
                chunk = result.pop("data")
                return {
                    "text": chunk.decode("utf-8", "replace"),
                    "data_b64": base64.b64encode(chunk).decode("ascii"),
                    **result,
                }
            start = min(self.total, max(cursor, self.dropped))
            chunk = bytes(self.data[start - self.dropped:start - self.dropped + PAGE])
            return {"text": chunk.decode("utf-8", "replace"),
                    "data_b64": base64.b64encode(chunk).decode("ascii"),
                    "next_cursor": start + len(chunk),
                    "total_bytes": self.total, "truncated_before": self.dropped,
                    "cursor_was_evicted": cursor < self.dropped}

    def close(self) -> None:
        with self.lock:
            native_output_free(self._native_handle)
            self._native_handle = None

    def __del__(self):
        try:
            self.close()
        except Exception as exc:
            _LOG.debug("native MCP output finalizer failed (%s)", type(exc).__name__)


@dataclass
class Job:
    identifier: str
    owner: str
    account: Account
    cwd: str
    fingerprint: str
    process: subprocess.Popen
    grant_rule: str | None = None
    revoked: bool = False
    started: float = field(default_factory=time.monotonic)
    finished: float | None = None
    timed_out: bool = False
    stdout: Output = field(default_factory=Output)
    stderr: Output = field(default_factory=Output)
    done: threading.Event = field(default_factory=threading.Event)
    input_lock: threading.Lock = field(default_factory=threading.Lock)
    lifecycle_lock: threading.Lock = field(default_factory=threading.Lock)
    readers_stop: threading.Event = field(default_factory=threading.Event)
    output_complete: bool = True
    lifecycle_error: str | None = None


def _drain(stream, output: Output, stop: threading.Event) -> None:
    try:
        while not stop.is_set():
            # A bounded wait also permits closing an inherited pipe held by a
            # deliberately detached process after the managed group exits.
            if not select.select([stream], [], [], 0.1)[0]:
                continue
            data = os.read(stream.fileno(), 8192)
            if not data:
                break
            output.append(data)
    finally:
        stream.close()


def _terminate(job: Job, *, timeout: bool = False) -> None:
    # Only the finish worker reaps the leader. Holding its waitable PID until
    # group cleanup prevents a completed job from signaling a reused PGID.
    with job.lifecycle_lock:
        if job.process.returncode is not None:
            return
        if timeout:
            if os.waitid(os.P_PID, job.process.pid,
                         os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                return
            job.timed_out = True
        try:
            os.killpg(job.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


class FullControlRuntime:
    """Bounded per-Bridge job registry; job ownership is an authenticated AI id.

    The Bridge rechecks AI Access before *each* start/read/stdin/stop request.
    Jobs never accept an OS uid, account, capability or policy from the caller.
    """
    def __init__(self, *, policy_root: str | None = None):
        self.jobs: dict[str, Job] = {}
        self.lock = threading.Lock()
        # Direct library fixtures have no policy database; all Bridge runtimes
        # supply one, including the separate multi-worker executor process.
        self.policy_root = policy_root
        self.native_process_io = native_process_io_available()
        self._monitor_stop = threading.Event()
        self._monitor_thread = None
        self._swept = time.monotonic()

    def sweep_is_current(self) -> bool:
        """False when the sweep that ends jobs after a withdrawal has stopped completing."""
        monitor = self._monitor_thread
        if monitor is None:
            return True  # No job was ever started, so there is nothing to sweep.
        return monitor.is_alive() and time.monotonic() - self._swept < SWEEP_STALE_SECONDS

    def _policy_plane(self):
        from drlink_control_plane import ControlPlane
        return ControlPlane(self.policy_root, read_only=True)

    def _current_grant(self, plane, owner, account, cwd, grant_rule):
        import drlink_v24 as v24
        accounts, authority = execution_authority(self.policy_root)
        if not grant_rule or accounts.get(account.name) != account:
            return None
        # A running job keeps its exact account; reader selection is per request.
        authority.pop("reader_account", None)
        principal = plane.conn.execute("SELECT name FROM ai_principals WHERE id=?", (owner,)).fetchone()
        if principal is None:
            return None
        def validate(_name, patterns, value):
            try:
                return allowed_cwd(value, patterns, account) == cwd
            except (FullControlDenied, OSError, ValueError, TypeError):
                return False
        result = v24.resolve_ai_execution_grant(
            plane, identity=principal["name"], principal_id=owner,
            destination=v24.SERVER_SELF_TARGET, capability="exec",
            local_accounts=[account.name], run_as=account.name, operand=cwd,
            rule_id=grant_rule, validate_operand=validate, **authority)
        return result if result["action"] == "ALLOW" else None

    def _check_grant(self, owner, account, cwd, grant_rule, patterns=None):
        if self.policy_root is None:
            return True
        try:
            plane = self._policy_plane()
            try:
                grant = self._current_grant(plane, owner, account, cwd, grant_rule)
                return bool(grant and (patterns is None or grant["patterns"] == patterns))
            finally:
                plane.close()
        except Exception:
            return False

    def _monitor_grants(self):
        # One read-only connection per sweep, only while tracked jobs are active.
        # No public request is required to terminate a revoked process group.
        while not self._monitor_stop.wait(0.5):
            with self.lock:
                jobs = [job for job in self.jobs.values() if not job.revoked and not job.done.is_set()]
            if not jobs:
                self._swept = time.monotonic()
                continue
            denied = []
            try:
                plane = self._policy_plane()
                try:
                    for job in jobs:
                        try:
                            if not self._current_grant(plane, job.owner, job.account, job.cwd, job.grant_rule):
                                denied.append(job)
                        except Exception:
                            denied.append(job)
                finally:
                    plane.close()
            except Exception:
                denied = jobs
            for job in denied:
                try:
                    self.revoke(job.owner, job.identifier)
                except FullControlDenied:
                    pass
            self._swept = time.monotonic()

    def _ensure_monitor(self):
        if self.policy_root is not None and self._monitor_thread is None:
            self._swept = time.monotonic()
            self._monitor_thread = threading.Thread(target=self._monitor_grants,
                name="drlink-native-job-grants", daemon=True)
            self._monitor_thread.start()

    def context(self, owner: str, identifier: str) -> str:
        return self._owned(owner, identifier).cwd

    def grant_context(self, owner: str, identifier: str) -> dict:
        job = self._owned(owner, identifier)
        return {"cwd": job.cwd, "account": job.account.name, "uid": job.account.uid,
                "rule_id": job.grant_rule}

    def revoke(self, owner: str, identifier: str) -> None:
        # Internal-only cancellation, never a public authorization bypass.
        with self.lock:
            job = self.jobs.get(identifier)
            if job is None or not owner or job.owner != owner:
                raise FullControlDenied("Job unavailable to this identity")
            job.revoked = True
        if not job.done.is_set():
            _terminate(job)

    def _owned(self, owner: str, identifier: str) -> Job:
        with self.lock:
            job = self.jobs.get(identifier)
            if job is None or not owner or job.owner != owner:
                raise FullControlDenied("Job unavailable to this identity or execution profile")
            if job.revoked:
                raise FullControlDenied("AI Access: job grant revoked")
        try:
            account = configured_account(job.account.name, root=self.policy_root)
            if job.account != account:
                raise FullControlDenied("Job execution profile changed")
        except (FullControlDenied, OSError):
            self.revoke(owner, identifier)
            raise FullControlDenied("Job unavailable to this identity or execution profile") from None
        if not self._check_grant(job.owner, job.account, job.cwd, job.grant_rule):
            self.revoke(owner, identifier)
            raise FullControlDenied("AI Access: job grant revoked")
        return job

    def _finish(self, job: Job, timeout: int, readers: list[threading.Thread]) -> None:
        timer = threading.Timer(timeout, _terminate, args=(job,), kwargs={"timeout": True})
        timer.daemon = True
        timer.start()
        try:
            # Observe exit without reaping, then clean remaining same-group
            # descendants while the leader still pins the process-group ID.
            if self.native_process_io:
                result = drain_process(
                    job.process, on_stdout=job.stdout.append,
                    on_stderr=job.stderr.append,
                )
                if result not in (0, 9):
                    raise OSError("native child process I/O did not complete")
            else:
                os.waitid(os.P_PID, job.process.pid, os.WEXITED | os.WNOWAIT)
            with job.lifecycle_lock:
                try:
                    os.killpg(job.process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if self.native_process_io and result == 9:
                    result = drain_process(
                        job.process, on_stdout=job.stdout.append,
                        on_stderr=job.stderr.append, timeout_seconds=5,
                        wait_for_eof=True,
                    )
                    if result != 0:
                        raise OSError("native child process pipes did not reach EOF")
                job.process.wait()
        except BaseException:
            # The finish thread owns asynchronous I/O errors. Preserve a
            # fail-closed receipt so a child that was reaped after a drain
            # failure cannot appear as a successful complete capture.
            job.lifecycle_error = "child process lifecycle did not complete"
            with job.lifecycle_lock:
                if job.process.returncode is None:
                    try:
                        os.killpg(job.process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        try:
                            job.process.kill()
                        except OSError:
                            pass
                    job.process.wait()
        finally:
            timer.cancel()
            for reader in readers:
                reader.join(timeout=1)
            job.output_complete = (
                job.lifecycle_error is None
                and not any(reader.is_alive() for reader in readers)
            )
            job.readers_stop.set()
            for reader in readers:
                reader.join()
            if self.native_process_io:
                free_process_watch(job.process)
                for stream in (job.process.stdout, job.process.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()
            with job.input_lock:
                if job.process.stdin is not None and not job.process.stdin.closed:
                    job.process.stdin.close()
            job.finished = time.monotonic()
            job.done.set()

    def start(self, owner: str, args: dict, patterns: list[str], *, git: bool = False,
              account_name: str | None = None, grant_rule: str | None = None) -> dict:
        account = configured_account(account_name, root=self.policy_root)
        if not owner:
            raise FullControlDenied("Authenticated AI identity is required")
        cwd = allowed_cwd(args["cwd"] if "cwd" in args else default_cwd(account), patterns, account)
        argv = args.get("argv")
        command = args.get("command")
        if command is not None:
            if argv is not None or not isinstance(command, str) or not command or "\x00" in command:
                raise FullControlDenied("Supply one shell command or one argv array")
            argv = ["/bin/sh", "-c", command]
        if (not isinstance(argv, list) or not argv or len(argv) > 4096 or
                any(not isinstance(value, str) or "\x00" in value for value in argv)
                or not argv[0] or len(json.dumps(argv)) > WINDOW):
            raise FullControlDenied("Invalid command argv")
        if git and Path(argv[0]).name != "git":
            raise FullControlDenied("server_git expects a Git argv array")
        timeout = _integer(args.get("timeout_seconds"), 3600, 86400)
        if timeout == 0:
            raise FullControlDenied("A positive process timeout is required")
        wait_ms = _integer(args.get("wait_ms"), 1000, 5000)
        environment = account.environment()
        if not self._check_grant(owner, account, cwd, grant_rule, patterns):
            raise FullControlDenied("AI Access: execution grant changed before launch")
        with self.lock:
            now = time.monotonic()
            expired = [key for key, value in self.jobs.items()
                       if value.finished is not None and now - value.finished > 600]
            for key in expired:
                del self.jobs[key]
            # Completed output remains available until its TTL expires or the
            # bounded registry needs room. Never reclaim a live process slot.
            completed = sorted(
                ((value.finished, key) for key, value in self.jobs.items()
                 if value.done.is_set() and value.finished is not None),
            )
            while len(self.jobs) >= MAX_JOBS and completed:
                _, oldest = completed.pop(0)
                del self.jobs[oldest]
            if len(self.jobs) >= MAX_JOBS:
                raise FullControlDenied("Native process limit reached; collect or stop existing jobs")
            proc = subprocess.Popen(argv, cwd=cwd, env=environment,
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, start_new_session=True,
                                    close_fds=True, **account.launch_options())
            os.set_blocking(proc.stdin.fileno(), False)
            identifier = "sj_" + secrets.token_hex(16)
            job = Job(identifier, owner, account, cwd,
                      hashlib.sha256(json.dumps(argv).encode()).hexdigest()[:16], proc,
                      grant_rule=grant_rule)
            self.jobs[identifier] = job
            self._ensure_monitor()
        readers = [] if self.native_process_io else [
            threading.Thread(target=_drain, args=(proc.stdout, job.stdout, job.readers_stop), daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, job.stderr, job.readers_stop), daemon=True),
        ]
        for thread in readers:
            thread.start()
        threading.Thread(target=self._finish, args=(job, timeout, readers), daemon=True).start()
        return self._snapshot(job, wait_ms=wait_ms)

    def poll(self, owner: str, identifier: str, *, stdout_cursor: int = 0,
             stderr_cursor: int = 0, wait_ms: int = 0) -> dict:
        job = self._owned(owner, identifier)
        return self._snapshot(job, stdout_cursor=stdout_cursor,
                              stderr_cursor=stderr_cursor, wait_ms=wait_ms)

    @staticmethod
    def _snapshot(job: Job, *, stdout_cursor: int = 0,
                  stderr_cursor: int = 0, wait_ms: int = 0) -> dict:
        # A command/stop already holds its authorized Job reference. History
        # reclamation must not turn an executed operation into a false DENY.
        outpos = _integer(stdout_cursor, 0, 2 ** 63 - 1)
        errpos = _integer(stderr_cursor, 0, 2 ** 63 - 1)
        job.done.wait(_integer(wait_ms, 0, 5000) / 1000)
        if job.revoked:
            raise FullControlDenied("AI Access: job grant revoked")
        return {"job_id": job.identifier, "state": "completed" if job.done.is_set() else "running",
                "exit_status": job.process.returncode, "timed_out": job.timed_out,
                "output_complete": job.done.is_set() and job.output_complete,
                "error": job.lifecycle_error,
                "stdout": job.stdout.page(outpos), "stderr": job.stderr.page(errpos),
                "execution_user": job.account.name, "cwd": job.cwd,
                "fingerprint": job.fingerprint,
                "duration_ms": int(((job.finished or time.monotonic()) - job.started) * 1000)}

    def send(self, owner: str, identifier: str, data: str, *, eof: bool = False) -> dict:
        job = self._owned(owner, identifier)
        if not isinstance(data, str) or len(data.encode()) > PAGE or not isinstance(eof, bool):
            raise FullControlDenied("Invalid bounded process input")
        raw = data.encode("utf-8")
        with job.input_lock:
            pipe = job.process.stdin
            if pipe is None or pipe.closed or job.process.returncode is not None:
                raise FullControlDenied("Process input is closed")
            try:
                # <= PIPE_BUF makes a nonblocking pipe write atomic. Trim
                # only an incomplete UTF-8 suffix so accepted_bytes always
                # identifies a suffix that the string API can resend intact.
                limit = min(PAGE, os.fpathconf(pipe.fileno(), "PC_PIPE_BUF"))
                chunk = raw[:limit].decode("utf-8", "ignore").encode("utf-8")
                written = os.write(pipe.fileno(), chunk) if chunk else 0
            except BlockingIOError:
                written = 0
            except BrokenPipeError:
                raise FullControlDenied("Process input is closed") from None
            if eof and written == len(raw):
                pipe.close()
        return {"job_id": identifier, "accepted_bytes": written,
                "input_closed": pipe.closed}

    def stop(self, owner: str, identifier: str) -> dict:
        job = self._owned(owner, identifier)
        _terminate(job)
        return self._snapshot(job, wait_ms=1000)

    def close(self) -> None:
        self._monitor_stop.set()
        if self._monitor_thread is not None:
            self._monitor_thread.join(timeout=2)
        with self.lock:
            jobs = list(self.jobs.values())
        for job in jobs:
            _terminate(job)
        for job in jobs:
            job.done.wait(3)


def execute_file_action(action: str, arguments: dict, patterns: list[str],
                        *, account_name: str | None = None, root=None) -> dict:
    """Reuse the Agent operation implementation in the selected OS-account child."""
    return execute_account_file_action(configured_account(account_name, root=root), action, arguments, patterns)


def _worker_time_left(timeout, authority_deadline):
    if authority_deadline is None:
        return timeout
    remaining = min(timeout, authority_deadline - time.monotonic())
    if remaining <= 0:
        raise FullControlDenied("Native file operation authority expired")
    return remaining


def execute_account_file_action(account: Account, action: str, arguments: dict, patterns: list[str], *, timeout=35, authority_deadline=None) -> dict:
    """Shared account-scoped File/Process Worker; account is executor-owned."""
    options = account.launch_options()
    timeout = _worker_time_left(timeout, authority_deadline)
    if action not in FILE_ACTIONS:
        raise FullControlDenied("Unknown Native file/process action")
    if not isinstance(arguments, dict):
        raise FullControlDenied("Native file arguments must be an object")
    if action in ("write_file", "upload_file") and not isinstance(arguments.get("content"), str):
        raise FullControlDenied("Native write content must be an explicitly supplied string")
    if action != "list_processes":
        allowed_path(arguments.get("path") or "", patterns, account)
    request = {"capability": action, "arguments": arguments, "patterns": patterns}
    encoded = json.dumps(request).encode("utf-8")
    if len(encoded) > 2 * WINDOW:
        raise FullControlDenied("Native file request too large")
    proc = subprocess.Popen([sys.executable, "-I", str(Path(__file__).resolve()), "--file-worker"],
                            cwd="/", env=account.environment(), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, close_fds=True, **options)
    native = capture_process(
        proc, input_data=encoded, timeout_seconds=timeout,
        stdout_limit=2 * WINDOW, stderr_limit=0,
    )
    if native is not None:
        raw = native["stdout"]
        if native["timed_out"]:
            raise FullControlDenied("Native file operation timed out") from None
        if native["stdout_truncated"]:
            raise FullControlDenied("Native file worker response too large")
    else:
        try:
            raw, _ = proc.communicate(encoded, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise FullControlDenied("Native file operation timed out") from None
    if proc.returncode or len(raw) > 2 * WINDOW:
        raise FullControlDenied("Native file worker failed")
    try:
        response = json.loads(raw)
    except (ValueError, UnicodeError):
        raise FullControlDenied("Invalid Native worker response") from None
    if (isinstance(response, dict) and response.get("status") == "not_found"
            and action in ("read_file", "download_file", "delete_file")):
        raise FullControlFileNotFound("File does not exist")
    if not isinstance(response, dict) or response.get("status") != "ok":
        raise FullControlDenied("Native file operation denied by account or path policy")
    return response["payload"]


def main() -> int:
    if sys.argv[1:] != ["--file-worker"]:
        return 2
    try:
        raw = sys.stdin.buffer.read(2 * WINDOW + 1)
        if len(raw) > 2 * WINDOW:
            raise ValueError("request too large")
        request = json.loads(raw)
        if request.get("capability") not in FILE_ACTIONS:
            raise ValueError("unsupported worker action")
        payload = execute_local(request["capability"], request["arguments"],
                                patterns=request["patterns"], timeout=30)
        response = {"status": "ok", "payload": payload}
    except LocalFileNotFound:
        # This typed exception is raised only after worker-side path validation.
        response = {"status": "not_found"}
    except Exception as exc:
        response = {"status": "denied", "error_class": type(exc).__name__}
    sys.stdout.write(json.dumps(response))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


# --- One runtime for several Bridge worker processes (AUD-21 D7) ------------------------------
#
# The jobs above are OS processes, timers and threads of ONE Bridge process, so a job started by
# worker A cannot be polled by worker B. With several workers the runtime lives in one extra
# process and the workers reach it over a private Unix socket. The worker still evaluates AI
# Access for every call; the runtime still checks job ownership itself. Same methods, same
# arguments, same FullControlDenied.

_REMOTE_METHODS = frozenset({"context", "grant_context", "revoke", "start", "poll", "send", "stop"})
_IPC_MAX_BYTES = 4 * 1024 * 1024


def _peer_is_service_user(connection: socket.socket) -> bool:
    try:
        creds = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
    except (OSError, AttributeError, struct.error):
        return False
    return uid == os.geteuid()


class _FullControlHandler(socketserver.StreamRequestHandler):
    def _reply(self, message: dict) -> None:
        try:
            self.wfile.write(json.dumps(message).encode("utf-8") + b"\n")
        except OSError:
            pass

    def handle(self) -> None:
        try:
            if not _peer_is_service_user(self.request):
                raise FullControlDenied("Peer is not the Bridge service account")
            line = self.rfile.readline(_IPC_MAX_BYTES + 1)
            if not line or len(line) > _IPC_MAX_BYTES:
                raise FullControlDenied("Invalid full-control request")
            request = json.loads(line.decode("utf-8"))
            method = request.get("method")
            if method not in _REMOTE_METHODS:
                raise FullControlDenied("Unknown full-control method")
            args = request.get("args") or []
            kwargs = request.get("kwargs") or {}
            if not isinstance(args, list) or not isinstance(kwargs, dict):
                raise FullControlDenied("Invalid full-control request")
            result = getattr(self.server.runtime, method)(*args, **kwargs)
            self._reply({"result": result})
        except FullControlDenied as exc:
            self._reply({"error": {"message": str(exc)}})
        except Exception:
            self._reply({"error": {"message": "Native full-control operation failed"}})


class _FullControlServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


def serve_full_control(path: str, runtime: "FullControlRuntime | None" = None) -> _FullControlServer:
    """Serve ``runtime`` on a private Unix socket in a background thread; return the server."""
    directory = os.path.dirname(os.path.abspath(path))
    info = os.stat(directory)
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise FullControlDenied("The full-control socket directory must be private")
    if os.path.lexists(path):
        os.unlink(path)
    previous = os.umask(0o177)
    try:
        server = _FullControlServer(path, _FullControlHandler)
    finally:
        os.umask(previous)
    os.chmod(path, 0o600)
    server.runtime = runtime if runtime is not None else FullControlRuntime()
    thread = threading.Thread(target=server.serve_forever, name="drlink-full-control", daemon=True)
    thread.start()
    return server


class RemoteFullControlRuntime:
    """Client side of serve_full_control(); a drop-in for FullControlRuntime in a worker."""

    def __init__(self, path: str, *, timeout: float = 30.0):
        self.path = path
        self.timeout = timeout

    def _call(self, method: str, *args: Any, **kwargs: Any) -> Any:
        payload = json.dumps({"method": method, "args": list(args), "kwargs": kwargs}).encode("utf-8") + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(self.path)
                connection.sendall(payload)
                chunks = []
                size = 0
                while True:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if chunk.endswith(b"\n") or size > _IPC_MAX_BYTES:
                        break
            reply = json.loads(b"".join(chunks).decode("utf-8"))
        except (OSError, ValueError):
            raise FullControlDenied("Native full-control service is unavailable") from None
        if not isinstance(reply, dict):
            raise FullControlDenied("Native full-control service is unavailable")
        error = reply.get("error")
        if error:
            raise FullControlDenied(str(error.get("message") or "Native full-control operation failed"))
        return reply.get("result")

    def context(self, owner: str, identifier: str) -> str:
        return self._call("context", owner, identifier)

    def grant_context(self, owner: str, identifier: str) -> dict:
        return self._call("grant_context", owner, identifier)

    def revoke(self, owner: str, identifier: str) -> None:
        self._call("revoke", owner, identifier)

    def start(self, owner: str, args: dict, patterns: list, *, git: bool = False,
              account_name: str | None = None, grant_rule: str | None = None) -> dict:
        return self._call("start", owner, args, patterns, git=git,
                          account_name=account_name, grant_rule=grant_rule)

    def poll(self, owner: str, identifier: str, *, stdout_cursor: int = 0,
             stderr_cursor: int = 0, wait_ms: int = 0) -> dict:
        return self._call("poll", owner, identifier, stdout_cursor=stdout_cursor,
                          stderr_cursor=stderr_cursor, wait_ms=wait_ms)

    def send(self, owner: str, identifier: str, data: str, *, eof: bool = False) -> dict:
        return self._call("send", owner, identifier, data, eof=eof)

    def stop(self, owner: str, identifier: str) -> dict:
        return self._call("stop", owner, identifier)

    def close(self) -> None:
        return None
