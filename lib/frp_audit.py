#!/usr/bin/env python3
"""Append-only structured audit log for Data Relay Link.

Audit failures must not corrupt the primary operation: what was changed, above all
a withdrawal, stays changed. A record that cannot be written is kept in a folder of
its own and added to the log with the next one, so it is late, not lost.
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import secrets
import stat
import time
from datetime import datetime, timezone
from pathlib import Path

AUDIT_SCHEMA = 1
DEFAULT_AUDIT_PATH = "/var/log/drlink/audit.jsonl"
DEFAULT_PENDING_DIR = "/var/lib/drlink/audit-pending"  # not on the disk of the logs, where that is one of its own
LOCK_SECONDS = 5.0
MAX_RECORD_BYTES = 16_384
SECRET_KEY_RE = re.compile(
    r"(ticket|secret|token|password|passwd|private.?key|mac_key|enrollment.?code|"
    r"bootstrap|hmac|auth_token|server_token|^locator$)",
    re.IGNORECASE,
)
# Value patterns for current bt1.<id>.<secret> tickets and legacy btck.* form.
SECRET_VALUE_RE = re.compile(
    r"(BEGIN [A-Z ]*PRIVATE KEY|"
    r"bt1\.[0-9a-f]{8,}\.[0-9a-f]{16,}|"
    r"btck\.[0-9a-f]{16}\.|"
    r"zt1\.[A-Za-z0-9_-]{16,}|"
    r"enroll-secret-)",
    re.IGNORECASE,
)


def _redact_short_url_paths(text):
    text = re.sub(r'(/i/)[^/?\s#]+', r'\1<redacted>', str(text), flags=re.IGNORECASE)
    text = re.sub('((?:https://[^/\\s]+|GET |HEAD )/)([A-Za-z0-9_-]{6,8})(?=[?\\s\\"\\\'#$|)]|$)', lambda m: m.group(1)+'<redacted>' if m.group(2).lower() not in ('enroll','zt0000','zt000000','healthz') else m.group(0), text)
    return re.sub(
        r'(FRP_BOOTSTRAP_(?:TICKET|LOCATOR)\s*=\s*)\S+',
        r'\1<redacted>',
        text,
        flags=re.IGNORECASE,
    )


class AuditError(Exception):
    pass


def utc_now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def audit_path():
    root = os.environ.get("FRP_DEPLOY_TEST_ROOT", "")
    configured = os.environ.get("FRP_AUDIT_LOG", "")
    if configured:
        path = Path(configured)
    else:
        path = Path(DEFAULT_AUDIT_PATH)
    if root:
        text = str(path)
        if text.startswith("/"):
            path = Path(root + text)
        else:
            path = Path(root) / path
    return path


def audit_lock_path():
    path = audit_path()
    return path.parent / (path.name + ".lock")


def pending_dirs():
    """Where records wait for the log: the state folder first, then the folder of the log itself."""
    beside = audit_path().parent / "audit-pending"
    if os.environ.get("FRP_AUDIT_LOG"):
        return [beside]
    root = os.environ.get("FRP_DEPLOY_TEST_ROOT", "")
    return [Path(root + DEFAULT_PENDING_DIR), beside]


def pending_records():
    """The files of the records that are not in the log yet, oldest first."""
    found = []
    for folder in pending_dirs():
        # Only root may read them, and a folder exists only while records wait.
        if not folder.is_symlink() and os.access(str(folder), os.R_OK | os.X_OK):
            found.extend(p for p in folder.iterdir() if p.suffix == ".json" and p.is_file() and not p.is_symlink())
    return sorted(found, key=lambda p: p.name)


def _drop(path):
    """Remove a half-written file. Returns whether it is gone; a leftover ``.tmp`` is never read as a record."""
    try:
        path.unlink()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _keep_pending(record):
    """Store one record for later. Returns its file."""
    name = "%020d-%s.json" % (time.time_ns(), secrets.token_hex(4))
    problem = None
    for folder in pending_dirs():
        temp = folder / (name + ".tmp")
        try:
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(_line(dict(record, pending_id=name[:-5])))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, folder / name)
            _sync_folder(folder)
            return folder / name
        except OSError as exc:
            problem = exc
            _drop(temp)
    raise problem


def _add_pending():
    """Append what waited. A crash in between can repeat a record; ``pending_id`` shows it."""
    for path in pending_records()[:1000]:
        try:
            text = path.read_text(encoding="utf-8")
            json.loads(text)
        except ValueError:
            path.replace(path.with_suffix(".damaged"))
            continue
        _atomic_append(audit_path(), text.rstrip("\n") + "\n")
        path.unlink()


def _sync_folder(folder):
    fd = os.open(str(folder), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _line(record):
    text = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) > MAX_RECORD_BYTES:
        text = json.dumps({**{k: str(v)[:200] for k, v in record.items() if k != "details"},
                           "schema_version": AUDIT_SCHEMA, "details": {"omitted": "larger than %d bytes" % MAX_RECORD_BYTES}},
                          ensure_ascii=False, separators=(",", ":"))[:MAX_RECORD_BYTES]
        json.loads(text)
    return text + "\n"


def _redact(value):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if SECRET_KEY_RE.search(str(key)):
                out[key] = "[REDACTED]"
            else:
                out[key] = _redact(item)
        return out
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    text = _redact_short_url_paths(str(value))
    if SECRET_VALUE_RE.search(text):
        return "[REDACTED]"
    return text


def _atomic_append(path: Path, line: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.touch()
        os.chmod(path, 0o600)
        # Do NOT chmod shared /var/log/drlink parent — clears egress ACL/mask.
    else:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            os.chmod(path, 0o600)
    fd = os.open(str(path), os.O_WRONLY | os.O_APPEND, 0o600)
    try:
        data, size = line.encode("utf-8"), os.fstat(fd).st_size
        if os.write(fd, data) != len(data):  # a full disk takes a part; half a line would hide the next one too
            os.ftruncate(fd, size)
            raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), str(path))
        os.fsync(fd)
    finally:
        os.close(fd)


def _with_audit_lock(fn):
    """Serialize emit/rotation. Another program that holds the lock delays the answer to a change by LOCK_SECONDS at most."""
    lock_path = audit_lock_path()
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        until = time.monotonic() + LOCK_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                if time.monotonic() >= until:
                    raise AuditError("another program holds %s" % lock_path) from exc
                time.sleep(0.05)
        return fn()
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def emit(event, actor="local-root", details=None, fail_closed=False, **fields):
    """Write one JSONL audit record. True: it is in the log. False: it is not, and stderr says where it is."""
    record = {
        "schema_version": AUDIT_SCHEMA,
        "timestamp": utc_now_iso(),
        "event": str(event),
        "actor": str(actor or "local-root"),
    }
    for key, value in fields.items():
        if value is not None:
            record[key] = value
    if details:
        record["details"] = _redact(details)
    record = _redact(record)
    try:
        def _write():
            rotate_if_needed(
                max_bytes=int(os.environ.get("FRP_AUDIT_ROTATE_BYTES", str(5 * 1024 * 1024))),
                keep=int(os.environ.get("FRP_AUDIT_ROTATE_KEEP", "5")),
            )
            _add_pending()
            _atomic_append(audit_path(), _line(record))
            return True

        return _with_audit_lock(_write)
    except Exception as exc:
        if fail_closed:
            raise AuditError(str(exc)) from exc
        try:
            where = "The record is kept in %s and is added to the log with the next one." % _keep_pending(record)
        except Exception as lost:
            where = "It could not be kept either (%s): %s" % (lost, _to_system_log(record))
        sys_stderr_warn("WARNING: audit log write failed: %s. What was done stays in effect. %s" % (exc, where))
        return False


def _to_system_log(record):
    try:
        import syslog

        syslog.syslog(syslog.LOG_AUTH | syslog.LOG_ERR, "drlink audit record: " + _line(record).strip())
        return "it was sent to the system log"
    except Exception:
        return "the record is lost: " + str(record.get("event"))


def try_emit(event, **kwargs):
    """Emit an audit event; never raise to the caller."""
    try:
        return emit(event, **kwargs)
    except Exception:
        return False


def sys_stderr_warn(message):
    import sys

    sys.stderr.write(message + "\n")


def rotate_if_needed(max_bytes=5 * 1024 * 1024, keep=5):
    """Rotate audit.jsonl so at most `keep` rotated files remain (.1 .. .keep)."""
    path = audit_path()
    if not path.is_file() or path.stat().st_size < max_bytes:
        return
    keep = max(1, int(keep))
    oldest = Path(f"{path}.{keep}")
    if oldest.exists():
        oldest.unlink()
    for index in range(keep - 1, 0, -1):
        src = Path(f"{path}.{index}")
        if src.exists():
            src.replace(Path(f"{path}.{index + 1}"))
    path.replace(Path(f"{path}.1"))
    path.touch()
    os.chmod(path, 0o600)


def main(argv=None):
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Append or show Data Relay Link audit events")
    parser.add_argument("action", nargs="?", default="tail", choices=["emit", "tail"])
    parser.add_argument("--event")
    parser.add_argument("--actor", default="local-root")
    parser.add_argument("-n", "--lines", type=int, default=50)
    args = parser.parse_args(argv)
    if args.action == "emit":
        if not args.event:
            raise SystemExit("ERROR: --event is required")
        return 0 if emit(args.event, actor=args.actor) else 1
    path = audit_path()
    if not path.is_file():
        sys.stdout.write("(no audit log)\n")
        return 0
    lines = path.read_text(encoding="utf-8").splitlines()
    for line in lines[-max(args.lines, 1) :]:
        sys.stdout.write(line + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
