#!/usr/bin/env python3
"""Prepare the account without rights that the owner can choose for commands on the Server.

The installer and the update call this with --prepare-default. It creates the account and its
folder and lets it read the installed programs. It approves nothing: that is what
`system execution configure` is for.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import grp
import errno
import struct
import shutil
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

MODULES = ("drlink_mcp_bridge.py", "drlink_mcp_full_control.py", "drlink_control_plane.py")
TARGETS = tuple("usr/local/lib/drlink/" + name for name in MODULES) + (
    "etc/systemd/system/drlink-mcp-bridge.service.d/zz-native-full-control.conf",
)
OWNER_UID, OWNER_GID = 0, 0


class RolloutError(Exception):
    pass


@dataclass(frozen=True)
class Layout:
    # An alternate root is an internal disposable-test seam, never a CLI option.
    root: Path = Path("/")

    @property
    def backups(self):
        return self.root / "var/backups/drlink-native-mcp"

    def target(self, name):
        if name not in TARGETS:
            raise RolloutError("Unexpected rollout target")
        return self.root / name


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require_root():
    if os.geteuid() != 0:
        raise RolloutError("Apply and rollback require an authorized root invocation")


def safe_path(path, layout):
    relative = path.relative_to(layout.root)
    current = layout.root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise RolloutError("Symlink in a rollout or backup path")
        if current.exists():
            info = current.stat()
            if info.st_uid != OWNER_UID or stat.S_IMODE(info.st_mode) & 0o022:
                raise RolloutError("Rollout paths must be root-owned and not group/world writable")


def state(path, layout):
    safe_path(path, layout)
    if not path.exists():
        return None
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise RolloutError("Rollout target must be a regular file")
    return {"sha256": digest(path.read_bytes()), "mode": stat.S_IMODE(info.st_mode),
            "uid": info.st_uid, "gid": info.st_gid}


DEFAULT_EXECUTOR = "drlink-mcp"
DEFAULT_WORKSPACE = Path("/var/lib/drlink-mcp")


def _executor_code_acl(raw, mode, uid):
    """Linux access ACL encoding: add one named read/search entry.

    Preserve the effective rights of every existing principal, even when
    widening the ACL mask. Never change owner/other rights, grant write, or
    add the account to the egress group. The kernel validates the final ACL.
    """
    owner, user, group_obj, group, mask, other = 1, 2, 4, 8, 16, 32
    undefined = 0xffffffff
    if not 0 < uid < undefined:
        raise RolloutError("Invalid dedicated executor UID")
    if raw is None:
        entries = [(owner, (mode >> 6) & 7, undefined),
                   (group_obj, (mode >> 3) & 7, undefined),
                   (other, mode & 7, undefined)]
    else:
        if (len(raw) < 28 or len(raw) > 65536 or (len(raw)-4) % 8
                or struct.unpack_from("<I", raw)[0] != 2):
            raise RolloutError("Unsupported installed software ACL format")
        entries = list(struct.iter_unpack("<HHI", raw[4:]))
    seen = set()
    for tag, perm, ident in entries:
        if (tag not in (owner,user,group_obj,group,mask,other) or perm & ~7
                or (tag in (user,group)) == (ident == undefined)
                or (tag,ident) in seen):
            raise RolloutError("Invalid installed software ACL entry")
        seen.add((tag,ident))
    base = {tag: perm for tag,perm,ident in entries if ident == undefined}
    if not {owner,group_obj,other}.issubset(base):
        raise RolloutError("Missing base ACL entries")
    if any(tag in (user,group) for tag,_,_ in entries) and mask not in base:
        raise RolloutError("Named ACL entries require a mask")
    old_mask = base.get(mask,base[group_obj])
    if (base[owner] != (mode >> 6) & 7 or base[other] != mode & 7
            or old_mask != (mode >> 3) & 7):
        raise RolloutError("Installed software ACL and mode disagree")
    new_mask = old_mask | 5
    result = []
    for tag,perm,ident in entries:
        if tag == mask or (tag == user and ident == uid):
            continue
        if tag in (user,group_obj,group):
            # Discard only latent rights that would otherwise become effective.
            perm &= old_mask | (~new_mask & 7)
        result.append((tag,perm,ident))
    result.extend(((user,5,uid),(mask,new_mask,undefined)))
    result.sort(key=lambda entry:(entry[0],entry[2]))
    return struct.pack("<I",2) + b"".join(struct.pack("<HHI",*entry) for entry in result)


def grant_executor_code_access(path, uid):
    """Apply a single named Linux directory ACL using the kernel API.

    This does not need the optional acl package (setfacl/getfacl). The
    installed software directory is root-owned; no state or credential
    directory is opened, and no global mode fallback is permitted.
    """
    safe_path(path, Layout())
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid != OWNER_UID or mode & 0o022:
            raise RolloutError("Unsafe installed software directory")
        name = "system.posix_acl_access"
        try:
            previous = os.getxattr(fd,name)
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
            previous = None
        wanted = _executor_code_acl(previous,mode,uid)
        if wanted != previous:
            os.setxattr(fd,name,wanted)
        if os.getxattr(fd,name) != wanted:
            raise RolloutError("Installed software ACL did not verify")
    finally:
        os.close(fd)


def prepare_default_executor():
    """Prepare an isolated non-admin OS account; never activate MCP access.

    Called only by the real Server installer/updater. Existing operator
    profiles, accounts, policy, state and service gates remain untouched.
    """
    require_root()
    if state(Layout().target(TARGETS[-1]), Layout()) is not None:
        return {"status": "existing explicit profile preserved", "remote_execution": "unchanged"}
    safe_path(DEFAULT_WORKSPACE.parent, Layout())
    try:
        account = pwd.getpwnam(DEFAULT_EXECUTOR)
    except KeyError:
        try:
            grp.getgrnam(DEFAULT_EXECUTOR)
        except KeyError:
            pass
        else:
            raise RolloutError("Dedicated executor group already exists without its account")
        nologin = shutil.which("nologin") or "/sbin/nologin"
        subprocess.run(["useradd", "--system", "--user-group", "--no-create-home",
                        "--home-dir", str(DEFAULT_WORKSPACE), "--shell", nologin,
                        DEFAULT_EXECUTOR], check=True, timeout=20)
        account = pwd.getpwnam(DEFAULT_EXECUTOR)
    if (account.pw_uid <= 0 or account.pw_gid <= 0
            or account.pw_dir != str(DEFAULT_WORKSPACE)
            or Path(account.pw_shell).name != "nologin"
            or grp.getgrgid(account.pw_gid).gr_name != DEFAULT_EXECUTOR
            or set(os.getgrouplist(account.pw_name, account.pw_gid)) != {account.pw_gid}):
        raise RolloutError("Existing dedicated executor account does not match the isolated profile")
    # No recursive chmod/chown, no change to existing foreign paths.
    try:
        DEFAULT_WORKSPACE.mkdir(mode=0o700)
        created = True
    except FileExistsError:
        created = False
    fd = os.open(DEFAULT_WORKSPACE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if created:
            os.fchown(fd, account.pw_uid, account.pw_gid)
            os.fchmod(fd, 0o700)
        info = os.fstat(fd)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (account.pw_uid, account.pw_gid, 0o700):
            raise RolloutError("Existing executor workspace ownership/mode is unsafe; left unchanged")
    finally:
        os.close(fd)
    # The worker runs as the selected account, not Bridge root. Only the
    # installed software directory may receive a narrow traversal ACL.
    lib = Path("/usr/local/lib/drlink")
    safe_path(lib, Layout())
    def can_import():
        result = subprocess.run(
            [sys.executable, "-I", "-c",
             "import sys;sys.path.insert(0,'/usr/local/lib/drlink');import drlink_mcp_full_control"],
            cwd="/", env={"PATH":"/usr/bin:/bin", "HOME":str(DEFAULT_WORKSPACE), "LANG":"C.UTF-8"},
            user=account.pw_uid, group=account.pw_gid, extra_groups=[],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=15, check=False)
        return result.returncode == 0
    if not can_import():
        grant_executor_code_access(lib,account.pw_uid)
        if not can_import():
            raise RolloutError("Dedicated executor cannot load installed software; review local ACL support")
    return {"status":"prepared", "account":DEFAULT_EXECUTOR, "workspace":str(DEFAULT_WORKSPACE),
            "remote_execution":"unchanged; requires explicit local opt-in"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-default", action="store_true", required=True,
                        help="Installer-only preparation; does not activate execution")
    parser.parse_args(argv)
    try:
        print(json.dumps(prepare_default_executor(), indent=2, sort_keys=True))
        return 0
    except (RolloutError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
