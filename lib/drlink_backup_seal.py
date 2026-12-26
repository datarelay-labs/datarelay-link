#!/usr/bin/env python3
"""A Server backup under a passphrase: unreadable without it, refused if anybody changed it.

Layout: MAGIC, 16 bytes salt, 32 bytes HMAC-SHA256, then what `openssl enc` wrote
(AES-256-CTR, its own salt). The MAC key comes from the same passphrase with the
other salt and covers everything after itself and the salt; it is checked before
one byte is decrypted.
"""
from __future__ import annotations

import getpass
import hashlib
import hmac
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

MAGIC = b"DRLINK-SEALED-BACKUP-1\n"
ROUNDS, SALT, MAC = 600000, 16, 32
SHORTEST = 12
PASSPHRASE_FILE = "DRLINK_BACKUP_PASSPHRASE_FILE"  # for a scheduled backup


class SealError(Exception):
    pass


def is_sealed(path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def _mac(passphrase: str, salt: bytes, handle):
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), b"mac" + salt, ROUNDS)
    code = hmac.new(key, MAGIC + salt, hashlib.sha256)
    for chunk in iter(lambda: handle.read(1 << 20), b""):
        code.update(chunk)
    return code.digest()


def _openssl(passphrase: str, stdin, stdout, *extra) -> None:
    reader, writer = os.pipe()  # the passphrase is in no argument, environment or file
    try:
        os.write(writer, passphrase.encode("utf-8") + b"\n")
        os.close(writer)
        done = subprocess.run(["openssl", "enc", "-aes-256-ctr", "-md", "sha256", "-pbkdf2", "-iter", str(ROUNDS),
                               "-pass", "fd:%d" % reader, *extra],
                              stdin=stdin, stdout=stdout, stderr=subprocess.PIPE, pass_fds=(reader,))
    except FileNotFoundError:
        raise SealError("openssl is not installed") from None
    finally:
        os.close(reader)
    if done.returncode:
        raise SealError("openssl failed: %s" % done.stderr.decode("utf-8", "replace").strip()[:200])


def _private(directory):
    descriptor, name = tempfile.mkstemp(prefix=".drlink-seal-", dir=str(directory))  # mode 0600
    return os.fdopen(descriptor, "w+b"), Path(name)


def seal(source, target, passphrase: str) -> None:
    out, name = _private(Path(target).parent)
    try:
        with out, open(source, "rb") as plain:
            salt = os.urandom(SALT)
            out.write(MAGIC + salt + bytes(MAC))
            out.flush()
            _openssl(passphrase, plain, out, "-salt")
            start = len(MAGIC) + SALT
            out.seek(start + MAC)
            code = _mac(passphrase, salt, out)
            out.seek(start)
            out.write(code)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, target)
    finally:
        name.unlink(missing_ok=True)


def unseal(source, directory, passphrase: str) -> Path:
    """The archive inside, as a private file in ``directory``."""
    with open(source, "rb") as sealed:
        if sealed.read(len(MAGIC)) != MAGIC:
            raise SealError("this backup is not encrypted")
        salt, code = sealed.read(SALT), sealed.read(MAC)
        if not hmac.compare_digest(code, _mac(passphrase, salt, sealed)):
            raise SealError("the passphrase is wrong, or somebody changed this backup")
        out, name = _private(directory)
        try:
            with out:
                sealed.seek(len(MAGIC) + SALT + MAC)
                os.lseek(sealed.fileno(), len(MAGIC) + SALT + MAC, os.SEEK_SET)
                _openssl(passphrase, sealed, out, "-d")
            return name
        except BaseException:
            name.unlink(missing_ok=True)
            raise


def ask(new: bool = False) -> str:
    configured = os.environ.get(PASSPHRASE_FILE)
    if configured:
        with open(configured, encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO) or info.st_uid not in (0, os.geteuid()):
                raise SealError("only root may be able to read %s" % configured)
            value = handle.readline().rstrip("\r\n")
    else:
        if not sys.stdin.isatty():
            raise SealError("the passphrase is asked for in a terminal; without one, name a file in %s" % PASSPHRASE_FILE)
        value = getpass.getpass("Backup passphrase: ")
    if new and len(value) < SHORTEST:
        raise SealError("the passphrase needs %d characters or more" % SHORTEST)
    if new and not configured and getpass.getpass("Again: ") != value:
        raise SealError("the two entries differ")
    return value


def main(argv) -> int:
    """``open BACKUP DIRECTORY``: print the path of the archive to read."""
    if len(argv) != 3 or argv[0] != "open":
        return 2
    try:
        print(unseal(argv[1], argv[2], ask()) if is_sealed(argv[1]) else argv[1])
    except (SealError, OSError) as exc:
        print("ERROR: %s." % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
