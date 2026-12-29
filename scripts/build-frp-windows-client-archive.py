#!/usr/bin/env python3
"""Make the FRP archive for Windows Agents from the official release archive.

A Windows Agent runs frpc.exe only. The official archive also holds the server program and sample files that an
Agent never uses. The result holds the unchanged frpc.exe and LICENSE and nothing else.

Usage: build-frp-windows-client-archive.py OFFICIAL.zip OFFICIAL_SHA256 OUTPUT.zip
"""
import hashlib
import io
import sys
import zipfile
from pathlib import Path

MEMBERS = ("LICENSE", "frpc.exe")


def client_archive(official):
    """Bytes of the client archive, and the SHA256 of each member."""
    source = zipfile.ZipFile(io.BytesIO(official))
    root = {name.split("/")[0] for name in source.namelist()}
    if len(root) != 1:
        raise SystemExit("ERROR: unexpected layout of the official archive")
    top = root.pop()
    packed, digests = io.BytesIO(), {}
    with zipfile.ZipFile(packed, "w") as target:
        for name in MEMBERS:
            data = source.read(top + "/" + name)
            item = zipfile.ZipInfo(top + "/" + name, (1980, 1, 1, 0, 0, 0))
            item.compress_type, item.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
            target.writestr(item, data, compresslevel=9)
            digests[name] = hashlib.sha256(data).hexdigest()
    return packed.getvalue(), digests


def main(argv):
    if len(argv) != 4:
        raise SystemExit(__doc__)
    official = Path(argv[1]).read_bytes()
    if hashlib.sha256(official).hexdigest() != argv[2].lower():
        raise SystemExit("ERROR: the official archive does not have the expected SHA256")
    packed, digests = client_archive(official)
    Path(argv[3]).write_bytes(packed)
    print("%s  %s" % (hashlib.sha256(packed).hexdigest(), argv[3]))
    for name, digest in digests.items():
        print("%s  %s" % (digest, name))


if __name__ == "__main__":
    main(sys.argv)
