#!/usr/bin/env python3
"""RDP wire negotiation only; never authenticate or claim desktop login."""
from __future__ import annotations
import json
import socket
import struct
import sys

REQUEST = bytes.fromhex("030000130ee00000000000010008000b000000")
PROTOCOLS = {1: "TLS", 2: "CredSSP", 8: "CredSSP-extended"}


def read_exact(stream, size):
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.recv(size - len(chunks))
        if not chunk:
            raise ValueError("RDP peer closed during negotiation")
        chunks.extend(chunk)
    return bytes(chunks)


def negotiate(stream):
    stream.sendall(REQUEST)
    version, reserved, length = struct.unpack("!BBH", read_exact(stream, 4))
    if version != 3 or reserved or length != 19:
        raise ValueError("unexpected RDP TPKT header")
    body = read_exact(stream, length - 4)
    if body[0] != 14 or body[1] != 0xD0 or body[7] != 2:
        raise ValueError("RDP X.224 negotiation refused or malformed")
    if struct.unpack_from("<H", body, 9)[0] != 8:
        raise ValueError("invalid RDP negotiation length")
    selected = struct.unpack_from("<I", body, 11)[0]
    if selected not in PROTOCOLS:
        raise ValueError("unexpected or insecure RDP protocol")
    return PROTOCOLS[selected]


def read_receipt(path):
    # OpenSSH may include non-JSON diagnostics on stderr in the same log.
    # Accept precisely one full JSON object, never a guessed partial record.
    with open(path, encoding="utf-8-sig") as handle:
        rows = [line.strip() for line in handle if line.lstrip().startswith("{")]
    if len(rows) != 1:
        raise ValueError("missing or ambiguous Windows RDP receipt")
    result = json.loads(rows[0])
    if not isinstance(result, dict):
        raise ValueError("invalid Windows RDP receipt")
    return result


def require_baseline(s):
    security = s["security"]
    if (s["admin"] is not True or s["installed"] is not False
            or s["legacy"] is not False or s["identity"] is not None):
        raise ValueError("requires an unused elevated Windows fixture")
    if s["allow"] != 0 or s["owned_listener"] is not False:
        raise ValueError("requires a pre-disabled RDP fixture; will not disable it")
    if (security["port"] != 3389 or security["policy_deny"] not in (None, 0)
            or security["policy_source"] != 0 or security["start_mode"] == "Disabled"):
        raise ValueError("existing RDP port or effective policy does not admit test")


def verify_after(before, after):
    require_baseline(before)
    if after["allow"] != 1 or after["term_service"] != "Running" or after["owned_listener"] is not True:
        raise ValueError("RDP host not ready after enrollment")
    if before["security"] != after["security"]:
        raise ValueError("RDP security configuration changed")
    identity = after["identity"]
    if (after["installed"] is not True or after["legacy"] is not False
            or not isinstance(identity, dict) or not identity["machine_id"] or not identity["host_id"]
            or identity["install_status"] != "installed" or identity["auto_enable_rdp"] is not True
            or identity["enabled"] is not True or identity["local_ip"] != "127.0.0.1"
            or identity["local_port"] != 3389):
        raise ValueError("RDP enrollment identity/readiness not confirmed")
    port = identity["remote_port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid allocated RDP port")
    return port


def main(argv):
    if len(argv) >= 2 and argv[1] in ("baseline", "after"):
        try:
            if argv[1] == "baseline" and len(argv) == 3:
                require_baseline(read_receipt(argv[2]))
            elif argv[1] == "after" and len(argv) == 4:
                print(verify_after(read_receipt(argv[2]), read_receipt(argv[3])))
            else:
                raise ValueError("invalid receipt arguments")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"RDP_RECEIPT=FAIL ({exc})", file=sys.stderr)
            return 1
        return 0
    if len(argv) != 3 or not argv[2].isascii() or not argv[2].isdigit():
        raise SystemExit("usage: real_e2e_windows_rdp.py HOST PORT")
    port = int(argv[2])
    if not 1 <= port <= 65535:
        raise SystemExit("invalid RDP endpoint")
    try:
        with socket.create_connection((argv[1], port), timeout=5) as stream:
            stream.settimeout(5)
            protocol = negotiate(stream)
    except (OSError, ValueError) as exc:
        print(f"RDP_NEGOTIATION=FAIL ({exc})", file=sys.stderr)
        return 1
    print(f"RDP_NEGOTIATION=PASS protocol={protocol}")
    print("RDP_AUTHENTICATED_LOGIN=NOT_RUN")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
