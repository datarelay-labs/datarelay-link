"""Private Linux NRA descriptor handoff; no listener, dialing or policy decisions.

The caller supplies an existing private connected control channel, the locally
configured worker UID, and the exact peers approved by the policy engine.
Once called, both TCP socket objects are consumed even on failure. A successful
send is not an authorization acknowledgement; it only transfers kernel rights.
Never replay or fall back after this boundary. The eventual broker must retain
the control channel until a terminal receipt and enforce fresh authorization.
"""
from __future__ import annotations

import array
import ipaddress
import socket
import struct

MAGIC_VERSION = b"DRNE\x01"
FRAME_LEN = 75


def _address(peer: tuple) -> bytes:
    if not isinstance(peer, tuple) or len(peer) not in (2, 4):
        raise ValueError("invalid numeric socket address")
    host, port = peer[:2]
    if not isinstance(host, str) or "%" in host:
        raise ValueError("invalid numeric socket address")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid socket port")
    ip = ipaddress.ip_address(host)
    if ip.version == 4 and len(peer) == 2:
        return b"\x04" + ip.packed + bytes(12) + struct.pack("!HI", port, 0)
    if ip.version == 6 and len(peer) == 4:
        flow, scope = peer[2:]
        if type(flow) is not int or flow != 0 or type(scope) is not int or not 0 <= scope < 2**32:
            raise ValueError("invalid IPv6 flow or scope")
        return b"\x06" + ip.packed + struct.pack("!HI", port, scope)
    raise ValueError("socket address family mismatch")


def frame(session: bytes, revision: int, client_peer: tuple, upstream_peer: tuple) -> bytes:
    if not isinstance(session, bytes) or len(session) != 16 or not any(session):
        raise ValueError("invalid session identity")
    if type(revision) is not int or not 0 <= revision < 2**64:
        raise ValueError("invalid policy revision")
    return MAGIC_VERSION + session + struct.pack("!Q", revision) + _address(client_peer) + _address(upstream_peer)


def _verify_channel(channel: socket.socket, worker_uid: int) -> None:
    if type(worker_uid) is not int or not 0 <= worker_uid < 2**32 - 1:
        raise ValueError("invalid worker UID")
    if channel.family != socket.AF_UNIX or channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET:
        raise ValueError("invalid private worker channel")
    raw = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("=iII"))
    pid, uid, _ = struct.unpack("=iII", raw)
    if pid <= 0 or uid != worker_uid:
        raise PermissionError("unexpected native egress worker UID")


def _verify_tcp(sock: socket.socket, expected: bytes) -> None:
    if sock.family not in (socket.AF_INET, socket.AF_INET6):
        raise ValueError("invalid handoff TCP family")
    if sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
        raise ValueError("invalid handoff TCP socket")
    if sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP:
        raise ValueError("invalid handoff TCP protocol")
    if _address(sock.getpeername()) != expected:
        raise PermissionError("connected peer does not match approved peer")


def transfer(
    channel: socket.socket, client: socket.socket, upstream: socket.socket, *,
    worker_uid: int, session: bytes, revision: int,
    client_peer: tuple, upstream_peer: tuple,
) -> None:
    """Nonblocking one-shot handoff. Always consumes the two owned sockets."""
    try:
        data = frame(session, revision, client_peer, upstream_peer)
        _verify_channel(channel, worker_uid)
        _verify_tcp(client, data[29:52])
        _verify_tcp(upstream, data[52:75])
        if client.fileno() == upstream.fileno():
            raise ValueError("duplicate handoff descriptor")
        rights = array.array("i", (client.fileno(), upstream.fileno()))
        sent = channel.sendmsg(
            [data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)],
            socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL,
        )
        if sent != FRAME_LEN:
            raise OSError("incomplete native egress handoff")
    finally:
        # Do not shutdown: SCM_RIGHTS transfers an open file description.
        # Closing local references leaves the receiver as the sole owner.
        try:
            client.close()
        finally:
            upstream.close()
