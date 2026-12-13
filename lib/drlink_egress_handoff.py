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

MAGIC_VERSION = b"DRNE\x02"
FRAME_LEN = 76
DUPLEX, HTTP_RESPONSE = 0, 1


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


def frame(session: bytes, revision: int, client_peer: tuple, upstream_peer: tuple, *, mode=DUPLEX) -> bytes:
    if not isinstance(session, bytes) or len(session) != 16 or not any(session):
        raise ValueError("invalid session identity")
    if type(revision) is not int or not 0 <= revision < 2**64:
        raise ValueError("invalid policy revision")
    if type(mode) is not int or mode not in (DUPLEX, HTTP_RESPONSE):
        raise ValueError("invalid native relay mode")
    return MAGIC_VERSION + session + struct.pack("!Q", revision) + _address(client_peer) + _address(upstream_peer) + bytes([mode])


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
    client_peer: tuple, upstream_peer: tuple, mode=DUPLEX,
) -> None:
    """Nonblocking one-shot handoff. Always consumes the two owned sockets."""
    try:
        data = frame(session, revision, client_peer, upstream_peer, mode=mode)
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


# The session control channel carries only bounded metadata, never payload.
CONTROL_LEN = 55
CHECK, ALLOW, DENY, RECEIPT = 1, 2, 3, 4


def _receive_control(channel: socket.socket) -> bytes:
    data, ancillary, flags, _ = channel.recvmsg(
        CONTROL_LEN, socket.CMSG_SPACE(8 * array.array("i").itemsize),
        socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC,
    )
    # The kernel installs received rights even for an invalid control packet.
    # Own/close every complete descriptor before rejecting unexpected ancillary.
    import os
    close_error = None
    for level, kind, raw in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            rights = array.array("i")
            rights.frombytes(raw[:len(raw) - len(raw) % rights.itemsize])
            for fd in rights:
                try:
                    os.close(fd)
                except OSError as exc:
                    close_error = exc
    if close_error is not None:
        raise OSError("native control descriptor cleanup failed") from close_error
    if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(data) != CONTROL_LEN:
        raise OSError("invalid native egress control record")
    return data


class BrokerSession:
    """Single-session, nonblocking broker step; no policy or session storage.

    The caller retains the authenticated channel and immutable approved peers.
    authorize(client_peer, upstream_peer, revision) must freshly validate the
    exact connected peer and return the currently allowed revision (int), or
    None on denial. Callback must be bounded by the caller's policy contract.
    Readiness scheduling is the caller's responsibility. A would-block read
    is retryable; every other failure closes the channel, revoking the relay.
    A would-block write is terminal (no replay/fallback after handoff).
    """
    def __init__(self, channel, *, worker_uid, session, revision,
                 client_peer, upstream_peer, authorize, mode=DUPLEX):
        frame(session, revision, client_peer, upstream_peer, mode=mode)
        _verify_channel(channel, worker_uid)
        self.channel = channel
        self.session = session
        self.revision = revision
        self.client_peer = client_peer
        self.upstream_peer = upstream_peer
        self.authorize = authorize
        self.mode = mode
        self.sequence = 0
        self.denied = False
        self.closed = False

    def close(self):
        self.closed = True
        self.channel.close()

    def receive(self):
        """Read one CHECK (None) or terminal receipt, without calling policy."""
        if self.closed:
            raise RuntimeError("native egress broker session is closed")
        if getattr(self, "_pending", False):
            self.close()
            raise OSError("unexpected record during authorization")
        try:
            data = _receive_control(self.channel)
        except BlockingIOError:
            raise
        except BaseException:
            self.close()
            raise
        try:
            kind, sequence, revision = data[5], *struct.unpack("!QQ", data[22:38])
            if data[:5] != MAGIC_VERSION or data[6:22] != self.session or revision != self.revision:
                raise OSError("native egress control identity or revision mismatch")
            if kind == RECEIPT:
                if sequence != self.sequence or data[38] not in range(5):
                    raise OSError("invalid native egress terminal receipt")
                if self.denied and data[38] != 3:
                    raise OSError("denied native egress session did not revoke")
                up, down = struct.unpack("!QQ", data[39:55])
                if self.mode == HTTP_RESPONSE and up != 0:
                    raise OSError("unexpected upstream payload in HTTP response receipt")
                self.close()
                return {"outcome": data[38], "upstream_bytes": up, "downstream_bytes": down,
                        "sequence": sequence, "revision": revision}
            if kind != CHECK or self.denied or sequence != self.sequence + 1 or any(data[38:]):
                raise OSError("invalid or replayed native egress authorization check")
            self.sequence = sequence
            self._pending = True
            return None
        except BaseException:
            self.close()
            raise

    def reply(self, allowed):
        """Reply once to the pending CHECK; close on any ambiguity."""
        try:
            if self.closed or not getattr(self, "_pending", False):
                raise OSError("no pending authorization check")
            if allowed is not None and (type(allowed) is not int or not self.revision <= allowed < 2**64):
                raise OSError("invalid authorization revision")
            self.denied = allowed is None
            response_revision = self.revision if self.denied else allowed
            response = (MAGIC_VERSION + bytes([DENY if self.denied else ALLOW])
                        + self.session + struct.pack("!QQ", self.sequence, response_revision)
                        + bytes(17))
            if self.channel.send(response, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL) != CONTROL_LEN:
                raise OSError("incomplete native egress control reply")
            self.revision = response_revision
            self._pending = False
        except BaseException:
            self.close()
            raise

    def step(self):
        """Compatibility helper for the focused synchronous fixture."""
        receipt = self.receive()
        if receipt is not None:
            return receipt
        try:
            self.reply(self.authorize(self.client_peer, self.upstream_peer, self.revision))
        except BaseException:
            self.close()
            raise
        return None
