#!/usr/bin/env python3
"""Allocator answers a refused request body only after consuming it.

Root cause of the former Single-443 oversized-report 502: the allocator
replied 400 and closed the connection while the frontend (nginx with
proxy_request_buffering off) was still streaming the body, so the proxy saw
"SSL_write() failed (32: Broken pipe) while sending request to upstream" and
answered 502. The test exercises the sender side deterministically: the
sender starts the body only after the allocator would already have replied.
"""
import importlib.util
import io
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lib'))
import frp_pki  # noqa: E402

allocator_spec = importlib.util.spec_from_file_location(
    'frp_port_allocator', str(ROOT / 'server' / 'frp-port-allocator.py'))
allocator = importlib.util.module_from_spec(allocator_spec)
allocator_spec.loader.exec_module(allocator)

spec = importlib.util.spec_from_file_location(
    'frontend_proxy_helpers', str(ROOT / 'tests' / 'test-frontend-proxy.py'))
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)
fail = helpers.fail
pass_ = helpers.pass_


def tls_connect(port, ca_crt):
    ctx = ssl.create_default_context(cafile=ca_crt)
    raw = socket.create_connection(('127.0.0.1', port), timeout=10)
    return ctx.wrap_socket(raw, server_hostname='127.0.0.1')


def read_response(sock):
    data = b''
    while b'\r\n\r\n' not in data:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b'\r\n\r\n')
    length = 0
    for line in head.split(b'\r\n')[1:]:
        name, _, value = line.partition(b':')
        if name.strip().lower() == b'content-length':
            length = int(value.strip())
    while len(rest) < length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    return head.decode('latin-1'), rest


def request_head(length):
    return (
        'POST /v1/remote-services-status HTTP/1.1\r\n'
        'Host: 127.0.0.1\r\n'
        'Content-Type: application/json\r\n'
        'Content-Length: %d\r\n\r\n' % length
    ).encode()


def chunked_request_head():
    return (
        b'POST /v1/remote-services-status HTTP/1.1\r\n'
        b'Host: 127.0.0.1\r\n'
        b'Transfer-Encoding: chunked\r\n\r\n'
    )


class FakeRequest:
    def __init__(self):
        self.timeout = 30

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value


def unit_test_chunked_rejection():
    handler_type = allocator.make_handler(None)
    handler = handler_type.__new__(handler_type)
    handler.request = FakeRequest()
    handler.rfile = io.BytesIO(b'3\r\nabc\r\n0\r\nX-Test: yes\r\n\r\n')
    sent = []
    handler.send_json = lambda code, data, close=False: sent.append((code, data, close))
    handler._reject_request_body(
        400, {'error': 'invalid request body length'}, None,
        transfer_encoding=['chunked'], has_content_length=False)
    if handler.rfile.read() != b'':
        fail('bounded chunked body was not fully consumed')
    if handler.request.gettimeout() != 30:
        fail('chunked drain did not restore socket timeout')
    if sent != [(400, {'error': 'invalid request body length'}, True)]:
        fail('chunked rejection did not send a closing response', sent)

    handler.rfile = io.BytesIO(b'100001\r\nbody remains unread')
    sent.clear()
    handler._reject_request_body(
        400, {'error': 'invalid request body length'}, None,
        transfer_encoding=['chunked'], has_content_length=False)
    if handler.rfile.read() != b'body remains unread':
        fail('oversized chunked body was read beyond the drain bound')
    if sent != [(400, {'error': 'invalid request body length'}, True)]:
        fail('oversized chunked rejection did not close the connection', sent)

    for size_line in (b'xyz', b'-1', b'0x10', b'+1'):
        handler.rfile = io.BytesIO(size_line + b'\r\nbody remains unread')
        handler._drain_rejected_chunked_body()
        if handler.rfile.read() != b'body remains unread':
            fail('invalid chunk size was not rejected without consuming the body', size_line)

    handler.rfile = io.BytesIO(b'100001\r\nbody remains unread')
    handler._drain_rejected_chunked_body()
    if handler.rfile.read() != b'body remains unread':
        fail('oversized chunk was read beyond the drain bound')

    handler.rfile = io.BytesIO(b'0\r\n' + b'X' * 8193 + b'\r\n\r\n')
    handler._drain_rejected_chunked_body()
    if handler.rfile.read() != b'\r\n\r\n':
        fail('oversized trailer was not rejected at its bound')

    handler.rfile = io.BytesIO(b'0\r\n' + b'X' * 4094 + b'\r\n' +
                               b'Y' * 4094 + b'\r\nZ: 1\r\n\r\n')
    handler._drain_rejected_chunked_body()
    if handler.rfile.read() != b'\r\n':
        fail('aggregate trailer bytes exceeded the configured limit')

    handler.rfile = io.BytesIO(b'4\r\nab')
    handler._drain_rejected_chunked_body()
    if handler.rfile.read() != b'':
        fail('abruptly closed chunk body was not consumed to EOF')

    class SplitReader(io.BytesIO):
        def read1(self, size=-1):
            return super().read(1 if size > 0 else size)

    handler.rfile = SplitReader(b'1\r\nx\r\n0\r\n\r\n')
    handler._drain_rejected_chunked_body()
    if handler.rfile.read() != b'':
        fail('split chunk-data CRLF was not consumed exactly')

    class SlowReader(io.BytesIO):
        def __init__(self, data, clock):
            super().__init__(data)
            self.clock = clock

        def read1(self, size=-1):
            self.clock[0] += 1.0
            return super().read(size)

    clock = [100.0]
    handler.rfile = SlowReader(b'100\r\n' + b'x' * 256 + b'\r\n0\r\n\r\n', clock)
    with patch.object(allocator.time, 'monotonic', side_effect=lambda: clock[0]):
        handler._drain_rejected_chunked_body()
    if handler.rfile.tell() >= len(handler.rfile.getvalue()):
        fail('trickling chunked body exceeded the total drain deadline')
    if handler.request.gettimeout() != 30:
        fail('deadline expiry did not restore socket timeout')

    for transfer_encoding, has_content_length in ((['chunked', 'chunked'], False),
                                                    (['chunked'], True)):
        handler.rfile = io.BytesIO(b'0\r\n\r\n')
        sent.clear()
        handler._reject_request_body(
            400, {'error': 'invalid request body length'}, None,
            transfer_encoding=transfer_encoding,
            has_content_length=has_content_length)
        if handler.rfile.read() != b'0\r\n\r\n':
            fail('ambiguous transfer encoding was unexpectedly drained')
        if sent != [(400, {'error': 'invalid request body length'}, True)]:
            fail('ambiguous transfer encoding did not close the connection', sent)
    pass_('ALLOCATOR_CHUNKED_REJECTED_BODY_UNIT')


def unit_test_content_length_rejection():
    handler_type = allocator.make_handler(SimpleNamespace(
        reload_cfg_if_changed=lambda: None, cfg={},
        open_request_plane=lambda: allocator._open_control_plane({})))

    class SlowReader(io.BytesIO):
        def __init__(self, data, clock):
            super().__init__(data)
            self.clock = clock

        def read1(self, size=-1):
            self.clock[0] += 1.0
            return super().read(min(size, 1))

    clock = [100.0]
    handler = handler_type.__new__(handler_type)
    handler.request = FakeRequest()
    handler.rfile = SlowReader(b'x' * 100, clock)
    drained_responses = []
    handler.send_json = lambda code, data, close=False: drained_responses.append((code, data, close))
    with patch.object(allocator.time, 'monotonic', side_effect=lambda: clock[0]):
        handler._reject_request_body(400, {}, 100)
    if handler.rfile.tell() >= 100:
        fail('Content-Length trickle exceeded the total drain deadline')
    if handler.request.gettimeout() != 30:
        fail('Content-Length drain did not restore socket timeout')
    if drained_responses != [(400, {}, True)]:
        fail('Content-Length rejection did not close the connection', drained_responses)

    from email.message import Message
    cases = (
        ('do_GET', '/healthz', '3', b'abc', 400),
        ('do_DELETE', '/not-remote-services', '3', b'abc', 400),
        ('do_DELETE', '/not-remote-services', '-1', b'', 400),
        ('do_GET', '/healthz', '²', b'', 400),
        ('do_DELETE', '/not-remote-services', '²', b'', 400),
        ('do_DELETE', '/v1/remote-services/item', '3', b'abc', 400),
    )
    for method, path, length, payload, expected in cases:
        handler = handler_type.__new__(handler_type)
        handler.request = FakeRequest()
        handler.rfile = io.BytesIO(payload)
        handler.headers = Message()
        handler.headers.add_header('Content-Length', length)
        handler._with_slot = lambda fn: fn()
        handler._request_path = lambda: path
        sent = []
        handler.send_json = lambda code, data, close=False: sent.append((code, data, close))
        original_mgmt_sync = allocator.MGMT_SYNC
        allocator.MGMT_SYNC = None
        try:
            getattr(handler, method)()
        finally:
            allocator.MGMT_SYNC = original_mgmt_sync
        if not sent or sent[-1][0] != expected or not sent[-1][2]:
            fail('%s Content-Length request was not rejected with close' % method, sent)
        if method == 'do_GET' and handler.rfile.read() != b'':
            fail('GET Content-Length body was not drained')
        if method == 'do_DELETE' and length == '3' and handler.rfile.read() != b'':
            fail('DELETE Content-Length body was not drained before 404/desync')
    pass_('ALLOCATOR_CONTENT_LENGTH_REJECTION_UNIT')


def unit_test_strict_content_length_headers():
    from email.message import Message

    handler_type = allocator.make_handler(SimpleNamespace(reload_cfg_if_changed=lambda: None))
    for values in (('+5',), ('1_0',), ('٥',), ('5', '5')):
        for method in ('do_GET', 'do_POST', 'do_DELETE'):
            handler = handler_type.__new__(handler_type)
            handler.request = FakeRequest()
            handler.rfile = io.BytesIO(b'body remains unread')
            handler.headers = Message()
            for value in values:
                handler.headers.add_header('Content-Length', value)
            handler._with_slot = lambda fn: fn()
            handler._request_path = lambda: '/invalid-length'
            sent = []
            handler.send_json = lambda code, data, close=False: sent.append((code, data, close))
            original_sync = allocator.MGMT_SYNC
            allocator.MGMT_SYNC = None
            try:
                getattr(handler, method)()
            finally:
                allocator.MGMT_SYNC = original_sync
            if not sent or sent[-1][0] != 400 or not sent[-1][2]:
                fail('%s invalid Content-Length was not rejected with close' % method, values)
    pass_('ALLOCATOR_STRICT_CONTENT_LENGTH_HEADERS')


def unit_test_get_rejects_ambiguous_zero_content_lengths():
    """GET must reach strict parsing even when legacy body detection sees zero."""
    from email.message import Message

    handler_type = allocator.make_handler(SimpleNamespace(reload_cfg_if_changed=lambda: None))
    for values in (('0', '0'), ('',)):
        handler = handler_type.__new__(handler_type)
        handler.request = FakeRequest()
        handler.rfile = io.BytesIO(b'')
        handler.headers = Message()
        for value in values:
            handler.headers.add_header('Content-Length', value)
        handler._with_slot = lambda fn: fn()
        handler._request_path = lambda: '/healthz'
        handler._handle_entry_get = lambda path: True
        sent = []
        handler.send_json = lambda code, data, close=False: sent.append((code, data, close))
        handler.do_GET()
        if sent != [(400, sent[0][1] if sent else None, True)]:
            fail('GET did not reject ambiguous Content-Length through strict helper', (values, sent))

        # Negative control: without _content_length, legacy has_body detection
        # treats duplicate zero or empty as no body and proceeds to the route.
        handler._content_length = lambda required=False: 0
        sent.clear()
        handler.do_GET()
        if sent:
            fail('GET negative control did not bypass the strict Content-Length helper', values)

    # Leading zeroes are decimal zero and remain accepted by the strict helper.
    handler = handler_type.__new__(handler_type)
    handler.headers = Message()
    handler.headers.add_header('Content-Length', '00')
    if handler._content_length() != 0:
        fail('strict helper no longer accepts a leading-zero decimal zero')
    pass_('ALLOCATOR_GET_AMBIGUOUS_ZERO_CONTENT_LENGTH_UNIT')


def unit_test_remote_service_delete_rejection():
    from email.message import Message

    handler_type = allocator.make_handler(SimpleNamespace(
        reload_cfg_if_changed=lambda: None, cfg={},
        open_request_plane=lambda: allocator._open_control_plane({})))
    original_sync = allocator.MGMT_SYNC
    try:
        for length, plane, expected in (
                ('3', None, 503), ('65537', None, 413)):
            allocator.MGMT_SYNC = SimpleNamespace()
            handler = handler_type.__new__(handler_type)
            handler.request = FakeRequest()
            handler.rfile = io.BytesIO(b'x' * min(int(length), 65537))
            handler.headers = Message()
            handler.headers.add_header('Content-Length', length)
            handler._with_slot = lambda fn: fn()
            handler._request_path = lambda: '/v1/remote-services/item'
            sent = []
            handler.send_json = lambda code, data, close=False: sent.append((code, data, close))
            with patch.object(allocator, '_open_control_plane', return_value=plane) as open_plane:
                handler.do_DELETE()
            if length == '65537' and open_plane.called:
                fail('oversized DELETE opened the control plane before rejection')
            if sent != [(expected, sent[0][1] if sent else None, True)]:
                fail('remote-service DELETE body was not bounded and closed', (length, sent))
            if plane is None and handler.rfile.read() != b'':
                fail('unavailable control plane left DELETE body unread')
    finally:
        allocator.MGMT_SYNC = original_sync
    pass_('ALLOCATOR_REMOTE_SERVICE_DELETE_REJECTION_UNIT')


def unit_test_get_delete_transfer_encoding_rejection():
    from email.message import Message

    handler_type = allocator.make_handler(SimpleNamespace(reload_cfg_if_changed=lambda: None))
    for method in ('do_GET', 'do_DELETE'):
        handler = handler_type.__new__(handler_type)
        handler.request = FakeRequest()
        handler.rfile = io.BytesIO(b'0\r\n\r\n')
        handler.headers = Message()
        handler.headers.add_header('Transfer-Encoding', 'chunked')
        sent = []
        handler.send_json = lambda code, data, close=False: sent.append((code, data, close))
        handler._with_slot = lambda fn: fn()
        handler._request_path = lambda: '/healthz'
        getattr(handler, method)()
        if handler.rfile.read() != b'':
            fail('%s did not consume the bounded chunked body before closing' % method)
        if not sent or not sent[-1][2] or sent[-1][0] != 400:
            fail('%s did not reject chunked body with Connection: close' % method, sent)
    pass_('ALLOCATOR_GET_DELETE_TRANSFER_ENCODING_REJECTED')


def test_delete_remote_service_unavailable_closes_socket():
    """A rejected DELETE body must not become the next keep-alive request."""
    handler_type = allocator.make_handler(SimpleNamespace(reload_cfg_if_changed=lambda: None))
    original_mgmt_sync = allocator.MGMT_SYNC
    allocator.MGMT_SYNC = None
    server = worker = None
    client = None
    try:
        server = HTTPServer(('127.0.0.1', 0), handler_type)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        client = socket.create_connection(server.server_address, timeout=3)
        client.sendall(
            b'DELETE /v1/remote-services/item HTTP/1.1\r\n'
            b'Host: localhost\r\nContent-Length: 3\r\n\r\nabc'
            b'GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n')
        response = b''
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            response += chunk
        head = response.split(b'\r\n\r\n', 1)[0].lower()
        if b' 400 ' not in head.split(b'\r\n', 1)[0] or b'connection: close' not in head:
            fail('unavailable remote-service DELETE did not reject and close', response[:500])
        if response.count(b'HTTP/1.1 ') != 1:
            fail('unread DELETE body was parsed as another HTTP request', response[:500])
    finally:
        if client is not None:
            client.close()
        if server is not None:
            server.shutdown()
            server.server_close()
        if worker is not None:
            worker.join(timeout=2)
        allocator.MGMT_SYNC = original_mgmt_sync
    pass_('ALLOCATOR_DELETE_REMOTE_SERVICE_UNAVAILABLE_CLOSES')


def test_delete_remote_service_control_plane_unavailable_closes_socket():
    """A 503 after a body-bearing DELETE must close before keep-alive reuse."""
    handler_type = allocator.make_handler(SimpleNamespace(
        reload_cfg_if_changed=lambda: None, cfg={},
        open_request_plane=lambda: allocator._open_control_plane({})))
    original_sync = allocator.MGMT_SYNC
    allocator.MGMT_SYNC = SimpleNamespace()
    server = worker = None
    client = None
    try:
        server = HTTPServer(('127.0.0.1', 0), handler_type)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        client = socket.create_connection(server.server_address, timeout=3)
        with patch.object(allocator, '_open_control_plane', return_value=None):
            client.sendall(
                b'DELETE /v1/remote-services/item HTTP/1.1\r\n'
                b'Host: localhost\r\nContent-Length: 3\r\n\r\nabc'
                b'GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n')
            response = b''
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response += chunk
        head = response.split(b'\r\n\r\n', 1)[0].lower()
        if b' 503 ' not in head.split(b'\r\n', 1)[0] or b'connection: close' not in head:
            fail('control-plane-unavailable DELETE did not reject and close', response[:500])
        if response.count(b'HTTP/1.1 ') != 1:
            fail('unread DELETE body was parsed as another HTTP request', response[:500])
    finally:
        if client is not None:
            client.close()
        if server is not None:
            server.shutdown()
            server.server_close()
        if worker is not None:
            worker.join(timeout=2)
        allocator.MGMT_SYNC = original_sync
    pass_('ALLOCATOR_DELETE_CONTROL_PLANE_UNAVAILABLE_CLOSES')


def test_oversized_remote_service_delete_rejected_before_opening_plane():
    """An over-cap DELETE is rejected before any control-plane acquisition."""
    handler_type = allocator.make_handler(SimpleNamespace(
        reload_cfg_if_changed=lambda: None, cfg={},
        open_request_plane=lambda: allocator._open_control_plane({})))
    original_sync = allocator.MGMT_SYNC
    allocator.MGMT_SYNC = SimpleNamespace()
    server = worker = None
    client = None
    try:
        server = HTTPServer(('127.0.0.1', 0), handler_type)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        client = socket.create_connection(server.server_address, timeout=3)
        body_len = 65537
        with patch.object(allocator, '_open_control_plane', side_effect=AssertionError(
                'oversized DELETE must not open the control plane')):
            client.sendall(
                b'DELETE /v1/remote-services/item HTTP/1.1\r\n'
                b'Host: localhost\r\nContent-Length: 65537\r\n\r\n' + b'x' * body_len +
                b'GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n')
            response = b''
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response += chunk
        head = response.split(b'\r\n\r\n', 1)[0].lower()
        if b' 413 ' not in head.split(b'\r\n', 1)[0] or b'connection: close' not in head:
            fail('oversized remote-service DELETE was not rejected and closed', response[:500])
        if response.count(b'HTTP/1.1 ') != 1:
            fail('oversized DELETE body was parsed as another HTTP request', response[:500])
    finally:
        if client is not None:
            client.close()
        if server is not None:
            server.shutdown()
            server.server_close()
        if worker is not None:
            worker.join(timeout=2)
        allocator.MGMT_SYNC = original_sync
    pass_('ALLOCATOR_OVERSIZED_DELETE_REJECTED_BEFORE_CONTROL_PLANE')


def main():
    unit_test_chunked_rejection()
    unit_test_content_length_rejection()
    unit_test_strict_content_length_headers()
    unit_test_get_rejects_ambiguous_zero_content_lengths()
    unit_test_remote_service_delete_rejection()
    unit_test_get_delete_transfer_encoding_rejection()
    test_delete_remote_service_unavailable_closes_socket()
    test_delete_remote_service_control_plane_unavailable_closes_socket()
    test_oversized_remote_service_delete_rejected_before_opening_plane()
    with tempfile.TemporaryDirectory() as tmp:
        pki = frp_pki.ensure_pki(str(Path(tmp) / 'pki'), '203.0.113.10')
        port = helpers.free_port()
        cfg_path = helpers.write_allocator_cfg(tmp, port, pki)
        env = os.environ.copy()
        for name in ('DRLINK_TEST_ROOT', 'FRP_DEPLOY_TEST_ROOT',
                     'FRP_CTL_TEST_ROOT', 'DRLINK_MGMT_URL'):
            env.pop(name, None)
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / 'server' / 'frp-port-allocator.py'),
             '--config', str(cfg_path)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        try:
            helpers.wait_https('https://127.0.0.1:%s/healthz' % port, pki['ca_crt'])

            # 1. Over-limit but bounded body: the sender starts writing the body
            # long after a non-draining server would have answered and closed.
            body_len = 70000
            sock = tls_connect(port, pki['ca_crt'])
            try:
                sock.sendall(request_head(body_len))
                time.sleep(0.6)
                sent = 0
                chunk = b'x' * 7000
                while sent < body_len:
                    try:
                        sock.sendall(chunk)
                    except OSError as exc:
                        fail('allocator closed before the refused body was consumed',
                             '%s after %d bytes' % (exc, sent))
                    sent += len(chunk)
                    time.sleep(0.02)
                head, body = read_response(sock)
            finally:
                sock.close()
            if ' 400 ' not in head.split('\r\n')[0] or b'invalid request body length' not in body:
                fail('bounded refused body answer', (head, body[:200]))
            if 'connection: close' not in head.lower():
                fail('refused body must close the connection', head)
            pass_('ALLOCATOR_REFUSED_BODY_CONSUMED_BEFORE_REPLY')

            # 1b. Chunked bodies without Content-Length are also drained within
            # the same bound before the refused response closes the connection.
            body = b'x' * 70000
            framed = ('%x\r\n' % len(body)).encode() + body + b'\r\n0\r\n\r\n'
            sock = tls_connect(port, pki['ca_crt'])
            try:
                sock.sendall(chunked_request_head())
                sock.settimeout(0.3)
                try:
                    early = sock.recv(1)
                except socket.timeout:
                    early = b''
                if early:
                    fail('chunked request was refused before its body was consumed', early)
                sock.settimeout(10)
                sock.sendall(framed)
                head, body = read_response(sock)
            finally:
                sock.close()
            if ' 400 ' not in head.split('\r\n')[0] or b'invalid request body length' not in body:
                fail('chunked refused body answer', (head, body[:200]))
            if 'connection: close' not in head.lower():
                fail('chunked refused body must close the connection', head)
            pass_('ALLOCATOR_CHUNKED_REFUSED_BODY_CONSUMED_BEFORE_REPLY')

            # 2. Declared length far beyond the drain bound: answered at once and
            # closed without reading, so the body cannot be parsed as a request.
            sock = tls_connect(port, pki['ca_crt'])
            try:
                sock.sendall(request_head(64 * 1024 * 1024))
                head, body = read_response(sock)
            finally:
                sock.close()
            if ' 400 ' not in head.split('\r\n')[0] or 'connection: close' not in head.lower():
                fail('unbounded declared body answer', (head, body[:200]))
            pass_('ALLOCATOR_UNBOUNDED_BODY_REFUSED_AND_CLOSED')

            # 3. Malformed Content-Length: refused and closed.
            sock = tls_connect(port, pki['ca_crt'])
            try:
                sock.sendall(
                    b'POST /v1/remote-services-status HTTP/1.1\r\nHost: 127.0.0.1\r\n'
                    b'Content-Length: abc\r\n\r\n')
                head, body = read_response(sock)
            finally:
                sock.close()
            if ' 400 ' not in head.split('\r\n')[0] or 'connection: close' not in head.lower():
                fail('malformed length answer', (head, body[:200]))
            pass_('ALLOCATOR_MALFORMED_BODY_LENGTH_REFUSED_AND_CLOSED')

            # 4. A sender that trickles the refused body must not hold the handler
            # for the per-read socket timeout: the drain has a total deadline.
            sock = tls_connect(port, pki['ca_crt'])
            started = time.monotonic()
            try:
                sock.sendall(request_head(500000))
                sock.sendall(b'x')
                head, body = read_response(sock)
            finally:
                sock.close()
            elapsed = time.monotonic() - started
            if ' 400 ' not in head.split('\r\n')[0] or 'connection: close' not in head.lower():
                fail('trickled refused body answer', (head, body[:200]))
            if elapsed > 9.0:
                fail('refused-body drain exceeded its total deadline', '%.1fs' % elapsed)
            pass_('ALLOCATOR_REFUSED_BODY_DRAIN_HAS_TOTAL_DEADLINE')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    print('ALLOCATOR_REJECTED_BODY_DRAIN_TEST=PASS')


if __name__ == '__main__':
    if sys.argv[1:] == ['--unit-only']:
        unit_test_chunked_rejection()
        unit_test_content_length_rejection()
        unit_test_strict_content_length_headers()
        unit_test_get_rejects_ambiguous_zero_content_lengths()
        unit_test_remote_service_delete_rejection()
        unit_test_get_delete_transfer_encoding_rejection()
    else:
        main()
