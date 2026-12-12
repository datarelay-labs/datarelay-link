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
import time
from pathlib import Path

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
    pass_('ALLOCATOR_CHUNKED_REJECTED_BODY_UNIT')


def main():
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
    else:
        main()
