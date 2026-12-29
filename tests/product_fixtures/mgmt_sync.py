"""Runs inside drlink_mgmt_sync: see __init__."""


def _status_of(client) -> str:
    if not isinstance(client, dict):
        return "unknown"
    status = client.get("mgmt_status")
    if status in ("enrolled", "revoked", "legacy"):
        return status
    if client.get("mgmt_pubkey"):
        return "enrolled"
    return "unknown"


class InMemoryMgmtVerifier:
    """Test-only enrolled-identity store. Not a production authentication shortcut."""

    def __init__(self, clock=None):
        self.clients = {}
        self.nonces = {}
        self.clock = clock or (lambda: int(time.time()))

    def enroll(self, machine_id: str, pub_pem: str, mac_key: str = "", hostname: str = ""):
        self.clients[str(machine_id)] = {
            "mgmt_pubkey": pub_pem,
            "mgmt_status": "enrolled",
            "mgmt_mac_key": mac_key,
            "hostname": hostname,
        }

    def revoke(self, machine_id: str):
        client = self.clients.get(str(machine_id))
        if client is None:
            return
        client["mgmt_status"] = "revoked"

    def authenticate(self, headers, body, *, op, method, path) -> MgmtAuthContext:
        machine_id = MGMT.extract_machine_id(headers)
        if not machine_id:
            raise MgmtAuthError("missing machine id")
        client = self.clients.get(machine_id)
        now = int(self.clock())
        status = _status_of(client)
        if client is None or status == "unknown":
            raise MgmtAuthError("unknown client identity")
        if status == "revoked":
            raise MgmtAuthError("management identity revoked")
        if status != "enrolled" or not client.get("mgmt_pubkey"):
            raise MgmtAuthError("this client does not have a management identity")
        error, _ts, nonce = MGMT.verify_signed_mgmt_request(
            client["mgmt_pubkey"],
            machine_id,
            headers,
            body,
            op=op,
            method=method,
            path=path,
            now=now,
        )
        if error:
            raise MgmtAuthError(error)
        key = "%s:%s" % (machine_id, nonce)
        if key in self.nonces:
            raise MgmtAuthError("replayed request")
        return MgmtAuthContext(machine_id, client, nonce, now)

    def commit_nonce(self, machine_id, nonce, now):
        key = "%s:%s" % (machine_id, nonce)
        if key in self.nonces:
            return "replayed request"
        self.nonces[key] = int(now) + 900
        return None


class _MgmtHandler(BaseHTTPRequestHandler):
    plane = None
    verifier = None

    def log_message(self, fmt, *args):  # noqa: A003
        return

    def _send(self, code: int, payload: dict):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _dispatch(self, method: str, body: bytes):
        # This in-process HTTP server shares a ControlPlane across handlers.
        # Match the production Allocator's request-local SQLite ownership;
        # never dispatch concurrent signed requests on the primary connection.
        with self.plane.request_scope():
            handled = handle_allocator_http(
                self.plane, method, self.path, self.headers, body, verifier=self.verifier
            )
        if handled is None:
            self._send(404, {"error": "not found"})
            return
        self._send(handled[0], handled[1])

    def do_GET(self):  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            self._send(200, {"status": "ok"})
            return
        try:
            self._dispatch("GET", b"")
        except Exception as exc:
            self._send(500, _internal_error(exc))

    def do_POST(self):  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            self._dispatch("POST", raw)
        except Exception as exc:
            self._send(500, _internal_error(exc))

    def do_DELETE(self):  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or "0")
            self._dispatch("DELETE", self.rfile.read(length) if length else b"")
        except Exception as exc:
            self._send(500, _internal_error(exc))


def start_mgmt_server(
    plane,
    host: str = "127.0.0.1",
    port: int = 0,
    verifier=None,
    ssl_context=None,
):
    """Start an in-process management HTTP server. Returns (server, base_url, thread)."""

    class Handler(_MgmtHandler):
        pass

    Handler.plane = plane
    Handler.verifier = verifier
    server = socketserver.ThreadingTCPServer((host, port), Handler)
    server.daemon_threads = True
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    bound_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scheme = "https" if ssl_context is not None else "http"
    return server, "%s://%s:%s" % (scheme, host, bound_port), thread


def stop_mgmt_server(server) -> None:
    try:
        server.shutdown()
    except (OSError, RuntimeError) as exc:
        _LOG.warning("management server shutdown failed (%s)", type(exc).__name__)
    try:
        server.server_close()
    except OSError as exc:
        _LOG.warning("management server socket close failed (%s)", type(exc).__name__)
