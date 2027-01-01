#!/usr/bin/env python3
"""Process-scoped CONNECT adapter for installation downloads.

The package manager talks to a loopback HTTP proxy. This adapter opens TLS to
the configured DRLink management origin, optionally through the Agent's saved
customer CONNECT proxy, then authenticates the inner CONNECT with the grant
credential. It does not resolve or connect to package repositories locally.
"""
import argparse
import base64
import ipaddress
import json
import logging
import os
import re
import select
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

_LOG = logging.getLogger(__name__)


def _is_ip_literal(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True

MAX_HEADER = 16 * 1024
CONNECT_TIMEOUT = 10.0
RELAY_IDLE_TIMEOUT = 120.0
# The Server serves a few installation downloads at a time, for one host and in total. A download
# waits this long for its turn; the package managers give up on a connection after 30 seconds.
RELAY_TURN_TIMEOUT = 20.0
RELAY_REFUSED = {
    b"403": "the DRLink Server does not allow this source for installations; the list is "
            "install_repository_allowlist in /etc/drlink/config.json on the Server",
    b"407": "the permission for this installation has expired or was closed; run the setup command again",
    b"502": "the DRLink Server cannot reach this source",
    b"503": "the DRLink Server is busy with other installations; run the setup command again later",
}
_AUTHORITY_RE = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\]):([0-9]{1,5})$")
_PROXY_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


class TransportError(Exception):
    pass


def _is_ipv6(host):
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def _url_host(host):
    return "[%s]" % host if _is_ipv6(host) else host


def _same_host(one, other):
    def plain(host):
        host = str(host).lower().rstrip(".")
        return str(ipaddress.ip_address(host)) if _is_ip_literal(host) else host
    return plain(one) == plain(other)


class ProxyConfigError(ValueError):
    """Invalid or unreadable saved customer proxy; callers must fail closed."""


@dataclass(frozen=True)
class ProxyConfig:
    host: str
    port: int
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)

    @property
    def authenticated(self):
        return bool(self.username or self.password)

    @property
    def endpoint(self):
        host = "[%s]" % self.host if ":" in self.host else self.host
        return "http://%s:%d" % (host, self.port)

    def url(self):
        if not self.authenticated:
            return self.endpoint
        user = quote(self.username, safe="") + ":" + quote(self.password, safe="")
        return self.endpoint.replace("http://", "http://%s@" % user, 1)

    def display(self):
        return "%s (%s)" % (self.endpoint, "authenticated" if self.authenticated else "no authentication")

    __str__ = display
    __repr__ = display


def parse_proxy_url(text):
    if not isinstance(text, str) or not text or any(c.isspace() or ord(c) < 32 for c in text):
        raise ProxyConfigError("Proxy URL must be a single http://HOST:PORT value.")
    try:
        parts = urlsplit(text)
        port, host = parts.port, parts.hostname
    except ValueError:
        raise ProxyConfigError("Proxy URL is malformed.") from None
    if parts.scheme != "http" or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ProxyConfigError("Only a plain http:// CONNECT proxy URL is supported.")
    if not host or port is None or not 1 <= port <= 65535:
        raise ProxyConfigError("Proxy URL needs a host and a port from 1 to 65535.")
    if ":" in host:
        # A zone such as fe80::1%eth0 is any text for the library, and it ends up in a command line.
        address, zone, name = host.partition("%")
        try:
            ipaddress.IPv6Address(address)
        except ValueError:
            raise ProxyConfigError("Proxy host is invalid.") from None
        if zone and not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", name):
            raise ProxyConfigError("Proxy host is invalid.")
    elif not _PROXY_HOST_RE.match(host):
        raise ProxyConfigError("Proxy host is invalid.")
    return ProxyConfig(host, port, unquote(parts.username or ""), unquote(parts.password or ""))


def load_customer_proxy(root=None):
    base = Path(root) if root else Path("/")
    # The last one is the state directory of the macOS Agent.
    candidates = [base / directory / "agent-proxy.json"
                  for directory in ("etc/frp", "etc/drlink", "Library/Application Support/drlink")]
    try:
        path = next((p for p in candidates if os.path.lexists(str(p))), None)
        if path is None:
            return None
        if not path.is_file():
            raise ValueError("not a regular file")
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or value.get("version") != 1:
            raise ValueError("invalid store")
        return parse_proxy_url(value["url"])
    except (OSError, ValueError, KeyError, TypeError):
        raise ProxyConfigError("Customer proxy setting is unreadable. Run unset proxy, then set proxy again.") from None


def read_customer_proxy_store(path):
    path = Path(path)
    try:
        present = os.path.lexists(str(path))
        if not present:
            return None
        if not path.is_file():
            raise ValueError("not a regular file")
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or value.get("version") != 1:
            raise ValueError("invalid store")
        return parse_proxy_url(value["url"])
    except (OSError, ValueError, KeyError, TypeError):
        raise ProxyConfigError("Customer proxy setting is unreadable. Run unset proxy, then set proxy again.") from None


def parse_authority(value, allow_ip=False):
    match = _AUTHORITY_RE.match(str(value or ""))
    if not match:
        raise TransportError("package manager requested an invalid CONNECT target")
    host = match.group(1).lower()
    port = int(match.group(2))
    if port < 1 or port > 65535 or ".." in host or host.endswith("."):
        raise TransportError("package manager requested an invalid CONNECT target")
    if host.startswith("["):
        host = host[1:-1]
        if not _is_ipv6(host):
            raise TransportError("package manager requested an invalid CONNECT target")
    if not allow_ip:
        if _is_ip_literal(host):
            raise TransportError("package manager CONNECT target must be an approved FQDN")
    return host, port


def _read_headers(sock, limit=MAX_HEADER):
    data = bytearray()
    while not data.endswith(b"\r\n\r\n"):
        if len(data) >= limit:
            raise TransportError("HTTP CONNECT headers exceed the size limit")
        chunk = sock.recv(1)
        if not chunk:
            raise TransportError("peer closed during HTTP CONNECT headers")
        data.extend(chunk)
    return bytes(data)


def _parse_proxy_request(data, allow_ip=False):
    try:
        text = data.decode("iso-8859-1")
        lines = text[:-4].split("\r\n")
        method, target, version = lines[0].split(" ")
    except (UnicodeError, ValueError, IndexError):
        raise TransportError("malformed package manager CONNECT request")
    if version not in ("HTTP/1.0", "HTTP/1.1"):
        raise TransportError("unsupported HTTP version in install transport request")
    if method not in ("CONNECT", "GET", "HEAD"):
        raise TransportError("unsupported package manager request method")
    upstream_request = None
    if method == "CONNECT":
        host, port = parse_authority(target, allow_ip=allow_ip)
        upstream_request = None
    else:
        # apt and RPM clients use absolute-form requests for plain HTTP mirrors.
        # Tunnel those requests through the same authenticated Server grant,
        # then send origin-form to the approved repository over that tunnel.
        try:
            parsed = urlsplit(target)
            if (parsed.scheme.lower() != "http" or not parsed.hostname or
                    parsed.username is not None or parsed.password is not None or
                    parsed.fragment):
                raise ValueError("unsupported absolute URI")
            host, port = parse_authority("%s:%d" % (parsed.hostname, parsed.port or 80))
        except (ValueError, UnicodeError):
            raise TransportError("only absolute HTTP repository requests are supported")
        if parsed.query:
            path = (parsed.path or "/") + "?" + parsed.query
        else:
            path = parsed.path or "/"
        upstream_lines = ["%s %s %s" % (method, path, version)]
    headers = {}
    for line in lines[1:]:
        if not line or line[:1] in (" ", "\t") or ":" not in line:
            raise TransportError("malformed package manager CONNECT headers")
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if not key or key in headers:
            raise TransportError("duplicate package manager CONNECT header")
        headers[key] = value.strip()
    if method != "CONNECT":
        expected_host = host if port == 80 else "%s:%d" % (host, port)
        request_host = headers.get("host", "").lower().rstrip(".")
        if request_host != expected_host:
            raise TransportError("HTTP repository Host header does not match its target")
    if "proxy-authorization" in headers or "transfer-encoding" in headers:
        raise TransportError("package manager proxy credentials or body are not accepted")
    if headers.get("content-length", "0") not in ("", "0"):
        raise TransportError("package manager CONNECT body is not supported")
    if method != "CONNECT":
        connection_tokens = set()
        for value in (headers.get("connection", "") + "," +
                      headers.get("proxy-connection", "")).split(","):
            token = value.strip().lower()
            if token:
                connection_tokens.add(token)
        for line in lines[1:]:
            name = line.split(":", 1)[0].strip().lower()
            if (name not in ("connection", "proxy-connection", "proxy-authorization",
                             "proxy-authenticate") and name not in connection_tokens):
                upstream_lines.append(line)
        # One package-manager proxy request is relayed per grant tunnel. Ask
        # the repository to close the origin connection so the manager opens a
        # fresh authenticated tunnel for its next request.
        upstream_lines.append("Connection: close")
        upstream_request = ("\r\n".join(upstream_lines) + "\r\n\r\n").encode("iso-8859-1")
    return host, port, method == "CONNECT", upstream_request


def _basic_auth(username, password):
    raw = (str(username) + ":" + str(password)).encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def validate_config(config):
    if not isinstance(config, dict):
        raise TransportError("install transport configuration is invalid")
    host = str(config.get("server_host") or "").strip().lower()
    if not host or not _is_ipv6(host) and any(c in host for c in "/:@?# \t\r\n"):
        raise TransportError("DRLink management host is invalid")
    try:
        port = int(config.get("server_port"))
    except (TypeError, ValueError):
        port = 0
    if port < 1 or port > 65535:
        raise TransportError("DRLink management port is invalid")
    ca_file = str(config.get("server_ca") or "")
    if not ca_file or not os.path.isfile(ca_file):
        raise TransportError("pinned DRLink Server CA is unavailable")
    management_only = config.get("management_only") is True
    grant_id = str(config.get("grant_id") or "")
    secret = str(config.get("session_secret") or "")
    if not management_only and (not re.match(r"^ig_[0-9a-f]{16}$", grant_id) or not secret):
        raise TransportError("authenticated installation grant is incomplete")
    proxy = config.get("customer_proxy")
    if proxy is not None:
        if not isinstance(proxy, dict):
            raise TransportError("customer proxy configuration is invalid")
        proxy_host = str(proxy.get("host") or "").strip()
        try:
            proxy_port = int(proxy.get("port"))
        except (TypeError, ValueError):
            proxy_port = 0
        if not proxy_host or not _is_ipv6(proxy_host) and any(c in proxy_host for c in "/:@?# \t\r\n") or \
                not 1 <= proxy_port <= 65535:
            raise TransportError("customer proxy endpoint is invalid")
        if ("username" in proxy) != ("password" in proxy):
            raise TransportError("customer proxy credentials are incomplete")
    return config


def _connect_management(config):
    proxy = config.get("customer_proxy")
    if proxy:
        sock = socket.create_connection(
            (proxy["host"], int(proxy["port"])), timeout=CONNECT_TIMEOUT
        )
        authority = "%s:%d" % (_url_host(config["server_host"]), int(config["server_port"]))
        request = [
            "CONNECT %s HTTP/1.1" % authority,
            "Host: %s" % authority,
            "Proxy-Connection: keep-alive",
        ]
        if "username" in proxy:
            request.append("Proxy-Authorization: " + _basic_auth(
                proxy["username"], proxy["password"]))
        sock.sendall(("\r\n".join(request) + "\r\n\r\n").encode("ascii"))
        response = _read_headers(sock)
        status = response.split(b"\r\n", 1)[0].split()
        if len(status) < 2 or status[1] != b"200":
            sock.close()
            raise TransportError("customer CONNECT proxy refused the DRLink Server")
    else:
        sock = socket.create_connection(
            (config["server_host"], int(config["server_port"])), timeout=CONNECT_TIMEOUT
        )
    try:
        context = ssl.create_default_context(cafile=config["server_ca"])
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context.wrap_socket(sock, server_hostname=config["server_host"])
    except Exception:
        sock.close()
        raise


def _server_connect(config, target):
    """One connection to a repository, by way of the Server; waits for its turn."""
    give_up = time.monotonic() + RELAY_TURN_TIMEOUT
    while True:
        tls, status = _server_connect_once(config, target)
        if tls is not None:
            return tls
        if status != b"503" or time.monotonic() >= give_up:
            raise TransportError(RELAY_REFUSED.get(
                status, "the DRLink Server refused the installation grant or repository"))
        time.sleep(1.0)


def _server_connect_once(config, target):
    tls = _connect_management(config)
    authority = "%s:%d" % target
    credential = base64.b64encode(
        (config["grant_id"] + ":" + config["session_secret"]).encode("ascii")
    ).decode("ascii")
    request = (
        "GET /bootstrap/install-relay HTTP/1.1\r\nHost: %s\r\n"
        "X-DRLink-Install-Target: %s\r\n"
        "Proxy-Authorization: Basic %s\r\n"
        "Connection: Upgrade\r\nUpgrade: drlink-install/1\r\n\r\n"
        % (_url_host(config["server_host"]), authority, credential)
    )
    try:
        tls.sendall(request.encode("ascii"))
        response = _read_headers(tls)
        status = response.split(b"\r\n", 1)[0].split()
        # The existing single-443 Nginx HTTP frontend can safely splice an
        # upgraded HTTP/1.1 connection (101) but does not tunnel CONNECT's 200.
        # The allocator accepts this private upgrade token only after grant
        # authentication; the resulting bytes still enter Controlled Egress.
        if len(status) < 2 or status[1] != b"101":
            tls.close()
            return None, status[1] if len(status) > 1 else b""
        return tls, b"101"
    except Exception:
        tls.close()
        raise


def _management_tunnel_connect(config, target):
    host, port = target
    if not _same_host(host, config["server_host"]) or int(port) != int(config["server_port"]):
        raise TransportError("management-only transport refused a non-Server destination")
    proxy = config.get("customer_proxy")
    if not proxy:
        return socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    sock = socket.create_connection(
        (proxy["host"], int(proxy["port"])), timeout=CONNECT_TIMEOUT
    )
    authority = "%s:%d" % (_url_host(host), port)
    request = [
        "CONNECT %s HTTP/1.1" % authority,
        "Host: %s" % authority,
        "Proxy-Connection: keep-alive",
    ]
    if "username" in proxy:
        request.append("Proxy-Authorization: " + _basic_auth(
            proxy["username"], proxy["password"]))
    try:
        sock.sendall(("\r\n".join(request) + "\r\n\r\n").encode("ascii"))
        response = _read_headers(sock)
        status = response.split(b"\r\n", 1)[0].split()
        if len(status) < 2 or status[1] != b"200":
            raise TransportError("customer CONNECT proxy refused the DRLink Server")
        return sock
    except Exception:
        sock.close()
        raise


def _relay(client, upstream):
    last_data = __import__("time").monotonic()
    client.settimeout(RELAY_IDLE_TIMEOUT)
    upstream.settimeout(RELAY_IDLE_TIMEOUT)
    while True:
        try:
            readable, _, errored = select.select([client, upstream], [], [client, upstream], 1.0)
        except (OSError, ValueError):
            return
        if errored:
            return
        if not readable:
            if __import__("time").monotonic() - last_data >= RELAY_IDLE_TIMEOUT:
                return
            continue
        for source in readable:
            destination = upstream if source is client else client
            try:
                data = source.recv(65536)
                if not data:
                    return
                destination.sendall(data)
                last_data = __import__("time").monotonic()
            except OSError:
                return


def make_server(config):
    validate_config(config)
    told = set()

    def tell(target, exc):
        """The package manager says only "502"; the reason goes to the same terminal, once."""
        reason = str(exc) if isinstance(exc, TransportError) else (
            "no connection to the DRLink Server (%s)" % type(exc).__name__)
        line = "ERROR: %s: %s." % ("%s:%d" % target[:2] if target else "download", reason)
        if line not in told:
            told.add(line)
            sys.stderr.write(line + "\n")
            sys.stderr.flush()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            client = self.request
            client.settimeout(CONNECT_TIMEOUT)
            upstream = target = None
            try:
                management_only = config.get("management_only") is True
                target = _parse_proxy_request(
                    _read_headers(client), allow_ip=management_only
                )
                host, port, is_connect, upstream_request = target
                if management_only:
                    if not is_connect:
                        raise TransportError("management-only transport accepts CONNECT only")
                    upstream = _management_tunnel_connect(config, (host, port))
                else:
                    upstream = _server_connect(config, (host, port))
                if is_connect:
                    client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                else:
                    upstream.sendall(upstream_request)
                _relay(client, upstream)
            except Exception as failure:
                tell(target, failure)
                try:
                    client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError as exc:
                    _LOG.debug("install relay 502 response not sent (%s)", type(exc).__name__)
            finally:
                if upstream is not None:
                    try:
                        upstream.close()
                    except OSError as exc:
                        _LOG.debug("install relay upstream close failed (%s)", type(exc).__name__)

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = False
        daemon_threads = True
        block_on_close = False

    return Server(("127.0.0.1", 0), Handler)


def process_environment(base=None):
    env = dict(os.environ if base is None else base)
    # APT_CONFIG can inject a separately selected apt configuration before
    # command-line options are applied. The installer owns its proxy path, so
    # do not inherit that external configuration into the package manager.
    for key in ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy", "APT_CONFIG"):
        env.pop(key, None)
    return env


YUM_REPOSITORIES = "/etc/yum.repos.d"
YUM_MORE_REPOSITORIES = ("/etc/yum/repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d")
# The list of mirrors that a distribution enables -> its own origin. The list names servers all over
# the world, which no Server can allow in advance; the origin has the same packages, signed the same.
OFFICIAL_ORIGINS = {
    "mirrors.rockylinux.org": "dl.rockylinux.org",
    "mirrors.almalinux.org": "repo.almalinux.org",
    "mirrors.fedoraproject.org": "dl.fedoraproject.org",
}


def _with_official_origins(text):
    """One .repo file; every section that uses an official list of mirrors reads the origin instead."""
    sections = re.split(r"(?m)^(?=\s*\[)", text)
    for index, section in enumerate(sections):
        mirrors = re.search(r"(?mi)^[ \t]*(?:mirrorlist|metalink)[ \t]*=[ \t]*https?://([^/\s:]+)", section)
        origin = OFFICIAL_ORIGINS.get(mirrors.group(1).lower()) if mirrors else None
        # The distributions leave the address of the origin in the file, as a comment.
        base = re.search(r"(?mi)^[ \t]*#[ \t]*baseurl[ \t]*=[ \t]*https?://([^/\s:]+)(/\S*)", section)
        if (origin is None or base is None or base.group(1).lower() not in (origin, "download.example")
                or re.search(r"(?mi)^[ \t]*baseurl[ \t]*=", section)):
            continue
        section = re.sub(r"(?mi)^(?=[ \t]*(?:mirrorlist|metalink)[ \t]*=)", "#", section)
        sections[index] = section.rstrip("\n") + "\nbaseurl=https://%s%s\n\n" % (origin, base.group(2))
    return "".join(sections)


def official_repositories(directory, source=None):
    """Fill ``directory`` with the repositories for one run; the setting that uses it, or [].

    The files of the host stay as they are. A host whose own files name no official list of mirrors
    (its own mirror, a satellite, a subscription) is not changed at all.
    """
    changed = False
    source = YUM_REPOSITORIES if source is None else source
    try:
        names = sorted(name for name in os.listdir(source) if name.endswith(".repo"))
        for name in names:
            with open(os.path.join(source, name), "r", encoding="utf-8") as stream:
                text = stream.read()
            new = _with_official_origins(text)
            changed = changed or new != text
            with open(os.path.join(directory, name), "w", encoding="utf-8") as stream:
                stream.write(new)
    except (OSError, UnicodeError) as exc:
        _LOG.warning("the package repositories of this host are used as they are (%s)", type(exc).__name__)
        return []
    if not changed:
        return []
    return ["--setopt=reposdir=" + ",".join([directory] + [p for p in YUM_MORE_REPOSITORIES if os.path.isdir(p)])]


def scoped_command(command, endpoint):
    """Force supported package managers to use this process's loopback relay."""
    args = list(command)
    if not args:
        raise TransportError("a package manager command is required")
    name = os.path.basename(args[0]).lower()
    if name in ("apt", "apt-get"):
        for arg in args[1:]:
            lowered = arg.lower().replace("_", "::")
            if (lowered in ("-c", "--config-file", "-o", "--option") or
                    lowered.startswith(("-c", "--config-file=", "-o", "--option=")) or
                    "acquire::" in lowered):
                raise TransportError("package-manager config and proxy overrides are not accepted")
        # One connection for each of http and https: more than two are refused by the Server.
        return [args[0], "-o", "Acquire::Queue-Mode=access", "-o", "Acquire::Retries=3",
                "-o", "Acquire::http::Proxy=" + endpoint,
                "-o", "Acquire::https::Proxy=" + endpoint] + args[1:]
    if name in ("dnf", "yum"):
        tail = args[1:]
        for index, arg in enumerate(tail):
            lowered = arg.lower()
            if (lowered in ("--config", "--setopt", "--repofrompath") or
                    lowered.startswith(("--config=", "--setopt=", "--repofrompath="))):
                raise TransportError("package-manager config, repository, and proxy overrides are not accepted")
        # Wildcard section applies the proxy to every configured repository,
        # including repositories with their own proxy setting.
        return [args[0], "--setopt=*.proxy=" + endpoint, "--setopt=max_parallel_downloads=2"] + args[1:]
    return args


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command.pop(0)
    if not command:
        parser.error("a package manager command is required after --")
    path = os.path.abspath(args.config)
    info = os.stat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise SystemExit("ERROR: install transport credentials file must be a private regular file")
    with open(path, "r") as stream:
        config = validate_config(json.load(stream))
    server = make_server(config)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    endpoint = "http://127.0.0.1:%d" % server.server_address[1]
    env = process_environment()
    env.update({"http_proxy": endpoint, "https_proxy": endpoint,
                "HTTP_PROXY": endpoint, "HTTPS_PROXY": endpoint})
    try:
        scoped = scoped_command(command, endpoint)
        with tempfile.TemporaryDirectory(prefix="drlink-repositories-") as directory:
            if os.path.basename(scoped[0]).lower() in ("dnf", "yum"):
                scoped[1:1] = official_repositories(directory)
            return subprocess.call(scoped, env=env)
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
