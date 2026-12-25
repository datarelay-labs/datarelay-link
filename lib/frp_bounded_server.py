#!/usr/bin/env python3
"""Bounded ThreadingMixIn — acquire concurrency slot BEFORE spawning a worker.

ThreadingHTTPServer / ThreadingTCPServer spawn a thread in process_request()
before the handler runs. A semaphore taken inside do_GET/do_POST therefore
does not bound thread creation.

Use BoundedThreadingMixIn (or wrap process_request) so the limit is real.
"""
from __future__ import annotations

import contextlib
import concurrent.futures
from collections import OrderedDict, deque
import http.client
import ipaddress
import json
import logging
import select
import selectors
import socket
import threading
import time
from typing import Iterator, Optional

# The server whose worker thread is running this request (None outside one).
_current = threading.local()
_LOG = logging.getLogger(__name__)

# Held requests (long-poll claims) that wait without a request slot are capped
# separately; above the cap the caller must answer immediately instead.
DEFAULT_MAX_PARKED = 128


class BoundedThreadingMixIn:
    """ThreadingMixIn variant with an accept-time concurrency gate.

    Subclasses must set:
      - max_concurrent: int
      - request_timeout: float (idle/read timeout applied to accepted sockets)

    Optional:
      - reject_callback(request, client_address) for overload response
      - prepare_request(request, client_address) -> socket: wrap/handshake in
        the worker thread before finish_request (keeps accept() non-blocking)
    """

    daemon_threads = True
    block_on_close = False
    max_concurrent = 32
    max_parked = DEFAULT_MAX_PARKED
    request_timeout = 30.0
    reject_callback = None
    # Places one address can have at the same time, so that it cannot keep all others out (None: all).
    max_per_source = None

    def __init__(self, *args, **kwargs):
        self._slot_sem = threading.BoundedSemaphore(int(self.max_concurrent))
        self._sources_lock = threading.Lock()
        self._sources = {}
        self._transfers_lock = threading.Lock()
        self._transfers = {}
        self._parked_lock = threading.Lock()
        self._parked = 0
        super().__init__(*args, **kwargs)

    def defer_current_request(self, activate, abort):
        """Transfer one admitted request after its handler has unwound."""
        if getattr(_current, "server", None) is not self or getattr(_current, "deferred", None):
            raise RuntimeError("invalid deferred request ownership")
        _current.deferred = (activate, abort)

    def enable_native_ingress(self):
        from drlink_mcp_runtime import open_native_listener_accept, open_native_framed_stream
        self.native_framed_stream = open_native_framed_stream()
        accept = open_native_listener_accept()
        if accept is None:
            return
        # Existing socketserver selector remains the readiness authority.
        # accept4 cannot block if a ready connection disappears first.
        self.socket.setblocking(False)
        self.native_accept = accept
        self._ingress_pool = IngressWorkers(int(self.max_concurrent)+int(self.max_parked))

    def get_request(self):
        native = getattr(self, "native_accept", None)
        if native is not None:
            return native.accept(self.socket)
        return super().get_request()

    def enable_native_deferred(self):
        from drlink_mcp_runtime import open_native_deadline_queue
        queue = open_native_deadline_queue(int(self.max_parked))
        # Reserve non-claim application capacity inside the existing global
        # active limit. Both newly admitted and resumed claims use this gate.
        # TLS/header parsing is still bounded by the shared ingress limit;
        # an unauthenticated connection flood is not a classified claim.
        self._claim_sem = None
        if queue is not None and self.max_concurrent > 1:
            reserve = min(4, max(1, int(self.max_concurrent) // 4))
            self._claim_sem = threading.BoundedSemaphore(int(self.max_concurrent) - reserve)
        if queue is not None:
            from drlink_control_db import Turns
            # Runs the Agent job requests and the resumed claims, not their network I/O.
            self.job_turns = Turns(1)
        self.native_deferred = (DeferredRequests(self, queue)
                                if queue is not None else None)

    def try_claim_work(self, timeout=None):
        """Take one claim permit; wait up to ``timeout`` seconds for it when given."""
        gate = getattr(self, "_claim_sem", None)
        if gate is None:
            return True
        return gate.acquire(blocking=False) if timeout is None else gate.acquire(timeout=timeout)

    def release_claim_work(self):
        gate = getattr(self, "_claim_sem", None)
        if gate is not None:
            gate.release()

    def _count_source(self, source, step, limit=None):
        """Count a place for ``source``; False when it already has ``limit`` of them."""
        if source is None:
            return True
        with self._sources_lock:
            count = self._sources.get(source, 0) + step
            if limit is not None and count > limit:
                return False
            if count > 0:
                self._sources[source] = count
            else:
                self._sources.pop(source, None)
        return True

    @staticmethod
    def transfer_must_end_in(seconds):
        """Cut this worker's connection off when the peer needs longer; None: the transfer is over.

        A socket timeout starts again with each byte, so a peer could keep a place for hours.
        """
        server, sock = getattr(_current, "server", None), getattr(_current, "sock", None)
        if server is None or sock is None:
            return
        with server._transfers_lock:
            if seconds is None:
                server._transfers.pop(sock, None)
            else:
                server._transfers[sock] = time.monotonic() + float(seconds)

    def _cut_off_slow_transfers(self):
        now = time.monotonic()
        with self._transfers_lock:  # a worker takes its socket out before it closes it
            for sock in [sock for sock, end in self._transfers.items() if end <= now]:
                del self._transfers[sock]
                try:
                    # Not SSLSocket.shutdown: the worker is still using the TLS object.
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except OSError as exc:
                    _LOG.debug("slow transfer was already closed (%s)", type(exc).__name__)

    def service_actions(self):
        self._cut_off_slow_transfers()
        from drlink_mcp_runtime import publish_runtime_metrics
        publish_runtime_metrics()
        deferred = getattr(self, "native_deferred", None)
        if deferred is not None:
            deferred.notify_hung_up()
        super().service_actions()

    def server_close(self):
        try:
            ingress = getattr(self, "_ingress_pool", None)
            if ingress is not None:
                ingress.close()
            deferred = getattr(self, "native_deferred", None)
            if deferred is not None:
                deferred.close()
        finally:
            super().server_close()

    def closed_requests_drained(self):
        """Nonblocking retirement observation after listener/accept-loop close.

        Only owners that prohibit deferral may use this proof. Do not join
        a request under a lifecycle lock it might need to finish.
        """
        if self.socket.fileno()!=-1 or self.max_parked!=0:
            return False
        with self._parked_lock:
            if self._parked:
                return False
        acquired=0
        try:
            for _ in range(int(self.max_concurrent)):
                if not self._slot_sem.acquire(blocking=False):
                    return False
                acquired+=1
            pool=getattr(self,"_ingress_pool",None)
            return pool is None or pool.drained()
        finally:
            for _ in range(acquired):
                self._slot_sem.release()

    def _try_park(self) -> bool:
        """Count one parked request; refuse above ``max_parked``."""
        with self._parked_lock:
            if self._parked >= int(self.max_parked):
                return False
            self._parked += 1
            return True

    def _unpark(self) -> None:
        with self._parked_lock:
            self._parked = max(0, self._parked - 1)

    def prepare_request(self, request, client_address):
        """Optional hook: transform the accepted socket in the worker thread."""
        del client_address
        return request

    def process_request(self, request, client_address):
        # Apply idle/read timeout before any worker starts. prepare_request may
        # tighten this further (e.g. short TLS handshake deadline).
        try:
            request.settimeout(float(self.request_timeout))
        except (OSError, AttributeError) as exc:
            _LOG.warning("bounded server idle timeout setup failed (%s); request will be closed",
                         type(exc).__name__)
            try:
                request.close()
            except OSError as close_exc:
                _LOG.warning("bounded server close after timeout setup failure also failed (%s)",
                             type(close_exc).__name__)
            return
        source = source_of(client_address) if self.max_per_source else None
        acquired = self._count_source(source, 1, self.max_per_source)
        if acquired and not self._slot_sem.acquire(blocking=False):
            self._count_source(source, -1)
            acquired = False
        if not acquired:
            try:
                cb = getattr(self, "reject_callback", None)
                if callable(cb):
                    cb(request, client_address)
            except Exception as exc:
                _LOG.warning("bounded server reject callback failed (%s)", type(exc).__name__)
            close_quietly(request)
            return

        def run():
            sock = request
            _current.server = self
            _current.source = source
            _current.deferred = None
            completed = False
            try:
                try:
                    sock = self.prepare_request(request, client_address)
                except Exception:
                    close_quietly(request)
                    if sock is not request:
                        close_quietly(sock)
                    return
                try:
                    _current.sock = sock
                    try:
                        self.finish_request(sock, client_address)
                    finally:
                        self.transfer_must_end_in(None)
                        _current.sock = None
                except Exception:
                    try:
                        self.handle_error(sock, client_address)
                    finally:
                        try:
                            self.shutdown_request(sock)
                        except OSError as exc:
                            _LOG.debug("bounded server request shutdown failed (%s)", type(exc).__name__)
                else:
                    completed = True
                    if _current.deferred is None:
                        try:
                            self.shutdown_request(sock)
                        except OSError as exc:
                            _LOG.debug("bounded server request shutdown failed (%s)", type(exc).__name__)
            finally:
                deferred = _current.deferred
                _current.deferred = None
                _current.server = None
                _current.source = None
                self._slot_sem.release()
                self._count_source(source, -1)
                if deferred is not None:
                    activate, abort = deferred
                    if completed:
                        activate()
                    else:
                        abort()

        pool = getattr(self, "_ingress_pool", None)
        if pool is not None:
            if not pool.submit(run):
                self._slot_sem.release()
                self._count_source(source, -1)
                close_quietly(request)
            return

        t = threading.Thread(target=run)
        t.daemon = self.daemon_threads
        try:
            t.start()
        except Exception:
            # run() never executes, so its finally-release never happens: give
            # the slot back here or capacity shrinks permanently.
            self._count_source(source, -1)
            try:
                self._slot_sem.release()
            except ValueError as exc:
                _LOG.warning("bounded server request slot release failed (%s)",
                             type(exc).__name__)
            close_quietly(request)
            return


class IngressWorkers:
    """Reusable, bounded daemon workers for existing TLS/HTTP handlers.

    One admitted task is backed by a worker reservation, not an unbounded
    executor backlog. Retain the old active + parked maximum even for
    legacy persistent requests. Idle workers retire. Shutdown preserves
    the existing daemon semantics for long-lived installer tunnels.
    """
    def __init__(self, capacity, idle_seconds=30):
        if capacity < 1:
            raise ValueError("invalid ingress capacity")
        self.capacity, self.idle_seconds = capacity, idle_seconds
        self._cond = threading.Condition()
        self._tasks = deque()
        self._admitted = 0
        self._count = 0
        self._closed = False

    def submit(self, task):
        with self._cond:
            if self._closed or self._admitted >= self.capacity:
                return False
            self._tasks.append(task)
            self._admitted += 1
            if self._admitted > self._count:
                self._count += 1
                try:
                    threading.Thread(target=self._run, name="drlink-ingress",
                                     daemon=True).start()
                except Exception as exc:
                    self._tasks.pop()
                    self._admitted -= 1
                    self._count -= 1
                    _LOG.warning("ingress worker start failed (%s)", type(exc).__name__)
                    return False
            self._cond.notify()
            return True

    def _run(self):
        while True:
            with self._cond:
                self._cond.wait_for(lambda: self._tasks or self._closed,
                                    timeout=self.idle_seconds)
                if not self._tasks:
                    self._count -= 1
                    return
                task = self._tasks.popleft()
            try:
                task()
            except BaseException as exc:
                _LOG.warning("ingress worker failed (%s)", type(exc).__name__)
            finally:
                # Nobody waits for a finished task. Waking the idle workers here would cost
                # every request one wake-up of each of them.
                with self._cond:
                    self._admitted -= 1

    def close(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def drained(self):
        with self._cond:
            return self._closed and not self._tasks and self._admitted==0 and self._count==0


class DeferredRequests:
    """Bounded native readiness queue + a fixed continuation worker pool.

    No request waits on a dedicated thread. Each token retains its capacity
    through dispatch/resume; the original server's active slot is required
    before running any continuation. No TLS or application parsing here.
    """
    MAX_RESUME_WORKERS = 4

    def __init__(self, server, queue):
        self.server, self.queue = server, queue
        self._lock = threading.Lock()
        self._tasks = {}
        self._closed = False
        self._next_hang_up_check = 0.0
        workers = min(self.MAX_RESUME_WORKERS, max(1, int(server.max_concurrent)//2))
        self._workers = threading.BoundedSemaphore(workers)
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers,
                                                          thread_name_prefix="drlink-resume")
        self._dispatcher = threading.Thread(target=self._dispatch,
                                            name="drlink-native-wait", daemon=True)
        try:
            self._dispatcher.start()
        except BaseException:
            self.queue.stop()
            self._pool.shutdown(wait=True)
            self.queue.close()
            raise

    def reserve(self, task):
        with self._lock:
            if self._closed:
                return 0
            if not self.server._try_park():
                return 0
            token = 0
            try:
                token = self.queue.reserve()
                if token:
                    self._tasks[token] = task
                    return token
            except BaseException:
                # No continuation owns the parked slot until reserve and
                # task registration both succeed.
                try:
                    if token:
                        self.queue.remove(token)
                finally:
                    self.server._unpark()
                raise
            self.server._unpark()
            return 0

    def arm(self, token, delay=0):
        try:
            armed = self.queue.arm(token, delay)
        except Exception as exc:
            _LOG.warning("deferred request arm failed (%s)", type(exc).__name__)
            armed = False
        if not armed:
            self.cancel(token)

    def notify(self, token):
        self.queue.notify(token)

    def cancel(self, token):
        with self._lock:
            task = self._tasks.pop(token, None)
            try:
                self.queue.remove(token)
            except Exception as exc:
                # The native queue may now be unhealthy, but the Python
                # request and parked permit remain our cleanup responsibility.
                _LOG.warning("deferred request removal failed (%s)", type(exc).__name__)
        if task is not None:
            try:
                task.close()
            except Exception as exc:
                _LOG.warning("deferred request cleanup failed (%s)", type(exc).__name__)
            finally:
                self.server._unpark()

    def _dispatch(self):
        while True:
            self._workers.acquire()
            token = self.queue.take()
            if not token:
                self._workers.release()
                return
            # Claim continuations cannot consume reserved non-claim work.
            # Wait for the claim permit first, without holding ingress. Putting
            # the token back every few milliseconds instead made every ready
            # claim circle through the queue exactly while the service was busy.
            if not self._wait_for(self.server.try_claim_work):
                self._workers.release()
                self.cancel(token)
                continue
            if not self._wait_for(lambda timeout: self.server._slot_sem.acquire(timeout=timeout)):
                self.server.release_claim_work()
                self._workers.release()
                self.cancel(token)
                continue
            with self._lock:
                task = self._tasks.get(token)
            if task is None:
                self.server._slot_sem.release()
                self.server.release_claim_work()
                self._workers.release()
                continue
            try:
                self._pool.submit(self._resume, token, task)
            except RuntimeError:
                self.server._slot_sem.release()
                self.server.release_claim_work()
                self._workers.release()
                self.cancel(token)

    def _wait_for(self, acquire):
        """True once ``acquire(timeout)`` succeeded, False when the server closes first."""
        while not acquire(.1):
            if self._closed:
                return False
        return True

    def notify_hung_up(self):
        """Wake the requests whose peer closed the connection; one poll for all of them.

        A hung-up request must give its parked slot back soon. Only the hang-up
        state is read, the TLS streams are left alone.
        """
        now = time.monotonic()
        if now < self._next_hang_up_check or not hasattr(select, "poll"):
            return
        self._next_hang_up_check = now + 1.0
        with self._lock:
            waiting = {task.connection_fd(): token for token, task in self._tasks.items()
                       if hasattr(task, "connection_fd")}
        waiting.pop(-1, None)
        if not waiting:
            return
        poller = select.poll()
        for descriptor in waiting:
            poller.register(descriptor, getattr(select, "POLLRDHUP", 0x2000))
        for descriptor, _event in poller.poll(0):
            self.notify(waiting[descriptor])

    def _resume(self, token, task):
        delay = None
        try:
            delay = task.step()
        except Exception as exc:
            _LOG.warning("deferred request failed (%s)", type(exc).__name__)
        finally:
            try:
                if delay is None:
                    self.cancel(token)
                else:
                    self.arm(token, delay)
            finally:
                self.server._slot_sem.release()
                self.server.release_claim_work()
                self._workers.release()

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self.queue.stop()
        self._dispatcher.join()
        self._pool.shutdown(wait=True)
        with self._lock:
            tokens = list(self._tasks)
        for token in tokens:
            self.cancel(token)
        self.queue.close()


@contextlib.contextmanager
def parked_slot() -> Iterator[bool]:
    """Give this request's concurrency slot back while the caller waits.

    A held claim can wait up to 25 s. With 100 Agents that would use every one
    of the 32 slots and block ``complete`` and enrollment, so the waiting
    request parks: its slot is released for the wait and taken again (blocking)
    before the caller touches the database. Yields ``True`` when parked, and
    ``False`` when the parked-request cap is reached: the caller then answers
    immediately instead of waiting. Outside a bounded server (tests, in-process
    listeners) there is no slot to give back and the wait is free: yields ``True``.
    """
    server = getattr(_current, "server", None)
    if server is None:
        yield True
        return
    if not server._try_park():
        yield False
        return
    source = getattr(_current, "source", None)
    server._slot_sem.release()
    server._count_source(source, -1)
    try:
        yield True
    finally:
        # Take the slot again before the caller continues. run()'s final
        # release then matches this acquire, so the count stays exact.
        server._slot_sem.acquire()
        server._count_source(source, 1)
        server._unpark()


def source_of(client_address):
    """The address a limit is counted for: IPv6 by /64. None for this host, where a frontend speaks for everybody."""
    try:
        address = ipaddress.ip_address(str(client_address[0]).split("%", 1)[0])
    except (ValueError, IndexError, TypeError):
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback:
        return None
    if address.version == 6:
        return ipaddress.ip_network((address, 64), strict=False)
    return address


def close_quietly(sock: Optional[socket.socket]) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError as exc:
        _LOG.warning("bounded server socket close failed (%s)", type(exc).__name__)


class CallbackRequest:
    """One callback connection: the request it carries and where its answer goes."""
    __slots__ = ("sock", "buffer", "deadline", "method", "target", "body")

    def __init__(self, sock, deadline):
        self.sock, self.deadline = sock, deadline
        self.buffer = bytearray()
        self.method = self.target = ""
        self.body = None  # None: the framing was not acceptable

    def feed(self, data) -> bool:
        """Add received bytes; True once the request is complete or can never be."""
        self.buffer += data
        end = self.buffer.find(b"\r\n\r\n")
        if end < 0:
            return len(self.buffer) > CallbackServer.max_head
        if not self.method:
            self._parse_head(bytes(self.buffer[:end]))
        if self.body is None:
            return True
        size = self.body
        if len(self.buffer) - end - 4 < size:
            return False
        self.body = bytes(self.buffer[end + 4:end + 4 + size])
        return True

    def _parse_head(self, head):
        """Set method, target and the declared body length. Ambiguous framing leaves ``body`` None."""
        lines = head.split(b"\r\n")
        words = lines[0].decode("latin-1").split(" ")
        self.method, self.target = (words[0], words[1]) if len(words) == 3 else ("?", "")
        lengths = []
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            name = name.lower()
            if not colon or name != name.strip() or name == b"transfer-encoding":
                return
            if name == b"content-length":
                lengths.append(value.strip())
        length = lengths[0] if lengths else b"0"
        if len(lengths) < 2 and length.isdigit() and len(length) < 10 and int(length) <= CallbackServer.max_body:
            self.body = int(length)


class CallbackServer:
    """Answers short JSON callbacks of a local process from one thread, without a thread per connection.

    A connection costs a buffer, not a worker, so a burst reaches the application at once and the application -
    not the order of arrival - decides who is served and who is refused. ``application`` gets:

      - ``attach(server)`` / ``close()``: life cycle
      - ``request(req)``: a complete request, on the server thread; must not block
      - ``tick(now) -> seconds``: called after each turn; returns when it wants the next one at the latest

    It answers each request once, from any thread, with ``server.reply(req, status, payload)``.
    """

    max_head, max_body = 65536, 1048576
    request_queue_size = 1024
    max_incomplete = 1024    # connections whose request has not arrived completely
    request_timeout = 5.0    # for the request to arrive

    def __init__(self, address, application):
        family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.socket = socket.socket(family, socket.SOCK_STREAM)
        self._selector = selectors.DefaultSelector()
        self._waker, self._woken = socket.socketpair()
        self._stop, self._stopped = threading.Event(), threading.Event()
        self._stopped.set()
        self._incomplete = OrderedDict()  # request -> None, oldest first
        self._answers = deque()
        self._thread = None
        self._accept_failures, self._accept_report_at = 0, 0.0
        self.application = application
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.socket.bind(address)
            self.socket.listen(self.request_queue_size)
            self.server_address = self.socket.getsockname()
            for end in (self.socket, self._waker, self._woken):
                end.setblocking(False)
            self._selector.register(self.socket, selectors.EVENT_READ, None)
            self._selector.register(self._woken, selectors.EVENT_READ, self._woken)
            application.attach(self)
        except BaseException:
            self.server_close()
            raise

    def serve_forever(self, poll_interval=0.5):
        self._thread = threading.get_ident()
        self._stopped.clear()
        wait = 0.0
        try:
            while not self._stop.is_set():
                for key, _mask in self._selector.select(max(0.0, min(wait, poll_interval))):
                    if key.data is None:
                        self._accept()
                    elif key.data is self._woken:
                        self._drain_wakeups()
                    elif key.data in self._incomplete:  # not given up earlier in this turn
                        self._receive_or_drop(key.data)
                now = time.monotonic()
                self._expire_incomplete(now)
                wait = self.application.tick(now)
                self._send_answers()
                if self._answers:
                    wait = 0.0
        finally:
            self._thread = None
            self._stopped.set()

    def shutdown(self):
        self._stop.set()
        self._wake()
        self._stopped.wait()

    def server_close(self):
        self.application.close()
        for req in list(self._incomplete):
            close_quietly(req.sock)
        self._incomplete.clear()
        while self._answers:
            close_quietly(self._answers.popleft()[0].sock)
        self._selector.close()
        for end in (self.socket, self._waker, self._woken):
            close_quietly(end)

    def reply(self, req, status, payload):
        self._answers.append((req, status, payload))
        if threading.get_ident() != self._thread:
            self._wake()

    def _wake(self):
        try:
            with contextlib.suppress(BlockingIOError):  # full: a wake-up is already on its way
                self._waker.send(b"\0")
        except OSError as exc:
            _LOG.debug("callback server wake-up failed (%s)", type(exc).__name__)

    def _drain_wakeups(self):
        with contextlib.suppress(BlockingIOError):  # empty
            while len(self._woken.recv(4096)) == 4096:
                pass

    def _accept(self):
        for _ in range(256):  # then give the answers a turn
            try:
                sock, _peer = self.socket.accept()
            except BlockingIOError:
                return
            except OSError as exc:
                self._accept_failures += 1
                if time.monotonic() >= self._accept_report_at:
                    self._accept_report_at = time.monotonic() + 60.0
                    _LOG.warning("callback server could not accept (%s); %d failures since the last report",
                                 type(exc).__name__, self._accept_failures)
                    self._accept_failures = 0
                time.sleep(0.01)
                return
            sock.setblocking(False)
            req = CallbackRequest(sock, time.monotonic() + self.request_timeout)
            self._incomplete[req] = None
            if not self._receive(req, registered=False):  # usually the request is already here
                self._selector.register(sock, selectors.EVENT_READ, req)
            if len(self._incomplete) > self.max_incomplete:
                self._abandon(next(iter(self._incomplete)))

    def _receive(self, req, registered=True) -> bool:
        """Read what has arrived. True when the request has left the incomplete ones."""
        try:
            data = req.sock.recv(65536)
        except BlockingIOError:
            return False
        except OSError:
            data = b""
        if data and not req.feed(data):
            return False
        if registered:
            self._selector.unregister(req.sock)
        del self._incomplete[req]
        if data:
            self._hand_over(req)
        elif req.method:  # the body was cut short
            req.body = None
            self._hand_over(req)
        else:
            close_quietly(req.sock)
        return True

    def _receive_or_drop(self, req):
        """Whatever goes wrong with one connection ends that connection and not the service."""
        try:
            self._receive(req)
        except Exception as exc:
            _LOG.warning("callback connection dropped (%s)", type(exc).__name__)
            self._incomplete.pop(req, None)
            with contextlib.suppress(KeyError, ValueError, OSError):
                self._selector.unregister(req.sock)
            close_quietly(req.sock)

    def _hand_over(self, req):
        req.buffer = None
        try:
            self.application.request(req)
        except Exception as exc:
            _LOG.warning("callback request failed (%s)", type(exc).__name__)
            self.reply(req, 500, {"reject": True, "reject_reason": "internal error", "unchange": True})

    def _abandon(self, req):
        self._selector.unregister(req.sock)
        del self._incomplete[req]
        if req.method:
            req.body = None
            self._hand_over(req)
        else:
            close_quietly(req.sock)

    def _expire_incomplete(self, now):
        while self._incomplete:
            req = next(iter(self._incomplete))
            if req.deadline > now:
                return
            self._abandon(req)

    def _send_answers(self):
        for _ in range(len(self._answers)):
            req, status, payload = self._answers.popleft()
            body = json.dumps(payload).encode("utf-8")
            head = "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (
                status, http.client.responses.get(status, "Status"), len(body))
            try:
                # A few hundred bytes always fit into the buffer of a new connection; if they do not, the peer gets
                # no complete answer and refuses its visitor. Waiting for one peer would hold up all others.
                req.sock.sendall(head.encode("latin-1") + body)
                req.sock.shutdown(socket.SHUT_WR)
            except OSError as exc:
                _LOG.debug("callback answer not delivered (%s)", type(exc).__name__)
            close_quietly(req.sock)
