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
from collections import deque
import logging
import socket
import threading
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

    def __init__(self, *args, **kwargs):
        self._slot_sem = threading.BoundedSemaphore(int(self.max_concurrent))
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
        self.native_deferred = (DeferredRequests(self, queue)
                                if queue is not None else None)

    def try_claim_work(self):
        gate = getattr(self, "_claim_sem", None)
        return gate is None or gate.acquire(blocking=False)

    def release_claim_work(self):
        gate = getattr(self, "_claim_sem", None)
        if gate is not None:
            gate.release()

    def service_actions(self):
        from drlink_mcp_runtime import publish_runtime_metrics
        publish_runtime_metrics()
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
        acquired = self._slot_sem.acquire(blocking=False)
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
                    self.finish_request(sock, client_address)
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
                self._slot_sem.release()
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
                close_quietly(request)
            return

        t = threading.Thread(target=run)
        t.daemon = self.daemon_threads
        try:
            t.start()
        except Exception:
            # run() never executes, so its finally-release never happens: give
            # the slot back here or capacity shrinks permanently.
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
                with self._cond:
                    self._admitted -= 1
                    self._cond.notify_all()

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
            # Acquire without waiting for a claim permit while holding ingress.
            if not self.server.try_claim_work():
                self._workers.release()
                self.arm(token, .01)
                continue
            if not self.server._slot_sem.acquire(timeout=.1):
                self.server.release_claim_work()
                self._workers.release()
                self.arm(token, .01)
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
    server._slot_sem.release()
    try:
        yield True
    finally:
        # Take the slot again before the caller continues. run()'s final
        # release then matches this acquire, so the count stays exact.
        server._slot_sem.acquire()
        server._unpark()


def close_quietly(sock: Optional[socket.socket]) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError as exc:
        _LOG.warning("bounded server socket close failed (%s)", type(exc).__name__)
