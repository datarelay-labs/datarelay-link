"""Bounded policy-broker coordinator for the private native Egress worker.

One asyncio readiness loop, fixed policy and completion pools. No per-session
Python threads. Each admitted slot is retained through terminal cleanup.
Authorization callbacks must use isolated policy snapshots and be bounded;
Python cannot forcibly cancel an already-running policy callback.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import logging
import threading

LOG = logging.getLogger(__name__)


class BrokerCoordinator:
    def __init__(self, *, max_sessions, policy_workers=4, completion_workers=2,
                 decision_timeout=1.0, control_timeout=4.0):
        if not (0 < policy_workers <= max_sessions and
                0 < completion_workers <= max_sessions and
                0 < decision_timeout < control_timeout):
            raise ValueError("invalid broker capacity or timeout")
        self._slots = threading.BoundedSemaphore(max_sessions)
        self._lock = threading.Lock()
        self._policy_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=policy_workers, thread_name_prefix="egress-policy")
        self._completion_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=completion_workers, thread_name_prefix="egress-receipt")
        self._policy_limit = policy_workers
        self._decision_timeout = decision_timeout
        self._control_timeout = control_timeout
        self._ready = threading.Event()
        self._closing = False
        self._startup_error = None
        self._thread = threading.Thread(target=self._run, name="egress-broker", daemon=True)
        try:
            self._thread.start()
            self._ready.wait()
            if self._startup_error is not None:
                self._thread.join()
                raise RuntimeError("native egress broker startup failed") from self._startup_error
        except BaseException:
            self._policy_pool.shutdown(wait=True)
            self._completion_pool.shutdown(wait=True)
            raise

    def _run(self):
        loop = None
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            self._active = set()
            self._serving = set()
            self._policy_slots = asyncio.Semaphore(self._policy_limit)
        except BaseException as exc:
            self._startup_error = exc
            try:
                if loop is not None:
                    loop.close()
            finally:
                self._ready.set()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            loop.close()

    def submit(self, session, complete):
        """Return True iff coordinator owns session and exactly-once cleanup.

        False leaves ownership with caller, who must close and release.
        Session is already handed off and must never be retried on rejection.
        """
        with self._lock:
            if self._closing or not self._slots.acquire(blocking=False):
                return False
            try:
                self._loop.call_soon_threadsafe(self._start, session, complete)
            except BaseException:
                self._slots.release()
                raise
            return True

    def _start(self, session, complete):
        task = self._loop.create_task(self._serve(session, complete))
        self._active.add(task)
        task.add_done_callback(self._active.discard)

    async def _readable(self, channel):
        future = self._loop.create_future()
        fd = channel.fileno()
        def ready():
            if not future.done():
                future.set_result(None)
        self._loop.add_reader(fd, ready)
        try:
            await future
        finally:
            self._loop.remove_reader(fd)

    async def _authorize(self, session):
        # Acquire before submitting: no unbounded executor backlog. The
        # permit is returned only when the underlying callback really ends,
        # even when its awaiting session has timed out or been cancelled.
        await self._policy_slots.acquire()
        try:
            work = self._loop.run_in_executor(
                self._policy_pool, session.authorize,
                session.client_peer, session.upstream_peer, session.revision)
        except BaseException:
            self._policy_slots.release()
            raise
        def done(future):
            self._policy_slots.release()
            if not future.cancelled():
                future.exception()
        work.add_done_callback(done)
        return await asyncio.shield(work)

    async def _decision(self, session):
        # Watch for broker channel loss or unsolicited records even while a
        # slow policy callback is running. Treat either as ambiguous failure.
        policy = self._loop.create_task(self._authorize(session))
        readable = self._loop.create_task(self._readable(session.channel))
        try:
            done, _ = await asyncio.wait(
                (policy, readable), timeout=self._decision_timeout,
                return_when=asyncio.FIRST_COMPLETED)
            if readable in done or policy not in done:
                raise OSError("native egress authorization interrupted or timed out")
            session.reply(policy.result())
        finally:
            for task in (policy, readable):
                if not task.done():
                    task.cancel()
            await asyncio.gather(policy, readable, return_exceptions=True)

    async def _serve(self, session, complete):
        receipt = None
        task = asyncio.current_task()
        self._serving.add(task)
        try:
            while not self._closing:
                await asyncio.wait_for(self._readable(session.channel), self._control_timeout)
                try:
                    receipt = session.receive()
                except BlockingIOError:
                    LOG.debug("native control readiness consumed without a record")
                    continue
                if receipt is not None:
                    break
                await self._decision(session)
        except (Exception, asyncio.CancelledError):
            # Missing/invalid receipt is failure, not evidence of revocation
            # or delivery. Closing authority channel prevents continuation.
            receipt = None
        finally:
            self._serving.discard(task)
            try:
                session.close()
            except Exception as exc:
                # A failing close must not skip the owner's terminal callback
                # or permanently consume a broker admission permit. Do not
                # report a clean terminal receipt when cleanup is uncertain.
                receipt = None
                LOG.warning("native egress channel close failed (%s)", type(exc).__name__)
            try:
                await self._loop.run_in_executor(self._completion_pool, complete, receipt)
            except Exception:
                LOG.exception("native egress terminal cleanup failed")
            finally:
                self._slots.release()

    async def _drain(self):
        tasks = tuple(self._active)
        for task in tuple(self._serving):
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def close(self):
        """Stop admissions, close active channels and drain terminal callbacks."""
        with self._lock:
            if self._closing:
                return
            self._closing = True
        asyncio.run_coroutine_threadsafe(self._drain(), self._loop).result()
        # Drain the real workers before stopping the loop, including timed-out
        # callbacks; a caller must not use an unbounded authorization function.
        self._policy_pool.shutdown(wait=True)
        self._completion_pool.shutdown(wait=True)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()


class SetupPool:
    """Bounded connection setup workers, with no queued accepted sockets.

    A successful submission owns the worker permit until actual completion.
    A rejection leaves all socket and admission cleanup with the caller.
    """
    def __init__(self, workers):
        if type(workers) is not int or not 1 <= workers <= 4096:
            raise ValueError("invalid setup worker count")
        self._slots = threading.BoundedSemaphore(workers)
        self._lock = threading.Lock()
        self._closed = False
        self._share, self._sources = max(1, workers // 4), {}
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="egress-setup")

    def submit(self, prepare, *args, source=None):
        """One source has at most a quarter of the workers: its silent connections must not stop all others."""
        def release():
            self._slots.release()
            if source is not None:
                with self._lock:
                    left = self._sources.pop(source, 1) - 1
                    if left:
                        self._sources[source] = left

        with self._lock:
            if (self._closed or self._sources.get(source, 0) >= self._share
                    or not self._slots.acquire(blocking=False)):
                return False
            if source is not None:
                self._sources[source] = self._sources.get(source, 0) + 1
            def run():
                try:
                    prepare(*args)
                finally:
                    release()
        try:
            self._pool.submit(run)
        except Exception:
            release()
            return False
        return True

    def close(self):
        with self._lock:
            self._closed = True
        self._pool.shutdown(wait=True)


class NativeRelayBroker:
    """Source-level adapter; caller provisions the private worker channel.

    A False result means the caller retains terminal cleanup, but TCP socket
    ownership is always consumed. Never retry through a legacy relay.
    """
    def __init__(self, coordinator, connect_control, worker_uid, *, setup_workers=8,
                 worker_metrics=None):
        self.coordinator = coordinator
        self.connect_control = connect_control
        self.worker_uid = worker_uid
        self._worker_metrics = worker_metrics
        self.setup = SetupPool(setup_workers)
        self._metrics_lock = threading.Lock()
        self._metrics = dict.fromkeys((
            "handoff_attempted", "handoff_admitted", "handoff_rejected",
            "terminal_receipts", "terminal_missing", "relay_upstream_bytes",
            "relay_downstream_bytes", "http_response_attempted",
            "active_sessions", "peak_active_sessions",
            "native_accept_calls", "native_connect_calls", "native_client_hello_calls",
            "native_http_head_calls", "native_http_body_calls",
            "native_http_spool_calls", "native_http_send_calls",
        ), 0)

    def record_native_call(self, name):
        self._metric(**{name: 1})

    def runtime_snapshot(self):
        with self._metrics_lock:
            snapshot = dict(self._metrics)
        if self._worker_metrics is not None:
            snapshot.update(self._worker_metrics())
        return snapshot

    def _metric(self, **increments):
        with self._metrics_lock:
            for key, value in increments.items():
                self._metrics[key] += value

    def handoff(self, client, upstream, *, client_peer, upstream_peer,
                revision, authorize, complete, mode=0):
        import secrets
        from drlink_egress_handoff import BrokerSession, transfer
        channel = None
        broker = None
        owned = False
        self._metric(handoff_attempted=1, http_response_attempted=int(mode == 1))

        def measured_complete(receipt):
            if receipt is None:
                self._metric(terminal_missing=1, active_sessions=-1)
            else:
                self._metric(terminal_receipts=1, active_sessions=-1,
                    relay_upstream_bytes=receipt["upstream_bytes"],
                    relay_downstream_bytes=receipt["downstream_bytes"])
            complete(receipt)

        try:
            session_id = secrets.token_bytes(16)
            channel = self.connect_control()
            broker = BrokerSession(channel, worker_uid=self.worker_uid,
                session=session_id, revision=revision,
                client_peer=client_peer, upstream_peer=upstream_peer,
                authorize=authorize, mode=mode)
            transfer(channel, client, upstream, worker_uid=self.worker_uid,
                session=session_id, revision=revision,
                client_peer=client_peer, upstream_peer=upstream_peer, mode=mode)
            # The callback can finish before submit returns. Serialize its
            # terminal accounting with admission so active never goes negative.
            with self._metrics_lock:
                owned = self.coordinator.submit(broker, measured_complete)
                if owned:
                    self._metrics["handoff_admitted"] += 1
                    self._metrics["active_sessions"] += 1
                    self._metrics["peak_active_sessions"] = max(
                        self._metrics["peak_active_sessions"], self._metrics["active_sessions"])
            return owned
        except Exception:
            LOG.warning("native egress handoff failed closed")
            return False
        finally:
            if not owned:
                self._metric(handoff_rejected=1)
                try:
                    if broker is not None:
                        broker.close()
                    elif channel is not None:
                        channel.close()
                finally:
                    try:
                        client.close()
                    finally:
                        upstream.close()

    def close(self):
        try:
            self.setup.close()
        finally:
            self.coordinator.close()
