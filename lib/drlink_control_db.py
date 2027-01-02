#!/usr/bin/env python3
"""SQLite control-plane connection, schema, and migration ledger.

Authoritative path: /var/lib/drlink/drlink.db
Runtime JSON is derived state only.
"""
from __future__ import annotations

import json
import itertools
import logging
import os
import sqlite3
import threading
import time
from collections import deque
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote

SCHEMA_VERSION = 2
# Independent of the historical database schema/version: execution authority
# must not be downgraded to a service-account executor.
UEI_SECURITY_FLOOR = 2
APPLICATION_ID = 0x44524C4B  # 'DRLK'
DEFAULT_DB_REL = "var/lib/drlink/drlink.db"
BUSY_TIMEOUT_MS = 5000
READ_BUSY_TIMEOUT_MS = 500
_CONNECTION_WRITER_SAVEPOINT_IDS = itertools.count(1)


class ConnectionWriter:
    """Reentrant SQLite writer scope for schema and migration helpers."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    @contextmanager
    def batch(self):
        owns = not self.conn.in_transaction
        savepoint = None
        if owns:
            self.conn.execute("BEGIN IMMEDIATE")
        else:
            savepoint = "drlink_writer_%d" % next(_CONNECTION_WRITER_SAVEPOINT_IDS)
            self.conn.execute("SAVEPOINT " + savepoint)
        try:
            yield
            if owns:
                self.conn.execute("COMMIT")
            else:
                self.conn.execute("RELEASE SAVEPOINT " + savepoint)
        except BaseException as operation_error:
            rollback_error = None
            if savepoint is not None and self.conn.in_transaction:
                try:
                    self.conn.execute("ROLLBACK TO SAVEPOINT " + savepoint)
                    self.conn.execute("RELEASE SAVEPOINT " + savepoint)
                except sqlite3.Error as exc:
                    rollback_error = exc
            elif owns and self.conn.in_transaction:
                try:
                    self.conn.execute("ROLLBACK")
                except sqlite3.Error as exc:
                    rollback_error = exc
            if rollback_error is not None:
                failure = sqlite3.OperationalError(
                    "writer transaction rollback could not be confirmed"
                )
                if hasattr(failure, "add_note"):  # Python 3.11
                    failure.add_note("rollback error type: %s" % type(rollback_error).__name__)
                raise failure from operation_error
            raise


def execute_schema_script(conn: sqlite3.Connection, script: str) -> None:
    """Execute a static schema script without sqlite3.executescript's implicit COMMIT."""
    statement = ""
    with ConnectionWriter(conn).batch():
        for line in script.splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                if statement.strip():
                    conn.execute(statement)
                statement = ""
        if statement.strip():
            raise sqlite3.OperationalError("incomplete schema statement")

# Partial indexes (CREATE INDEX ... WHERE) need SQLite 3.8.0. Amazon Linux 2 ships 3.7.17,
# so on an older library the same uniqueness rule is enforced by BEFORE INSERT/UPDATE
# triggers that raise the same sqlite3.IntegrityError a unique index would.
PARTIAL_INDEX_MIN_SQLITE = (3, 8, 0)


def partial_indexes_supported() -> bool:
    return sqlite3.sqlite_version_info >= PARTIAL_INDEX_MIN_SQLITE


def ensure_partial_unique_index(
    conn: sqlite3.Connection,
    name: str,
    table: str,
    columns,
    where: str,
    *,
    native: Optional[bool] = None,
) -> str:
    """Create a partial UNIQUE index, or an equivalent trigger pair on SQLite < 3.8.

    ``columns`` is a sequence of ``(column, collation_or_None)``. ``where`` is a predicate
    over the row written as ``{r}column`` so it can be evaluated for the stored row
    (``{r}`` -> ``t.``), for the row being written (``{r}`` -> ``NEW.``) and for the index
    itself (``{r}`` -> empty). Returns ``"index"`` or ``"triggers"``.
    """
    if native is None:
        native = partial_indexes_supported()
    cols = list(columns)
    if native:
        listed = ", ".join(
            col if not collate else "%s COLLATE %s" % (col, collate) for col, collate in cols
        )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS %s ON %s(%s) WHERE %s"
            % (name, table, listed, where.format(r=""))
        )
        return "index"
    same = " AND ".join(
        "t.%s = NEW.%s%s" % (col, col, " COLLATE %s" % collate if collate else "")
        for col, collate in cols
    )
    message = "UNIQUE constraint failed: %s.%s" % (table, ", ".join(col for col, _ in cols))
    for event, extra in (("INSERT", ""), ("UPDATE", " AND t.rowid != OLD.rowid")):
        conn.execute(
            "CREATE TRIGGER IF NOT EXISTS %s_%s BEFORE %s ON %s WHEN %s BEGIN "
            "SELECT RAISE(ABORT, '%s') WHERE EXISTS "
            "(SELECT 1 FROM %s AS t WHERE %s AND %s%s); END"
            % (
                name,
                event.lower(),
                event,
                table,
                where.format(r="NEW."),
                message,
                table,
                same,
                where.format(r="t."),
                extra,
            )
        )
    return "triggers"


SUPPORTED_PRAGMAS = (
    ("foreign_keys", "ON"),
    ("journal_mode", "WAL"),
    ("synchronous", "FULL"),
    ("busy_timeout", str(BUSY_TIMEOUT_MS)),
    ("trusted_schema", "OFF"),
)


class Turns:
    """At most ``limit`` threads run a section at a time; the others wait in line.

    Requests of one process share one interpreter. SQLite calls hand it over at
    every statement, so thirty runnable threads spent more time on passing it on
    than on their work. ``first`` is for a section that ends work already begun:
    it goes before a section that starts new work. New work that has waited for
    ``OVERDUE_SECONDS`` gets every other place, so neither stops the other.
    ``pause()`` belongs around every wait for something that another request or
    process has to do. A section can still be held up inside, by a lock of
    another process. Then the others go on without it after a while.
    """

    OVERDUE_SECONDS = 1.0
    HELD_UP_SECONDS = {True: 1.0, False: 5.0}  # by ``first``

    def __init__(self, limit: int):
        self._free = max(1, int(limit))
        self._lock = threading.Lock()
        self._first = deque()
        self._later = deque()  # (time of arrival, gate)
        self._late_was_last = False
        self._held = threading.local()

    def _take(self, first):
        with self._lock:
            if self._free > 0:
                self._free -= 1
                return
            gate = threading.Lock()
            gate.acquire()
            line, place = self._first if first else self._later, (time.monotonic(), gate)
            line.append(place)
        # Opened by _give(), which hands its own place over.
        if gate.acquire(timeout=self.HELD_UP_SECONDS[bool(first)]):
            return
        with self._lock:
            if place in line:
                line.remove(place)
                self._free -= 1  # one more than the limit, until that one is back

    def _give(self):
        with self._lock:
            if self._free < 0:
                self._free += 1
                return
            late = bool(self._later) and (not self._first or (
                not self._late_was_last and time.monotonic()-self._later[0][0] >= self.OVERDUE_SECONDS))
            line = self._later if late else self._first
            self._late_was_last = late
            if line:
                line.popleft()[1].release()
            else:
                self._free += 1

    @contextmanager
    def turn(self, first=False):
        if getattr(self._held, "turn", False):
            yield
            return
        self._take(first)
        self._held.turn = True
        try:
            yield
        finally:
            self._held.turn = False
            self._give()

    @contextmanager
    def pause(self):
        if not getattr(self._held, "turn", False):
            yield
            return
        self._held.turn = False
        self._give()
        try:
            yield
        finally:
            self._take(True)
            self._held.turn = True


class ControlPlaneError(Exception):
    """User-facing control-plane failure."""


class NoOpMutation(ControlPlaneError):
    """A mutation writer found the desired state already current.

    Raised by a writer *before* it changes anything. `_mutate` rolls the open
    transaction back and records no revision, snapshot, audit row or runtime
    activation, then re-raises so the caller can return its current state.
    """


class SchemaTooNewError(ControlPlaneError):
    def __init__(self, found: int, supported: int):
        super().__init__(
            "Control DB schema %s is newer than this binary (supports %s). "
            "No changes were applied."
            % (found, supported)
        )
        self.found = found
        self.supported = supported


class DatabaseCorruptError(ControlPlaneError):
    def __init__(self, detail: str = ""):
        msg = "Control DB is corrupt or unreadable. Enforcement is fail-closed."
        if detail:
            msg = "%s %s" % (msg, detail)
        super().__init__(msg)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def resolve_root(root: Optional[str] = None) -> str:
    if root:
        return str(root)
    for key in (
        "FRP_DEPLOY_TEST_ROOT",
        "FRP_CTL_TEST_ROOT",
        "FRP_SERVER_TEST_ROOT",
        "DRLINK_TEST_ROOT",
    ):
        value = os.environ.get(key) or ""
        if value:
            return value
    return ""


def macos_agent_state_root(host_root: Path) -> Path:
    """macOS Agent files live under Application Support, not /etc/frp.

    ``FRP_MACOS_STATE_ROOT`` overrides the live host only. A staging root
    keeps its own Application Support tree.
    """
    host = Path(host_root)
    if str(host) in ("/", ""):
        env = str(os.environ.get("FRP_MACOS_STATE_ROOT") or "").strip()
        if env:
            return Path(env)
    return host / "Library/Application Support/drlink"


def macos_agent_markers(state: Path) -> bool:
    if (state / "client-state.json").is_file():
        return True
    return (state / "frpc.toml").is_file() and (state / "client-identity.key").is_file()


def select_live_control_db(host_root: Path) -> Path:
    """Pick the control DB for a live host.

    A macOS Agent keeps ``drlink.db`` under Application Support/state. Opening
    ``/var/lib/drlink/drlink.db`` there creates an empty database, so ``show
    status`` misses the installed Agent and can report Role Unknown.

    ``FRP_MACOS_STATE_ROOT`` is an explicit live-host override. When it points
    at a valid macOS Agent state tree, honor it before probing Linux role
    markers under ``/etc``; this also keeps non-root diagnostics/tests from
    failing on unreadable host paths.
    """
    host = Path(host_root)
    state = macos_agent_state_root(host)
    linux_db = host / DEFAULT_DB_REL
    mac_override = (
        str(host) in ("/", "")
        and bool(str(os.environ.get("FRP_MACOS_STATE_ROOT") or "").strip())
    )
    if mac_override and macos_agent_markers(state):
        return state / "state" / "drlink.db"

    def _is_file(path: Path) -> bool:
        try:
            return path.is_file()
        except OSError:
            return False

    if (
        macos_agent_markers(state)
        and not _is_file(host / "etc/frp/client-state.json")
        and not _is_file(host / "etc/drlink/config.json")
    ):
        return state / "state" / "drlink.db"
    return linux_db


def db_path(root: Optional[str] = None) -> Path:
    base = resolve_root(root)
    if base:
        return Path(base) / DEFAULT_DB_REL
    return select_live_control_db(Path("/"))


def deploy_root_from_db_path(db_file) -> str:
    """Return <ROOT> for <ROOT>/var/lib/drlink/drlink.db.

    Real filesystem: ``/var/lib/drlink/drlink.db`` → ``/``.
    Staging/test: ``/tmp/test-root/var/lib/drlink/drlink.db`` → ``/tmp/test-root``.
    macOS Agent: ``<ROOT>/Library/Application Support/drlink/state/drlink.db``.

    Do not walk a fixed number of parents: ``Path.parent`` × 3 on the real DB
    path stops at ``/var`` and would create ``/var/var/lib/drlink``.
    """
    path = Path(db_file)
    mac_tail = ("Library", "Application Support", "drlink", "state", "drlink.db")
    parts = path.parts
    if len(parts) >= len(mac_tail) and parts[-len(mac_tail) :] == mac_tail:
        prefix = parts[: -len(mac_tail)]
        if not prefix or prefix == ("/",):
            return "/"
        return str(Path(*prefix))
    rel_parts = Path(DEFAULT_DB_REL).parts
    if len(parts) >= len(rel_parts) and parts[-len(rel_parts) :] == rel_parts:
        prefix = parts[: -len(rel_parts)]
        if not prefix or prefix == ("/",):
            return "/"
        return str(Path(*prefix))
    parts_list = list(parts)
    for idx, part in enumerate(parts_list):
        if part != "var":
            continue
        if parts_list[idx : idx + len(rel_parts)] != list(rel_parts):
            continue
        prefix = parts_list[:idx]
        if not prefix or prefix == ["/"]:
            return "/"
        return str(Path(*prefix))
    raise ControlPlaneError(
        "cannot derive deploy root from control db path %s" % path
    )


def runtime_dir(root: Optional[str] = None) -> Path:
    return db_path(root).parent / "runtime"


SCHEMA_SQL = r"""
CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at TEXT NOT NULL
);

CREATE TABLE system_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE config_revisions (
  revision INTEGER PRIMARY KEY,
  actor TEXT NOT NULL,
  command TEXT NOT NULL,
  created_at TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT ''
);

CREATE TABLE revision_snapshots (
  revision INTEGER PRIMARY KEY,
  snapshot_json TEXT NOT NULL,
  FOREIGN KEY (revision) REFERENCES config_revisions(revision)
);

CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  revision INTEGER,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  operation TEXT NOT NULL,
  before_summary TEXT,
  after_summary TEXT,
  impact_summary TEXT,
  result TEXT NOT NULL,
  FOREIGN KEY (revision) REFERENCES config_revisions(revision)
);

CREATE TABLE runtime_generations (
  plane TEXT PRIMARY KEY,
  db_revision INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  status TEXT NOT NULL,
  artifact_path TEXT,
  activated_at TEXT,
  error TEXT
);

CREATE TABLE objects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  type TEXT NOT NULL,
  origin TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  orphan_reason TEXT,
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE object_values (
  object_id TEXT NOT NULL,
  value TEXT NOT NULL,
  normalized TEXT NOT NULL,
  PRIMARY KEY (object_id, value),
  FOREIGN KEY (object_id) REFERENCES objects(id) ON DELETE CASCADE
);

CREATE TABLE object_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE object_group_members (
  group_id TEXT NOT NULL,
  member_kind TEXT NOT NULL,
  member_id TEXT NOT NULL,
  PRIMARY KEY (group_id, member_kind, member_id),
  FOREIGN KEY (group_id) REFERENCES object_groups(id) ON DELETE CASCADE
);

CREATE TABLE clients (
  id TEXT PRIMARY KEY,
  label TEXT,
  description TEXT,
  hostname TEXT,
  status TEXT NOT NULL DEFAULT 'connected',
  trust_status TEXT NOT NULL DEFAULT 'trusted',
  connected INTEGER NOT NULL DEFAULT 0,
  last_seen TEXT,
  agent_heartbeat_at TEXT,
  agent_lifecycle_state TEXT NOT NULL DEFAULT 'registered',
  ai_executor_platform TEXT NOT NULL DEFAULT 'posix',
  ai_execution_version INTEGER NOT NULL DEFAULT 0,
  ai_execution_profile_json TEXT,
  ai_execution_enrollment TEXT,
  ai_execution_worker TEXT,
  ai_execution_epoch INTEGER NOT NULL DEFAULT 0,
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE managed_endpoints (
  id TEXT PRIMARY KEY,
  object_id TEXT NOT NULL UNIQUE,
  client_id TEXT,
  FOREIGN KEY (object_id) REFERENCES objects(id),
  FOREIGN KEY (client_id) REFERENCES clients(id)
);

CREATE TABLE endpoint_addresses (
  endpoint_object_id TEXT NOT NULL,
  address TEXT NOT NULL,
  address_family TEXT NOT NULL,
  interface_name TEXT,
  scope TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (endpoint_object_id, address),
  FOREIGN KEY (endpoint_object_id) REFERENCES objects(id) ON DELETE CASCADE
);

CREATE TABLE client_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE client_group_members (
  group_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  PRIMARY KEY (group_id, client_id),
  FOREIGN KEY (group_id) REFERENCES client_groups(id) ON DELETE CASCADE,
  FOREIGN KEY (client_id) REFERENCES clients(id)
);

CREATE TABLE client_tags (
  client_id TEXT NOT NULL,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (client_id, key),
  FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
);

CREATE TABLE published_services (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  name TEXT NOT NULL,
  service_type TEXT NOT NULL,
  target_mode TEXT NOT NULL,
  target_host TEXT NOT NULL,
  target_port INTEGER NOT NULL,
  public_port INTEGER,
  enabled INTEGER NOT NULL DEFAULT 1,
  released INTEGER NOT NULL DEFAULT 0,
  preset_name TEXT,
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (client_id, name),
  FOREIGN KEY (client_id) REFERENCES clients(id)
);

CREATE TABLE service_presets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  service_type TEXT,
  target_mode TEXT,
  target_port INTEGER,
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE port_reservations (
  public_port INTEGER PRIMARY KEY,
  client_id TEXT,
  service_id TEXT,
  service_name TEXT,
  released INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE policy_rules (
  id TEXT PRIMARY KEY,
  plane TEXT NOT NULL,
  name TEXT NOT NULL COLLATE NOCASE,
  position INTEGER NOT NULL,
  action TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  description TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (plane, name)
);

CREATE TABLE rule_sources (
  rule_id TEXT NOT NULL,
  ref_kind TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  PRIMARY KEY (rule_id, ref_kind, ref_id),
  FOREIGN KEY (rule_id) REFERENCES policy_rules(id) ON DELETE CASCADE
);

CREATE TABLE rule_destinations (
  rule_id TEXT NOT NULL,
  ref_kind TEXT NOT NULL,
  ref_id TEXT NOT NULL,
  PRIMARY KEY (rule_id, ref_kind, ref_id),
  FOREIGN KEY (rule_id) REFERENCES policy_rules(id) ON DELETE CASCADE
);

CREATE TABLE rule_services (
  rule_id TEXT NOT NULL,
  protocol TEXT NOT NULL,
  port INTEGER NOT NULL,
  PRIMARY KEY (rule_id, protocol, port),
  FOREIGN KEY (rule_id) REFERENCES policy_rules(id) ON DELETE CASCADE
);

CREATE TABLE enrollments (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  secret_ref TEXT
);

CREATE TABLE fixed_tcp (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  listen_port INTEGER,
  dest_host TEXT,
  dest_port INTEGER,
  destination_object_id TEXT,
  enabled INTEGER NOT NULL DEFAULT 0,
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (destination_object_id) REFERENCES objects(id)
);

CREATE TABLE ai_principals (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0,
  credential_hash TEXT,
  credential_fingerprint TEXT,
  credential_status TEXT NOT NULL DEFAULT 'none',
  last_seen TEXT,
  auth_mode TEXT NOT NULL DEFAULT 'static-bearer',
  oauth_issuer TEXT NOT NULL DEFAULT '',
  oauth_subject TEXT NOT NULL DEFAULT '',
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE ai_access_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  principal_id TEXT,
  position INTEGER NOT NULL,
  action TEXT NOT NULL DEFAULT 'allow',
  enabled INTEGER NOT NULL DEFAULT 0,
  description TEXT NOT NULL DEFAULT '',
  exec_timeout INTEGER,
  row_version INTEGER NOT NULL DEFAULT 1,
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);

CREATE TABLE ai_rule_targets (
  rule_id TEXT NOT NULL,
  target_kind TEXT NOT NULL,
  target_id TEXT NOT NULL,
  PRIMARY KEY (rule_id, target_kind, target_id),
  FOREIGN KEY (rule_id) REFERENCES ai_access_rules(id) ON DELETE CASCADE
);

CREATE TABLE ai_rule_capabilities (
  rule_id TEXT NOT NULL,
  capability TEXT NOT NULL,
  PRIMARY KEY (rule_id, capability),
  FOREIGN KEY (rule_id) REFERENCES ai_access_rules(id) ON DELETE CASCADE
);

CREATE TABLE ai_path_scopes (
  rule_id TEXT NOT NULL,
  pattern TEXT NOT NULL,
  PRIMARY KEY (rule_id, pattern),
  FOREIGN KEY (rule_id) REFERENCES ai_access_rules(id) ON DELETE CASCADE
);

-- ai_exec_constraints and ai_sessions are no longer written or read. They stay in schema 2 because
-- an earlier build that a rollback returns to still writes them; the next schema version drops them.
CREATE TABLE ai_exec_constraints (
  rule_id TEXT PRIMARY KEY,
  timeout_seconds INTEGER,
  FOREIGN KEY (rule_id) REFERENCES ai_access_rules(id) ON DELETE CASCADE
);

CREATE TABLE ai_sessions (
  id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  credential_fingerprint TEXT,
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);

CREATE TABLE ai_oauth_clients (
  client_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  redirect_uris TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access',
  created_at TEXT NOT NULL,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);

CREATE TABLE ai_oauth_codes (
  code_hash TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access',
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);

CREATE TABLE ai_oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  client_id TEXT,
  resource TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  fingerprint TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);

CREATE TABLE ai_oauth_pending (
  id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access',
  state TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  completion_token TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at TEXT NOT NULL DEFAULT '',
  decision_at TEXT NOT NULL DEFAULT '',
  consumed_at TEXT NOT NULL DEFAULT '',
  code_plain TEXT NOT NULL DEFAULT '',
  source_addr TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);

CREATE TABLE ai_activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT NOT NULL,
  principal_id TEXT,
  principal_name TEXT,
  endpoint_id TEXT,
  endpoint_name TEXT,
  capability TEXT NOT NULL,
  matched_rule TEXT,
  result TEXT NOT NULL,
  duration_ms INTEGER,
  revision INTEGER,
  operand_summary TEXT,
  correlation_id TEXT,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);

CREATE TABLE ai_jobs (
  id TEXT PRIMARY KEY,
  principal_id TEXT,
  endpoint_object_id TEXT,
  capability TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  authz_snapshot_version INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  result_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  timeout_seconds INTEGER,
  client_id TEXT,
  deadline_at TEXT,
  claim_token TEXT,
  attempt_id TEXT,
  uei_lease_sequence INTEGER NOT NULL DEFAULT 0,
  uei_lease_until TEXT,
  uei_lease_revoked INTEGER NOT NULL DEFAULT 0,
  claimed_at TEXT,
  correlation_id TEXT,
  enqueued_ms INTEGER,
  queue_ms INTEGER,
  run_ms INTEGER,
  total_ms INTEGER
);

-- Server-side Managed Host long-job reservations. ai_jobs contains transport
-- attempts and cannot be used as an active-job count because completed jobs
-- remain there for recovery/audit. A reservation is released only after a
-- terminal Agent state is observed or a definite pre-start rejection occurs.
CREATE TABLE IF NOT EXISTS managed_job_reservations (
  job_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  terminal_state TEXT
);
CREATE INDEX IF NOT EXISTS idx_managed_job_reservations_principal
  ON managed_job_reservations(principal_id, expires_at, terminal_state);
CREATE INDEX IF NOT EXISTS idx_managed_job_reservations_client
  ON managed_job_reservations(client_id, expires_at, terminal_state);

CREATE INDEX IF NOT EXISTS idx_ai_jobs_claim
  ON ai_jobs(status, client_id, created_at);

CREATE INDEX idx_objects_type ON objects(type);
CREATE INDEX idx_policy_plane_pos ON policy_rules(plane, position);
CREATE INDEX idx_ai_rules_pos ON ai_access_rules(position);
CREATE INDEX idx_ai_activity_principal ON ai_activity(principal_name, timestamp);
CREATE INDEX idx_audit_revision ON audit_events(revision);
"""


def _apply_trusted_schema_off(conn: sqlite3.Connection) -> None:
    """Disable trusted schema where the linked SQLite version supports it."""
    if sqlite3.sqlite_version_info < (3, 31, 0):
        return
    conn.execute("PRAGMA trusted_schema = OFF")


def _apply_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = FULL")
    conn.execute("PRAGMA busy_timeout = %s" % BUSY_TIMEOUT_MS)
    _apply_trusted_schema_off(conn)
    conn.execute("PRAGMA application_id = %s" % APPLICATION_ID)


def current_schema_version(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
    ).fetchone()
    if not row:
        return 0
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    return int(row[0] or 0)


def _floor_constant_from_bytes(raw, name="UEI_SECURITY_FLOOR"):
    import ast
    try:
        tree=ast.parse(raw.decode("utf-8"))
        values=[node.value.value for node in tree.body if isinstance(node,ast.Assign)
            and len(node.targets)==1 and isinstance(node.targets[0],ast.Name)
            and node.targets[0].id==name and isinstance(node.value,ast.Constant)]
        return values[0] if len(values)==1 and type(values[0]) is int else 0
    except (ValueError,SyntaxError,UnicodeError):
        return 0


def payload_floor_constant(path, name="UEI_SECURITY_FLOOR"):
    """Inspect a verified staged payload as data; never import candidate code."""
    try:
        if path.is_symlink() or not path.is_file():return 0
        with path.open("rb") as stream:raw=stream.read(8*1024*1024+1)
        return _floor_constant_from_bytes(raw,name) if len(raw)<=8*1024*1024 else 0
    except OSError:return 0


def execution_candidate_members(candidate, names, *, bundle=False):
    """Inspect only exact generated payload members before invoking a candidate.

    The caller already verified artifact SHA/provenance. This is compatibility,
    not a substitute for authenticity or protection from arbitrary root code.
    The generated heredoc encoding is parsed as data; no shell is evaluated.
    """
    import base64,binascii
    names=set(names);found={}
    candidate=Path(candidate)
    if not bundle:
        for name in names:
            path=candidate/name
            if path.is_symlink() or not path.is_file():continue
            with path.open("rb") as stream:raw=stream.read(8*1024*1024+1)
            if len(raw)>8*1024*1024:raise ControlPlaneError("UEI candidate member too large")
            found[name]=raw
        return found
    headers={prefix+b' >"$TMP/'+name.encode("ascii")+b'" <<'+b"'B64'":name
             for name in names for prefix in (b"base64 -d",b"_frp_b64d")}
    if candidate.is_symlink() or not candidate.is_file():
        raise ControlPlaneError("Unsafe candidate bootstrap")
    member=None;pieces=[];size=0
    with candidate.open("rb") as stream:
        while True:
            line=stream.readline(65537)
            if not line:break
            if len(line)>65536:raise ControlPlaneError("Unsupported bootstrap line")
            line=line.rstrip(b"\r\n")
            if member is not None:
                if line==b"B64":
                    try:found[member]=base64.b64decode(b"".join(pieces),validate=True)
                    except binascii.Error as exc:raise ControlPlaneError("Invalid candidate member") from exc
                    member=None;pieces=[];size=0
                else:
                    size+=len(line)
                    if size>12*1024*1024:raise ControlPlaneError("UEI candidate member too large")
                    pieces.append(line)
                continue
            name=headers.get(line)
            if name is not None:
                if name in found:raise ControlPlaneError("Duplicate candidate execution member")
                member=name
        if member is not None:raise ControlPlaneError("Incomplete candidate execution member")
    return found


def assert_execution_candidate_contract(candidate, role, *, bundle=False):
    if role not in ("server","agent"):raise ControlPlaneError("Unknown candidate role")
    modules=("lib/drlink_control_db.py","lib/drlink_mcp_control.py") if role=="server" else (
        "lib/drlink_v24_runtime.py","lib/drlink_ai_agent.py")
    unit="server/drlink-mcp-bridge.service"
    names=(*modules,unit) if role=="server" else modules
    members=execution_candidate_members(candidate,names,bundle=bundle)
    compatible=all(_floor_constant_from_bytes(members.get(name,b""))>=UEI_SECURITY_FLOOR for name in modules)
    if role=="server":
        directives=set(members.get(unit,b"").splitlines())
        compatible=compatible and {b"Type=notify",b"NotifyAccess=main",b"WatchdogSec=6s",
            b"Environment=DRLINK_MCP_NATIVE_OWNER_UNIT=drlink-mcp-bridge.service"}<=directives
    if not compatible:
        raise ControlPlaneError("UEI_SECURITY_FLOOR: incompatible candidate before bootstrap execution")



def has_uei_execution_state(conn: sqlite3.Connection) -> bool:
    """Detect retained UEI authority/history, without migrating or writing a DB.

    The mere presence of additive schema columns is not a negotiated floor.
    A reported withdrawal still has a nonzero version/epoch, and negotiation
    retains ``uei_security_floor`` for the time after a host or Rule is removed.
    Job reservations prove nothing: earlier releases write them as well.
    """
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='system_meta'").fetchone():
        if conn.execute("SELECT 1 FROM system_meta WHERE key='uei_security_floor'").fetchone():return True
    return _has_uei_authority(conn)


def uei_floor_unused(conn: sqlite3.Connection) -> bool:
    """True while this release has only switched unapproved execution off.

    No host, Rule or job carries an approval and none ever did, and no exception
    was withdrawn or has expired since, so undoing the upgrade loses no owner
    decision. The mark goes with the first approval and never comes back.
    """
    if conn.execute("SELECT 1 FROM system_meta WHERE key='uei_floor_unused'").fetchone() is None:return False
    if conn.execute("SELECT 1 FROM sqlite_master WHERE name='ai_execution_exceptions'").fetchone() and conn.execute(
            "SELECT 1 FROM ai_execution_exceptions WHERE withdrawn_at IS NOT NULL OR expires_at<=?",
            (utc_now_iso(),)).fetchone():return False
    return not _has_uei_authority(conn)


def _has_uei_authority(conn: sqlite3.Connection) -> bool:
    for table,columns in (
        ("clients",("ai_execution_version","ai_execution_epoch","ai_execution_profile_json",
                    "ai_execution_enrollment","ai_execution_worker")),
        ("ai_jobs",("uei_lease_sequence","uei_lease_until","uei_lease_revoked")),
    ):
        available={row[1] for row in conn.execute("PRAGMA table_info("+table+")")}
        predicates=[]
        for column in columns:
            if column not in available:continue
            if column in ("ai_execution_version","ai_execution_epoch","uei_lease_sequence","uei_lease_revoked"):
                predicates.append(column+" != 0")
            else:predicates.append(column+" IS NOT NULL")
        if predicates and conn.execute("SELECT 1 FROM "+table+" WHERE "+" OR ".join(predicates)+" LIMIT 1").fetchone():
            return True
    cols={row[1] for row in conn.execute("PRAGMA table_info(ai_policy_rules)")}
    if {"execution_json","destination_ref_kind"}<=cols:
        for kind,raw in conn.execute("SELECT destination_ref_kind,execution_json FROM ai_policy_rules WHERE execution_json IS NOT NULL"):
            if kind!="server":return True
            try:
                binding=json.loads(raw)
                if not isinstance(binding,dict) or set(binding)!={"default","accounts"}:return True
            except (ValueError,TypeError):return True
    return False


def retain_uei_security_floor(conn: sqlite3.Connection) -> None:
    """Once authority is negotiated, retain the compatibility floor even after
    the last Rule/host/job is removed. Caller owns the existing transaction."""
    with ConnectionWriter(conn).batch():
        prior=conn.execute("SELECT value FROM system_meta WHERE key='uei_security_floor'").fetchone()
        if prior is not None and (not str(prior[0]).isdigit() or int(prior[0])>UEI_SECURITY_FLOOR):
            raise ControlPlaneError("Unsupported retained execution security floor")
        conn.execute("INSERT OR REPLACE INTO system_meta(key,value) VALUES ('uei_security_floor',?)",
                     (str(UEI_SECURITY_FLOOR),))
        conn.execute("DELETE FROM system_meta WHERE key='uei_floor_unused'")


AGENT_PLATFORM_KEY = "agent_platform:"
# system_meta key + client id: whether that host has an approval for AI operations and why it refuses one.
AGENT_EXECUTION_KEY = "agent_execution:"
EXECUTION_EXCEPTION_MAX_DAYS = 14
EXECUTION_EXCEPTIONS_SQL = """
CREATE TABLE IF NOT EXISTS ai_execution_exceptions (
  client_id TEXT PRIMARY KEY,
  account TEXT NOT NULL,
  permissions_json TEXT NOT NULL,
  approved_by TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  withdrawn_at TEXT
);
"""


# What an administrator of this Server decided about the accounts that AI operations use on a host.
# One row for each host; ``policy_json`` NULL is a withdrawal. ``serial`` only grows, and ``policy_id`` is
# also the generation of the approval that the Agent then keeps, so what runs there can be compared with it.
EXECUTION_POLICIES_SQL = """
CREATE TABLE IF NOT EXISTS ai_execution_policies (
  client_id TEXT PRIMARY KEY,
  serial INTEGER NOT NULL,
  policy_id TEXT NOT NULL,
  enrollment TEXT NOT NULL,
  policy_json TEXT,
  decided_by TEXT NOT NULL,
  decided_at TEXT NOT NULL
);
"""


def agent_execution_details(conn: sqlite3.Connection, client_id: str) -> dict:
    """What the Agent said about AI execution with its last signed heartbeat."""
    row=conn.execute("SELECT value FROM system_meta WHERE key=?",(AGENT_EXECUTION_KEY+client_id,)).fetchone()
    return json.loads(row[0]) if row else {}


def execution_policy(conn: sqlite3.Connection, client_id: str) -> Optional[dict]:
    """The decision of this Server about one host, or None when it never made one."""
    try:
        row=conn.execute("SELECT serial,policy_id,enrollment,policy_json,decided_by,decided_at FROM ai_execution_policies "
                         "WHERE client_id=?",(client_id,)).fetchone()
    except sqlite3.OperationalError:
        # Read before the first start of this release: nothing was decided in a database without the table.
        if conn.execute("SELECT 1 FROM sqlite_master WHERE name='ai_execution_policies'").fetchone():raise
        return None
    if row is None:return None
    return {"serial":row[0],"id":row[1],"enrollment":row[2],"policy":json.loads(row[3]) if row[3] else None,
            "decided_by":row[4],"decided_at":row[5]}


# A release that keeps to the decisions in ai_execution_policies says so here; its payload is read as data.
EXECUTION_DECISIONS = 1


def unsettled_execution_decisions(conn: sqlite3.Connection) -> list[str]:
    """Hosts that have not carried out the present decision. An earlier release knows none of these decisions
    and accepts what the host still has, so it may take over only when this is empty."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='ai_execution_policies'").fetchone():return []
    found=[]
    for client_id,label in conn.execute("SELECT p.client_id,COALESCE(NULLIF(c.label,''),c.id,p.client_id) FROM ai_execution_policies p "
                                        "LEFT JOIN clients c ON c.id=p.client_id ORDER BY 2").fetchall():
        decision,managed=execution_policy(conn,client_id),agent_execution_details(conn,client_id).get("managed") or {}
        answer=managed.get("policy") or {}
        done=("applied","refused","blocked") if decision["policy"] else ("withdrawn","blocked")
        if (managed.get("enrollment"),answer.get("id"))!=(decision["enrollment"],decision["id"]) or answer.get("state") not in done:
            found.append(str(label))
    return found


def execution_policy_message(conn: sqlite3.Connection, client_id: str) -> Optional[dict]:
    """The decision as the signed answer to a heartbeat of this host carries it, or None when nothing is open.

    It names the host and the enrollment it was made for, so an Agent can tell a decision for another one.
    """
    managed=agent_execution_details(conn,client_id).get("managed")
    decision=execution_policy(conn,client_id)
    if managed is None or decision is None or managed["enrollment"]!=decision["enrollment"]:return None
    known=managed.get("policy") or {}
    settled=(known.get("state")=="applied" and managed.get("generation")==decision["id"] if decision["policy"]
             else known.get("state")=="withdrawn")
    if (known.get("serial"),known.get("id"))==(decision["serial"],decision["id"]) and settled:
        return None
    return {"version":1,"host":client_id,"enrollment":decision["enrollment"],"serial":decision["serial"],
            "id":decision["id"],"policy":decision["policy"]}


def execution_policy_refusal(conn: sqlite3.Connection, client_id: str, generation: Optional[str]) -> Optional[str]:
    """Why the approval that a host reports does not count here, or None.

    ``generation`` names the approval that the Agent runs with. An approval made on the host before this
    Server managed it goes on until the Server decides. From then on only the present decision counts: a
    withdrawal or a change ends the older one here at once, before the Agent has heard of it.
    """
    managed=agent_execution_details(conn,client_id).get("managed")
    decision=execution_policy(conn,client_id)
    if managed is not None and managed.get("blocked"):
        return "AI execution is blocked on this host by its own administrator"
    if decision is None:
        known=(managed or {}).get("policy") or {}
        return ("This Server has no record of the approval on this host. Approve it again"
                if generation is not None and known.get("id")==generation else None)
    if managed is not None and managed.get("enrollment")!=decision["enrollment"]:
        return "This host was enrolled again after its AI execution was approved. Approve it again"
    if decision["policy"] is None:
        return "AI execution on this host was withdrawn on this Server"
    if generation!=decision["id"]:
        return "The Agent has not applied the present approval of this Server"
    return None


def execution_exception(conn: sqlite3.Connection, client_id: str, now: Optional[str] = None) -> Optional[dict]:
    """The exception that is in force for a host whose Agent knows no approvals, or None.

    An administrator named the host, the account, the permissions and the end. It
    belongs to the enrollment it was approved for and to a clock that runs forward.
    """
    row=conn.execute(
        "SELECT e.account,e.permissions_json,e.approved_at,e.expires_at FROM ai_execution_exceptions e "
        "JOIN clients c ON c.id=e.client_id WHERE e.client_id=? AND e.withdrawn_at IS NULL AND e.approved_at<=? "
        "AND e.expires_at>? AND c.created_at<=e.approved_at AND c.ai_execution_version=0",
        (client_id,now or utc_now_iso(),now or utc_now_iso())).fetchone()
    if row is None:return None
    return {"account":row[0],"permissions":json.loads(row[1]),"approved_at":row[2],"expires_at":row[3]}


def uei_legacy_disabled(conn: sqlite3.Connection, client_id: Optional[str] = None,
                        permission: Optional[str] = None) -> bool:
    """True when nothing may run without an approval: on this Server or, with ``client_id``, on that host.

    An approval is one of three: the execution accounts approved on the host (the
    account-bound protocol, not this one), the protected local profile of a Windows
    host, which that host checks for each job, or an exception (execution_exception).
    """
    if conn.execute("SELECT 1 FROM system_meta WHERE key IN ('uei_global_cutover','uei_recovery_epoch')").fetchone() is None:
        return False
    if client_id is None:return True
    host=conn.execute("SELECT ai_execution_version,ai_executor_platform FROM clients WHERE id=?",(client_id,)).fetchone()
    if host is None or host[0]!=0:return True
    if host[1]=="windows":return False
    exception=execution_exception(conn,client_id)
    return exception is None or (permission is not None and permission not in exception["permissions"])


def undo_unused_uei_cutover(conn: sqlite3.Connection) -> bool:
    """Forget a cutover nobody built on, when an older release takes the database back."""
    with ConnectionWriter(conn).batch():
        if not uei_floor_unused(conn):return False
        conn.execute("DELETE FROM system_meta WHERE key IN "
                     "('uei_global_cutover','uei_security_floor','uei_floor_unused')")
        if "execution_carried" in {row[1] for row in conn.execute("PRAGMA table_info(ai_policy_rules)")}:
            conn.execute("UPDATE ai_policy_rules SET execution_carried=0")
    return True


def activate_uei_global_cutover(conn: sqlite3.Connection) -> None:
    """Only the verified Native owner startup calls this, in the existing
    writer transaction. From here on nothing starts without an approval.

    A Rule from before keeps its grant: once a host has approved accounts, the
    Rule means that host's nonadministrative default, until somebody edits whom,
    where or what it allows. Waiting jobs without an approval end here; one that
    already runs ends by its own deadline and may still report its result.
    """
    with ConnectionWriter(conn).batch():
        if uei_legacy_disabled(conn):
            if not uei_floor_unused(conn):retain_uei_security_floor(conn)
            return
        first_authority=not has_uei_execution_state(conn)
        retain_uei_security_floor(conn)
        conn.execute("INSERT INTO system_meta(key,value) VALUES ('uei_global_cutover',?)",(str(UEI_SECURITY_FLOOR),))
        if first_authority:
            conn.execute("INSERT INTO system_meta(key,value) VALUES ('uei_floor_unused','1')")
        conn.execute("UPDATE ai_policy_rules SET execution_carried=1 "
                     "WHERE execution_json IS NULL AND destination_ref_kind!='server'")
        import drlink_transitions
        for row in conn.execute("SELECT id,client_id,payload_json FROM ai_jobs WHERE status='queued'").fetchall():
            try:bound=isinstance(json.loads(row[2]).get("authz",{}).get("execution"),dict)
            except (ValueError,TypeError,AttributeError):bound=False
            if not bound and uei_legacy_disabled(conn,row[1]):
                drlink_transitions.transition(conn,"ai_jobs",row[0],frm="queued",to="expired",owner_id=row[1],updates={
                    "updated_at":utc_now_iso(),
                    "result_json":json.dumps({"error":"This host has no execution approval"})})


def uei_recovery_epoch(conn: sqlite3.Connection):
    row=conn.execute("SELECT value FROM system_meta WHERE key='uei_recovery_epoch'").fetchone()
    return row[0] if row else None


def execution_maintenance_pending(root=None):
    """The existing durable Server transaction marker fences AI admission.
    Network and enrollment operations do not use this guard."""
    marker=Path(root or "/")/"var/lib/drlink/server-update-pending.json"
    try:marker.lstat()
    except FileNotFoundError:return False
    return True


def integrity_check(conn: sqlite3.Connection) -> None:
    row = conn.execute("PRAGMA integrity_check").fetchone()
    if not row or str(row[0]).lower() != "ok":
        raise DatabaseCorruptError(str(row[0]) if row else "integrity_check failed")
    fk = conn.execute("PRAGMA foreign_key_check").fetchall()
    if fk:
        raise DatabaseCorruptError("foreign key check failed (%s rows)" % len(fk))


# Records of work already done. No access decision reads them, and they are
# what makes a control DB large. A table missing here is verified, so a new
# table is covered until it is deliberately listed.
HISTORY_TABLES = frozenset({
    "ai_activity", "ai_job_requests", "ai_jobs", "audit_events", "managed_job_reservations", "revision_snapshots",
})


def decision_integrity_check(conn: sqlite3.Connection) -> None:
    """Verify everything an access decision can read, whatever the history size.

    Every table outside HISTORY_TABLES is checked with its indexes, constraints
    and foreign keys. Damage confined to stored history cannot change a
    decision; ``integrity_check`` still reports it to diagnostics, migration,
    backup and restore.
    """
    tables = [row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")]
    if not tables:
        raise DatabaseCorruptError("control DB has no schema")
    scoped = sqlite3.sqlite_version_info >= (3, 33, 0)
    if not scoped:
        # Table-scoped verification does not exist there: check the whole file.
        integrity_check(conn)
    for name in tables if scoped else ():
        if name in HISTORY_TABLES:
            continue
        quoted = '"%s"' % str(name).replace('"', '""')
        row = conn.execute("PRAGMA integrity_check(%s)" % quoted).fetchone()
        if not row or str(row[0]).lower() != "ok":
            raise DatabaseCorruptError(str(row[0]) if row else "integrity_check failed")
        if conn.execute("PRAGMA foreign_key_check(%s)" % quoted).fetchone():
            raise DatabaseCorruptError("foreign key check failed (%s)" % name)
    if "access_policies" in tables:
        blocked = [ref for ref in unresolved_references(conn) if ref["widens"]]
        if blocked:
            raise DatabaseCorruptError("rule %(rule)s has a %(part)s that no longer exists" % blocked[0])


def unresolved_references(conn: sqlite3.Connection) -> list:
    """Remote Access Rule references that point at nothing.

    These columns name one of two tables, so no foreign key covers them. In a
    WHITELIST such a reference matches nobody and can only narrow access. In a
    BLACKLIST it would let through what the Rule was written to stop, so there
    ``widens`` is true and no decision may be made from this database.
    """
    row = conn.execute("SELECT mode, enforcement FROM access_policies WHERE plane='remote'").fetchone()
    widens = bool(row) and str(row[0] or "").lower() == "blacklist" and str(row[1] or "").lower() not in ("disabled", "bypassed")
    found = []
    for part, table, one, many in (
            ("source", "rule_sources", "objects", "object_groups"),
            ("destination", "rule_destinations", "objects", "object_groups"),
            ("service", "rule_service_refs", "service_objects", "service_groups")):
        found += [(row[0], part) for row in conn.execute(
            "SELECT r.name FROM %s x JOIN policy_rules r ON r.id=x.rule_id WHERE r.plane='remote' AND r.enabled "
            "AND NOT EXISTS (SELECT 1 FROM %s o WHERE o.id=x.ref_id AND x.ref_kind IN ('object','service_object')) "
            "AND NOT EXISTS (SELECT 1 FROM %s g WHERE g.id=x.ref_id AND x.ref_kind IN ('group','object_group','service_group'))"
            % (table, one, many))]
    found += [(row[0], "group member") for row in conn.execute(
        "SELECT g.name FROM object_group_members m JOIN object_groups g ON g.id=m.group_id "
        "WHERE m.member_kind='object' AND NOT EXISTS (SELECT 1 FROM objects o WHERE o.id=m.member_id) "
        "OR m.member_kind!='object' AND NOT EXISTS (SELECT 1 FROM object_groups o WHERE o.id=m.member_id)")]
    return [{"rule": name, "part": part, "widens": widens} for name, part in found]


@contextmanager
def _connection_setup(conn):
    """Transfer connection ownership only after every setup check succeeds."""
    try:
        yield conn
    except BaseException as failure:
        try:
            conn.close()
        except sqlite3.Error as close_error:
            # Preserve the original setup failure; make cleanup uncertainty
            # visible without disclosing database contents or replacing it.
            if hasattr(failure, "add_note"):  # Python 3.11
                failure.add_note("SQLite connection close failed: " + type(close_error).__name__)
        raise


def connect(path: Optional[Path] = None, root: Optional[str] = None, *, create: bool = True) -> sqlite3.Connection:
    target = Path(path) if path else db_path(root)
    if create:
        target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists() and not create:
        raise ControlPlaneError("Control DB does not exist: %s" % target)
    uri = "file:%s" % target
    conn = sqlite3.connect(
        uri, uri=True, isolation_level=None, timeout=BUSY_TIMEOUT_MS / 1000.0,
        check_same_thread=False, factory=MarkableConnection
    )
    with _connection_setup(conn):
        conn.row_factory = sqlite3.Row
        _apply_pragmas(conn)
        try:
            found = current_schema_version(conn) if target.exists() else 0
        except sqlite3.DatabaseError as exc:
            raise DatabaseCorruptError(str(exc)) from exc
        if found > SCHEMA_VERSION:
            raise SchemaTooNewError(found, SCHEMA_VERSION)
    return conn


def connect_read_only(
    path: Optional[Path] = None,
    root: Optional[str] = None,
) -> sqlite3.Connection:
    """Open the authoritative DB without renegotiating write-affecting PRAGMAs.

    Public show/test/diff paths must not wait for the writer slot merely because
    a new SQLite connection is being initialized. The URI is mode=ro and
    query_only is enabled as a second fail-closed guard.
    """
    target = Path(path) if path else db_path(root)
    if not target.is_file():
        raise ControlPlaneError("Control DB does not exist: %s" % target)
    uri_path = quote(str(target.resolve()), safe="/:")
    uri = "file:%s?mode=ro" % uri_path
    conn = sqlite3.connect(
        uri,
        uri=True,
        isolation_level=None,
        timeout=READ_BUSY_TIMEOUT_MS / 1000.0,
        check_same_thread=False,
    )
    with _connection_setup(conn):
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA query_only = ON")
        conn.execute("PRAGMA busy_timeout = %s" % READ_BUSY_TIMEOUT_MS)
        _apply_trusted_schema_off(conn)
        try:
            found = current_schema_version(conn)
        except sqlite3.DatabaseError as exc:
            raise DatabaseCorruptError(str(exc)) from exc
        if found > SCHEMA_VERSION:
            raise SchemaTooNewError(found, SCHEMA_VERSION)
        if found < SCHEMA_VERSION:
            raise ControlPlaneError(
                "Control DB schema %s requires migration before read-only access "
                "(current schema %s)." % (found, SCHEMA_VERSION)
            )
    return conn


class IdleClaimProbeReader:
    """Server-owned exclusive idle hint reader; no cached authorization or result.

    A contended reader uses the original fresh-connection path. No cursor
    or transaction survives the probe. Only a mode=ro query-only connection
    can be retained, and replacement or validation failure discards it.
    """
    IDLE_SECONDS = 2.0

    def __init__(self):
        self.lock = threading.Lock()
        self.entry = None
        self.closed = False
        self._last_used = 0.0

    def _discard(self):
        entry, self.entry = self.entry, None
        if entry is not None:
            try:
                entry[2].close()
            except sqlite3.Error as exc:
                logging.getLogger(__name__).warning(
                    'idle claim reader close failed (%s)', type(exc).__name__)

    @staticmethod
    def _identity(path):
        st = path.stat()
        return st.st_dev, st.st_ino

    @staticmethod
    def _scalar(conn, sql, args=()):
        with closing(conn.execute(sql, args)) as cursor:
            return cursor.fetchone()

    def probe(self, path, expected_path, identity, machine_id, fallback):
        if not self.lock.acquire(blocking=False):
            return fallback()
        try:
            if self.closed:
                return False
            if (self.entry is not None and
                    (self.entry[:2] != (path, identity)
                     or self._identity(self.entry[0]) != self.entry[1])):
                self._discard()
            if (path != expected_path or identity is None
                    or self._identity(path) != identity):
                return False
            if self.entry is None:
                conn = connect_read_only(path=path)
                self.entry = (path, identity, conn)
            conn = self.entry[2]
            cookie = self._scalar(conn, "PRAGMA schema_version")
            if (conn.in_transaction or cookie is None
                    or self._scalar(conn, "PRAGMA query_only")[0] != 1
                    or current_schema_version(conn) != SCHEMA_VERSION):
                self._discard()
                return False
            row = self._scalar(conn,
                "SELECT 1 FROM ai_jobs WHERE status='queued' AND client_id=? LIMIT 1",
                (machine_id,))
            if (conn.in_transaction or self._identity(path) != identity
                    or self._scalar(conn, "PRAGMA schema_version") != cookie
                    or current_schema_version(conn) != SCHEMA_VERSION):
                self._discard()
                return False
            self._last_used = time.monotonic()
            return row is None
        except (OSError, sqlite3.Error, ControlPlaneError):
            self._discard()
            return False
        finally:
            self.lock.release()

    def retire_idle(self):
        """Called by the server loop; never wait behind a probe."""
        if not self.lock.acquire(blocking=False):
            return
        try:
            if self.entry is not None:
                if time.monotonic() - self._last_used >= self.IDLE_SECONDS:
                    self._discard()
                elif self._identity(self.entry[0]) != self.entry[1]:
                    self._discard()
        except OSError:
            self._discard()
        finally:
            self.lock.release()

    def close(self):
        with self.lock:
            self.closed = True
            self._discard()


AI_AUTH_SQL = r"""
CREATE TABLE IF NOT EXISTS ai_oauth_clients (
  client_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  redirect_uris TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access',
  created_at TEXT NOT NULL,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);
CREATE TABLE IF NOT EXISTS ai_oauth_codes (
  code_hash TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access',
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);
CREATE TABLE IF NOT EXISTS ai_oauth_tokens (
  token_hash TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  client_id TEXT,
  resource TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  fingerprint TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);
CREATE TABLE IF NOT EXISTS ai_oauth_pending (
  id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access',
  state TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  completion_token TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  expires_at TEXT NOT NULL DEFAULT '',
  decision_at TEXT NOT NULL DEFAULT '',
  consumed_at TEXT NOT NULL DEFAULT '',
  code_plain TEXT NOT NULL DEFAULT '',
  source_addr TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (principal_id) REFERENCES ai_principals(id)
);
CREATE TABLE IF NOT EXISTS ai_oauth_dcr_clients (
  client_id TEXT PRIMARY KEY,
  redirect_uris TEXT NOT NULL DEFAULT '',
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
  client_secret_hash TEXT,
  client_name TEXT NOT NULL DEFAULT '',
  metadata_url TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access',
  created_at TEXT NOT NULL
);
"""


def _ai_job_client_id_from_payload(payload_json: object) -> Optional[str]:
    """Extract a bindable client_id from legacy ai_jobs.payload_json.

    Returns a non-empty string only. Missing, malformed, or non-string values
    yield None so claim filtering cannot silently bind the wrong host.
    Does not use SQLite JSON1 (unavailable on Amazon Linux 2 Python builds).
    """
    if payload_json is None:
        return None
    try:
        raw = payload_json if isinstance(payload_json, str) else str(payload_json)
        doc = json.loads(raw)
    except (TypeError, ValueError, UnicodeError):
        return None
    if not isinstance(doc, dict):
        return None
    value = doc.get("client_id")
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def ensure_ai_jobs_safety_schema(conn: sqlite3.Connection) -> bool:
    """Additive AI job fairness/attempt columns without bumping SCHEMA_VERSION.

    Returns True once the ai_jobs table exists and carries the full schema,
    False when there is no ai_jobs table yet (nothing was applied).
    """
    cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_jobs)")}
    if not cols:
        return False
    add_authz_version = "authz_snapshot_version" not in cols
    with ConnectionWriter(conn).batch():
        for name, ddl in (
            ("authz_snapshot_version", "ALTER TABLE ai_jobs ADD COLUMN authz_snapshot_version INTEGER NOT NULL DEFAULT 0"),
            ("client_id", "ALTER TABLE ai_jobs ADD COLUMN client_id TEXT"),
            ("deadline_at", "ALTER TABLE ai_jobs ADD COLUMN deadline_at TEXT"),
            ("claim_token", "ALTER TABLE ai_jobs ADD COLUMN claim_token TEXT"),
            ("attempt_id", "ALTER TABLE ai_jobs ADD COLUMN attempt_id TEXT"),
            ("uei_lease_sequence", "ALTER TABLE ai_jobs ADD COLUMN uei_lease_sequence INTEGER NOT NULL DEFAULT 0"),
            ("uei_lease_until", "ALTER TABLE ai_jobs ADD COLUMN uei_lease_until TEXT"),
            ("uei_lease_revoked", "ALTER TABLE ai_jobs ADD COLUMN uei_lease_revoked INTEGER NOT NULL DEFAULT 0"),
            ("claimed_at", "ALTER TABLE ai_jobs ADD COLUMN claimed_at TEXT"),
            # Per-job latency (AUD-21 D6): epoch ms at enqueue, then the three spans.
            ("correlation_id", "ALTER TABLE ai_jobs ADD COLUMN correlation_id TEXT"),
            ("enqueued_ms", "ALTER TABLE ai_jobs ADD COLUMN enqueued_ms INTEGER"),
            ("queue_ms", "ALTER TABLE ai_jobs ADD COLUMN queue_ms INTEGER"),
            ("run_ms", "ALTER TABLE ai_jobs ADD COLUMN run_ms INTEGER"),
            ("total_ms", "ALTER TABLE ai_jobs ADD COLUMN total_ms INTEGER"),
            # Full result spool recovery metadata is committed with status=done.
            ("output_size", "ALTER TABLE ai_jobs ADD COLUMN output_size INTEGER"),
            ("output_sha256", "ALTER TABLE ai_jobs ADD COLUMN output_sha256 TEXT"),
            ("output_stage_name", "ALTER TABLE ai_jobs ADD COLUMN output_stage_name TEXT"),
            ("output_state", "ALTER TABLE ai_jobs ADD COLUMN output_state TEXT"),
            ("output_expires_at", "ALTER TABLE ai_jobs ADD COLUMN output_expires_at TEXT"),
            ("output_cleanup_pending", "ALTER TABLE ai_jobs ADD COLUMN output_cleanup_pending INTEGER NOT NULL DEFAULT 0"),
        ):
            if name not in cols:
                conn.execute(ddl)
        if add_authz_version:
            # Old rows are explicitly version 0 unless their payload declares a
            # typed snapshot. Malformed envelopes and any reference-bearing
            # snapshot are versioned strict so corruption cannot downgrade to
            # legacy current-policy behavior.
            for row in conn.execute("SELECT id,payload_json FROM ai_jobs"):
                try:
                    payload = json.loads(row["payload_json"] or "")
                except (TypeError, ValueError):
                    version = 1
                else:
                    authz = payload.get("authz") if isinstance(payload, dict) else None
                    version = 1 if (
                        not isinstance(payload, dict)
                        or ("authz" in payload and not isinstance(authz, dict))
                        or (isinstance(authz, dict) and "references" in authz)
                    ) else 0
                conn.execute(
                    "UPDATE ai_jobs SET authz_snapshot_version=? WHERE id=?",
                    (version, row["id"]),
                )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_jobs_claim "
            "ON ai_jobs(status, client_id, created_at)"
        )
        # What a caller asked for under its own request ID, so that a lost answer leads back to the job.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS ai_job_requests ("
            "principal_id TEXT NOT NULL, request_id TEXT NOT NULL, fingerprint TEXT NOT NULL, "
            "job_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, PRIMARY KEY(principal_id, request_id))"
        )
        # Result spool accounting, recovery and cleanup look at a few live results among
        # all finished jobs. Plain indexes: SQLite 3.7 has no partial ones.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_jobs_output_state "
            "ON ai_jobs(output_state, status, output_cleanup_pending, output_size)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_jobs_output_stage "
            "ON ai_jobs(output_stage_name)"
        )
        # Backfill target host from legacy payload JSON so claim can filter in SQL.
        # Use Python JSON parsing — Amazon Linux 2's Python sqlite3 build lacks the
        # SQLite JSON1 SQL functions, and Server init must not depend on them.
        # Finished jobs are kept, so look through the claim index one status at a time
        # instead of reading every stored job on each new connection.
        rows = []
        status = conn.execute("SELECT MIN(status) FROM ai_jobs").fetchone()[0]
        while status is not None:
            for missing in ("client_id IS NULL", "client_id = ''"):
                rows.extend(conn.execute(
                    "SELECT id, payload_json FROM ai_jobs WHERE status = ? AND " + missing,
                    (status,),
                ))
            status = conn.execute(
                "SELECT MIN(status) FROM ai_jobs WHERE status > ?", (status,)
            ).fetchone()[0]
        for row in rows:
            job_id = row[0]
            client_id = _ai_job_client_id_from_payload(row[1])
            if client_id is None:
                continue
            conn.execute(
                "UPDATE ai_jobs SET client_id = ? WHERE id = ? "
                "AND (client_id IS NULL OR client_id = '')",
                (client_id, job_id),
            )
    return True


class MarkableConnection(sqlite3.Connection):
    """sqlite3.Connection that can carry per-connection marks.

    The stock class has no instance dictionary, so nothing can be attached to
    it. A mark lives exactly as long as the connection does: a new connection
    (pool refill, database replaced, restore) starts without one.
    """


_AI_JOBS_SCHEMA_MARK = "_drlink_ai_jobs_schema_cookie"


def _schema_cookie(conn) -> Optional[int]:
    """SQLite schema cookie: changes whenever the database schema changes."""
    try:
        row = conn.execute("PRAGMA schema_version").fetchone()
    except sqlite3.Error:
        return None
    return int(row[0]) if row is not None else None


def ensure_ai_jobs_safety_schema_once(conn) -> None:
    """Run ``ensure_ai_jobs_safety_schema`` unless this connection already did.

    claim/enqueue/complete call this on every request; re-inspecting an
    unchanged schema each time was a measurable share of Bridge CPU (AUD-21).
    The connection is marked only after a complete, committed pass and the
    mark records the schema cookie, so it never outlives a schema change. It
    stays unmarked (full check every time) when the table is missing, a
    transaction is open (the DDL could still be rolled back), or the
    connection cannot carry a mark (stock sqlite3.Connection, test doubles).
    """
    mark = getattr(conn, _AI_JOBS_SCHEMA_MARK, None)
    if mark is not None and _schema_cookie(conn) == mark:
        return
    if not ensure_ai_jobs_safety_schema(conn):
        return
    if getattr(conn, "in_transaction", True):
        return
    cookie = _schema_cookie(conn)
    if cookie is None:
        return
    try:
        setattr(conn, _AI_JOBS_SCHEMA_MARK, cookie)
    except AttributeError:
        pass


def ensure_ai_auth_schema(conn: sqlite3.Connection) -> None:
    with ConnectionWriter(conn).batch():
        if _ensure_ai_auth_schema_in_batch(conn):
            conn.execute("UPDATE ai_oauth_dcr_clients SET used_at = created_at "
                         "WHERE client_id IN (SELECT client_id FROM ai_oauth_tokens)")


def _ensure_ai_auth_schema_in_batch(conn: sqlite3.Connection) -> bool:
    """Additive AI auth tables/columns without bumping SCHEMA_VERSION.

    True when applications got their "used" mark just now and it has to be filled in.
    """
    cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_principals)")}
    if cols and "auth_mode" not in cols:
        conn.execute(
            "ALTER TABLE ai_principals ADD COLUMN auth_mode TEXT NOT NULL DEFAULT 'static-bearer'"
        )
    if cols and "oauth_issuer" not in cols:
        conn.execute("ALTER TABLE ai_principals ADD COLUMN oauth_issuer TEXT NOT NULL DEFAULT ''")
    if cols and "oauth_subject" not in cols:
        conn.execute("ALTER TABLE ai_principals ADD COLUMN oauth_subject TEXT NOT NULL DEFAULT ''")
    execute_schema_script(conn, AI_AUTH_SQL)
    client_cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_oauth_clients)")}
    if client_cols and "scope" not in client_cols:
        conn.execute("ALTER TABLE ai_oauth_clients ADD COLUMN scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access'")
    dcr_cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_oauth_dcr_clients)")}
    if dcr_cols and "scope" not in dcr_cols:
        conn.execute("ALTER TABLE ai_oauth_dcr_clients ADD COLUMN scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access'")
    code_cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_oauth_codes)")}
    if code_cols and "scope" not in code_cols:
        conn.execute("ALTER TABLE ai_oauth_codes ADD COLUMN scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access'")
    tok_cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_oauth_tokens)")}
    if tok_cols and "kind" not in tok_cols:
        conn.execute("ALTER TABLE ai_oauth_tokens ADD COLUMN kind TEXT NOT NULL DEFAULT 'access'")
    if tok_cols and "rotated_from" not in tok_cols:
        conn.execute("ALTER TABLE ai_oauth_tokens ADD COLUMN rotated_from TEXT")
    if tok_cols and "family" not in tok_cols:
        conn.execute("ALTER TABLE ai_oauth_tokens ADD COLUMN family TEXT")  # one per sign-in; NULL: from an older release
    if tok_cols and "used_at" not in tok_cols:
        conn.execute("ALTER TABLE ai_oauth_tokens ADD COLUMN used_at TEXT")  # first use of an access token
    unmarked = bool(dcr_cols) and "used_at" not in dcr_cols
    if unmarked:
        conn.execute("ALTER TABLE ai_oauth_dcr_clients ADD COLUMN used_at TEXT NOT NULL DEFAULT ''")
    ensure_oauth_pending_completion_schema(conn)
    ensure_enrollment_plans_schema(conn)
    ensure_ai_jobs_safety_schema(conn)
    ensure_ai_activity_correlation_schema(conn)
    ensure_ai_activity_execution_schema(conn)
    return unmarked


def ensure_ai_activity_correlation_schema(conn: sqlite3.Connection) -> None:
    """Additive ai_activity.correlation_id (AUD-21 D4) without SCHEMA_VERSION bump.

    The intent row and the completion row of one dispatched call share it.
    """
    cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_activity)")}
    if cols and "correlation_id" not in cols:
        conn.execute("ALTER TABLE ai_activity ADD COLUMN correlation_id TEXT")


def ensure_ai_activity_execution_schema(conn: sqlite3.Connection) -> None:
    """Additive execution outcome columns for AI activity records."""
    cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_activity)")}
    if not cols:
        return
    if "execution_state" not in cols:
        conn.execute("ALTER TABLE ai_activity ADD COLUMN execution_state TEXT")
    if "exit_code" not in cols:
        conn.execute("ALTER TABLE ai_activity ADD COLUMN exit_code INTEGER")


def ensure_oauth_pending_completion_schema(conn: sqlite3.Connection) -> None:
    """Additive OAuth pending browser-completion columns without SCHEMA_VERSION bump."""
    cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(ai_oauth_pending)")}
    if not cols:
        return
    for name, ddl in (
        ("completion_token", "ALTER TABLE ai_oauth_pending ADD COLUMN completion_token TEXT NOT NULL DEFAULT ''"),
        ("status", "ALTER TABLE ai_oauth_pending ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'"),
        ("expires_at", "ALTER TABLE ai_oauth_pending ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''"),
        ("decision_at", "ALTER TABLE ai_oauth_pending ADD COLUMN decision_at TEXT NOT NULL DEFAULT ''"),
        ("consumed_at", "ALTER TABLE ai_oauth_pending ADD COLUMN consumed_at TEXT NOT NULL DEFAULT ''"),
        ("code_plain", "ALTER TABLE ai_oauth_pending ADD COLUMN code_plain TEXT NOT NULL DEFAULT ''"),
        ("source_addr", "ALTER TABLE ai_oauth_pending ADD COLUMN source_addr TEXT NOT NULL DEFAULT ''"),
        ("scope", "ALTER TABLE ai_oauth_pending ADD COLUMN scope TEXT NOT NULL DEFAULT 'drlink.ai offline_access'"),
    ):
        if name not in cols:
            conn.execute(ddl)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ai_oauth_pending_completion_token "
        "ON ai_oauth_pending(completion_token)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ai_oauth_pending_source_addr "
        "ON ai_oauth_pending(source_addr)"
    )


ENROLLMENT_PLANS_SQL = """
CREATE TABLE IF NOT EXISTS enrollment_plans (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  platform TEXT NOT NULL DEFAULT 'linux',
  client_groups_json TEXT NOT NULL DEFAULT '[]',
  initial_services_json TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '',
  created_revision INTEGER,
  updated_revision INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
"""


def ensure_enrollment_plans_schema(conn: sqlite3.Connection) -> None:
    execute_schema_script(conn, ENROLLMENT_PLANS_SQL)


def ensure_agent_lifecycle_schema(conn: sqlite3.Connection) -> None:
    """Add Agent presence fields without changing the v2 schema contract."""
    with ConnectionWriter(conn).batch():
        cols = {str(row[1]) for row in conn.execute("PRAGMA table_info(clients)")}
        if not cols:
            return
        if "agent_heartbeat_at" not in cols:
            conn.execute("ALTER TABLE clients ADD COLUMN agent_heartbeat_at TEXT")
        if "agent_lifecycle_state" not in cols:
            conn.execute(
                "ALTER TABLE clients ADD COLUMN agent_lifecycle_state TEXT NOT NULL DEFAULT 'registered'"
            )
        if "ai_executor_platform" not in cols:
            conn.execute("ALTER TABLE clients ADD COLUMN ai_executor_platform TEXT NOT NULL DEFAULT 'posix'")
        for column, definition in (("ai_execution_version","INTEGER NOT NULL DEFAULT 0"),
                                   ("ai_execution_profile_json","TEXT"),
                                   ("ai_execution_enrollment","TEXT"),
                                   ("ai_execution_worker","TEXT"),
                                   ("ai_execution_epoch","INTEGER NOT NULL DEFAULT 0")):
            if column not in cols:
                conn.execute("ALTER TABLE clients ADD COLUMN " + column + " " + definition)
        conn.execute(EXECUTION_EXCEPTIONS_SQL)
        conn.execute(EXECUTION_POLICIES_SQL)


def initialize(conn: sqlite3.Connection) -> None:
    from drlink_v24 import ensure_v2_schema

    found = current_schema_version(conn)
    if found > SCHEMA_VERSION:
        raise SchemaTooNewError(found, SCHEMA_VERSION)
    if found == SCHEMA_VERSION:
        # Every open still runs the full additive schema repair and integrity
        # checks. One writer admission replaces three competing admissions.
        # Reuse only the existing *connection-local* safety mark after a
        # successful committed pass; never skip migrations on a new connection.
        owns = not conn.in_transaction
        cookie = None
        with ConnectionWriter(conn).batch():
            ensure_ai_auth_schema(conn)
            ensure_v2_schema(conn)
            ensure_agent_lifecycle_schema(conn)
            if owns and isinstance(conn, MarkableConnection) and conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_jobs'"
            ).fetchone():
                cookie = _schema_cookie(conn)
        integrity_check(conn)
        if owns and cookie is not None:
            setattr(conn, _AI_JOBS_SCHEMA_MARK, cookie)
        return
    if found == 0:
        # One commit from the first table to the version: an interrupted or a second opener finds all or nothing.
        with ConnectionWriter(conn).batch():
            found = current_schema_version(conn)
            if found == 0:
                execute_schema_script(conn, SCHEMA_SQL)
                ensure_v2_schema(conn)
                ensure_agent_lifecycle_schema(conn)
                now = utc_now_iso()
                with ConnectionWriter(conn).batch():
                    conn.execute(
                        "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                        (1, "initial_control_plane", now),
                    )
                    conn.execute(
                        "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                        (2, "v24_canonical_objects_policy", now),
                    )
                    conn.execute(
                        "INSERT OR REPLACE INTO system_meta(key, value) VALUES (?, ?)",
                        ("schema_version", str(SCHEMA_VERSION)),
                    )
                    conn.execute(
                        "INSERT OR REPLACE INTO system_meta(key, value) VALUES (?, ?)",
                        ("created_at", now),
                    )
                    for plane, status in (
                        ("remote", "active"),
                        ("internet", "active"),
                        ("ai", "not_configured"),
                    ):
                        conn.execute(
                            "INSERT OR REPLACE INTO runtime_generations"
                            "(plane, db_revision, generation, status, artifact_path, activated_at, error) "
                            "VALUES (?, 0, 0, ?, '', ?, '')",
                            (plane, status, now),
                        )
                    integrity_check(conn)
                ensure_ai_auth_schema(conn)
        if found == 0:
            return
        return initialize(conn)
    if found == 1:
        ensure_v2_schema(conn)
        ensure_agent_lifecycle_schema(conn)
        now = utc_now_iso()
        with ConnectionWriter(conn).batch():
            conn.execute(
                "INSERT INTO schema_migrations(version, name, applied_at) VALUES (?, ?, ?)",
                (2, "v24_canonical_objects_policy", now),
            )
            conn.execute(
                "INSERT OR REPLACE INTO system_meta(key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)),
            )
            integrity_check(conn)
        ensure_ai_auth_schema(conn)
        return
    raise ControlPlaneError("Unknown control DB schema %s" % found)

def connect_worker(path: Optional[Path] = None, root: Optional[str] = None) -> sqlite3.Connection:
    """Open a lightweight pooled connection to an already initialized Control DB.

    Unlike connect() this never changes persistent database state (no journal_mode
    or application_id write) and does no schema inspection, so opening one costs
    about 1.7 ms instead of about 4 ms and takes no write lock. Settings that are
    per connection and matter for safety are applied every time.
    """
    target = Path(path) if path else db_path(root)
    if not target.exists():
        raise ControlPlaneError("Control DB does not exist: %s" % target)
    conn = sqlite3.connect(
        "file:%s" % target,
        uri=True,
        isolation_level=None,
        timeout=BUSY_TIMEOUT_MS / 1000.0,
        check_same_thread=False,
        factory=MarkableConnection,
    )
    with _connection_setup(conn):
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = %s" % BUSY_TIMEOUT_MS)
        _apply_trusted_schema_off(conn)
    return conn


def open_control_db(root: Optional[str] = None, *, create: bool = True) -> sqlite3.Connection:
    conn = connect(root=root, create=create)
    with _connection_setup(conn):
        initialize(conn)
    return conn


def open_unchanged_control_db(path: Path, checked) -> Optional[sqlite3.Connection]:
    """A worker connection to a DB that ``control_db_receipt`` describes, or None.

    The receipt names the exact file and schema of a connection that passed the
    complete open. Anything else (a replaced file, a changed schema) needs that
    complete open again.
    """
    identity, cookie = checked
    if cookie is None or _file_identity(path) != identity:
        return None
    conn = connect_worker(path=path)
    with _connection_setup(conn):
        if control_db_unchanged(path, conn, checked):
            setattr(conn, _AI_JOBS_SCHEMA_MARK, cookie)
            return conn
    conn.close()
    return None


def control_db_unchanged(path: Path, conn: sqlite3.Connection, checked) -> bool:
    """True while ``conn`` still reads the exact file and schema of that receipt."""
    identity, cookie = checked
    return cookie is not None and _schema_cookie(conn) == cookie and _file_identity(path) == identity


def control_db_receipt(path: Path, conn: sqlite3.Connection):
    """File identity and schema of a completely opened, committed Control DB."""
    return _file_identity(path), getattr(conn, _AI_JOBS_SCHEMA_MARK, None)


def _file_identity(path: Path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino


def open_control_db_readonly(
    root: Optional[str] = None, *, path: Optional[Path] = None
) -> sqlite3.Connection:
    # ``path`` lets a caller that already resolved the live DB (ControlPlane) avoid re-probing the host
    # markers; the connection, PRAGMAs and schema checks are identical.
    return connect_read_only(path=path, root=root)


def reserve_public_port(conn, port, client_id, service_id, service_name, *, now=None) -> None:
    """Record who owns a public port. Every writer goes through here.

    Status changes re-save the same reservation, so its creation time is kept.
    It starts again only for another owner or after a release.
    """
    with ConnectionWriter(conn).batch():
        conn.execute(
            "INSERT INTO port_reservations"
            "(public_port, client_id, service_id, service_name, released, created_at) "
            "VALUES (?, ?, ?, ?, 0, ?) ON CONFLICT(public_port) DO UPDATE SET "
            "created_at = CASE WHEN released = 0 AND client_id IS excluded.client_id "
            "AND (service_id IS excluded.service_id OR (service_id = '' AND service_name = excluded.service_name)) "
            "THEN created_at ELSE excluded.created_at END, "
            "client_id = excluded.client_id, service_id = excluded.service_id, "
            "service_name = excluded.service_name, released = 0",
            (int(port), client_id, service_id, service_name, now or utc_now_iso()),
        )


def pragma_snapshot(conn: sqlite3.Connection) -> dict:
    out = {}
    for name, _expected in SUPPORTED_PRAGMAS:
        try:
            row = conn.execute("PRAGMA %s" % name).fetchone()
            out[name] = row[0] if row else None
        except sqlite3.Error:
            out[name] = None
    return out
