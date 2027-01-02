#!/usr/bin/env python3
"""Private Data Relay Link adapter for the Rust Native MCP server.

This module connects the private local control socket to the existing Control
Plane and Agent authority. Public MCP HTTP, OAuth endpoints and consent pages
are served only by the Rust Native MCP server. Every tool call is authorized
against current AI Access policy; OAuth identity alone grants no permission.
"""
from __future__ import annotations

from html import escape as html_escape
import binascii
import contextlib
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
import os
import re
import sqlite3
import shlex
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from drlink_ai_agent import AgentLoop, execute_local
from drlink_db_watch import DbChangeWatcher, get_watcher
from drlink_mcp_server_executor import ExecutorDenied, execute_as_unprivileged_user
from drlink_mcp_runtime import DispatchBudget
from drlink_control_db import ConnectionWriter, ControlPlaneError, Turns, resolve_root
from drlink_control_plane import (
    AiJobOutputNotKept,
    ai_housekeeping,
    clamp_claim_wait_ms,
    AI_CAPABILITIES,
    FILE_CAPABILITIES,
    UEI_SHORT_CAPABILITIES,
    ControlPlane,
    ai_job_spool_retention_seconds,
    path_allowed,
    OAuthPendingCapacityError,
    OAuthScopeError,
)
from frp_client_registry import request_source_ip
import drlink_v24 as v24

MCP_PROTOCOL_VERSION = "2026-07-28"
# A result wait wakes on the completion commit (AUD-21 step 2). When no change
# signal arrives it rereads the database at least this often, so a missed signal
# costs latency and never a result.
RESULT_WAIT_FALLBACK_SECONDS = 1.0
MCP_TRANSPORT = "streamable-http"
MCP_SERVER_NAME = "data-relay-link"
MCP_SERVER_VERSION = "2.4.0"
MCP_SERVER_TITLE = "Data Relay Link"
SERVER_INFO_META = "io.modelcontextprotocol/serverInfo"
DEFAULT_LISTEN = "127.0.0.1"
DEFAULT_PORT = 6103
PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPS_META = "io.modelcontextprotocol/clientCapabilities"
OAUTH_PRIMARY_SCOPE = "drlink.ai"
OAUTH_OPTIONAL_SCOPES = ("offline_access",)
OAUTH_SUPPORTED_SCOPES = (OAUTH_PRIMARY_SCOPE,) + OAUTH_OPTIONAL_SCOPES
OAUTH_TOOL_SECURITY_SCHEMES = ({"type": "oauth2", "scopes": list(OAUTH_SUPPORTED_SCOPES)},)


# Public MCP/OAuth rate limits and authorize admission key on a trusted source.
# Peer address is the source unless the TCP peer is loopback, in which case the
# local reverse proxy's X-Forwarded-For / X-Real-IP is accepted. Those headers
# must be overwritten by nginx from $remote_addr. Forwarded headers from any
# other peer are ignored.
def trusted_oauth_source(peer: str, headers) -> str:
    """Admission source for public OAuth authorize.

    Uses the repository trusted-peer rule: forwarded headers count only when the
    TCP peer is loopback. Any other peer is the source itself.
    """
    return str(request_source_ip(peer, headers) or "")


PROXY_IDENTITY_HEADERS = frozenset(
    ("x-forwarded-for", "x-real-ip", "forwarded", "cf-connecting-ip", "true-client-ip")
)


def has_proxy_identity_headers(headers) -> bool:
    """True when the request carries any header a reverse proxy uses to name the client."""
    try:
        items = headers.items()
    except AttributeError:
        return False
    return any(str(k).lower() in PROXY_IDENTITY_HEADERS and str(v).strip() for k, v in items)


def oauth_auto_approval_allowed(peer: str, source: str, headers=None) -> bool:
    """Permit the development shortcut only for a truly direct loopback client.

    The Rust listener may sit behind a loopback reverse proxy, so checking its
    bind address or immediate peer alone would accidentally auto-approve a
    forwarded public client. A request that carries any proxy identity header
    was relayed, so it is never auto-approved even when the resolved source
    looks like loopback (a proxy that does not append the real client would
    otherwise let the client claim 127.0.0.1 itself).
    """
    if has_proxy_identity_headers(headers):
        return False
    try:
        return ipaddress.ip_address(str(peer)).is_loopback and ipaddress.ip_address(str(source)).is_loopback
    except ValueError:
        return False


def oauth_operator_approval_command(plane: ControlPlane, pending_id: str, *, unbound: bool) -> str:
    """Display-only operator command; this never grants or approves OAuth access.

    A new DCR/CIMD client has no trustworthy Identity until the operator binds
    it. An explicit deployment hint is accepted only for an enabled, verified
    Identity, and is never taken from the untrusted OAuth client request.
    """
    name = "<AI-IDENTITY>"
    if pending_id and not unbound:
        bound = plane.conn.execute(
            "SELECT p.name FROM ai_oauth_pending r JOIN ai_principals p ON p.id=r.principal_id WHERE r.id=?",
            (pending_id,),
        ).fetchone()
        if bound is not None and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", bound["name"]):
            name = bound["name"]
    elif pending_id:
        candidate = os.environ.get("DRLINK_MCP_OAUTH_OPERATOR_IDENTITY", "").strip()
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", candidate):
            principal = plane.get_principal(candidate)
            if (principal is not None and int(principal["enabled"] or 0)
                    and str(principal["credential_status"] or "").lower() in ("verified", "active")):
                name = principal["name"]
    return "sudo drlink set ai-identity %s approve %s" % (name, pending_id or "<PENDING-ID>")


# name, title, description, props, annotations
TOOL_DEFS = (
    (
        "get_server",
        "Get Local DRLink Server",
        "Discover this DRLink Server and, if authorized, the configured execution account and default cwd; query before working",
        {},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "server_read_file",
        "Read Server-local file",
        "Read a scoped file through the operator-selected Server execution profile and OS account",
        {"path": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "server_write_file",
        "Write Server-local file",
        "Write a scoped development file; requires file-write AI Access and Server executor opt-in",
        {"path": "string", "content": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "server_delete_file",
        "Delete Server-local file",
        "Delete a scoped development file; requires file-write AI Access and Server executor opt-in",
        {"path": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "server_git",
        "Run Server Git command",
        "Run Git argv in the selected Server OS account. Full-control supports add, commit, "
        "push and other Git operations; the restricted profile permits read-only probes. "
        "Requires current command-exec AI Access and an approved initial cwd. "
        "Full-control commands have the account's OS authority; cwd is not a sandbox.",
        {"type": "object", "properties": {
            "cwd": {"type": "string", "minLength": 1, "description": "Absolute initial working directory; omit to use the approved default reported by get_server"},
            "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1,
                     "description": "Argument vector beginning with git"},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 3600},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 1000},
        }, "required": ["argv"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_run",
        "Run Server command",
        "Run general argv in the operator-selected OS account when full-control is enabled. "
        "The restricted profile permits selected developer tests only. Requires command-exec "
        "AI Access for the initial cwd; cwd is not a filesystem sandbox. Returns job_id, "
        "state and bounded output; use server_job_poll/input/stop for running jobs.",
        {"type": "object", "properties": {
            "cwd": {"type": "string", "minLength": 1, "description": "Absolute initial working directory; omit to use the approved default reported by get_server"},
            "argv": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 3600},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 1000},
        }, "required": ["argv"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_exec",
        "Execute Server shell command",
        "Execute a shell command in the operator-selected OS account with explicit full-control "
        "opt-in and current command-exec AI Access. Supports pipelines and service/package/deployment "
        "commands within that account's OS permissions. Root requires a separate local operator "
        "opt-in. Initial cwd is not a filesystem sandbox. Returns job_id and bounded output.",
        {"type": "object", "properties": {
            "cwd": {"type": "string", "minLength": 1, "description": "Absolute initial working directory; omit to use the approved default reported by get_server"},
            "command": {"type": "string", "minLength": 1},
            "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "default": 3600},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 1000},
        }, "required": ["command"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_job_poll",
        "Read Server job output",
        "Read the authenticated identity's job state and output using byte cursors. Every call "
        "rechecks current AI Access and execution profile. Each stream retains at most 1 MiB; "
        "pages contain at most 64 KiB and report cursor eviction; data_b64 preserves exact bytes. "
        "Completed jobs remain for "
        "up to ten minutes, or until the bounded registry reclaims the oldest completed job.",
        {"type": "object", "properties": {
            "job_id": {"type": "string", "minLength": 1},
            "stdout_cursor": {"type": "integer", "minimum": 0, "maximum": 9223372036854775807, "default": 0},
            "stderr_cursor": {"type": "integer", "minimum": 0, "maximum": 9223372036854775807, "default": 0},
            "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 0},
        }, "required": ["job_id"], "additionalProperties": False},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "server_job_input",
        "Send Server job input",
        "Send UTF-8 stdin or EOF to the authenticated identity's job after current AI Access "
        "and profile checks. Input is bounded to 64 KiB; use accepted_bytes to retry unaccepted "
        "input. EOF closes stdin only after the submitted data has been accepted.",
        {"type": "object", "properties": {
            "job_id": {"type": "string", "minLength": 1},
            "data": {"type": "string", "default": ""},
            "eof": {"type": "boolean", "default": False},
        }, "required": ["job_id"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": False},
    ),
    (
        "server_job_stop",
        "Stop Server job",
        "Stop the authenticated identity's Server process job and collect its final state. "
        "Requires current command-exec AI Access and the same execution profile.",
        {"type": "object", "properties": {
            "job_id": {"type": "string", "minLength": 1},
        }, "required": ["job_id"], "additionalProperties": False},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True, "idempotentHint": True},
    ),
    (
        "list_hosts",
        "List Managed Hosts",
        "List Managed Hosts this identity may target; use the exact returned name or client_id as endpoint",
        {},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "get_host",
        "Get Managed Host",
        "Get one Managed Host by exact returned name or full Client ID (not a prefix), including the execution accounts this AI Identity may use under current AI Access Rules",
        {"endpoint": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "get_system_info",
        "Get system info",
        "Read uname/system identity from a Managed Host",
        {"endpoint": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "exec",
        "Execute command",
        "Run a shell command on a Managed Host and wait for its end: at most 30 seconds, and it is ended when it writes "
        "more than 1 MiB to one output stream. The answer holds the first 64 KiB of stdout and 16 KiB of stderr. "
        "Use job_start for anything longer. result ALLOW means that it ran; exit_status tells whether it succeeded.",
        {"endpoint": "string", "command": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "job_start",
        "Start long job",
        "Start a long-running command on a Managed Host as a durable background job and return its job_id. "
        "Read output with job_poll. More than 1 MiB on one output stream ends the job (OUTPUT_LIMIT). "
        "Use get_host to see authorized execution accounts; optional run_as selects one and is checked again at admission and execution. "
        "Requires an Agent that supports the job API; plain exec is unchanged.",
        {"type": "object", "additionalProperties": False, "required": ["endpoint", "command"],
         "properties": {
             "endpoint": {"type": "string", "description": "Exact name or full client_id returned by list_hosts; no ID prefixes."},
             "command": {"type": "string"},
             "run_as": {"type": "string", "minLength": 1,
                        "description": "Optional authorized execution account. Omit to use the default account."},
             "execution_timeout": {"type": "integer", "minimum": 1, "maximum": 86400,
                                   "description": "Execution deadline in seconds (default 3600). Requests above the Server, Agent, or matched Rule cap are denied."}}},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "job_poll",
        "Poll long job",
        "Read state and bounded output (byte cursors) of a job started with job_start; re-authorized on every call. "
        "State REJECTED: the Managed Host refused the command before it started, for the given error.",
        {"type": "object", "additionalProperties": False, "required": ["job_id"],
         "properties": {
             "job_id": {"type": "string"},
             "stdout_cursor": {"type": "integer", "minimum": 0},
             "stderr_cursor": {"type": "integer", "minimum": 0},
             "wait_ms": {"type": "integer", "minimum": 0, "maximum": 5000}}},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "job_input",
        "Send job input",
        "Write bounded stdin bytes (base64) to a running job and optionally close stdin (eof).",
        {"type": "object", "additionalProperties": False, "required": ["job_id"],
         "properties": {
             "job_id": {"type": "string"},
             "data_b64": {"type": "string"},
             "eof": {"type": "boolean"}}},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "job_stop",
        "Stop long job",
        "Stop a running job gracefully, then force-kill after a bounded grace period.",
        {"type": "object", "additionalProperties": False, "required": ["job_id"],
         "properties": {"job_id": {"type": "string"}}},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "read_file",
        "Read file",
        "Read a file within allowed path scopes",
        {"endpoint": "string", "path": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "write_file",
        "Write file",
        "Write a file within allowed path scopes",
        {"endpoint": "string", "path": "string", "content": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "delete_file",
        "Delete file",
        "Delete a regular file within allowed path scopes",
        {"endpoint": "string", "path": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "upload_file",
        "Upload file",
        "Upload bytes to an allowed path",
        {"endpoint": "string", "path": "string", "content": "string"},
        {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False},
    ),
    (
        "download_file",
        "Download file",
        "Download a file from an allowed path",
        {"endpoint": "string", "path": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
    (
        "list_processes",
        "List processes",
        "List processes on a Managed Host",
        {"endpoint": "string"},
        {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False, "idempotentHint": True},
    ),
)

MANAGED_JOB_TOOLS = frozenset({"job_start", "job_poll", "job_input", "job_stop"})
# Arguments only the Server itself may put on an Agent `exec` payload. A model-supplied
# `exec` call carrying any of them is refused: the managed job tools assign owner, host,
# job key and the Agent capability, and enforce the Server/Agent/Rule timeout caps.
INTERNAL_EXEC_ARGUMENTS = frozenset({
    "op", "job_key", "owner", "host_id", "job_command", "execution_timeout",
    "agent_max_execution_seconds", "job_action", "parent_job_id",
})
DEFAULT_JOB_EXECUTION_SECONDS = 3600
MAX_JOB_EXECUTION_SECONDS = 24 * 3600
MAX_JOB_POLL_WAIT_MS = 5000
# Keep the server bound aligned with the Agent's default supervisor limit. The
# database reservation makes this aggregate across Bridge workers.
MAX_SERVER_ACTIVE_JOBS_PER_HOST = 8
MAX_SERVER_ACTIVE_JOBS_PER_PRINCIPAL = 8
JOB_RESULT_LOST = frozenset({"TIMEOUT", "EXPIRED", "CANCELLED", "RECOVERY_REQUIRED"})
JOB_SWEEP_GRACE_SECONDS = 3600
REQUEST_START_SECONDS = 90  # a start asks the Agent at most twice, 30 s each
DEFAULT_JOB_SWEEP_SECONDS = 30


def _result_payload(result: dict):
    """Parsed JSON body of a tool result, or None when it is not JSON."""
    try:
        return json.loads(result["content"][0]["text"])
    except (KeyError, IndexError, TypeError, ValueError):
        return None


def _result_text(result: dict) -> str:
    try:
        return str(result["content"][0]["text"])
    except (KeyError, IndexError, TypeError):
        return ""


def _input_schema(props: dict) -> dict:
    if props.get("type") == "object" and isinstance(props.get("properties"), dict):
        return json.loads(json.dumps(props))
    schema_props = {key: ({"type": "array", "items": {"type": "string"}}
                          if kind == "array" else {"type": kind})
                    for key, kind in props.items()}
    if "endpoint" in schema_props:
        schema_props["endpoint"]["description"] = "Exact name or full client_id returned by list_hosts; no ID prefixes. server:self is separately authorized."
    schema = {"type": "object", "properties": schema_props}
    if props:
        schema["required"] = list(props)
    return schema


SERVER_TOOLS = frozenset(entry[0] for entry in TOOL_DEFS
                         if entry[0] == "get_server" or entry[0].startswith("server_"))
SERVER_ARGUMENT_SCHEMAS = {
    entry[0]: dict(_input_schema(entry[3]), additionalProperties=False)
    for entry in TOOL_DEFS if entry[0] in SERVER_TOOLS
}
_NATIVE_ACCOUNT_TOOLS = frozenset({"server_run", "server_exec", "server_git",
                                   "server_read_file", "server_write_file", "server_delete_file"})
_ACCOUNT_ALIASES = frozenset({"exec", "read_file", "write_file", "delete_file",
                               "upload_file", "download_file", "list_processes"})
_RUN_AS_SCHEMA = {"type": "string", "minLength": 1,
                  "description": "Optional approved OS account. Omit for the rule default; use get_server to discover authorized accounts. Never retry as root just because a command failed."}
_REQUEST_ID_SCHEMA = {"type": "string", "minLength": 8, "maxLength": 128, "pattern": "^[A-Za-z0-9._:-]+$",
                      "description": "Optional ID of your choice for this request (8 to 128 of A-Z a-z 0-9 . _ : -), new for each command. "
                                     "When the answer got lost, repeat the call unchanged with the same ID: it returns the job that "
                                     "was started and starts nothing again. Kept for 7 days."}
for _name in ("server_run", "server_exec", "server_git"):
    SERVER_ARGUMENT_SCHEMAS[_name]["properties"]["request_id"] = dict(_REQUEST_ID_SCHEMA)
for _name in _NATIVE_ACCOUNT_TOOLS:
    SERVER_ARGUMENT_SCHEMAS[_name]["properties"]["run_as"] = dict(_RUN_AS_SCHEMA)


def _server_argument_error(name: str, arguments: dict) -> Optional[str]:
    """Validate the published Native process schemas without a new dependency."""
    if not isinstance(arguments, dict):
        return "Native tool arguments must be an object"
    schema = SERVER_ARGUMENT_SCHEMAS.get(name)
    if schema is None:
        return None
    props = schema["properties"]
    if any(key not in props for key in arguments):
        return "Unexpected Native tool argument"
    if any(key not in arguments for key in schema.get("required", [])):
        return "Required Native tool argument is missing"
    for key, value in arguments.items():
        spec = props[key]
        kind = spec["type"]
        valid = ((kind == "string" and isinstance(value, str))
                 or (kind == "integer" and isinstance(value, int) and not isinstance(value, bool))
                 or (kind == "boolean" and isinstance(value, bool))
                 or (kind == "array" and isinstance(value, list)
                     and all(isinstance(item, str) for item in value)))
        if not valid:
            return "Invalid Native argument type: " + key
        if kind == "integer" and not spec.get("minimum", value) <= value <= spec.get("maximum", value):
            return "Native numeric option is outside its bounds: " + key
        if kind == "string" and len(value) < spec.get("minLength", 0):
            return "Native string argument is empty: " + key
        if kind == "array" and not spec.get("minItems", 0) <= len(value) <= 4096:
            return "Invalid Native argument vector length"
    return None


LOG = logging.getLogger("drlink.mcp_bridge")
# Exception types whose message is safe to log (no caller-controlled secrets).
_LOGGABLE_DETAIL_TYPES = (sqlite3.Error, OSError, TimeoutError)


def _new_correlation_id() -> str:
    return "mcp-" + os.urandom(6).hex()


class _DispatchedJobError(Exception):
    """An error after enqueue: the job may have run, so the call must not be retried."""

    def __init__(self, job_id: str, correlation_id: str):
        super().__init__("dispatched job failed")
        self.job_id = job_id
        self.correlation_id = correlation_id


# AUD-21 D5: how many endpoint dispatches one Bridge worker process lets run at once.
DEFAULT_DISPATCH_BUDGET = 64
BUSY_RETRY_AFTER_MS = 1000
_BUSY_LOG_EVERY = 100


def _dispatch_budget_from_env() -> int:
    raw = os.environ.get("DRLINK_MCP_DISPATCH_BUDGET", "").strip()
    if not raw:
        return DEFAULT_DISPATCH_BUDGET
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        LOG.warning("DRLINK_MCP_DISPATCH_BUDGET must be an integer >= 1; using %d", DEFAULT_DISPATCH_BUDGET)
        return DEFAULT_DISPATCH_BUDGET
    return value


class _BusyError(Exception):
    """The worker is at its dispatch budget: nothing was audited or enqueued, so a retry is safe."""


def _log_internal_error(exc: BaseException, *, tool: str, correlation_id: Optional[str] = None,
                        job_id: Optional[str] = None, what: str = "internal error") -> str:
    """Record why a tools/call became `internal error`; return a correlation id.

    The JSON-RPC response stays generic. The log carries the exception class,
    the innermost frames and, only for DB/OS errors, a short message. Arguments,
    tokens and caller-supplied text are never logged, and the tool name is
    reduced to a known value so it cannot inject log lines.
    """
    correlation_id = correlation_id or _new_correlation_id()
    known_tools = {entry[0] for entry in TOOL_DEFS}
    safe_tool = tool if tool in known_tools else "unknown"
    frames = traceback.extract_tb(exc.__traceback__)[-6:]
    where = " <- ".join(
        "%s:%s:%s" % (os.path.basename(frame.filename), frame.lineno, frame.name)
        for frame in reversed(frames)
    ) or "-"
    detail = ""
    if isinstance(exc, _LOGGABLE_DETAIL_TYPES):
        detail = " detail=%r" % (str(exc)[:200],)
    LOG.error(
        "mcp tools/call %s cid=%s%s tool=%s exc=%s.%s%s where=%s",
        what,
        correlation_id,
        " job=%s" % job_id if job_id else "",
        safe_tool,
        type(exc).__module__,
        type(exc).__name__,
        detail,
        where,
    )
    return correlation_id


def _text_result(text: str, *, is_error: bool = False) -> dict:
    out = {"content": [{"type": "text", "text": text}], "resultType": "complete"}
    if is_error:
        out["isError"] = True
    return out


def _structured_result(data, *, text: Optional[str] = None, is_error: bool = False) -> dict:
    """Return text content plus structuredContent for hosts that prefer typed results."""
    if text is None:
        text = json.dumps(data, indent=2)
    structured = data if isinstance(data, dict) else {"value": data}
    out = {
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "resultType": "complete",
    }
    if is_error:
        out["isError"] = True
    return out


def _tool_descriptor(name: str, title: str, desc: str, props: dict, annotations: dict) -> dict:
    input_schema = (json.loads(json.dumps(SERVER_ARGUMENT_SCHEMAS[name]))
                    if name in SERVER_ARGUMENT_SCHEMAS else _input_schema(props))
    if name in _ACCOUNT_ALIASES:
        input_schema["properties"]["run_as"] = dict(_RUN_AS_SCHEMA, description=
            _RUN_AS_SCHEMA["description"] + " On a Managed Host it must be an account that the AI Access Rule "
            "names; get_host lists those of this AI Identity.")
    if name == "job_start":
        input_schema["properties"]["request_id"] = dict(_REQUEST_ID_SCHEMA)
    return {
        "name": name,
        "title": title,
        "description": desc,
        "inputSchema": input_schema,
        "annotations": dict(annotations),
        "securitySchemes": [dict(s) for s in OAUTH_TOOL_SECURITY_SCHEMES],
    }


def _header(headers, name: str) -> str:
    return headers.get(name) or headers.get(name.lower()) or headers.get(name.title()) or ""


def _request_fingerprint(*parts) -> str:
    """What makes two calls the same request. How long to wait for the answer does not."""
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8")).hexdigest()


def _command_text(arguments: dict) -> str:
    """The command of a call as one line; files and other operations have none."""
    command = arguments.get("command")
    if command is None and isinstance(arguments.get("argv"), list):
        command = " ".join(shlex.quote(str(part)) for part in arguments["argv"])
    return " ".join(str(command or "").split())


def _audit_operand(account, uid, operand, command: str) -> str:
    """Who did what where, in one form for the Server and for Managed Hosts."""
    who = "account=%s" % account if account else ""
    if account and uid is not None:
        who += " uid=%s" % uid
    return " ".join(part for part in (who, str(operand or ""), command and "command: " + command) if part)


def _outcome(payload: dict) -> str:
    """What the audit keeps of a result: the exit status and the size of a file, never the content."""
    parts = []
    if payload.get("exit_status") is not None:
        parts.append("exit %s" % payload["exit_status"])
    if isinstance(payload.get("bytes"), int):
        parts.append("%d bytes" % payload["bytes"])
    return ", ".join(parts)


_EXECUTION_STATES = {
    "STARTING": "running", "RUNNING": "running", "running": "running", "DONE": "finished", "completed": "finished",
    "TIMEOUT": "timed_out", "STOPPED": "stopped", "OUTPUT_LIMIT": "output_limit", "REJECTED": "rejected",
    "UNKNOWN": "unknown",
}
_SERVER_JOB_ENDS = {"authority_revoked": "stopped", "stop_requested": "stopped", "authority_expired": "timed_out",
                    "output_limit": "output_limit", "output_incomplete": "finished"}


def _execution(payload: dict, result: str = "ALLOW") -> dict:
    """What became of an operation, for the audit: a permitted command can fail, or still run."""
    state = _EXECUTION_STATES.get(payload.get("state"))
    if payload.get("state") == "completed":
        reason = payload.get("reason") or payload.get("error")
        state = "timed_out" if payload.get("timed_out") else _SERVER_JOB_ENDS.get(reason, "unknown") if reason else state
    elif state is None and result == "ALLOW":
        state = None if "accepted_bytes" in payload else "finished"
    elif state is None and "fingerprint" in payload:  # an Agent that does not report the state yet
        state = {"TIMEOUT": "timed_out", "DENY": "stopped"}.get(result, "unknown")
    elif state is None:
        state = {"DENY": "rejected", "EXPIRED": "rejected", "CANCELLED": "rejected",
                 "TIMEOUT": "unknown", "RECOVERY_REQUIRED": "unknown"}.get(result)
    code = payload.get("exit_status")
    return {"execution_state": state, "exit_code": code if isinstance(code, int) and state != "running" else None}


class MCPBridge:
    def __init__(self, root: Optional[str] = None, plane: Optional[ControlPlane] = None, *,
                 auto_agents: bool = False, native_server_runtime=None):
        self.root = root or resolve_root()
        self.plane = plane or ControlPlane(self.root)
        if native_server_runtime is not None:
            import drlink_mcp_full_control as full
            if (not isinstance(native_server_runtime,full.NativeServerRuntime)
                    or os.path.realpath(native_server_runtime.policy_root)!=os.path.realpath(self.root)):
                raise ValueError("Invalid Native Server runtime or policy root")
            self._native_full=native_server_runtime
        self._native_server_selected=native_server_runtime is not None
        self.running_ops = {}
        self._lock = threading.Lock()
        self._sweep_stop = threading.Event()
        self._sweeper: Optional[threading.Thread] = None
        self._agents = {}
        self._agent_stop = threading.Event()
        self._job_results = {}
        self._job_results_lock = threading.Lock()
        self.listen_host = DEFAULT_LISTEN
        self.listen_port = DEFAULT_PORT
        # Production default is False: Managed Host workers claim jobs themselves.
        # auto_agents is a hermetic test seam only (see refresh_local_agents).
        self.auto_agents = auto_agents
        # AUD-21 D5: per-process call budget for endpoint (Agent queue) dispatches.
        self.dispatch_budget = _dispatch_budget_from_env()
        self._dispatch_admission = DispatchBudget(self.dispatch_budget)
        # Managed Host calls run their Python code one after the other; one that
        # waits for its Agent does not count. The work ahead of the queue took
        # longer in parallel, with more CPU time.
        self._turns = Turns(1)
        self.busy_refused = 0
        self._busy_lock = threading.Lock()

    @contextlib.contextmanager
    def _dispatch_slot(self, tool: str):
        """Hold one dispatch slot for the whole call, or refuse with `_BusyError`.

        Counted: only calls that reach the Agent job queue. A refusal happens before the
        intent row and the enqueue, so it leaves no audit row and no job; it is only
        counted and logged (first refusal, then every 100th; never with arguments).
        """
        if not self._dispatch_admission.try_acquire():
            with self._busy_lock:
                self.busy_refused += 1
                refused = self.busy_refused
            inflight = self._dispatch_admission.inflight
            if refused == 1 or refused % _BUSY_LOG_EVERY == 0:
                LOG.warning("mcp dispatch busy: refused=%d budget=%d inflight=%d tool=%s",
                            refused, self.dispatch_budget, inflight, tool)
            raise _BusyError()
        try:
            yield
        finally:
            self._dispatch_admission.release()

    def _full_control_runtime(self, full):
        """The one runtime of this process."""
        with self._lock:
            if not self._native_server_selected and not hasattr(self, "_native_full"):
                self._native_full = full.FullControlRuntime(policy_root=self.root)
            return self._native_full

    def _native_public_url(self) -> Optional[str]:
        """Opt-in public identity for the separately deployed Native Server MCP.

        A direct-mode FRP Server cannot advertise MCP on its FRP TCP/443
        listener. This *only* selects the authority of an independently
        routed HTTPS Native MCP preview. The default product URL logic and
        Direct-mode fail-closed guard are never changed.
        """
        if os.environ.get("DRLINK_MCP_SERVER_SELF_ENABLED") != "1":
            return None
        raw = str(os.environ.get("DRLINK_MCP_NATIVE_PUBLIC_URL") or "").strip()
        if not raw:
            return None
        try:
            u = urlsplit(raw)
            name = u.hostname or ""
            port = u.port
            import ipaddress
            if (u.scheme != "https" or u.username or u.password or
                    not name or "." not in name or u.path not in ("/mcp", "/access/mcp") or
                    u.query or u.fragment or u.netloc.endswith("@") or
                    name in ("localhost", "localhost.localdomain")):
                raise ValueError("invalid HTTPS MCP authority")
            try:
                ipaddress.ip_address(name)
            except ValueError:
                pass
            else:
                raise ValueError("public MCP authority cannot be an IP address")
            if (port is not None and port < 1):
                raise ValueError("invalid public HTTPS port")
            canonical_host = name.encode("idna").decode("ascii").lower()
            if not all(
                len(label) in range(1, 64) and label[0].isalnum() and
                label[-1].isalnum() and all(c.isalnum() or c == "-" for c in label)
                for label in canonical_host.split(".")
            ):
                raise ValueError("invalid public hostname")
        except (ValueError, UnicodeError):
            raise ControlPlaneError("Invalid configured Native Server MCP HTTPS URL") from None
        suffix = (":%s" % port) if port and port != 443 else ""
        return "https://" + canonical_host + suffix + u.path

    def canonical_public_base(self) -> str:
        """Issuer/resource base from configured control identity, never request Host."""
        native = self._native_public_url()
        if native:
            return native[:-4]
        url = self.plane.mcp_public_url()
        if url and url != "Not configured":
            return url[:-4] if url.endswith("/mcp") else url.rstrip("/")
        return "http://%s:%s" % (self.listen_host, self.listen_port)

    def canonical_resource(self) -> str:
        native = self._native_public_url()
        if native:
            return native
        url = self.plane.mcp_public_url()
        if url and url != "Not configured":
            return url
        return self.canonical_public_base() + "/mcp"

    def _require_canonical_resource(self, resource: str) -> str:
        wanted = self.canonical_resource()
        if str(resource or "") != wanted:
            raise ControlPlaneError("resource must be exactly %s" % wanted)
        return wanted

    def close(self) -> None:
        self._sweep_stop.set()
        if self._sweeper is not None and self._sweeper.is_alive():
            self._sweeper.join(timeout=5)
        self._agent_stop.set()
        native = getattr(self, "_native_full", None)
        if native is not None:
            native.close()
        for _cid, (_stop, thread) in list(self._agents.items()):
            thread.join(timeout=1)
        self._agents.clear()

    def refresh_local_agents(self, base_url: Optional[str] = None) -> None:
        """Test-only: start in-process AgentLoop threads for connected clients.

        Production MCP Bridge must never impersonate Managed Hosts. This method
        requires both auto_agents=True and DRLINK_AI_TEST_LOCAL_AGENTS=1.
        """
        if not self.auto_agents:
            return
        if os.environ.get("DRLINK_AI_TEST_LOCAL_AGENTS") != "1":
            raise RuntimeError(
                "refresh_local_agents is a hermetic test seam only; "
                "set DRLINK_AI_TEST_LOCAL_AGENTS=1 or run a real Managed Host worker"
            )
        url = base_url or ("http://127.0.0.1:%s" % self.listen_port)
        for client in self.plane.connected_clients():
            cid = client["id"]
            if cid in self._agents:
                continue
            token = self.plane.issue_agent_credential(cid, rotate=True)
            if not token:
                continue
            stop = threading.Event()

            def _run(token=token, stop=stop, url=url):
                loop = AgentLoop(url, token, stop_event=stop)
                while not stop.is_set() and not self._agent_stop.is_set():
                    try:
                        loop.run_once()
                    except (binascii.Error, UnicodeError, ValueError):
                        # Invalid Basic credentials continue to normal client
                        # authentication failure handling below.
                        pass
                    stop.wait(0.05)

            thread = threading.Thread(target=_run, daemon=True, name="drlink-ai-agent-%s" % cid[:8])
            thread.start()
            self._agents[cid] = (stop, thread)

    def authenticate(self, headers) -> Optional[Any]:
        auth = _header(headers, "Authorization")
        if not auth.lower().startswith("bearer "):
            return None
        token = auth.split(" ", 1)[1].strip()
        if not token:
            return None
        resource = self.canonical_resource()
        with self._turns.turn(), self._lock:
            return self.plane.authenticate_principal(token, resource=resource)

    def authenticate_agent(self, headers) -> Optional[str]:
        auth = _header(headers, "Authorization")
        if not auth.lower().startswith("bearer "):
            return None
        token = auth.split(" ", 1)[1].strip()
        with self._lock:
            return self.plane.authenticate_agent(token)

    def oauth_metadata(self, headers=None) -> dict:
        base = self.canonical_public_base()
        resource = self.canonical_resource()
        return {
            "resource": resource,
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": list(OAUTH_SUPPORTED_SCOPES),
            "resource_name": "Data Relay Link MCP Bridge",
            "resource_documentation": "https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization",
        }

    def as_metadata(self, headers=None) -> dict:
        base = self.canonical_public_base()
        return {
            "issuer": base,
            "authorization_endpoint": base + "/oauth/authorize",
            "token_endpoint": base + "/oauth/token",
            "registration_endpoint": base + "/oauth/register",
            "revocation_endpoint": base + "/oauth/revoke",
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
            "scopes_supported": list(OAUTH_SUPPORTED_SCOPES),
            "resource_indicators_supported": True,
            "client_id_metadata_document_supported": True,
        }

    def issue_oauth_token(self, fields: dict, headers=None) -> Optional[dict]:
        grant = str(fields.get("grant_type") or "")
        if grant == "refresh_token":
            resource = str(fields.get("resource") or "")
            return self.plane.exchange_refresh_token(
                refresh_token=str(fields.get("refresh_token") or ""),
                client_id=str(fields.get("client_id") or ""),
                resource=resource,
                client_secret=str(fields.get("client_secret") or ""),
            )
        resource = self._require_canonical_resource(str(fields.get("resource") or ""))
        if grant == "client_credentials":
            issued = self.plane.client_credentials_token(
                str(fields.get("client_id") or ""),
                str(fields.get("client_secret") or ""),
                resource,
            )
            return issued
        if grant == "authorization_code":
            return self.plane.exchange_authorization_code(
                code=str(fields.get("code") or ""),
                verifier=str(fields.get("code_verifier") or ""),
                redirect_uri=str(fields.get("redirect_uri") or ""),
                resource=resource,
                client_id=str(fields.get("client_id") or ""),
                client_secret=str(fields.get("client_secret") or ""),
            )
        return None

    def register_oauth_client(self, metadata: dict) -> dict:
        return self.plane.register_oauth_client(metadata, supported_scopes=OAUTH_SUPPORTED_SCOPES)

    def revoke_oauth_credential(self, token: str) -> bool:
        return self.plane.revoke_oauth_credential(token)

    def _authorize(self, principal, endpoint: str, capability: str, operand=None) -> dict:
        decision = v24.authorize_ai_capability_v24(
            self.plane,
            identity=principal["name"],
            destination=endpoint,
            capability=capability,
            operand=operand,
        )
        if str((decision or {}).get("result") or "").upper() == "DENY":
            self._observe_expired_rules(principal, endpoint)
        return decision

    def _observe_expired_rules(self, principal, endpoint: str) -> None:
        """Best effort: attribute a denial to a lapsed Rule in the audit log, once per expiry."""
        try:
            for name, expires_at in v24.lapsed_ai_rules(self.plane, principal["name"], endpoint):
                self.plane.record_rule_expiry_observed("ai-access", name, expires_at)
        except Exception as exc:
            # Auditing the observation must never change or delay the (already fail-closed) decision.
            LOG.warning("AI rule expiry observation failed (%s)", type(exc).__name__)

    @staticmethod
    def _rule_name(decision: dict):
        winner = decision.get("winner") if decision else None
        if isinstance(winner, dict):
            return winner.get("name")
        return None

    def _call_server_full(self, principal, name: str, arguments: dict) -> dict:
        """Authenticated, operator-selected general administration on this Server.

        The execution account comes only from local service configuration.
        All process-control calls re-evaluate AI Access and job ownership;
        authentication never substitutes for command or file permission.
        """
        import drlink_mcp_full_control as full

        target = v24.SERVER_SELF_TARGET
        started = time.monotonic()
        decision = None
        correlation_id = None
        operand = ""
        payload = None
        failure = "Native full-control operation denied"
        result = "DENY"
        command_tools = {"exec", "server_exec", "server_run", "server_git"}
        job_tools = {"server_job_poll", "server_job_input", "server_job_stop"}
        aliases = {"server_read_file": "read_file", "server_write_file": "write_file",
                   "server_delete_file": "delete_file"}
        try:
            argument_error = _server_argument_error(name, arguments)
            if argument_error:
                raise full.FullControlDenied(argument_error)
            owner = str(principal["id"] or "")
            runtime = self._full_control_runtime(full)
            operation = aliases.get(name, name)
            native=isinstance(runtime,full.NativeServerRuntime)
            profile,accounts=runtime.profile_snapshot() if native else (None,full.eligible_accounts())
            requested = arguments.get("run_as")
            if "run_as" in arguments and (not isinstance(requested, str) or not requested):
                raise full.FullControlDenied("Invalid execution account")
            grant_rule = None
            job_context = None
            if name in job_tools:
                if "run_as" in arguments:
                    raise full.FullControlDenied("Job account cannot be overridden")
                job_context = runtime.grant_context(owner, str(arguments.get("job_id") or ""))
                operand = job_context["cwd"]
                requested = job_context["account"]
                grant_rule = job_context["rule_id"]
                capability = "exec"
            elif name in command_tools:
                operand = arguments["cwd"] if "cwd" in arguments else None
                capability = "exec"
            elif operation in full.FILE_ACTIONS:
                operand = str(arguments.get("path") or "")
                capability = operation
            else:
                raise full.FullControlDenied("Unsupported full-control operation")
            def validate_operand(account_name, patterns, value):
                try:
                    account = accounts[account_name]
                    if job_context is not None:
                        return full.started_cwd_allowed(value, operand, patterns, account)
                    if capability == "exec":
                        full.allowed_cwd(value if value is not None else full.default_cwd(account),
                                         patterns, account)
                    elif capability in full.FILE_ACTIONS and capability != "list_processes":
                        full.allowed_path(value, patterns, account)
                    return True
                except (full.FullControlDenied, OSError, ValueError, TypeError, KeyError):
                    return False

            decision = v24.resolve_ai_execution_grant(
                self.plane, identity=principal["name"], principal_id=str(principal["id"]),
                destination=target, capability=capability, operand=operand, run_as=requested, local_accounts=accounts,
                legacy_account=None if native else full.legacy_execution_account(),
                legacy_rule_ids=None if native else full.legacy_execution_rule_ids(), rule_id=grant_rule,
                validate_operand=validate_operand, reader_account=None if native else full.reader_execution_account(accounts),
                approved_profile=profile)
            if decision["action"] != "ALLOW":
                if job_context is not None:
                    runtime.revoke(owner, arguments["job_id"])
                changed = self._changed_approval(full, profile, requested, decision)
                if changed:
                    raise full.FullControlDenied(changed)
                choices = decision.get("accounts") or []
                hint = ("; choose an authorized run_as: " + ", ".join(choices)
                        if decision["reason_code"] == "AMBIGUOUS_DEFAULT" and choices else
                        "; check get_server execution_context and the reviewed AI Access Rule")
                raise full.FullControlDenied("AI Access: " + decision["reason_code"] + hint)
            account = accounts[decision["account"]]
            patterns = list(decision["patterns"])
            request_id = arguments.get("request_id") if name in command_tools else None
            earlier = None
            if request_id is not None:
                # On record before the start: no transaction covers a process.
                with self._lock:
                    earlier = self.plane.claim_ai_job_request(owner, request_id, _request_fingerprint(
                        "server", name, operand, account.name, arguments.get("argv"), arguments.get("command"),
                        arguments.get("timeout_seconds")))
            if earlier is not None:
                try:
                    if not earlier:
                        raise full.FullControlDenied("no job is known")
                    payload = dict(runtime.poll(owner, earlier, wait_ms=arguments.get("wait_ms", 1000)),
                                   repeated_request=True)
                except full.FullControlDenied as exc:
                    raise full.FullControlDenied(
                        "This request was already accepted%s and was not started again, but its state is not available "
                        "(%s). It may have run: check its effect. Use a new request_id to run it again."
                        % (" as job " + earlier if earlier else "", exc)) from exc
            elif name in command_tools or name == "server_job_input" or operation in ("write_file", "upload_file", "delete_file"):
                # As for a Managed Host: what is not on record is not started.
                correlation_id = _new_correlation_id()
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=target, capability=name, result="DISPATCHING",
                    rule=self._rule_name(decision), correlation_id=correlation_id,
                    operand=_audit_operand(account.name, account.uid, operand, _command_text(arguments)))
            if earlier is not None:
                operand = payload["cwd"]
            elif capability == "exec":
                operand = operand if operand is not None else full.default_cwd(account)
                # Initial working directory authorization is not a sandbox for
                # a general shell. Full-control grants the selected account's
                # real OS authority; both fact and user are explicit in tools.
                if name in command_tools:
                    canonical_cwd = full.allowed_cwd(operand, patterns, account)
                    options = dict(arguments)
                    options["cwd"] = canonical_cwd
                    options.pop("run_as", None)
                    options.pop("request_id", None)
                    extra={"grant_evidence":decision} if native else {}
                    try:
                        payload = runtime.start(owner, options, patterns, git=name == "server_git",
                                                account_name=account.name, grant_rule=decision["winner"]["id"],**extra)
                    except full.FullControlDenied as exc:
                        if request_id is not None and exc.not_started:
                            with self._lock:
                                self.plane.settle_ai_job_request(owner, request_id, None)
                        raise
                    if request_id is not None:
                        with self._lock:
                            self.plane.settle_ai_job_request(owner, request_id, payload["job_id"])
                elif name == "server_job_poll":
                    payload = runtime.poll(owner, arguments["job_id"],
                                           stdout_cursor=arguments.get("stdout_cursor", 0),
                                           stderr_cursor=arguments.get("stderr_cursor", 0),
                                           wait_ms=arguments.get("wait_ms", 0))
                elif name == "server_job_input":
                    payload = runtime.send(owner, arguments["job_id"], arguments.get("data", ""),
                                           eof=arguments.get("eof", False))
                else:
                    payload = runtime.stop(owner, arguments["job_id"])
            else:
                options = dict(arguments)
                options.pop("run_as", None)
                if native:
                    payload=runtime.file_action(owner,operation,options,patterns,account_name=account.name,
                        grant_rule=decision["winner"]["id"],grant_evidence=decision)
                else:
                    payload = full.execute_file_action(operation, options, patterns, account_name=account.name)
            result = "ALLOW"
        except full.FullControlFileNotFound:
            result = "NOT_FOUND"
            failure = "File does not exist"
        except (full.FullControlDenied, OSError, ValueError, TypeError, KeyError,
                ControlPlaneError) as exc:
            failure = str(exc)
        audit_operand = operand or ""
        if decision and decision.get("account"):
            selected = accounts[decision["account"]]
            audit_operand = _audit_operand(selected.name, selected.uid, operand, _command_text(arguments))
        try:
            self.plane.record_ai_activity(
                principal=principal["name"], endpoint=target, capability=name, result=result,
                rule=self._rule_name(decision), operand=audit_operand or None, correlation_id=correlation_id,
                duration_ms=int((time.monotonic() - started) * 1000), outcome=_outcome(payload or {}),
                **(_execution(payload or {}) if result == "ALLOW" else {}),
            )
        except Exception as exc:
            if result != "ALLOW" or correlation_id is None:
                raise
            # It has run, and the intent is on record: the caller keeps the job and its result.
            _log_internal_error(exc, tool=name, correlation_id=correlation_id, what="completion audit write failed")
            payload = dict(payload, audit_status="failed", retryable=False)
        if result != "ALLOW":
            return _text_result(result + ": " + failure, is_error=True)
        return _structured_result(payload)

    @staticmethod
    def _changed_approval(full, profile, requested, decision):
        """Why the approved account itself is refused. AI Access allows the operation, so its rules are not the cause."""
        if profile is None or decision["reason_code"] != "NO_COMPLETE_EXECUTION_GRANT":
            return None
        name = requested or profile["default"]
        reason = full.approved_accounts(profile)[1].get(name)
        return reason and ("This Server no longer accepts its approval of account '%s': %s. AI Access is not the cause. "
                           "The owner reviews the account and runs 'sudo drlink system execution configure' there." % (name, reason))

    def _native_execution_context(self, principal, target: str) -> dict:
        """Expose only accounts with a complete command grant, not all local users."""
        import drlink_mcp_full_control as full
        denied = {"state": "not_authorized_or_unavailable", "command_authorized":False,
                  "note":"Command discovery only. File/process permissions are evaluated separately.",
                  "os_access_verified":False}
        try:
            native=self._native_server_selected
            if not native:
                from frp_server_config import server_legacy_execution_disabled,ConfigError
                try:
                    if server_legacy_execution_disabled(self.root):return denied
                except (ConfigError,OSError,ValueError):return denied
            profile,accounts=self._full_control_runtime(full).profile_snapshot() if native else (None,full.eligible_accounts())
            def validate(account_name, patterns, value):
                try:
                    full.allowed_cwd(full.default_cwd(accounts[account_name]), patterns, accounts[account_name])
                    return True
                except (full.FullControlDenied, OSError, ValueError, KeyError):
                    return False
            def resolve(requested=None):
                return v24.resolve_ai_execution_grant(
                    self.plane, identity=principal["name"], principal_id=str(principal["id"]),
                    destination=target, capability="exec", run_as=requested, local_accounts=accounts,
                    legacy_account=None if native else full.legacy_execution_account(),
                    legacy_rule_ids=None if native else full.legacy_execution_rule_ids(),
                    validate_operand=validate,approved_profile=profile)
            choices = []
            for name, account in accounts.items():
                grant = resolve(name)
                if grant["action"] == "ALLOW":
                    choices.append({"account": name, "uid": account.uid, "home": account.home,
                                    "default_cwd": full.allowed_cwd(full.default_cwd(account), grant["patterns"], account),
                                    "administrative": account.uid == 0,
                                    "command_rule_paths":grant["patterns"],
                                    "local_roots":list(account.roots)})
            default = resolve()
            if default["action"] != "ALLOW":
                if choices:
                    return {"state": default["reason_code"], "accounts": choices,
                            "command_authorized": True, "os_access_verified": False}
                changed = self._changed_approval(full, profile, None, default)
                return dict(denied, state="approval_no_longer_holds", reason=changed) if changed else denied
            account = accounts[default["account"]]
            return {"state": "configured", "default_account": account.name, "uid": account.uid,
                    "default_cwd": full.allowed_cwd(full.default_cwd(account), default["patterns"], account),
                    "administrative": account.uid == 0, "accounts": choices,
                    "command_authorized": True, "os_access_verified": False}
        except (full.FullControlDenied, OSError, ValueError, TypeError, KeyError, ControlPlaneError):
            return denied

    def _call_server_self(self, principal, name: str, arguments: dict) -> dict:
        """Server-target policy is independent of enrolled Managed Host identity."""
        from drlink_control_db import execution_maintenance_pending
        if name not in ("get_server","get_system_info") and execution_maintenance_pending(self.root):
            return _text_result("DENY: AI execution unavailable during Server maintenance",is_error=True)
        if not self._native_server_selected and name not in ("get_server","get_system_info"):
            from frp_server_config import server_legacy_execution_disabled,ConfigError
            reason=None
            try:
                if server_legacy_execution_disabled(self.root):
                    reason="Native Server execution owner required after approval migration"
            except (ConfigError,OSError,ValueError):
                reason="Server execution configuration unavailable"
            if reason is not None:
                self.plane.record_ai_activity(principal=principal["name"],endpoint=v24.SERVER_SELF_TARGET,
                    capability=name,result="DENY",operand=arguments.get("cwd") or arguments.get("path"))
                return _text_result("DENY: "+reason,is_error=True)
        if ((self._native_server_selected or os.environ.get("DRLINK_MCP_SERVER_FULL_CONTROL_ENABLED") == "1")
                and name not in ("get_server", "get_system_info")):
            return self._call_server_full(principal, name, arguments)
        if "run_as" in arguments:
            return _text_result("DENY: execution account selection is unavailable on the restricted Server executor", is_error=True)
        if "request_id" in arguments:
            return _text_result("DENY: request_id is unavailable on the restricted Server executor", is_error=True)
        target = v24.SERVER_SELF_TARGET
        correlation_id = None
        start = time.monotonic()
        local_actions = {
            "server_read_file": ("read_file", "read_file"),
            "server_write_file": ("write_file", "write_file"),
            "server_delete_file": ("delete_file", "delete_file"),
            "server_git": ("exec", "run_git"),
            "server_run": ("exec", "run_dev_test"),
        }
        canonical = "get_system_info" if name in ("get_server", "get_system_info") else (
            local_actions[name][0] if name in local_actions else None
        )
        operand = (str(arguments.get("cwd") or "")
                   if name in ("server_git", "server_run")
                   else str(arguments.get("path") or ""))
        decision = None
        reason = "Server-self MCP disabled or AI Access implicit DENY"
        result = "DENY"
        payload = None

        # A caller cannot impersonate a Server by providing a managed endpoint name.
        self_enabled=os.environ.get("DRLINK_MCP_SERVER_SELF_ENABLED")
        # Host-info remains independently authorized even after local execution
        # withdrawal; its execution_context reports the denied approval.
        native_info=self._native_server_selected and self_enabled is None
        if (self_enabled=="1" or native_info) and canonical:
            decision = self._authorize(principal, target, canonical, operand or None)
            if decision["action"] == "ALLOW":
                if name in ("get_server", "get_system_info"):
                    uname = os.uname()
                    if name == "get_server":
                        payload = {"target": target, "type": "server",
                                   "status": "available", "nodename": uname.nodename}
                        payload["execution_context"] = self._native_execution_context(principal, target)
                    else:
                        payload = {"sysname": uname.sysname, "nodename": uname.nodename,
                                   "release": uname.release, "machine": uname.machine}
                    result = "ALLOW"
                elif os.environ.get("DRLINK_MCP_SERVER_LOCAL_EXEC_ENABLED") != "1":
                    reason = "Server-local executor is disabled"
                elif name in ("server_git", "server_run") and not operand:
                    reason = "Restricted Server executor requires an explicit approved cwd"
                elif name in ("server_git", "server_run") and not path_allowed(
                    os.path.join(operand, ".drlink-mcp-git-scope"
                                 if name == "server_git" else ".drlink-mcp-dev-command-scope"),
                    list(decision.get("patterns") or []),
                ):
                    # For Server-local git, command-exec permission alone is
                    # insufficient: the selected worktree needs an explicit
                    # AI Access path scope just like file operations.
                    reason = "Server-local cwd is outside AI Access path scopes"
                else:
                    action = local_actions[name][1]
                    request = {"action": action}
                    if name in ("server_git", "server_run"):
                        request.update({"cwd": arguments.get("cwd"), "argv": arguments.get("argv")})
                    else:
                        request["path"] = arguments.get("path")
                        if name == "server_write_file":
                            request["content"] = arguments.get("content")
                    if name != "server_read_file":
                        correlation_id = _new_correlation_id()
                        self.plane.record_ai_activity(
                            principal=principal["name"], endpoint=target, capability=name, result="DISPATCHING",
                            rule=self._rule_name(decision), operand=operand or None, correlation_id=correlation_id)
                    try:
                        payload = execute_as_unprivileged_user(request)
                        result = "ALLOW"
                    except ExecutorDenied as exc:
                        reason = "Server-local executor: %s" % exc
                    except (OSError, ValueError, TypeError):
                        reason = "Server-local executor could not complete the operation"
            else:
                reason = ("AI Access path scope denied" if decision.get("path_ok") is False and decision.get("matched_rules")
                          else "AI Access implicit DENY")
        try:
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=target,
                capability=name,
                result=result,
                rule=self._rule_name(decision),
                operand=operand or None,
                duration_ms=int((time.monotonic() - start) * 1000),
                correlation_id=correlation_id,
                outcome=_outcome(payload or {}),
                **(_execution(payload or {}) if result == "ALLOW" else {}),
            )
        except Exception as exc:
            if result != "ALLOW" or correlation_id is None:
                raise
            _log_internal_error(exc, tool=name, correlation_id=correlation_id, what="completion audit write failed")
            payload = dict(payload, audit_status="failed", retryable=False)
        if result != "ALLOW":
            return _text_result("DENY: " + reason, is_error=True)
        return _structured_result(payload)

    def _managed_client_id(self, endpoint: str) -> Optional[str]:
        row = self.plane.conn.execute(
            "SELECT e.client_id AS client_id FROM managed_endpoints e JOIN objects o ON o.id=e.object_id "
            "WHERE (e.client_id=? OR o.name=?) AND o.type='managed_endpoint' AND o.origin='managed' LIMIT 1",
            (endpoint, endpoint)).fetchone()
        return row["client_id"] if row else None

    def _server_job_timeout_cap(self) -> int:
        """Read the operator-owned asynchronous job cap; absent means hard maximum."""
        path = Path(self.root) / "etc/drlink/config.json"
        if not path.is_file():
            return MAX_JOB_EXECUTION_SECONDS
        try:
            from frp_server_config import load_config
            raw = load_config(path).get("managed_job_timeout_cap_seconds")
        except Exception as exc:
            raise ControlPlaneError(
                "Server job timeout configuration (managed_job_timeout_cap_seconds) is unreadable.") from exc
        if raw is None:
            return MAX_JOB_EXECUTION_SECONDS
        if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= MAX_JOB_EXECUTION_SECONDS:
            raise ControlPlaneError("managed_job_timeout_cap_seconds must be an integer from 1 to 86400.")
        return raw

    def _call_managed_job(self, principal, name: str, arguments: dict) -> dict:
        """MHJ: job_start/poll/input/stop for Managed Hosts under the existing `exec` grant.

        Owner, Managed Host and the job key are assigned here; nothing the model sends can
        replace them. Every operation is authorized again (with the original command)
        through the normal exec path, so a revoked grant fails closed.
        """
        if not isinstance(arguments, dict):
            return _text_result("DENY: arguments must be an object", is_error=True)
        if name == "job_start":
            return self._managed_job_start(principal, arguments)
        return self._managed_job_followup(principal, name, arguments)

    def _managed_job_start(self, principal, arguments: dict) -> dict:
        endpoint = str(arguments.get("endpoint") or "")
        command = arguments.get("command")
        timeout = arguments.get("execution_timeout", DEFAULT_JOB_EXECUTION_SECONDS)
        if endpoint == v24.SERVER_SELF_TARGET:
            return _text_result("DENY: job_start is for Managed Hosts; use server_exec for server:self", is_error=True)
        if not endpoint or not isinstance(command, str) or not command.strip():
            return _text_result("DENY: endpoint and a non-empty command are required", is_error=True)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= MAX_JOB_EXECUTION_SECONDS:
            return _text_result("DENY: execution_timeout must be an integer of 1..%d seconds"
                                % MAX_JOB_EXECUTION_SECONDS, is_error=True)
        try:
            server_cap=self._server_job_timeout_cap()
        except ControlPlaneError as exc:
            # Decide before any quota is reserved or job queued: an invalid operator setting
            # must fail closed without leaking a reservation.
            self.plane.record_ai_activity(
                principal=principal["name"], endpoint=endpoint, capability="exec",
                result="DENY", operand="job-timeout server configuration invalid")
            return _text_result("DENY: %s" % exc, is_error=True)
        # Resolve exactly one target before choosing the negotiated path.
        matches=self.plane.conn.execute(
            "SELECT o.id,o.name,e.client_id FROM managed_endpoints e JOIN objects o ON o.id=e.object_id "
            "WHERE (e.client_id=? OR o.name=?) AND o.type='managed_endpoint' AND o.origin='managed'",
            (endpoint,endpoint)).fetchall()
        if len(matches)>1:
            return _text_result("DENY: ambiguous Managed Host selector",is_error=True)
        if matches:
            target=matches[0]
            named=self.plane.get_object(endpoint)
            if named is not None and named['id']!=target['id']:
                return _text_result("DENY: ambiguous Managed Host selector",is_error=True)
            client=self.plane.client_for_endpoint(target['id'])
            if client is not None and client['ai_execution_version']!=0:
                if set(arguments)-{'endpoint','command','execution_timeout','run_as','request_id'}:
                    return self._refuse_job(principal,target['name'],'invalid job_start arguments',command)
                requested = arguments.get('run_as')
                if requested is not None and (not isinstance(requested, str) or not requested):
                    return self._refuse_job(principal,target['name'],'invalid execution account',command)
                if timeout>server_cap:
                    return self._refuse_job(principal,target['name'],
                        'execution_timeout %d exceeds effective cap %d seconds (source: server)' % (timeout,server_cap),command)
                return self._uei_managed_job_start(principal,target,client,command,timeout,run_as=requested,
                                                   request_id=arguments.get('request_id'))
        if arguments.get("run_as") is not None:
            return self._refuse_job(principal, endpoint, "run_as requires an account-bound Managed Host job API", command)
        caps_result = self.call_tool(
            principal, "exec",
            {"endpoint": endpoint, "op": "job_capabilities"},
            authz_operand=command,
        )
        caps = _result_payload(caps_result)
        agent_cap = caps.get("max_execution_seconds") if isinstance(caps, dict) else None
        if (caps_result.get("isError") or isinstance(agent_cap, bool)
                or not isinstance(agent_cap, int) or not 1 <= agent_cap <= MAX_JOB_EXECUTION_SECONDS):
            return _text_result("DENY: Agent job API unsupported or timeout capability unavailable/invalid", is_error=True)
        job_id = "mhj_" + uuid.uuid4().hex
        client_id = self._managed_client_id(endpoint) or endpoint
        request_id = arguments.get("request_id")
        if request_id is not None:
            try:
                with self._lock:
                    earlier = self.plane.claim_ai_job_request(
                        principal["id"], request_id, _request_fingerprint("host", client_id, command, timeout, None), job_id)
            except ControlPlaneError as exc:
                return self._refuse_job(principal, endpoint, str(exc), command)
            if earlier is not None:
                return self._repeated_request(principal, earlier)

        def nothing_started():
            if request_id is not None:
                with self._lock:
                    self.plane.settle_ai_job_request(principal["id"], request_id, None)

        if not self._reserve_managed_job(job_id, principal["id"], client_id, timeout):
            nothing_started()
            return _text_result("DENY: " + self._quota_text(principal["id"], client_id), is_error=True)
        agent_args = {
            "endpoint": endpoint, "op": "job_start", "job_key": job_id, "owner": principal["id"],
            "host_id": client_id,
            "job_command": command, "execution_timeout": timeout,
            "agent_max_execution_seconds": agent_cap,
        }
        result = self.call_tool(principal, "exec", agent_args, authz_operand=command)
        finished = self._finish_managed_job(result, job_id)
        payload = _result_payload(finished)
        if finished.get("isError") and not (isinstance(payload, dict)
                                             and str(payload.get("result", "")).upper() in JOB_RESULT_LOST):
            self._finish_managed_reservation(job_id, "REJECTED")
            nothing_started()
        elif isinstance(payload, dict) and "state" in payload:
            self._observe_managed_job_state(job_id, payload.get("state"))
        return finished

    def _refuse_job(self,principal,endpoint,reason,command='',*,operand=None,correlation_id=None):
        """A refused job operation is on record like any other refused operation, with its reason."""
        self.plane.record_ai_activity(principal=principal['name'],endpoint=endpoint,capability='exec',result='DENY',
            operand=operand or _audit_operand(None,None,None,_command_text({'command':command})),
            correlation_id=correlation_id,outcome=reason)
        return _text_result('DENY: '+reason,is_error=True)

    @staticmethod
    def _failed_start(row):
        """The Agent's answer when it ended the original request without running its command, else None."""
        try:
            stored=json.loads(row['result_json'] or 'null')
        except ValueError:
            return None
        return stored if isinstance(stored,dict) and stored.get('result')!='ALLOW' and 'fingerprint' not in stored else None

    def _granted_uid(self,grant):
        """UID of the account that was granted; None once the Managed Host has reported another approval.

        A grant names its account by a digest, and the approved profile has the rest.
        """
        row=self.plane.conn.execute('SELECT ai_execution_profile_json FROM clients WHERE id=?',(grant['client'],)).fetchone()
        profile=json.loads(row[0]) if row and row[0] else {}
        if profile.get('generation')!=grant['identity']['generation']:
            return None
        return profile['accounts'][grant['account']]['identity']['uid']

    def _request_in_flight(self, principal, job_id):
        """True: another call with this request_id is starting the job now. False: such a call never came to its end.

        None: no request of this AI Identity names the job.
        """
        row = self.plane.conn.execute("SELECT created_at FROM ai_job_requests WHERE principal_id=? AND job_id=?",
                                      (principal["id"], str(job_id or ""))).fetchone()
        if row is None or not job_id:
            return None
        asked = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
        return datetime.now(timezone.utc) - asked < timedelta(seconds=REQUEST_START_SECONDS)

    def _repeated_request(self, principal, job_id: str) -> dict:
        """The answer to a request that already has a job: what is known of that job now. Nothing is started."""
        result = self._managed_job_followup(principal, "job_poll", {"job_id": job_id})
        payload = _result_payload(result)
        if not isinstance(payload, dict):
            payload = {"error": _result_text(result)}
        payload.update(job_id=job_id, repeated_request=True)
        return _text_result(json.dumps(payload, indent=2), is_error=bool(result.get("isError")))

    def _uei_managed_job_start(self,principal,target,client,command,timeout,run_as=None,request_id=None):
        # The durable ai_jobs row is the original attempt; the existing public
        # mhj key is just its opaque handle and existing quota reservation.
        job_id='mhj_'+uuid.uuid4().hex
        args={'endpoint':target['name'],'command':command,'execution_timeout':timeout,'job_key':job_id}
        if run_as is not None:
            args['run_as'] = run_as
        correlation_id=_new_correlation_id()
        earlier=None
        try:
            with self._dispatch_slot('exec'):
                with self._lock, self.plane.batch():
                    grant = self.plane._uei_job_authority(principal['id'],target['id'],client['id'],'exec',args)
                    if request_id is not None:
                        earlier=self.plane.claim_ai_job_request(principal['id'],request_id,
                            _request_fingerprint('host',client['id'],command,timeout,run_as),job_id)
                    if earlier is None:
                        if not self._reserve_managed_job(job_id,principal['id'],client['id'],timeout,locked=True):
                            raise ControlPlaneError(self._quota_text(principal['id'],client['id']))
                        self.plane.enqueue_uei_job(principal_id=principal['id'],endpoint_object_id=target['id'],
                            client_id=client['id'],capability='exec',arguments=args,correlation_id=correlation_id)
                        self.plane.record_ai_activity(principal=principal['name'],endpoint=target['name'],
                            capability='exec',result='DISPATCHING',correlation_id=correlation_id,
                            operand=_audit_operand(grant['account'],self._granted_uid(grant),grant['operand'],command))
        except ControlPlaneError as exc:
            self._refuse_job(principal,target['name'],str(exc),command)
            return self._uei_refusal(principal,target,client,'exec',exc)
        if earlier is not None:
            return self._repeated_request(principal,earlier)
        # Queue admission is not proof of a running process; do not wait for
        # the command's terminal completion and never replay the original job.
        return _text_result(json.dumps({'job_id':job_id,'state':'STARTING','delivery':'queued'},indent=2))

    def _quota_text(self, principal_id: str, client_id: str) -> str:
        """Which of the two limits is reached: the caller can end jobs of its own, not those of others."""
        own = self.plane.conn.execute(
            "SELECT COUNT(*) FROM managed_job_reservations WHERE principal_id=? AND terminal_state IS NULL AND expires_at>?",
            (principal_id, datetime.now(timezone.utc).isoformat())).fetchone()[0]
        whose = ("this AI Identity has %d running long jobs, the most that are possible" % own
                 if own >= MAX_SERVER_ACTIVE_JOBS_PER_PRINCIPAL else
                 "%d long jobs run on this Managed Host, the most that are possible; other AI Identities have some of them"
                 % MAX_SERVER_ACTIVE_JOBS_PER_HOST)
        return "Managed Host long-job concurrency quota reached: %s. Nothing was started. Try again when one has ended" % whose

    def _reserve_managed_job(self, job_id: str, principal_id: str, client_id: str, timeout: int, *, locked=False) -> bool:
        """Atomically reserve server-wide host/principal capacity before dispatch."""
        now = datetime.now(timezone.utc)
        started = now.isoformat()
        expires = (now + timedelta(seconds=timeout + JOB_SWEEP_GRACE_SECONDS)).isoformat()
        conn = self.plane.conn
        # The bridge shares one sqlite connection across request threads. SQLite
        # serializes separate connections, but overlapping BEGINs on one
        # connection raise "cannot start a transaction within a transaction".
        with contextlib.nullcontext() if locked else self._lock:
            with ConnectionWriter(conn).batch():
                conn.execute(
                    "DELETE FROM managed_job_reservations WHERE expires_at <= ? OR terminal_state IS NOT NULL",
                    (started,))
                principal_count = conn.execute(
                    "SELECT COUNT(*) FROM managed_job_reservations WHERE principal_id=? AND expires_at>? "
                    "AND terminal_state IS NULL", (principal_id, started)).fetchone()[0]
                host_count = conn.execute(
                    "SELECT COUNT(*) FROM managed_job_reservations WHERE client_id=? AND expires_at>? "
                    "AND terminal_state IS NULL", (client_id, started)).fetchone()[0]
                if (principal_count >= MAX_SERVER_ACTIVE_JOBS_PER_PRINCIPAL
                        or host_count >= MAX_SERVER_ACTIVE_JOBS_PER_HOST):
                    return False
                conn.execute(
                    "INSERT INTO managed_job_reservations(job_id,principal_id,client_id,started_at,expires_at) "
                    "VALUES(?,?,?,?,?)", (job_id, principal_id, client_id, started, expires))
        return True

    def _finish_managed_reservation(self, job_id: str, terminal_state: str, *, locked=False) -> None:
        with contextlib.nullcontext() if locked else self._lock:
            with ConnectionWriter(self.plane.conn).batch():
                self.plane.conn.execute(
                    "UPDATE managed_job_reservations SET terminal_state=? WHERE job_id=? AND terminal_state IS NULL",
                    (terminal_state, job_id))

    def _observe_managed_job_state(self, job_id: str, state) -> None:
        if isinstance(state, str) and state.upper() not in ("STARTING", "RUNNING"):
            self._finish_managed_reservation(job_id, state.upper())

    def _finish_managed_job(self, result: dict, job_id: str, op: str = "job_start") -> dict:
        payload = _result_payload(result)
        if result.get("isError"):
            if isinstance(payload, dict) and str(payload.get("result", "")).upper() in JOB_RESULT_LOST:
                # The Agent link dropped: the operation may or may not have happened.
                payload["job_id"] = job_id
                payload["retryable"] = op in ("job_poll", "job_stop")
                if op == "job_start":
                    payload["hint"] = ("the job may have started or may still start; call job_poll with "
                                       "this job_id and do not resubmit the command")
                return _text_result(json.dumps(payload, indent=2), is_error=True)
            return result
        if not isinstance(payload, dict) or "state" not in payload:
            # An Agent without the job API ran no command (the command is job_command only).
            return _text_result("UNSUPPORTED: this Agent does not support the Managed Host job API; "
                                "no command was run. Upgrade the Agent or use exec.", is_error=True)
        payload["job_id"] = job_id
        self._observe_managed_job_state(job_id, payload.get("state"))
        return _text_result(json.dumps(payload, indent=2))

    def _owned_managed_job(self, principal, job_id):
        if not isinstance(job_id, str) or not job_id.startswith("mhj_"):
            return None
        return self.plane.conn.execute(
            "SELECT * FROM ai_jobs "
            "WHERE capability = 'exec' AND principal_id = ? "
            "AND json_extract(payload_json, '$.arguments.job_key') = ? "
            "AND (json_extract(payload_json, '$.arguments.op') = 'job_start' "
            "OR json_type(payload_json, '$.authz.execution.execution_timeout')='integer') "
            "ORDER BY created_at LIMIT 1", (principal["id"], job_id)).fetchone()

    def _managed_job_followup(self, principal, name: str, arguments: dict) -> dict:
        job_id = arguments.get("job_id")
        row = self._owned_managed_job(principal, job_id)
        if row is None:
            asked = self._request_in_flight(principal, job_id)
            if asked and name == "job_poll":
                return _text_result(json.dumps({"job_id": job_id, "state": "STARTING", "delivery": "not queued yet"}, indent=2))
            reason = {True: "the job has not started yet", None: "not_found"}.get(
                asked, "not_found: the request was received, but the Server was interrupted before it started anything. "
                       "Send it again with another request_id")
            self.plane.record_ai_activity(principal=principal["name"], endpoint="-", capability="exec",
                                          result="DENY", operand="managed job not found")
            return _text_result("DENY: " + reason, is_error=True)
        endpoint_row = self.plane.conn.execute(
            "SELECT name FROM objects WHERE id = ?", (row["endpoint_object_id"],)).fetchone()
        client = self.plane.client_for_endpoint(row["endpoint_object_id"])
        if endpoint_row is None or client is None or client["id"] != row["client_id"]:
            self.plane.record_ai_activity(principal=principal["name"], endpoint="-", capability="exec",
                                          result="DENY", operand="managed job host changed")
            return _text_result("DENY: the job's Managed Host changed or is gone", is_error=True)
        original=json.loads(row["payload_json"])
        if isinstance((original.get('authz') or {}).get('execution'),dict):
            return self._uei_managed_job_followup(principal,row,endpoint_row,client,name,arguments)
        # A legacy receipt is never an authorization to use a negotiated
        # account-bound host; it cannot fall back to the inherited executor.
        if client['ai_execution_version']!=0:
            return self._refuse_job(principal,endpoint_row['name'],'legacy job continuation unavailable',operand=name)
        command = (original.get("arguments") or {}).get("job_command") or ""
        agent_args = {"endpoint": endpoint_row["name"], "op": name, "job_key": job_id,
                      "owner": principal["id"], "host_id": row["client_id"]}
        invalid = self._job_op_arguments(name, arguments, agent_args)
        if invalid:
            return _text_result("DENY: " + invalid, is_error=True)
        result = self.call_tool(principal, "exec", agent_args, authz_operand=command)
        if result.get("isError") and _result_text(result).startswith("DENY"):
            self._queue_job_revoke(principal, row, endpoint_row["name"], job_id)
            return result
        return self._finish_managed_job(result, job_id, name)

    def _uei_managed_job_followup(self,principal,row,endpoint,client,name,arguments):
        job_id=arguments['job_id']
        allowed={'job_id'}|({'stdout_cursor','stderr_cursor','wait_ms'} if name=='job_poll'
                            else {'data_b64','eof'} if name=='job_input' else set())
        if set(arguments)-allowed or ('eof' in arguments and type(arguments['eof']) is not bool):
            return self._refuse_job(principal,endpoint['name'],'invalid continuation arguments',operand=name)
        args={'job_action':name,'parent_job_id':row['id']}
        invalid=self._job_op_arguments(name,arguments,args)
        if invalid:return self._refuse_job(principal,endpoint['name'],invalid,operand=name)
        correlation_id=None
        try:
            with self._lock, self.plane.batch():
                current=self.plane.conn.execute('SELECT * FROM ai_jobs WHERE id=?',(row['id'],)).fetchone()
                if not current:raise ControlPlaneError('Original job unavailable')
                payload=json.loads(current['payload_json'])
                original=payload['authz']['execution']
                fresh=self.plane._uei_job_authority(principal['id'],row['endpoint_object_id'],client['id'],
                    'exec',payload['arguments'])
                if fresh!=original or current['uei_lease_revoked']:
                    raise ControlPlaneError('Original job authority changed or revoked')
                if current['status']=='queued':
                    if name=='job_input':raise ControlPlaneError('Job has not started')
                    if name=='job_stop':
                        self.plane.terminalize_ai_job(current['id'],'cancelled')
                        self._finish_managed_reservation(job_id,'STOPPED',locked=True)
                        return _text_result(json.dumps({'job_id':job_id,'state':'STOPPED','reason':'cancelled_before_claim'}))
                    return _text_result(json.dumps({'job_id':job_id,'state':'STARTING','delivery':'queued',
                        'stdout':{'data_b64':'','next_cursor':args['stdout_cursor'],'size':0,'truncated_before':0},
                        'stderr':{'data_b64':'','next_cursor':args['stderr_cursor'],'size':0,'truncated_before':0}}))
                failed_start=self._failed_start(current)
                # An Agent of an earlier release says DENY to one that did start, too, and only then with this text.
                if (current['status']=='done' and failed_start is not None and failed_start.get('result')=='DENY'
                        and failed_start.get('error')!='Native command terminal receipt unconfirmed'):
                    self._finish_managed_reservation(job_id,'REJECTED',locked=True)
                    self.plane.record_ai_activity(principal=principal['name'],endpoint=endpoint['name'],
                        capability='exec',result='DENY',operand=name,execution_state='rejected',
                        outcome=failed_start.get('error'))
                    return _text_result(json.dumps({'job_id':job_id,'state':'REJECTED','result':'DENY',
                        'error':failed_start.get('error') or 'refused by the Managed Host'}),is_error=True)
                if current['status'] not in ('running','done'):
                    # A server timeout after claim is not a native exit receipt.
                    state='UNKNOWN' if current['attempt_id'] else ('STOPPED' if current['status']=='cancelled' else 'TIMEOUT')
                    self._finish_managed_reservation(job_id,state,locked=True)
                    if name=='job_input':raise ControlPlaneError('Job stdin unavailable')
                    answer={'job_id':job_id,'state':state,'reason':current['status']}
                    if failed_start is not None and failed_start.get('error'):answer['error']=failed_start['error']
                    return _text_result(json.dumps(answer))
            # Separate bounded signed queue operation; never dispatch a shell
            # command or reassign the parent account from this request.
            with self._dispatch_slot('exec'):
                correlation_id=_new_correlation_id()
                self.plane.record_ai_activity(principal=principal['name'],endpoint=endpoint['name'],
                    capability='exec',result='DISPATCHING',operand=name,correlation_id=correlation_id)
                op_id,result=self._dispatch_endpoint(principal=principal,client_id=client['id'],
                    endpoint_object_id=row['endpoint_object_id'],capability='exec',arguments=args,
                    patterns=[],timeout=30,correlation_id=correlation_id,account_bound=True)
                outcome=result.get('result') or 'ERROR'
                if failed_start is not None and result.get('error')=='job not found':
                    # The host keeps a record before it starts anything: without one it never started.
                    result=dict(result,state='REJECTED',error=failed_start.get('error') or 'job not found')
                    self._finish_managed_reservation(job_id,'REJECTED')
                self.plane.record_ai_activity(principal=principal['name'],endpoint=endpoint['name'],
                    capability='exec',result=outcome,operand=name,correlation_id=correlation_id,
                    outcome=_outcome(result),
                    # A follow-up without a state failed itself; that says nothing about the job.
                    **(_execution(result,outcome) if result.get('state') else {}))
                result=dict(result)
                result.pop('job_key',None)
                return self._finish_managed_job(_text_result(json.dumps(result),is_error=outcome!='ALLOW'),job_id,name)
        except ControlPlaneError as exc:
            return self._refuse_job(principal,endpoint['name'],str(exc),operand=name,correlation_id=correlation_id)

    @staticmethod
    def _job_op_arguments(name: str, arguments: dict, agent_args: dict) -> Optional[str]:
        if name == "job_poll":
            for key in ("stdout_cursor", "stderr_cursor", "wait_ms"):
                value = arguments.get(key, 0)
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    return "%s must be a non-negative integer" % key
                agent_args[key] = value
            agent_args["wait_ms"] = min(agent_args["wait_ms"], MAX_JOB_POLL_WAIT_MS)
        elif name == "job_input":
            data = arguments.get("data_b64", "")
            if not isinstance(data, str):
                return "data_b64 must be a base64 string"
            agent_args["data_b64"] = data
            agent_args["eof"] = bool(arguments.get("eof"))
        return None

    def _queue_job_revoke(self, principal, row, endpoint_name: str, job_id: str) -> bool:
        """Authorization failed for a job that may still run: stop it without any grant."""
        correlation_id = _new_correlation_id()
        try:
            with self._lock:
                self.plane.enqueue_ai_job(
                    principal_id=principal["id"], endpoint_object_id=row["endpoint_object_id"],
                    client_id=row["client_id"], capability="exec",
                    arguments={"endpoint": endpoint_name, "op": "job_stop", "job_key": job_id,
                               "owner": principal["id"], "host_id": row["client_id"]},
                    patterns=[], timeout=10, correlation_id=correlation_id)
            self.plane.record_ai_activity(principal=principal["name"], endpoint=endpoint_name,
                                          capability="exec", result="DENY",
                                          operand="managed job revoked: stop queued",
                                          correlation_id=correlation_id)
            return True
        except Exception as exc:
            _log_internal_error(exc, tool="job_stop", correlation_id=correlation_id, job_id=job_id,
                                what="job revoke stop could not be queued")
            return False

    def _job_stop_pending_or_done(self, job_id: str) -> bool:
        rows = self.plane.conn.execute(
            "SELECT status FROM ai_jobs WHERE capability = 'exec' "
            "AND json_extract(payload_json, '$.arguments.job_key') = ? "
            "AND json_extract(payload_json, '$.arguments.op') = 'job_stop'", (job_id,)).fetchall()
        return any(row["status"] in ("queued", "running", "done") for row in rows)

    def _job_still_authorized(self, row, endpoint_name: str, command: str):
        """Return (principal, authorized) for the principal that started this job."""
        found = self.plane.conn.execute(
            "SELECT * FROM ai_principals WHERE id = ?", (row["principal_id"],)).fetchone()
        if found is None:
            return None, False
        principal = dict(found)
        if not principal.get("enabled") or principal.get("credential_status") not in ("active", "verified"):
            return principal, False
        decision = self._authorize(principal, endpoint_name, "exec", command)
        return principal, decision["action"] == "ALLOW"

    def start_job_sweeper(self, interval: Optional[float] = None) -> Optional[threading.Thread]:
        """Run sweep_managed_jobs periodically (DRLINK_MCP_JOB_SWEEP_SECONDS, default 30, 0 = off)."""
        if interval is None:
            raw = os.environ.get("DRLINK_MCP_JOB_SWEEP_SECONDS", "").strip()
            try:
                interval = float(raw) if raw else DEFAULT_JOB_SWEEP_SECONDS
            except ValueError:
                LOG.warning("DRLINK_MCP_JOB_SWEEP_SECONDS must be a number; using %d", DEFAULT_JOB_SWEEP_SECONDS)
                interval = DEFAULT_JOB_SWEEP_SECONDS
        if interval <= 0 or (self._sweeper is not None and self._sweeper.is_alive()):
            return self._sweeper

        def _loop() -> None:
            while not self._sweep_stop.wait(interval):
                scope = getattr(self.plane, "request_scope", None)
                try:
                    with scope() if scope is not None else contextlib.nullcontext():
                        self.sweep_managed_jobs()
                except Exception as exc:
                    _log_internal_error(exc, tool="job_stop", what="managed job sweep failed")

        self._sweeper = threading.Thread(target=_loop, daemon=True, name="drlink-mcp-job-sweeper")
        self._sweeper.start()
        return self._sweeper

    def sweep_managed_jobs(self, *, now: Optional[datetime] = None) -> int:
        """Stop unattended Managed Host jobs whose authorization no longer holds.

        Polling re-authorizes only while somebody polls. This closes the gap for a job nobody
        reads any more: a disabled principal or a revoked/changed rule stops it. Returns the
        number of grant-free stops queued; a stop already queued or done is never duplicated.
        """
        spool_sweep = getattr(self.plane, "_maybe_sweep_ai_job_result_spools", None)
        if callable(spool_sweep):
            spool_sweep()
        now = now or datetime.now(timezone.utc)
        if self.plane.conn.execute("SELECT 1 FROM managed_job_reservations WHERE terminal_state IS NULL").fetchone() is None:
            return 0
        # Signed renewable attempts self-revoke on lease loss. Existing
        # reservation cleanup observes the same durable original row.
        with self._lock, self.plane.batch():
            terminal_predicate = (
                "terminal_state IS NULL AND job_id IN (SELECT json_extract(payload_json,'$.arguments.job_key') "
                "FROM ai_jobs WHERE json_type(payload_json,'$.authz.execution.execution_timeout')='integer' "
                "AND status IN ('done','expired','cancelled','recovery_required','timeout'))")
            expected = self.plane.conn.execute(
                "SELECT COUNT(*) FROM managed_job_reservations WHERE " + terminal_predicate).fetchone()[0]
            changed = self.plane.conn.execute(
                "UPDATE managed_job_reservations SET terminal_state='RECONCILED' WHERE " + terminal_predicate).rowcount
            if changed != expected:
                raise ControlPlaneError("Managed Job terminal reconciliation changed during writer transaction")
        floor = (now - timedelta(seconds=MAX_JOB_EXECUTION_SECONDS + JOB_SWEEP_GRACE_SECONDS)).strftime("%Y-%m-%d")
        rows = self.plane.conn.execute(
            "SELECT id, principal_id, endpoint_object_id, client_id, created_at, payload_json FROM ai_jobs "
            "WHERE capability = 'exec' AND json_extract(payload_json, '$.arguments.op') = 'job_start' "
            "AND substr(created_at, 1, 10) >= ? ORDER BY created_at", (floor,)).fetchall()
        queued = 0
        for row in rows:
            arguments = json.loads(row["payload_json"]).get("arguments") or {}
            job_id = arguments.get("job_key")
            if not job_id or self._job_stop_pending_or_done(job_id):
                continue
            reservation = self.plane.conn.execute(
                "SELECT terminal_state FROM managed_job_reservations WHERE job_id=?", (job_id,)
            ).fetchone()
            if reservation is None or reservation["terminal_state"] is not None:
                continue
            try:
                started = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
            except ValueError:
                # A malformed timestamp cannot prove that the job is expired.
                # Re-authorize it now; skipping it could leave revoked work running.
                started = None
            if started is not None and started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            window = int(arguments.get("execution_timeout") or DEFAULT_JOB_EXECUTION_SECONDS) + JOB_SWEEP_GRACE_SECONDS
            if started is not None and (now - started).total_seconds() > window:
                continue  # past its execution deadline and retention: the Agent reaped it
            endpoint = self.plane.conn.execute(
                "SELECT name FROM objects WHERE id = ?", (row["endpoint_object_id"],)).fetchone()
            if endpoint is None:
                continue
            principal, authorized = self._job_still_authorized(
                row, endpoint["name"], arguments.get("job_command") or "")
            if authorized:
                # Reconcile terminal state even when the caller has stopped
                # polling. Start both cursors at the Agent's spool ceiling so
                # this bookkeeping read cannot consume or duplicate user output.
                # The request is non-blocking and still revalidates the job's
                # owner, host, and grant through the normal follow-up path.
                try:
                    with ai_housekeeping():
                        self._managed_job_followup(principal, "job_poll", {
                            "job_id": job_id,
                            "stdout_cursor": 1024 * 1024,
                            "stderr_cursor": 1024 * 1024,
                            "wait_ms": 0,
                        })
                except Exception as exc:
                    _log_internal_error(exc, tool="job_poll", job_id=job_id,
                                        what="managed job state observation failed")
                continue
            if principal is None:
                principal = {"id": row["principal_id"], "name": "-"}
            if self._queue_job_revoke(principal, row, endpoint["name"], job_id):
                queued += 1
        return queued

    def call_tool(self, principal, name: str, arguments: dict, *, authz_operand: Optional[str] = None) -> dict:
        if name in MANAGED_JOB_TOOLS and authz_operand is None:
            return self._call_managed_job(principal, name, arguments)
        if name == "exec" and authz_operand is None and isinstance(arguments, dict):
            forged = sorted(INTERNAL_EXEC_ARGUMENTS.intersection(arguments))
            if forged:
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=str(arguments.get("endpoint") or "-"),
                    capability="exec", result="DENY",
                    operand="internal job arguments refused: %s" % ",".join(forged))
                return _text_result(
                    "DENY: exec does not accept internal job arguments (%s); use job_start, job_poll, "
                    "job_input or job_stop" % ",".join(forged), is_error=True)
        if name in SERVER_TOOLS:
            return self._call_server_self(principal, name, arguments)
        if name not in AI_CAPABILITIES:
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=str(arguments.get("endpoint") or "-"),
                capability=name,
                result="DENY",
                operand="unknown capability",
            )
            return _text_result("DENY: unknown capability", is_error=True)
        if name == "list_hosts":
            hosts = []
            rules = []
            for obj in self.plane.list_objects():
                if obj["type"] != "managed_endpoint":
                    continue
                allowed = False
                for cap in ("list_hosts", "get_host", "get_system_info"):
                    decision = self._authorize(principal, obj["name"], cap)
                    if decision["action"] == "ALLOW":
                        allowed = True
                        if self._rule_name(decision) not in rules:
                            rules.append(self._rule_name(decision))
                        break
                if allowed:
                    client = None
                    if obj.get("client_id"):
                        client = self.plane.conn.execute(
                            "SELECT * FROM clients WHERE id = ?", (obj["client_id"],)
                        ).fetchone()
                    hosts.append(
                        {
                            "name": obj["name"],
                            "status": obj.get("status"),
                            "client_id": obj.get("client_id"),
                            "connectivity": self.plane.managed_host_connectivity(client),
                            "ai_executor": self.plane.ai_executor_status(client),
                        }
                    )
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint="*",
                capability="list_hosts",
                result="ALLOW" if hosts else "DENY",
                rule=", ".join(str(rule) for rule in rules if rule),
            )
            return _structured_result({"hosts": hosts}, text=json.dumps(hosts, indent=2))
        endpoint = str(arguments.get("endpoint") or arguments.get("host") or "")
        if endpoint == v24.SERVER_SELF_TARGET:
            return self._call_server_self(principal, name, arguments)
        if not endpoint:
            raise ControlPlaneError("endpoint is required")
        with self._turns.turn():
            return self._call_managed_host(principal, name, arguments, endpoint, authz_operand)

    def _call_managed_host(self, principal, name, arguments, endpoint, authz_operand):
        """Authorize, audit and dispatch one operation of a Managed Host."""
        operand = arguments.get("path") or arguments.get("command") or arguments.get("operand")
        if authz_operand is not None:
            # Job operations authorize the original command (server-held), while the
            # Agent payload carries it only as job_command.
            operand = authz_operand
        start = time.monotonic()
        # list_hosts exposes the immutable Client ID as well as the endpoint
        # name. Resolve an exact ID to exactly one Managed Host before the
        # existing canonical policy evaluation. Never use a prefix, name
        # collision or this alias to confer Server-self access.
        requested_endpoint = endpoint
        id_rows = self.plane.conn.execute(
            "SELECT o.id, o.name, e.client_id FROM managed_endpoints e "
            "JOIN objects o ON o.id=e.object_id WHERE e.client_id=? "
            "AND o.type='managed_endpoint' AND o.origin='managed'", (endpoint,)
        ).fetchall()
        resolved_id = None
        if id_rows:
            named = self.plane.get_object(endpoint)
            if (len(id_rows) != 1 or id_rows[0]["name"] == v24.SERVER_SELF_TARGET
                    or (named is not None and named["id"] != id_rows[0]["id"])):
                self.plane.record_ai_activity(principal=principal["name"], endpoint=requested_endpoint,
                    capability=name, result="DENY", operand=operand)
                return _text_result("DENY\nReason: ambiguous endpoint selector", is_error=True)
            resolved_id = id_rows[0]["id"]
            endpoint = id_rows[0]["name"]
        target = self.plane.get_object(endpoint)
        uei_client = self.plane.client_for_endpoint(target['id']) if target is not None else None
        if uei_client is not None and uei_client['ai_execution_version'] != 0 and name != 'get_host':
            # All negotiated operations enter this branch before the historical
            # Server-local path evaluation or inherited-identity dispatch.
            refused = ('account-bound operation is not ready' if name not in UEI_SHORT_CAPABILITIES
                       or authz_operand is not None or 'execution_timeout' in arguments else
                       'endpoint changed during authorization' if resolved_id is not None
                       and (target['id']!=resolved_id or uei_client['id']!=requested_endpoint) else None)
            if refused:
                self.plane.record_ai_activity(principal=principal['name'],endpoint=endpoint,capability=name,
                    result='DENY',operand=operand,outcome=refused)
                return _text_result('DENY: '+refused,is_error=True)
            return self._call_uei_operation(principal,target,uei_client,name,arguments,start)
        if 'run_as' in arguments or 'cwd' in arguments:
            return _text_result('DENY: account selection is unavailable for this target',is_error=True)
        decision = self._authorize(principal, endpoint, name, operand)
        if resolved_id is not None and (decision.get("endpoint_row") is None
                or decision["endpoint_row"]["id"] != resolved_id):
            self.plane.record_ai_activity(principal=principal["name"], endpoint=requested_endpoint,
                capability=name, result="DENY", operand=operand)
            return _text_result("DENY\nReason: endpoint changed during authorization", is_error=True)
        if decision["action"] != "ALLOW":
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="DENY",
                rule=self._rule_name(decision),
                operand=operand,
                duration_ms=int((time.monotonic() - start) * 1000),
            )
            return _text_result("DENY\nReason: %s" % decision["reason"], is_error=True)
        if name == "exec" and arguments.get("op") == "job_start":
            requested = arguments.get("execution_timeout", DEFAULT_JOB_EXECUTION_SECONDS)
            try:
                server_cap = self._server_job_timeout_cap()
            except ControlPlaneError as exc:
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=endpoint, capability=name,
                    result="DENY", rule=self._rule_name(decision),
                    operand="job-timeout server configuration invalid",
                    duration_ms=int((time.monotonic() - start) * 1000))
                return _text_result("DENY: %s" % exc, is_error=True)
            rule_cap = (decision.get("winner") or {}).get("job_timeout_seconds")
            agent_cap = arguments.get("agent_max_execution_seconds")
            if any(isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_JOB_EXECUTION_SECONDS
                   for value in (requested, agent_cap)):
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=endpoint, capability=name,
                    result="DENY", rule=self._rule_name(decision),
                    operand="job-timeout arguments invalid",
                    duration_ms=int((time.monotonic() - start) * 1000))
                return _text_result("DENY: job timeout arguments are invalid", is_error=True)
            configured = [("server", server_cap), ("agent", agent_cap)]
            if rule_cap is not None:
                configured.append(("rule", rule_cap))
            effective = min(value for _source, value in configured)
            if requested > effective:
                sources = ",".join(source for source, value in configured if value == effective)
                self.plane.record_ai_activity(
                    principal=principal["name"], endpoint=endpoint, capability=name,
                    result="DENY", rule=self._rule_name(decision),
                    operand="job-timeout requested=%s effective_cap=%s cap_source=%s" %
                            (requested, effective, sources),
                    duration_ms=int((time.monotonic() - start) * 1000),
                )
                return _text_result(
                    "DENY: execution_timeout %d exceeds effective cap %d seconds (source: %s)" %
                    (requested, effective, sources), is_error=True)
        ep = decision.get("endpoint_row")
        if ep is None:
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="UNAVAILABLE",
                rule=self._rule_name(decision),
                operand=operand,
            )
            return _text_result("Authorization: ALLOW\nDelivery: endpoint unavailable", is_error=True)
        if ep["status"] == "orphaned":
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="UNAVAILABLE",
                rule=self._rule_name(decision),
                operand=operand,
            )
            return _text_result("Authorization: ALLOW\nDelivery: endpoint unavailable (orphaned)", is_error=True)
        client = self.plane.client_for_endpoint(ep["id"])
        if (client is None or (resolved_id is not None and client["id"] != requested_endpoint)
                or not (self.plane.client_effectively_connected(client)
                        or (name == "get_host" and self.plane.ai_executor_status(client) == "ready"))):
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="UNAVAILABLE",
                rule=self._rule_name(decision),
                operand=operand,
            )
            return _text_result("Authorization: ALLOW\nDelivery: endpoint unavailable", is_error=True)
        if name == "get_host":
            execution_accounts = []
            if (client is not None and client["ai_execution_version"] == 1 and client["ai_execution_profile_json"]
                    and self.plane._execution_policy_refusal(client) is None):
                try:
                    profile = v24.normalize_approved_execution_profile(
                        json.loads(client["ai_execution_profile_json"]))
                    accounts = sorted(profile["accounts"])
                    for account in accounts:
                        grant = v24.resolve_ai_execution_grant(
                            self.plane, identity=principal["name"], principal_id=str(principal["id"]),
                            destination=ep["name"], capability="exec", run_as=account,
                            local_accounts=accounts, approved_profile=profile)
                        if grant.get("action") == "ALLOW":
                            execution_accounts.append(account)
                except (ControlPlaneError, TypeError, ValueError, KeyError):
                    execution_accounts = []
            view = {
                "name": ep["name"],
                "status": ep["status"],
                "type": ep["type"],
                "origin": ep["origin"],
                "execution_accounts": execution_accounts,
            }
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="ALLOW",
                rule=self._rule_name(decision),
                duration_ms=int((time.monotonic() - start) * 1000),
            )
            return _structured_result(view, text=json.dumps(view, indent=2))
        patterns = list(decision.get("patterns") or [])
        if decision.get("winner") and not patterns:
            patterns = list(decision["winner"].get("paths") or [])
        timeout = decision.get("exec_timeout") or 30
        # Budget (AUD-21 D5): taken after authorization and availability, before the
        # intent row; held until the completion audit has been attempted.
        with self._dispatch_slot(name):
            # Intent first (AUD-21 D4): if this row cannot be written the call fails
            # closed here, before anything is enqueued.
            correlation_id = _new_correlation_id()
            self.plane.record_ai_activity(
                principal=principal["name"],
                endpoint=endpoint,
                capability=name,
                result="DISPATCHING",
                rule=self._rule_name(decision),
                operand=operand,
                correlation_id=correlation_id,
            )
            job_id, payload = self._dispatch_endpoint(
                principal=principal,
                client_id=client["id"],
                endpoint_object_id=ep["id"],
                capability=name,
                arguments=arguments,
                patterns=patterns,
                timeout=int(timeout),
                correlation_id=correlation_id,
                authz_valid_until=v24.ai_authorization_valid_until(self.plane, decision),
                authz_context={
                    "operand": operand,
                    "references": v24.ai_authorization_references(self.plane, decision),
                },
            )
            duration_ms = int((time.monotonic() - start) * 1000)
            op_result = payload.get("result") or "ALLOW"
            audit_failed = False
            try:
                self.plane.record_ai_activity(
                    principal=principal["name"],
                    endpoint=endpoint,
                    capability=name,
                    result=op_result,
                    rule=self._rule_name(decision),
                    operand=operand,
                    duration_ms=duration_ms,
                    correlation_id=correlation_id,
                    outcome=_outcome(payload),
                    **_execution(payload, op_result),
                )
            except Exception as exc:
                # The command has run: a failed completion write never replaces its result.
                _log_internal_error(exc, tool=name, correlation_id=correlation_id, job_id=job_id,
                                    what="completion audit write failed")
                audit_failed = True
        safe = dict(payload)
        if audit_failed:
            safe.update({"audit_status": "failed", "job_id": job_id, "retryable": False})
        if name not in ("read_file", "download_file"):
            safe.pop("content_b64", None)
        is_error = op_result not in ("ALLOW",)
        # Prefer structuredContent for coherent object payloads; never embed secrets.
        if name in ("get_system_info", "list_processes", "read_file", "download_file") and not is_error:
            return _structured_result(safe, text=json.dumps(safe, indent=2), is_error=is_error)
        return _text_result(json.dumps(safe, indent=2), is_error=is_error)

    def _uei_refusal(self, principal, target, client, capability, exc):
        """Name the missing owner step to an identity that may see this host.

        An upgrade keeps older Rules and hosts, but account-bound execution also
        needs an approved account of the host and an account in the Rule.
        """
        def allowed(cap):
            # Only a Rule without an account can match a path or command here.
            operand = '/' if cap in FILE_CAPABILITIES else None
            try:
                return self._authorize(principal, target['name'], cap, operand)
            except ControlPlaneError:
                return {}
        text = 'DENY: ' + str(exc)
        steps = []
        if not client['ai_execution_profile_json'] and any(
                allowed(cap).get('action') == 'ALLOW' for cap in ('list_hosts', 'get_host')):
            steps.append("run 'sudo drlink set managed-host %s' on the Server and approve an account for AI commands"
                         % shlex.quote(str(target['name'])))
        rule = allowed(capability)
        if rule.get('action') == 'ALLOW':
            steps.append("run 'sudo drlink set ai-access %s execution host-default' on the Server"
                         % shlex.quote(str(self._rule_name(rule))))
        if steps:
            text += '. The owner must first ' + ' and '.join(steps)
        return _text_result(text, is_error=True)

    def _call_uei_operation(self, principal, target, client, capability, arguments, started):
        """Reuse existing dispatch admission, durable queue, result and audit lifecycle."""
        operand = arguments.get('cwd') if capability=='exec' else arguments.get('path')
        operand = _audit_operand(arguments.get('run_as'),None,operand,_command_text(arguments))
        with self._dispatch_slot(capability):
            correlation_id = _new_correlation_id()
            self.plane.record_ai_activity(principal=principal['name'],endpoint=target['name'],
                capability=capability,result='DISPATCHING',operand=operand,correlation_id=correlation_id)
            try:
                job_id,payload = self._dispatch_endpoint(principal=principal,client_id=client['id'],
                    endpoint_object_id=target['id'],capability=capability,arguments=arguments,
                    patterns=[],timeout=30,correlation_id=correlation_id,account_bound=True)
            except ControlPlaneError as exc:
                self.plane.record_ai_activity(principal=principal['name'],endpoint=target['name'],
                    capability=capability,result='DENY',operand=operand,correlation_id=correlation_id,outcome=str(exc))
                return self._uei_refusal(principal,target,client,capability,exc)
            result = payload.get('result') or 'ALLOW'
            safe = dict(payload)
            grant = self.plane.ai_job_execution(job_id)
            if grant:
                operand = _audit_operand(grant['account'],self._granted_uid(grant),grant['operand'],_command_text(arguments))
            try:
                self.plane.record_ai_activity(principal=principal['name'],endpoint=target['name'],
                    capability=capability,result=result,operand=operand,correlation_id=correlation_id,
                    outcome=_outcome(payload),duration_ms=int((time.monotonic()-started)*1000),
                    **_execution(payload,result))
            except Exception as exc:
                _log_internal_error(exc,tool=capability,correlation_id=correlation_id,job_id=job_id,
                                    what='completion audit write failed')
                safe.update(audit_status='failed',job_id=job_id,retryable=False)
        if capability not in ('read_file','download_file'):
            safe.pop('content_b64',None)
        if capability in ('read_file','download_file','list_processes','get_system_info') and result=='ALLOW':
            return _structured_result(safe,text=json.dumps(safe,indent=2))
        return _text_result(json.dumps(safe,indent=2),is_error=result!='ALLOW')

    def _dispatch_endpoint(self, *, principal, client_id, endpoint_object_id, capability, arguments,
                           patterns, timeout, correlation_id, authz_valid_until=None,
                           authz_context=None, account_bound=False):
        """Dispatch through the client AI agent job path; return ``(job_id, payload)``."""
        # Each production adapter request owns a separate SQLite connection.
        # SQLite serializes its durable writes without coupling them to the
        # Bridge authentication/restore mutex. Keep the shared-connection
        # guard for unscoped and injected callers. Reject a retired scope
        # rather than enqueue with its earlier authorization.
        guard = (contextlib.nullcontext() if self.plane.owns_live_request_connection()
                 else self._lock)
        with guard:
            if account_bound:
                job_id = self.plane.enqueue_uei_job(principal_id=principal['id'],
                    endpoint_object_id=endpoint_object_id,client_id=client_id,
                    capability=capability,arguments=arguments,correlation_id=correlation_id)
            else:
                job_id = self.plane.enqueue_ai_job(
                    principal_id=principal["id"],
                    endpoint_object_id=endpoint_object_id,
                    client_id=client_id,
                    capability=capability,
                    arguments=arguments,
                    patterns=patterns,
                    timeout=timeout,
                    correlation_id=correlation_id,
                    authz_valid_until=authz_valid_until,
                    authz_context=authz_context,
                )
        try:
            return job_id, self._await_job_result(job_id, client_id, capability, arguments,
                                                  patterns, timeout,account_bound=account_bound)
        except Exception as exc:
            raise _DispatchedJobError(job_id, correlation_id) from exc

    def _collect_result(self, job_id):
        try:
            return self.plane.consume_ai_job_result(job_id)
        except AiJobOutputNotKept as exc:
            kept = {key: exc.summary[key] for key in ("exit_status", "bytes", "path") if exc.summary.get(key) is not None}
            return dict(kept, result="ERROR", error=str(exc), output=exc.state, operation_result=exc.summary.get("result"),
                        retryable=False)

    def _time_out_job(self, job_id):
        """Time out an unfinished job; keep the outcome of one that finished first."""
        try:
            self.plane.terminalize_ai_job(job_id, "timeout")
        except ControlPlaneError:
            job = self.plane.get_ai_job(job_id) or {}
            status = str(job.get("status") or "")
            if status == "done":
                consumed = self._collect_result(job_id)
                if consumed is not None:
                    return consumed
            elif status in ("timeout", "cancelled", "expired", "recovery_required"):
                result = job.get("result") if isinstance(job.get("result"), dict) else {}
                return {
                    "result": status.upper(),
                    "error": result.get("error") or "agent did not complete the job",
                }
            raise
        return {"result": "TIMEOUT", "error": "agent did not complete the job"}

    def _await_job_result(self, job_id, client_id, capability, arguments, patterns, timeout, *, account_bound=False):
        """Wait for the Agent's result of an enqueued job (or time it out)."""
        if client_id in self._agents:
            wait_for = max(2.0, float(timeout) + 2.0)
        else:
            wait_for = max(2.0, float(timeout) + 5.0)
            # Hermetic tests without in-process agents: keep a bounded wait so
            # real mgmt/bearer workers can claim, without a 30s+ hang on TIMEOUT.
            if not account_bound and os.environ.get("DRLINK_TEST_ROOT") and os.environ.get("DRLINK_AI_TEST_LOCAL_EXEC") != "1":
                wait_for = min(wait_for, 5.0)
        deadline = time.monotonic() + wait_for
        watcher = get_watcher(self.plane.db_file)
        # Wake only for THIS job reaching a terminal status, not for every
        # commit in the Control DB (a herd of waits made 30 calls take seconds).
        if isinstance(watcher, DbChangeWatcher):
            sub = watcher.subscribe(
                "job", job_id, native_signal_factory=self._dispatch_admission.new_signal,
            )
        else:
            # Keep the public watcher seam compatible with lightweight observers
            # that implement the original two-argument subscribe contract.
            sub = watcher.subscribe("job", job_id)
        try:
            while time.monotonic() < deadline:
                # Clear the signal BEFORE looking, so a completion that commits
                # between the look and the wait is never missed (AUD-21 step 2, D3).
                sub.clear()
                with self._job_results_lock:
                    if job_id in self._job_results:
                        return self._job_results.pop(job_id)
                job = self.plane.get_ai_job(job_id)
                if job and job.get("status") == "done":
                    with self._job_results_lock:
                        if job_id in self._job_results:
                            return self._job_results.pop(job_id)
                    consumed = self._collect_result(job_id)
                    if consumed is not None:
                        return consumed
                if job and job.get("status") in (
                    "timeout",
                    "cancelled",
                    "expired",
                    "recovery_required",
                ):
                    result = (job.get("result") or {}) if isinstance(job.get("result"), dict) else {}
                    return {
                        "result": str(job.get("status") or "TIMEOUT").upper(),
                        "error": result.get("error") or "agent did not complete the job",
                    }
                remaining = deadline - time.monotonic()
                if watcher.ready:
                    # Wake on the completion commit; the bounded wait is the fallback
                    # that rereads the database if a signal is ever missed.
                    with self._turns.pause():
                        sub.wait(max(0.0, min(remaining, RESULT_WAIT_FALLBACK_SECONDS)))
                else:
                    # No change feed (in-memory or missing database): keep the short poll.
                    with self._turns.pause():
                        time.sleep(min(0.05, max(0.0, remaining)))
        finally:
            sub.close()
        with self._job_results_lock:
            if job_id in self._job_results:
                return self._job_results.pop(job_id)
        job = self.plane.get_ai_job(job_id)
        if job and job.get("status") == "done":
            consumed = self._collect_result(job_id)
            if consumed is not None:
                return consumed
        # Unmistakable hermetic-test seam only. Production service config must
        # never set both DRLINK_AI_TEST_LOCAL_EXEC=1 and DRLINK_TEST_ROOT.
        if not account_bound and os.environ.get("DRLINK_AI_TEST_LOCAL_EXEC") == "1" and os.environ.get("DRLINK_TEST_ROOT"):
            try:
                claimed = self.plane.claim_ai_jobs(client_id, limit=64)
            except ControlPlaneError:
                claimed = []
            match = next((item for item in claimed if item.get("id") == job_id), None)
            if match is None:
                return self._time_out_job(job_id)
            try:
                payload = execute_local(capability, arguments, patterns=patterns, timeout=timeout)
            except ControlPlaneError as exc:
                payload = {"result": "DENY", "error": str(exc)}
            # Preserve the hermetic-only publication/complete critical section.
            # The cache lock is never held while acquiring the bridge lock.
            with self._lock, self._job_results_lock:
                self._job_results[job_id] = payload
                try:
                    self.plane.complete_ai_job(
                        job_id,
                        client_id,
                        payload,
                        claim_token=match.get("claim_token"),
                        attempt_id=match.get("attempt_id"),
                    )
                except ControlPlaneError:
                    pass
            return payload
        return self._time_out_job(job_id)


def serve(*args, **kwargs):
    del args, kwargs
    raise RuntimeError(
        "the Python MCP public transport has been retired; run the Rust native MCP server"
    )


def main(argv=None):
    del argv
    raise SystemExit(
        "the Python MCP public transport has been retired; run the Rust native MCP server"
    )


if __name__ == "__main__":
    main()
