#!/usr/bin/env python3
"""Canonical control-plane CLI for Data Relay Link v2.4."""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Optional

from drlink_control_db import SCHEMA_VERSION, ControlPlaneError, SchemaTooNewError, DatabaseCorruptError
from drlink_control_plane import (
    AI_CAPABILITIES,
    ConfirmationRequired,
    ConcurrencyError,
    ControlPlane,
)
from drlink_control_plane import OAuthRequestError, oauth_request_failure_error
from drlink_configuration_bundle import (
    BundleError,
    read_bundle_from_path_or_stdin,
)
import drlink_mcp_tls as mcp_tls
from drlink_mcp_tls import McpTlsError

USAGE_HINT = "No changes were applied."


def _exit_bundle_error(exc: BaseException) -> None:
    msg = str(exc).rstrip()
    if USAGE_HINT not in msg:
        msg = "ERROR:\n%s\n\n%s" % (msg, USAGE_HINT)
    raise SystemExit(msg) from exc


def _prepare_public_bundle(plane: ControlPlane, raw: str):
    """The public CLI accepts only the canonical v2.4 schema."""
    from drlink_v24_bundle import prepare_v24_plan

    return prepare_v24_plan(plane, raw)


def _parse_output_flag(tokens):
    """Parse [--output PATH] from trailing tokens; return (path_or_none, remaining)."""
    out = None
    remaining = []
    i = 0
    while i < len(tokens):
        if tokens[i] in ("--output", "-o") and i + 1 < len(tokens):
            out = tokens[i + 1]
            i += 2
            continue
        remaining.append(tokens[i])
        i += 1
    return out, remaining


def _publish_new_file(path, text) -> None:
    """Write a file that does not exist yet: the whole text appears under its name, or nothing does."""
    import errno
    import os
    import tempfile

    folder, name = os.path.split(os.path.abspath(path))
    if os.path.lexists(path):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), path)
    fd, temp = tempfile.mkstemp(prefix="." + name + ".", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temp, path)  # unlike a rename it never replaces a file
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EMLINK):
                raise
            # A file system without hard links, as on many USB sticks: reserve the name, then replace that.
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            os.replace(temp, path)
        folder_fd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(folder_fd)
        finally:
            os.close(folder_fd)
    finally:
        if os.path.lexists(temp):
            os.unlink(temp)


def _configuration_export(plane: ControlPlane, rest):
    out_path, remaining = _parse_output_flag(rest)
    # Canonical master form: system export configuration <FILE>
    if not out_path and remaining and len(remaining) == 1 and remaining[0] not in ("-",):
        out_path = remaining[0]
        remaining = []
    if remaining:
        raise SystemExit(
            "Unexpected arguments.\n\nUsage:\n  system export configuration <file>"
        )
    if not out_path:
        raise SystemExit(
            "Missing output path.\n\nUsage:\n  system export configuration <file>"
        )
    from drlink_v24_bundle import export_configuration_v24

    text = export_configuration_v24(plane, live_pending=True)
    try:
        _publish_new_file(out_path, text)
    except OSError as exc:
        raise SystemExit("Unable to write configuration export '%s': %s. No changes were applied." %
                         (out_path, exc.strerror or "write failed")) from exc
    sys.stdout.write("Configuration exported (redacted): %s\n" % out_path)
    return 0


def _configuration_test(plane: ControlPlane, rest):
    if not rest:
        raise SystemExit("Missing configuration path.\n\nUsage:\n  test configuration <file|->")
    raw, label = _read_config_input(rest[0])
    try:
        plan = _prepare_public_bundle(plane, raw)
    except Exception as exc:
        _exit_bundle_error(exc)
    from drlink_v24_bundle import format_v24_plan

    sys.stdout.write(format_v24_plan(plan))
    return 0


def _configuration_diff(plane: ControlPlane, rest):
    if not rest:
        raise SystemExit("Missing configuration path.\n\nUsage:\n  system diff configuration <file|->")
    raw, label = _read_config_input(rest[0])
    try:
        plan = _prepare_public_bundle(plane, raw)
    except Exception as exc:
        _exit_bundle_error(exc)
    from drlink_v24_bundle import format_v24_plan

    sys.stdout.write(format_v24_plan(plan))
    if plan.no_change:
        sys.stdout.write("Diff result: NO CHANGE\n")
    else:
        sys.stdout.write("Diff result: CHANGES PENDING (no mutation performed)\n")
    return 0


_approved = False  # --yes; see approve_this_command


def _stdin_is_interactive() -> bool:
    """Whether the question before a change gets an answer: from a person, or already with --yes."""
    if _approved:
        return True
    try:
        return sys.stdin is not None and not sys.stdin.closed and sys.stdin.isatty()
    except Exception:
        return False


def _bundle_has_mutation(plan) -> bool:
    return bool(getattr(plan, "mutating_changes", None)) and not bool(plan.no_change)


def _approve_configuration_mutation(operation: str = "system apply configuration") -> str:
    """Return apply, cancel, or refuse for a real ConfigurationBundle change.

    NO CHANGE callers must not use this. Interactive TTY honors y/n.
    Non-TTY fails closed.
    """
    if _stdin_is_interactive():
        if _confirm_from_stdin("Apply these changes? [y/N]"):
            return "apply"
        _cancelled()
        return "cancel"
    sys.stderr.write(
        f"ERROR: {operation} requires confirmation.\n"
        "Run interactively and answer y, or add --yes.\n"
        "No changes were applied.\n"
    )
    return "refuse"


def _configuration_apply(plane: ControlPlane, rest):
    if not rest:
        raise SystemExit("Missing configuration path.\n\nUsage:\n  system apply configuration <file|->")
    raw, label = _read_config_input(rest[0])
    try:
        plan = _prepare_public_bundle(plane, raw)
    except Exception as exc:
        _exit_bundle_error(exc)
    from drlink_v24_bundle import apply_v24_plan, format_v24_plan

    sys.stdout.write(format_v24_plan(plan).replace("No changes were applied.\n", ""))
    confirm = False
    base_rev = getattr(plan, "base_revision", None)
    current_rev = getattr(plan, "current_revision", None)
    stale = (base_rev is not None and current_rev is not None
             and int(base_rev) != int(current_rev))
    # A stale Bundle can only fail with REVISION_CONFLICT; do not ask the
    # operator to confirm something the apply path will certainly reject (F-007).
    if _bundle_has_mutation(plan) and not stale:
        if _approve_configuration_mutation() != "apply":
            return 1
        confirm = True
    result = _run(apply_v24_plan, plane, plan, confirm=confirm)
    if isinstance(result, dict) and result.get("cancelled"):
        return 1
    if isinstance(result, dict) and result.get("status") == "NO_CHANGE":
        sys.stdout.write("NO CHANGE\nConfiguration already matches the requested state.\n")
        return 0
    sys.stdout.write("Apply result: APPLIED\n")
    if isinstance(result, dict):
        sys.stdout.write("Revision: %s\n" % result.get("revision"))
    return _policies_in_use(plane, "The configuration was applied")


def _policies_in_use(plane: ControlPlane, what: str) -> int:
    """Success is told after the running services have taken the policy over, as for a single Rule."""
    from drlink_v24 import detect_cli_role
    from drlink_v24_cli import policy_change_result

    if detect_cli_role(plane.root) == "agent":
        return 0
    return policy_change_result(plane, ("remote-access", "internet-access"), what)


def _read_config_input(source: str):
    if source == "-":
        from drlink_v24_bundle import read_bundle_stdin_with_end

        return read_bundle_stdin_with_end(), "stdin"
    return read_bundle_from_path_or_stdin(source)


def approve_this_command() -> None:
    """The operator wrote --yes: every question of this one command is shown and answered with it."""
    global _approved
    _approved = True


def _confirm_from_stdin(message: str) -> bool:
    sys.stdout.write(message.rstrip() + "\n")
    if _approved:
        sys.stdout.write("Approved with --yes.\n")
    sys.stdout.flush()
    if _approved:
        return True
    if not sys.stdin or sys.stdin.closed:
        return False
    try:
        line = sys.stdin.readline()
    except (Exception, KeyboardInterrupt):  # Ctrl-C is an answer here: no
        return False
    return str(line or "").strip().lower() in ("y", "yes")


def _server_dr_tool_candidates(name: str, here):
    """Source-tree tools/ plus the installed /usr/local/lib/drlink layout."""
    from pathlib import Path

    here = Path(here)
    return (
        here.parent.parent / "tools" / name,
        here.parent / name,
        Path("/usr/local/lib/drlink") / name,
        Path("/usr/local/sbin") / name,
    )


def _server_dr_tool_path(name: str):
    from pathlib import Path

    here = Path(__file__).resolve()
    for path in _server_dr_tool_candidates(name, here):
        if path.is_file():
            return path
    raise SystemExit("ERROR: %s is not installed." % name)


def _server_dr_backup(path: str = "", encrypted: bool = False) -> int:
    """Public system backup → unified Server DR archive (frp-backup)."""
    import subprocess

    cmd = [sys.executable, str(_server_dr_tool_path("frp-backup"))]
    if path:
        cmd.append(path)
    if encrypted:
        cmd.append("encrypted")
    return int(subprocess.run(cmd, check=False).returncode or 0)


def _server_dr_validate(path: str) -> int:
    """Public system backup validate → same DR archive contract as restore."""
    import subprocess

    return int(
        subprocess.run(
            [sys.executable, str(_server_dr_tool_path("frp-restore")), "--validate", path],
            check=False,
        ).returncode
        or 0
    )


def _server_dr_restore(path: str) -> int:
    """Public system restore → unified Server DR archive (frp-restore).

    Public restore approval is interactive y/N only. Internal automation
    confirmation environment variables are stripped at this boundary.
    """
    import subprocess

    cmd = [sys.executable, str(_server_dr_tool_path("frp-restore")), path]
    env = os.environ.copy()
    env.pop("DRLINK_CONFIRM", None)
    env.pop("FRP_RESTORE_YES", None)
    return int(subprocess.run(cmd, check=False, env=env).returncode or 0)


def _run(fn, *args, **kwargs):
    plane = getattr(fn, "__self__", None) or args[0]
    read_from = plane.current_revision()
    try:
        return fn(*args, **kwargs)
    except ConfirmationRequired as exc:
        if _confirm_from_stdin(str(exc)):
            # y answers this question only: what somebody else changed meanwhile is refused, not overwritten.
            # A Bundle plan has a review of its own (its source revision).
            if exc.review is not None:
                exc.review.revision = read_from
            return fn(*args, **dict(kwargs, confirm=exc.review or True))
        _cancelled()
        return {"cancelled": True}
    except (ConcurrencyError, ControlPlaneError):
        # Let dispatch() map these to stderr + rc=1. Converting to SystemExit
        # here bypasses that handler and breaks in-process CLI tests.
        raise


def _need(tokens, n, usage):
    if len(tokens) < n:
        raise SystemExit("Missing arguments.\n\nUsage:\n  %s" % usage)


def _public_command_is_read_only(tokens) -> bool:
    """Select the query-only DB path for public commands that promise no mutation."""
    if not tokens:
        return False
    verb = str(tokens[0])
    if verb in ("show", "test"):
        return True
    if verb != "system" or len(tokens) < 2:
        return False
    op = str(tokens[1])
    if tokens in (["system","execution","status"],["system","execution","exception"],["system","execution","exception","status"]):
        return True
    if op in ("diagnostics", "revisions", "revision", "diff", "audit"):
        return True
    if op == "export" and len(tokens) >= 3 and tokens[2] == "configuration":
        return True
    if op == "certificate" and len(tokens) >= 3 and tokens[2] in ("status", "preflight"):
        return True
    if tokens[:3] == ["system", "certificate", "remote-service"] and tokens[3:] in (["status"], ["preflight"]):
        return True
    return False


def dispatch(tokens, *, root=None, plane: Optional[ControlPlane] = None, client_sel: Optional[str] = None):
    tokens = [str(t) for t in tokens if t is not None]
    if plane is None:
        plane = ControlPlane(root, read_only=_public_command_is_read_only(tokens))
    client_sel = client_sel or os.environ.get("DRLINK_LOCAL_CLIENT")
    if not tokens:
        return 0
    verb = tokens[0]
    try:
        return _dispatch(plane, verb, tokens, client_sel)
    except ConfirmationRequired:
        raise
    except KeyboardInterrupt:
        # Questions end by themselves; this interrupted the work after them.
        if _public_command_is_read_only(tokens):
            sys.stdout.write("\n")
        else:
            sys.stdout.write("\nInterrupted. The command may have changed something already.\n"
                             "Look at the present state before you repeat it: show status, system diagnostics\n")
        return 130
    except EOFError:
        sys.stdout.write("No changes were applied.\n")
        return 0
    except (ControlPlaneError, ConcurrencyError, SchemaTooNewError, DatabaseCorruptError) as exc:
        _note_reported_failure(exc)
        return _refuse(exc)


_NOT_A_COMMAND = re.compile(
    r"(ERROR:\s*)?(Usage\b|Unexpected arguments?\b|Unknown [\w ]+ view\b|Unknown command\b|Missing [\w ]+\.|"
    r"[\w ]+ is incomplete\.|[\w ]+ filter '\w+' requires a value|Duplicate field\b|Contradictory or duplicate |[\w -]+ does not accept ')", re.I)


def _refuse(reason) -> int:
    """Print a refusal the way every command does; 2 when it was not a valid command, else 1."""
    text = str(reason).strip()
    missing = re.fullmatch(r"([\w /-]+?) not found: (\S[^\n]*)", text)
    if missing:
        import drlink_v24 as v24

        what = missing.group(1)
        text = v24.cli_error("%s '%s' was not found." % (what[:1].upper() + what[1:], missing.group(2)))
    elif not re.match(r"ERROR\b|Usage\b", text):
        text = "ERROR: " + text[:1].upper() + text[1:]
    sys.stderr.write(text + "\n")
    return 2 if _NOT_A_COMMAND.match(text) else 1


def _note_reported_failure(exc) -> bool:
    """Tell the interactive CLI that this failure already printed its own next-step guidance.

    The return code is unchanged; only the generic "Command failed with exit code N." block is skipped.
    Returns True when the note was written; False when there was nothing to note or it could not be
    written (the interactive CLI then simply prints its generic line as before).
    """
    if not getattr(exc, "failure_reported", False):
        return False
    return _note_reported_outcome()


def _cancelled() -> None:
    """The operator answered no: that is the whole explanation of the nonzero result."""
    sys.stdout.write("Cancelled.\nNo changes were applied.\n")
    _note_reported_outcome()


def _note_reported_outcome() -> bool:
    """Tell the interactive CLI that this nonzero result already has a user-facing explanation."""
    path = os.environ.get("FRP_CTL_REPL_FAILURE_NOTE")
    if not path:
        return False
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("1")
    except OSError:
        return False
    return True


def _dispatch(plane: ControlPlane, verb: str, tokens, client_sel):
    if verb == "show":
        return _show(plane, tokens[1:])
    if verb == "set":
        return _set(plane, tokens[1:], client_sel)
    if verb == "unset":
        return _unset(plane, tokens[1:], client_sel)
    if verb == "test":
        return _test(plane, tokens[1:])
    if verb == "system":
        return _system(plane, tokens[1:])
    raise SystemExit("Unknown command")


def _internet_dns(destination: str) -> dict:
    """Resolve and safety-check a destination. Does not open a connection."""
    import ipaddress
    import socket

    from frp_egress_control import validate_resolved_addresses

    text = str(destination or "").strip()
    try:
        ipaddress.ip_address(text)
        addresses = [text]
        literal = True
    except ValueError:
        literal = False
        addresses = []
        try:
            infos = socket.getaddrinfo(text, None)
        except OSError as exc:
            return {
                "status": "FAILED",
                "addresses": [],
                "security": "DNS lookup failed: %s" % exc,
                "safe": False,
            }
        for info in infos:
            addr = info[4][0]
            if addr not in addresses:
                addresses.append(addr)
    try:
        safe = validate_resolved_addresses(addresses)
    except Exception as exc:
        return {
            "status": "literal IP rejected" if literal else "resolved but rejected",
            "addresses": addresses,
            "security": str(exc),
            "safe": False,
        }
    if literal:
        status = "literal IP (no lookup)"
    else:
        status = "resolved"
    return {
        "status": status,
        "addresses": list(safe),
        "security": "all destination addresses passed safety checks",
        "safe": True,
    }


def _test_internet(plane: ControlPlane, args) -> int:
    _need(args, 3, "test internet <SOURCE-IP> <HOST> <PORT> [PROTOCOL]")
    source, host, port_text = args[0], args[1], args[2]
    protocol = ""
    if len(args) >= 4 and not str(args[3]).startswith("-"):
        protocol = str(args[3]).lower()
        if protocol not in ("http", "https", "tcp"):
            raise SystemExit(
                "Invalid PROTOCOL %r.\n\nPROTOCOL must be one of: http, https, tcp" % args[3]
            )
    try:
        port = int(port_text)
    except (TypeError, ValueError) as exc:
        raise SystemExit("Invalid PORT %r." % port_text) from exc
    if port < 1 or port > 65535:
        raise SystemExit("Invalid PORT %r." % port_text)
    if not protocol:
        if port == 443:
            protocol = "https"
        elif port == 80:
            protocol = "http"
        else:
            protocol = "tcp"
    result = plane.evaluate_internet_access(source, host, port, protocol)
    dns = _internet_dns(host)
    if not dns.get("safe"):
        result = dict(result)
        result["action"] = "DENY"
        result["reason"] = "DNS safety check failed: %s" % dns.get("security")
    sys.stdout.write(plane.format_internet_explain(result, dns=dns))
    sys.stdout.write("Live connection performed: NO\n")
    return 0


def _show(plane: ControlPlane, rest):
    if not rest:
        raise SystemExit("Missing resource.")
    import drlink_v24_cli as v24cli

    handled = v24cli.handle_show(plane, rest)
    if handled is not None:
        return handled
    raise SystemExit("Unknown show resource.")


def _set(plane: ControlPlane, rest, client_sel):
    if not rest:
        raise SystemExit("Missing resource.")
    import drlink_v24_cli as v24cli

    handled = v24cli.handle_set(plane, rest)
    if handled is not None:
        return handled
    raise SystemExit("Unknown set resource.")


_MCP_WIZARD_STEP1 = (
    "Step 1 of 2 - Endpoint and TLS (this wizard).\n"
    "It sets the public hostname and certificate only; it does not set up command execution.\n\n"
)

_MCP_WIZARD_STEP2 = (
    "\nStep 2 of 2 - Local command execution (not configured or verified by this wizard).\n"
    "A valid certificate does not mean commands can run. Check each layer separately (read-only):\n"
    "  system execution status    stored approval only; it does not run anything\n"
    "  system diagnostics mcp     endpoint, OAuth, AI Access, approval and execution, layer by layer\n"
    "  test ai-access             policy decision for a command request\n"
)


def _guide_mcp_server(plane: ControlPlane, *, io=None) -> int:
    """Review and configure shared MCP server settings; never change mode silently."""
    from drlink_v24_wizard import TtyIO, WizardSession, _ask_choice, _ask_text, _io, _review_menu, settle, wizard_available
    io = io or (_io() if wizard_available() else TtyIO())
    emit = io.write

    def hostname(value):
        try:
            mcp_tls.canonicalize_hostname(value)
        except McpTlsError as exc:
            return str(exc)
        return None

    try:
        mcp_tls.require_public_frontend(plane.root)
        view = mcp_tls.status_view(plane, plane.root)
        state = mcp_tls.load_state(plane)
        emit(_MCP_WIZARD_STEP1)
        emit(mcp_tls.format_status(view))
        if (view.get("frontend_available") and view.get("certificate") in (mcp_tls.STATUS_VALID, mcp_tls.STATUS_RENEWAL_DUE)
                and view.get("url", "").startswith("https://")):
            emit("Existing certificate retained. Check actual connectivity with system diagnostics mcp.\n")
            emit(_MCP_WIZARD_STEP2)
            return 0
        automatic, own = "Automatic public certificate", "Existing certificate"
        values = {"host": state.get("hostname") or None, "mode": automatic, "email": state.get("contact_email") or "",
                  "cert": None, "key": None, "chain": ""}
        while True:
            values["host"] = mcp_tls.canonicalize_hostname(_ask_text(
                io, "MCP public hostname", default=values["host"], validate=hostname,
                help_text="The public DNS name AI clients connect to. It has to lead to this Server."))
            values["mode"] = _ask_choice(io, "Certificate", [automatic, own], default=values["mode"])
            if values["mode"] == automatic:
                values["email"] = _ask_text(io, "ACME contact email (optional)", default=values["email"],
                                            help_text="The certificate authority may use it. Enter alone leaves it out.")
            else:
                from drlink_server_setup import _certificate_files
                files = _certificate_files(io, issuer_needed=False)
                values.update(cert=files[0], key=files[1], chain=files[2] if len(files) > 2 else "")
            mode = "auto-acme" if values["mode"] == automatic else "user-certificate"
            about = []
            if mode == "user-certificate":
                from drlink_server_setup import mcp_import_lines
                try:
                    about = mcp_import_lines(mcp_tls.review_mcp_certificate_import(
                        values["host"], values["cert"], values["key"], values["chain"] or None), view)
                except McpTlsError as exc:
                    emit("ERROR: %s. Nothing was changed. Choose the name and the files again.\n" % exc)
                    continue
            action = _review_menu(io, WizardSession("mcp-server", values["host"], "create"), [
                "Review MCP Server: hostname=%s, certificate=%s" % (values["host"], mode),
                "AI clients will use: %s" % mcp_tls.mcp_url(values["host"], plane.root),
                *about,
                "Activating a different certificate may interrupt MCP/OAuth connections."])
            if action == "cancel":
                emit("Cancelled. No changes were applied.\n")
                return 0
            if action == "apply":
                break
        settle(io)
        preflight = mcp_tls.preflight_hostname(values["host"], require_public_dns=mode == "auto-acme")
        if not preflight.get("ok"):
            emit(json.dumps(preflight, indent=2) + "\nNo changes were applied.\n")
            return 1
        mcp_tls.configure_intent(plane, hostname=values["host"], mode=mode,
                                 contact_email=values["email"] if mode == "auto-acme" else None,
                                 acme_environment="production" if mode == "auto-acme" else None)
        try:
            if mode == "auto-acme":
                mcp_tls.issue_and_activate(plane, plane.root)
            else:
                mcp_tls.import_user_certificate(plane, plane.root, cert_path=values["cert"],
                                                key_path=values["key"], chain_path=values["chain"] or None)
        except McpTlsError as exc:
            sys.stderr.write("MCP intent saved, activation failed: %s\n" % exc)
            return 1
        emit(mcp_tls.format_status(mcp_tls.status_view(plane, plane.root)))
        emit(_MCP_WIZARD_STEP2)
        return 0
    except McpTlsError as exc:
        raise SystemExit(str(exc)) from exc


def _set_mcp_tls(plane: ControlPlane, rest):
    if not rest:
        raise SystemExit(
            "Missing MCP Server setting. Use set mcp-server for guided setup.\n\n"
            "Usage:\n"
            "  set mcp-server hostname <fqdn>\n"
            "  set mcp-server mode auto-acme|user-certificate|private-ca\n"
            "  set mcp-server contact-email <email>\n"
            "  set mcp-server acme-environment staging|production\n\n"
            "Default public-cloud mode is AUTO_ACME.\n"
            "PRIVATE_CA is for internal/test clients that trust the DRLink CA;\n"
            "it is not the default ChatGPT/Claude cloud connector path.\n"
            "After configure: system certificate issue|import|renew"
        )
    prop = rest[0]
    if len(rest) != 2:
        raise SystemExit("Usage: set mcp-server <SETTING> <VALUE>")
    try:
        mcp_tls.require_public_frontend(plane.root)
        if prop == "hostname":
            _need(rest, 2, "set mcp-server hostname <fqdn>")
            state = mcp_tls.configure_intent(plane, hostname=rest[1])
        elif prop == "mode":
            _need(rest, 2, "set mcp-server mode auto-acme|user-certificate|private-ca")
            state = mcp_tls.configure_intent(plane, mode=rest[1])
            if state.get("mode") == mcp_tls.MODE_PRIVATE_CA:
                sys.stdout.write(
                    "Warning: PRIVATE_CA certificates are signed by the Data Relay Link private CA.\n"
                    "Cloud-hosted Remote MCP clients that do not trust this CA may reject it.\n"
                )
        elif prop in ("contact-email", "email"):
            _need(rest, 2, "set mcp-server contact-email <email>")
            state = mcp_tls.configure_intent(plane, contact_email=rest[1])
        elif prop in ("acme-environment", "acme-env"):
            _need(rest, 2, "set mcp-server acme-environment staging|production")
            state = mcp_tls.configure_intent(plane, acme_environment=rest[1])
        elif prop in ("acme-directory", "acme-directory-url"):
            _need(rest, 2, "set mcp-server acme-directory <url>")
            state = mcp_tls.configure_intent(plane, acme_directory_url=rest[1])
        else:
            raise SystemExit("Unknown MCP Server setting: %s" % prop)
    except McpTlsError as exc:
        raise SystemExit(str(exc)) from exc
    sys.stdout.write("MCP TLS intent updated.\n")
    sys.stdout.write("Mode: %s\n" % (state.get("mode") or "(unset)"))
    sys.stdout.write("Hostname: %s\n" % (state.get("hostname") or "(unset)"))
    if prop in ("acme-directory", "acme-directory-url"):
        sys.stdout.write("ACME directory: %s\n" % (state.get("acme_directory_url") or "(default)"))
    if not state.get("hostname"):
        sys.stdout.write("Next: set mcp-server hostname <FQDN>\n")
    elif state.get("mode") == mcp_tls.MODE_AUTO_ACME:
        sys.stdout.write("Next: system certificate issue\n")
    elif state.get("mode") == mcp_tls.MODE_USER_CERTIFICATE:
        sys.stdout.write("Next: system certificate import <CERT> <KEY> [CHAIN]\n")
    elif state.get("mode") == mcp_tls.MODE_PRIVATE_CA:
        sys.stdout.write("Next: system certificate issue\n")
    return 0


def _unset(plane: ControlPlane, rest, client_sel):
    if not rest:
        raise SystemExit("Missing resource.")
    import drlink_v24_cli as v24cli

    handled = v24cli.handle_unset(plane, rest)
    if handled is not None:
        return handled
    res = rest[0]
    if res in ("remote-access", "internet-access"):
        plane_name = "remote" if res == "remote-access" else "internet"
        name = rest[1]
        if len(rest) != 2:
            raise ControlPlaneError("Unexpected arguments after the Rule name.\n\nUsage: unset %s <RULE>\n"
                                    "To change a Rule: set %s <RULE>" % (res, res))
        _run(plane.unset_rule, plane_name, name)
        return 0
    if rest[0] == "mcp-server":
        v24cli._require_server(plane, "MCP Server settings")
        if len(rest) > 2 or (len(rest) == 2 and rest[1] != "purge"):
            raise SystemExit("Usage:\n  unset mcp-server\n  unset mcp-server purge")
        purge = len(rest) == 2
        if purge:
            if not _stdin_is_interactive():
                sys.stderr.write(
                    "ERROR: unset mcp-server purge requires interactive confirmation.\n"
                    "This removes DRLink-owned MCP TLS certificate and ACME account material.\n"
                    "Run interactively and answer y, or add --yes.\n"
                    "No changes were applied.\n"
                )
                return 1
            sys.stdout.write(
                "Purge MCP TLS secrets\n"
                "=====================\n\n"
                "This will permanently remove DRLink-owned MCP TLS certificate and ACME account material.\n"
                "MCP TLS intent will also be cleared.\n\n"
            )
            if not _confirm_from_stdin("Continue? [y/N]:"):
                _cancelled()
                return 1
        mcp_tls.clear_tls(plane, plane.root, purge_secrets=purge)
        sys.stdout.write("MCP TLS configuration cleared.\n")
        if purge:
            sys.stdout.write("DRLink-owned certificate and ACME account material removed.\n")
        else:
            sys.stdout.write("Certificate files retained (use unset mcp-server purge to remove secrets).\n")
        return 0
    raise SystemExit("Unknown unset resource.")


def _test(plane: ControlPlane, rest):
    if not rest:
        raise SystemExit("Missing test target.")
    import drlink_v24_cli as v24cli

    if rest[0] == "configuration":
        return _configuration_test(plane, rest[1:])
    handled = v24cli.handle_test(plane, rest)
    if handled is not None:
        return handled
    if rest[0] == "internet":
        return _test_internet(plane, rest[1:])
    raise SystemExit(
        "Unknown test target.\n\n"
        "Usage:\n"
        "  test remote-access source <SOURCE> destination <DESTINATION> service <SERVICE>\n"
        "  test internet-access source <SOURCE> destination <DESTINATION> service <SERVICE>\n"
        "  test ai-access source <IDENTITY> destination <DESTINATION> permission <PERMISSION>\n"
        "  test configuration <FILE|->\n"
    )


def _parse_revision_id(value: str, usage: str) -> int:
    try:
        revision = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise SystemExit("Invalid revision.\n\nUsage:\n  %s" % usage) from exc
    if revision < 1:
        raise SystemExit("Invalid revision.\n\nUsage:\n  %s" % usage)
    return revision


def _public_revision_command(value: str) -> str:
    """Render known historical command nouns without rewriting stored history."""
    text = str(value)
    for old, current in (
        ("upsert client ", "upsert managed-host "),
        ("set client-group ", "set managed-host-group "),
        ("unset client-group ", "unset managed-host-group "),
        ("set client ", "set managed-host "),
        ("unset client ", "unset managed-host "),
        ("set published-service ", "set remote-service "),
        ("unset published-service ", "unset remote-service "),
    ):
        if text.startswith(old):
            return current + text[len(old):]
    return text


def _public_revision_summary(value: str) -> str:
    return {
        "upsert client/endpoint": "upsert Managed Host",
        "create client group": "create Managed Host Group",
        "add client group member": "add Managed Host Group member",
        "remove client group member": "remove Managed Host Group member",
        "delete client group": "delete Managed Host Group",
        "set published service": "set Remote Service",
        "unset published service": "unset Remote Service",
    }.get(str(value), str(value))


def _system_revision_show(plane: ControlPlane, value: str) -> int:
    revision = _parse_revision_id(value, "system revision <REVISION>")
    row = plane.revision_record(revision)
    rollback_available = False
    snapshot_note = ""
    try:
        payload = plane.revision_snapshot(revision)
        rollback_available = bool(
            isinstance(payload.get("configuration_bundle"), str)
            and payload.get("configuration_bundle").strip()
        )
        snapshot_note = str(payload.get("snapshot_unavailable") or "").strip()
    except ControlPlaneError as exc:
        snapshot_note = str(exc)
    sys.stdout.write(
        "Revision: %s\nCreated: %s\nActor: %s\nCommand: %s\nSummary: %s\n"
        "Rollback available: %s\n"
        % (
            row["revision"],
            row["created_at"],
            row["actor"],
            _public_revision_command(row["command"]),
            _public_revision_summary(row["summary"]),
            "YES" if rollback_available else "NO",
        )
    )
    if snapshot_note and not rollback_available:
        sys.stdout.write("Rollback note: %s\n" % snapshot_note)
    return 0


def _system_revision_diff(plane: ControlPlane, left: str, right: str) -> int:
    import difflib

    a = _parse_revision_id(left, "system diff <REVISION_A> <REVISION_B>")
    b = _parse_revision_id(right, "system diff <REVISION_A> <REVISION_B>")
    a_text = plane.revision_configuration(a)
    b_text = plane.revision_configuration(b)
    diff = list(
        difflib.unified_diff(
            a_text.splitlines(),
            b_text.splitlines(),
            fromfile="revision-%s" % a,
            tofile="revision-%s" % b,
            lineterm="",
        )
    )
    if not diff:
        sys.stdout.write("NO CHANGE\nRevisions %s and %s have identical configuration.\n" % (a, b))
        return 0
    sys.stdout.write("\n".join(diff) + "\n")
    return 0


def _system_revision_rollback(plane: ControlPlane, value: str) -> int:
    revision = _parse_revision_id(value, "system rollback <REVISION>")
    target_text = plane.revision_configuration(revision)
    from drlink_v24_bundle import (
        apply_v24_plan,
        format_v24_plan,
        prepare_v24_rollback,
    )

    plan = prepare_v24_rollback(plane,target_text)
    if plan.base_revision != plane.current_revision():
        raise ConcurrencyError(
            "REVISION_CONFLICT: configuration changed during rollback review. "
            "No changes were applied; review the rollback again."
        )
    sys.stdout.write("Rollback target: revision %s\n" % revision)
    sys.stdout.write(format_v24_plan(plan).replace("No changes were applied.\n", ""))
    from drlink_v24 import pending_managed_remote_service_request_lines
    pending = pending_managed_remote_service_request_lines(plane)
    if pending:
        sys.stdout.write("Pending Remote Service requests are not part of the configuration and stay queued:\n")
        sys.stdout.write("".join("  %s\n" % line for line in pending))
    if plan.no_change:
        sys.stdout.write("Rollback result: NO CHANGE\n")
        return 0

    if _approve_configuration_mutation("system rollback") != "apply":
        return 1

    result = _run(
        apply_v24_plan,
        plane,
        plan,
        confirm=True,
        command="system rollback %s" % revision,
        summary="rollback configuration to revision %s" % revision,
        snapshot_meta={"rollback_target_revision": revision},
    )
    if isinstance(result, dict) and result.get("cancelled"):
        return 1
    sys.stdout.write("Rollback result: APPLIED\n")
    if isinstance(result, dict):
        sys.stdout.write("New revision: %s\n" % result.get("revision"))
    return _policies_in_use(plane, "The configuration was restored")


def _system(plane: ControlPlane, rest):
    if not rest:
        raise SystemExit("Missing system operation.")
    if rest[0] == "export" and len(rest) >= 2 and rest[1] == "configuration":
        return _configuration_export(plane, rest[2:])
    if rest[0] == "diff" and len(rest) >= 2 and rest[1] == "configuration":
        return _configuration_diff(plane, rest[2:])
    if rest[0] == "apply" and len(rest) >= 2 and rest[1] == "configuration":
        return _configuration_apply(plane, rest[2:])
    if rest[0]=="execution":
        from drlink_v24_wizard import run_local_execution_setup
        if rest[1:2]==["exception"]:
            from drlink_v24_wizard import run_execution_exception
            return run_execution_exception(plane,rest[2:])
        if len(rest)>2:
            raise ControlPlaneError("Usage: system execution [status|configure|withdraw|exception]")
        return run_local_execution_setup(plane,rest[1] if len(rest)==2 else None)
    if rest[0] == "synchronize":
        import drlink_v24 as v24

        if v24.detect_cli_role(plane.root) != "agent":
            raise SystemExit(
                "ERROR:\nsystem synchronize is an Agent Host operation.\n\nNo changes were applied."
            )
        # Preview goes to stderr: stdout keeps its one-line result contract.
        sys.stderr.write(v24.format_synchronize_preview(v24.agent_synchronize_preview(plane)))
        sys.stderr.flush()
        result = v24.synchronize_agent_remote_services(plane, root=plane.root)
        sys.stdout.write(v24.format_synchronize_result(result))
        status = str(result.get("status") or "").upper()
        if status in ("DEGRADED", "OFFLINE"):
            return 1
        return 0
    if rest[0] == "diagnostics":
        kind = rest[1] if len(rest) > 1 else "all"
        if kind in ("control-plane", "all"):
            sys.stdout.write(plane.diagnostics_control_plane())
        if kind in ("runtime", "all"):
            sys.stdout.write(plane.diagnostics_runtime())
        if kind in ("mcp", "all"):
            sys.stdout.write(plane.diagnostics_mcp())
        return 0
    if rest[0] == "backup":
        usage = "Usage: system backup [PATH] [encrypted]\n       system backup validate <PATH>\n"
        help_tokens = ("help", "-h", "--help")
        if len(rest) == 2 and rest[1] in help_tokens:
            sys.stdout.write(usage)
            return 0
        if len(rest) >= 2 and rest[1] == "validate":
            if len(rest) == 3 and rest[2] in help_tokens:
                sys.stdout.write(usage)
                return 0
            if len(rest) != 3 or rest[2].startswith("-"):
                raise SystemExit(usage.rstrip("\n"))
            return _server_dr_validate(rest[2])
        encrypted = len(rest) > 1 and rest[-1] == "encrypted"
        words = rest[1:-1] if encrypted else rest[1:]
        if len(words) > 1 or (words and words[0].startswith("-")):
            raise SystemExit(usage.rstrip("\n"))
        return _server_dr_backup(words[0] if words else "", encrypted)
    if rest[0] == "restore":
        if len(rest) == 2 and rest[1] in ("help", "-h", "--help"):
            sys.stdout.write("Usage: system restore <PATH>\n")
            return 0
        if len(rest) != 2 or rest[1].startswith("-"):
            raise SystemExit("Usage: system restore <PATH>")
        return _server_dr_restore(rest[1])
    if rest[0] == "revisions":
        if len(rest) != 1:
            raise SystemExit("Usage: system revisions")
        rows = plane.list_revisions()
        if not rows:
            sys.stdout.write("No Revisions found.\n")
            return 0
        for row in rows:
            sys.stdout.write("%s %s %s\n" % (row["revision"], row["created_at"], _public_revision_command(row["command"])))
        return 0
    if rest[0] == "revision":
        if len(rest) != 2:
            raise SystemExit("Usage: system revision <REVISION>")
        return _system_revision_show(plane, rest[1])
    if rest[0] == "diff":
        if len(rest) != 3:
            raise SystemExit("Usage: system diff <REVISION_A> <REVISION_B>")
        return _system_revision_diff(plane, rest[1], rest[2])
    if rest[0] == "rollback":
        if len(rest) != 2:
            raise SystemExit("Usage: system rollback <REVISION>")
        return _system_revision_rollback(plane, rest[1])
    if rest[0] == "audit":
        kwargs = {}
        if len(rest) >= 3 and rest[1] == "revision":
            kwargs["revision"] = int(rest[2])
        if len(rest) >= 4 and rest[1] == "entity":
            kwargs["entity_type"] = rest[2]
            kwargs["entity_id"] = rest[3]
        if len(rest) >= 3 and rest[1] in ("ai-principal", "ai-identity"):
            kwargs["principal"] = rest[2]
        rows = plane.list_audit(**kwargs)
        for row in rows:
            revision = row["revision"] if row["revision"] is not None else "-"
            sys.stdout.write("%s rev=%s %s %s %s %s\n" % (row["timestamp"], revision, row["action"], row["entity_type"], row["entity_id"], row["result"]))
        return 0
    if rest[0] == "certificate":
        return _system_certificate(plane, rest[1:])
    raise SystemExit("Unknown system operation.")


def _ai_identity_action(plane: ControlPlane, name: str, args: list[str]) -> int:
    from frp_cli_catalog import ai_identity_action_error
    error = ai_identity_action_error(["set", "ai-identity", name, *args])
    if error:
        raise SystemExit(error)
    action = args[0]
    if action == "approve":
        try:
            _run(plane.approve_oauth_pending, args[1], name)
        except OAuthRequestError as exc:
            raise oauth_request_failure_error(
                exc.reason, args[1], name, action="approve", bound_identity=exc.bound_identity) from exc
        sys.stdout.write("Authorization approved. The browser continues via /oauth/continue to the registered redirect.\n")
        sys.stdout.write("The authorization code is delivered only through the one-time browser continuation redirect.\n")
    elif action == "deny":
        try:
            _run(plane.deny_oauth_pending, args[1], principal_name=name)
        except OAuthRequestError as exc:
            raise oauth_request_failure_error(
                exc.reason, args[1], name, action="deny", bound_identity=exc.bound_identity) from exc
        sys.stdout.write("Authorization denied. The browser continues via /oauth/continue with access_denied.\n")
    elif action == "rotate":
        result = _run(plane.rotate_ai_credential, name)
        token = result.get("token") if isinstance(result, dict) else None
        if token:
            sys.stdout.write("Credential issued once. Store it now; it will not be shown again.\n")
            sys.stdout.write("Fingerprint: %s\n" % result.get("fingerprint"))
            sys.stdout.write("Token: %s\n" % token)
            if not plane.get_principal(name)["enabled"]:
                sys.stdout.write("The AI Identity is disabled by configuration (enabled: false); it cannot sign in until it is enabled.\n")
    elif action == "revoke":
        _run(plane.revoke_ai_credential, name)
        sys.stdout.write("Credential revoked.\n")
    elif action == "authentication":
        _run(plane.configure_ai_auth, name, args[1])
        sys.stdout.write("Authentication configured.\n")
    elif action == "oauth-redirect":
        _run(plane.add_oauth_redirect, name, args[1])
        sys.stdout.write("OAuth redirect registered.\n")
    else:
        raise SystemExit("Unknown AI Identity operation")
    return 0


def _certificates_in_use(plane, records):
    """Show ACTIVE for the certificate that published HTTPS services present now."""
    from drlink_web_publication import servable, publications
    in_use = set()
    for entry in publications(plane):
        if not servable(entry) or entry["tls_mode"] != "server":
            continue
        try:
            selected = mcp_tls._select_remote_service_certificate_from_records(entry["hostname"], records)
        except mcp_tls.McpTlsError:
            selected = None     # status of the name says why it has none
        if selected is not None:
            in_use.add(selected["scope_id"])
    return [dict(record, activation="ACTIVE") if record["scope_id"] in in_use else record for record in records]


def _print_record(view):
    """What was stored: a line for a person, the record for a program."""
    if not sys.stdout.isatty():
        sys.stdout.write(json.dumps(view, indent=2) + "\n")
        return
    names = ", ".join(view.get("sans") or [view.get("hostname") or view.get("reference") or view.get("scope_id") or "-"])
    state = str(view.get("state") or "stored").lower()
    sys.stdout.write("%s: %s%s\n" % (names, "stored" if state == "staged" else state,
                                     ", valid until %s" % view["not_after"] if view.get("not_after") else ""))


def _serve_certificates(plane):
    from drlink_v24_cli import _sync_web
    failed = _sync_web(plane)
    sys.stdout.write("Stored%s.\n" % (", but not confirmed in use" if failed else ""))
    return 1 if failed else 0


def _read_secret(label):
    """A secret from the terminal without echo, or from a pipe. Never from the command line."""
    if sys.stdin.isatty():
        import getpass
        try:
            return getpass.getpass(label).strip()
        except KeyboardInterrupt:
            raise EOFError from None
    return sys.stdin.readline().strip()


def _print_wildcard(plane):
    view = mcp_tls.wildcard_status(plane.root)
    provider, certificate = view.get("provider") or {}, view.get("certificate") or {}
    for label, value in (("Certificate for", view["name"] or "-"), ("State", view["state"]), ("Detail", view["detail"]),
                         ("DNS provider", "%s (zone %s)" % (provider["provider"], provider.get("zone") or "-") if provider else "not set"),
                         ("Valid until", certificate.get("not_after")), ("Issuer", certificate.get("issuer"))):
        if value:
            sys.stdout.write("%-16s: %s\n" % (label, value))
    return view


def _wildcard_certificate(plane, rest):
    """One certificate for all published names, obtained and renewed through the DNS provider."""
    import drlink_dns01 as dns01
    from frp_server_config import load_config, publication_domain
    usage = "Usage: system certificate remote-service wildcard set cloudflare [staging] | status | check | renew | remove"
    op = rest[0] if rest else "status"
    if op == "set":
        if rest[1:] not in (["cloudflare"], ["cloudflare", "staging"]):
            raise SystemExit(usage)
    elif len(rest) > 1 or op not in ("status", "check", "renew", "remove"):
        raise SystemExit(usage)
    if op == "status":
        _print_wildcard(plane)
        return 0
    if op == "remove":
        if not mcp_tls.wildcard_status(plane.root).get("provider"):
            sys.stdout.write("No DNS provider is configured. No changes were applied.\n")
            return 0
        if not _confirm_from_stdin("Remove the DNS provider and its API token from this Server? The present certificate stays in use, "
                                   "but it is not renewed any more. [y/N]"):
            _cancelled()
            return 1
        done = mcp_tls.stop_wildcard_renewal(plane.root)
        mcp_tls._audit(plane, "remote_service_dns_provider_removed", hostname="", purpose="remote-service")
        sys.stdout.write("DNS provider removed. Delete the API token at the provider as well.\n")
        if done["left"]:
            sys.stdout.write("Attention: a check record may remain in DNS (%s*): %s\n" % (dns01.CHALLENGE, done["left"]))
        _print_wildcard(plane)
        return 0
    domain = publication_domain(load_config(Path(plane.root or "/") / "etc/drlink/config.json"))
    if not domain:
        raise SystemExit("Set the domain of the published names first: set server publication-domain <DOMAIN>")
    try:
        previous = dns01.load_settings(plane.root)
    except dns01.Dns01Error:
        if op != "set":
            raise
        previous = None
    if op == "set":
        sys.stdout.write("The token needs %s.\n" % dns01.Cloudflare.permissions)
        settings = {"schema": 1, "provider": rest[1], "token": _read_secret("Cloudflare API token: "),
                    "directory": mcp_tls.LE_STAGING_DIRECTORY if len(rest) == 3 else mcp_tls.LE_PRODUCTION_DIRECTORY,
                    "contact_email": mcp_tls.load_state(plane).get("contact_email") or ""}
    elif previous is None:
        raise SystemExit("No DNS provider is set. Run: system certificate remote-service wildcard set cloudflare")
    else:
        settings = previous
    if op in ("set", "check"):
        try:
            with mcp_tls.acquire_tls_issuance_lock(mcp_tls._root(plane.root)):
                found = dns01.check(plane.root, settings, domain)
        except dns01.Dns01Error as exc:
            raise SystemExit("%s (%s)%s" % (exc, exc.code, "\nNothing was changed." if op == "set" else "")) from exc
        except mcp_tls.LockTimeout as exc:
            raise SystemExit("Another certificate operation is running; try again.") from exc
        sys.stdout.write("Token accepted: zone %s, records at %s can be made and removed.\n" % (found["zone"], found["challenge"]))
        if found["zones_visible"] > 1:
            sys.stdout.write("Attention: this token can see %d zones. A token for %s alone is safer.\n" % (
                found["zones_visible"], found["zone"]))
        if op == "check":
            _print_wildcard(plane)
            return 0
        dns01.save_settings(plane.root, {**settings, "zone": found["zone"]})
        mcp_tls._audit(plane, "remote_service_dns_provider_set", hostname="*." + domain, extra={"provider": rest[1]},
                       purpose="remote-service")
        current = mcp_tls.wildcard_certificate(plane.root, domain)
        if current and current["state"] == "STAGED" and int(current["days_remaining"]) > mcp_tls.RENEWAL_DAYS_BEFORE_EXPIRY and (
                current["renewal_mode"] != "AUTO_ACME" or previous and previous["directory"] == settings["directory"]):
            sys.stdout.write("The present certificate stays. To replace it now: system certificate remote-service wildcard renew\n")
            _print_wildcard(plane)
            return 0
    sys.stdout.write("Requesting a certificate for *.%s. This takes up to three minutes...\n" % domain)
    sys.stdout.flush()
    try:
        mcp_tls.obtain_wildcard(plane)
    except (OSError, ValueError, McpTlsError) as exc:
        sys.stdout.write("The certificate was not obtained: %s\n" % exc)
        _print_wildcard(plane)
        return 1
    failed = _serve_certificates(plane)
    _print_wildcard(plane)
    return failed


def _remote_service_certificate(plane: ControlPlane, rest):
    """Separate staged web material from legacy MCP activation."""
    import drlink_v24 as v24

    if v24.detect_cli_role(plane.root) != "server":
        raise SystemExit("Remote Service certificate management requires a DRLink Server.")
    try:
        if rest == ["status"]:
            view = {"purpose": "remote-service", "certificates":
                _certificates_in_use(plane, mcp_tls.remote_service_certificate_status(plane.root)),
                "wildcard":mcp_tls.wildcard_status(plane.root),
                "origin_trust":mcp_tls.remote_service_origin_trust_status(plane.root)}
            if sys.stdout.isatty():
                if not view["certificates"]:
                    sys.stdout.write("No public name certificates are configured.\n")
                for record in view["certificates"]:
                    _print_record(record)
                _print_wildcard(plane)
                for item in view["origin_trust"]:
                    sys.stdout.write("Origin trust %s: %s\n" % (item.get("reference", "-"), item.get("state", "unknown")))
            else:
                sys.stdout.write(json.dumps(view, indent=2) + "\n")
            return 0
        if rest and rest[0] == "wildcard":
            return _wildcard_certificate(plane, rest[1:])
        if rest and rest[0] in ("issue","renew"):
            required=2 if rest[0]=="issue" else 3
            auto_renew=len(rest)==required+1 and rest[-1]=="auto-renew"
            if len(rest)!=required and not auto_renew:
                raise SystemExit("Usage: system certificate remote-service issue <FQDN> [auto-renew] | renew <FQDN> <REVISION> [auto-renew]")
            revision=rest[2] if rest[0]=="renew" else None
            review=mcp_tls.review_remote_service_acme(plane,rest[1],expected_revision=revision,auto_renew=auto_renew)
            if not _confirm_from_stdin("Request ACME certificate for %s (%s)? The certificate authority connects to this Server on TCP/80. [y/N]" %
                    (review["hostname"],"automatic renewal enabled" if auto_renew else "manual renewal only")):
                _cancelled()
                return 1
            view=mcp_tls.issue_reviewed_remote_service_acme(plane,review)
            failed = _serve_certificates(plane)
            _print_record(view)
            return failed
        if len(rest) == 3 and rest[0] in ("rollback", "revoke"):
            operation, scope, revision = rest
            if not re.fullmatch(r"[0-9a-f]{64}", scope):
                try:
                    hostname = mcp_tls.canonicalize_hostname(scope)
                except (ValueError, mcp_tls.McpTlsError):
                    hostname = ""
                matches = [record for record in mcp_tls.remote_service_certificate_status(plane.root)
                           if hostname and hostname in (record.get("sans") or [])]
                if len(matches) != 1:
                    raise SystemExit("No unique certificate scope is recorded for %s; run system certificate remote-service status." % scope)
                scope = matches[0]["scope_id"]
            if not _confirm_from_stdin(
                    "Confirm certificate %s for scope %s revision %s? %s No MCP change. [y/N]"
                    % (operation, scope, revision, "The previous certificate is served again; connections stay." if operation=="rollback"
                       else "Its names stop being served by HTTPS and its keys are removed here. This is not CA revocation.")):
                _cancelled()
                return 1
            view = mcp_tls.change_remote_service_certificate(
                plane.root, scope=scope, revision=revision, operation=operation)
            mcp_tls._audit(plane, "remote_service_certificate_" + operation,
                           hostname=view["scope_id"], extra={"revision": view["revision"],
                           "fingerprint": view["fingerprint_sha256"]}, purpose="remote-service")
            failed = _serve_certificates(plane)
            _print_record(view)
            return failed
        if len(rest) == 3 and rest[0] == "import-origin-trust" and not any(arg.startswith("-") for arg in rest[1:]):
            view=mcp_tls.stage_remote_service_origin_trust(plane.root,reference=rest[1],ca_path=rest[2])
            mcp_tls._audit(plane,"remote_service_origin_trust_staged",hostname=view["reference"],
                           extra={"sha256":view["sha256"]},purpose="remote-service")
            failed = _serve_certificates(plane)
            _print_record(view)
            return failed
        if len(rest) in (3, 4) and rest[0] == "import" and not any(arg.startswith("-") for arg in rest[1:]):
            files = {"cert_path": rest[1], "key_path": rest[2], "chain_path": rest[3] if len(rest) == 4 else None}
            try:
                view = mcp_tls.stage_remote_service_certificate(plane.root, **files)
            except mcp_tls.CertificateOverlap as exc:
                lost = ("\nNo certificate afterwards: %s" % ", ".join(exc.lost)) if exc.lost else ""
                if not _confirm_from_stdin("A stored certificate already covers: %s\nThe new certificate replaces it.%s\n\n"
                                           "Continue? [y/N]:" % (", ".join(exc.names), lost)):
                    _cancelled()
                    return 1
                view = mcp_tls.stage_remote_service_certificate(plane.root, replace=True, **files)
            mcp_tls._audit(plane, "remote_service_certificate_staged",
                           hostname=view["scope_id"], mode=mcp_tls.MODE_USER_CERTIFICATE,
                           extra={"fingerprint": view["fingerprint_sha256"]},
                           purpose="remote-service")
            failed = _serve_certificates(plane)
            _print_record(view)
            return failed
        raise SystemExit("Usage: system certificate remote-service status | issue <FQDN> [auto-renew] | renew <FQDN> <REVISION> [auto-renew] | import <CERT> <KEY> [CHAIN] | rollback <SCOPE> <REVISION> | revoke <SCOPE> <REVISION> | import-origin-trust <NAME> <CA> | wildcard set cloudflare [staging] | wildcard status|check|renew|remove")
    except McpTlsError as exc:
        raise SystemExit("%s (%s)" % (exc, exc.failure_class)) from exc


def _system_certificate(plane: ControlPlane, rest):
    from drlink_v24_wizard import wizard_available
    if not rest and wizard_available():
        from drlink_server_setup import run_certificate_wizard
        return run_certificate_wizard(plane)
    if not rest:
        raise SystemExit(
            "Missing certificate operation.\n\n"
            "Usage:\n"
            "  system certificate issue\n"
            "  system certificate import <CERT> <KEY> [CHAIN]\n"
            "  system certificate renew [--force]\n"
            "  system certificate status\n"
            "  system certificate preflight\n"
            "  system certificate remote-service status\n"
            "  system certificate remote-service issue <FQDN> [auto-renew]\n"
            "  system certificate remote-service renew <FQDN> <REVISION> [auto-renew]\n"
            "  system certificate remote-service import <CERT> <KEY> [CHAIN]\n"
            "  system certificate remote-service import-origin-trust <NAME> <CA>\n"
            "  system certificate remote-service rollback <SCOPE> <REVISION>\n"
            "  system certificate remote-service revoke <SCOPE> <REVISION>\n"
            "  system certificate remote-service wildcard set cloudflare [staging]\n"
            "  system certificate remote-service wildcard status|check|renew|remove\n"
        )
    op = rest[0]
    root = plane.root
    if op == "remote-service":
        return _remote_service_certificate(plane, rest[1:])
    try:
        if op != "status":
            mcp_tls.require_public_frontend(root)
        if op == "status":
            view = mcp_tls.status_view(plane, root)
            sys.stdout.write(mcp_tls.format_status(view))
            return 0
        if op == "preflight":
            state = mcp_tls.load_state(plane)
            host = state.get("hostname") or ""
            if not host:
                raise SystemExit("Configure hostname first: set mcp-server hostname <fqdn>")
            require_public = (state.get("mode") or mcp_tls.DEFAULT_PUBLIC_CLOUD_TLS_MODE) == mcp_tls.MODE_AUTO_ACME
            result = mcp_tls.preflight_hostname(host, require_public_dns=require_public)
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
            return 0 if result.get("ok") else 1
        if op == "issue":
            # Directory override for tests / custom ACME.
            directory = None
            if "--directory" in rest:
                idx = rest.index("--directory")
                if idx + 1 >= len(rest):
                    raise SystemExit("Missing value for --directory")
                directory = rest[idx + 1]
            skip_reload = "--no-reload" in rest
            state = mcp_tls.issue_and_activate(
                plane,
                root,
                reload=not skip_reload,
                directory_url_override=directory,
            )
            sys.stdout.write("Certificate issued and activated.\n")
            sys.stdout.write(mcp_tls.format_status(mcp_tls.status_view(plane, root)))
            return 0
        if op == "import":
            cert = key = chain = None
            skip_reload = False
            positionals = []
            i = 1
            while i < len(rest):
                if rest[i] == "--cert" and i + 1 < len(rest):
                    cert = rest[i + 1]
                    i += 2
                elif rest[i] == "--key" and i + 1 < len(rest):
                    key = rest[i + 1]
                    i += 2
                elif rest[i] == "--chain" and i + 1 < len(rest):
                    chain = rest[i + 1]
                    i += 2
                elif rest[i] == "--no-reload":
                    skip_reload = True
                    i += 1
                elif str(rest[i]).startswith("-"):
                    raise SystemExit(
                        "Unknown input: %s\n\n"
                        "Data Relay Link commands do not use --options.\n\n"
                        "Run:\n"
                        "  system certificate import <CERT> <KEY> [CHAIN]\n"
                        % rest[i]
                    )
                else:
                    positionals.append(rest[i])
                    i += 1
            if not cert and len(positionals) >= 1:
                cert = positionals[0]
            if not key and len(positionals) >= 2:
                key = positionals[1]
            if not chain and len(positionals) >= 3:
                chain = positionals[2]
            if not cert or not key:
                raise SystemExit("usage: system certificate import <CERT> <KEY> [CHAIN]")
            mcp_tls.import_user_certificate(
                plane,
                root,
                cert_path=cert,
                key_path=key,
                chain_path=chain,
                reload="--no-reload" not in rest,
            )
            sys.stdout.write("Certificate imported and activated.\n")
            sys.stdout.write(mcp_tls.format_status(mcp_tls.status_view(plane, root)))
            return 0
        if op == "renew":
            force = "--force" in rest
            directory = None
            if "--directory" in rest:
                idx = rest.index("--directory")
                directory = rest[idx + 1]
            result = mcp_tls.renew_if_due(
                plane,
                root,
                force=force,
                reload="--no-reload" not in rest,
                directory_url_override=directory,
            )
            if result.get("renewed"):
                sys.stdout.write("Certificate renewed and activated.\n")
            else:
                sys.stdout.write("Renewal not applied (%s).\n" % result.get("reason"))
                if result.get("failure_class"):
                    sys.stdout.write("Failure class: %s\n" % result["failure_class"])
                    if result.get("detail"):
                        sys.stdout.write("Reason: %s\n" % result["detail"])
                    sys.stdout.write(
                        "The present certificate stays in use.\n"
                        if mcp_tls.status_view(plane, root).get("certificate") in (
                            mcp_tls.STATUS_VALID, mcp_tls.STATUS_RENEWAL_DUE,
                            mcp_tls.STATUS_RENEWAL_FAILED,
                        )
                        else "There is no valid certificate now.\n")
            sys.stdout.write(mcp_tls.format_status(mcp_tls.status_view(plane, root)))
            return 0 if result.get("renewed") or result.get("reason") in ("not_due", "backoff", "renewal_not_applicable", "renewal_disabled") else 1
        raise SystemExit("Unknown certificate operation: %s" % op)
    except McpTlsError as exc:
        raise SystemExit("%s (%s)" % (exc, exc.failure_class)) from exc


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    root = (
        os.environ.get("FRP_DEPLOY_TEST_ROOT")
        or os.environ.get("FRP_CTL_TEST_ROOT")
        or os.environ.get("FRP_SERVER_TEST_ROOT")
        or os.environ.get("DRLINK_TEST_ROOT")
    )
    try:
        rc = dispatch(argv, root=root)
        # Force buffered stdout through while BrokenPipeError is still inside
        # this handler. Without this flush, Python can raise only during
        # interpreter shutdown and exit 120 after a consumer such as `head`
        # has already closed the pipe.
        sys.stdout.flush()
        return rc or 0
    except SystemExit as exc:
        if not isinstance(exc.code, str):
            raise
        return _refuse(exc.code)
    except ControlPlaneError as exc:
        sys.stderr.write("ERROR: %s\nRun: sudo drlink system diagnostics\n" % exc)
        return 1
    except BrokenPipeError:
        # A consumer such as `head` may close stdout before a long read-only
        # listing is complete. Treat that as normal pipeline termination and
        # redirect the inherited fd so Python shutdown cannot emit a traceback.
        try:
            sink = os.open(os.devnull, os.O_WRONLY)
            os.dup2(sink, sys.stdout.fileno())
            os.close(sink)
        except (AttributeError, OSError, ValueError):
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
