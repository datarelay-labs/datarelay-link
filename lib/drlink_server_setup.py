#!/usr/bin/env python3
"""The guided ways of a Server: enrollment, Managed Hosts, certificates and Server names.

These Wizards collect and show; what they store goes through the same functions as
the one-line commands. ``0`` leads back one step, and nothing changes before Apply.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import drlink_v24 as v24
import drlink_v24_wizard as wizard
from drlink_control_db import ControlPlaneError
from drlink_v24_wizard import (
    WizardCancelled, WizardSession, _ask_choice, _ask_several, _ask_text, _ask_yes_no, _emit,
    rewindable, settle)

DONE = "Done"
LOOPBACK = "127.0.0.1"
KINDS = {
    "SSH": {"kind": "ssh", "name": "ssh", "local_port": 22},
    "HTTP": {"kind": "http", "name": "http", "local_port": 80, "application": "http", "public_scheme": "http", "tls_mode": None},
    "HTTPS": {"kind": "https", "name": "https", "local_port": 443, "application": "https", "public_scheme": "https", "tls_mode": "server"},
    "RDP": {"kind": "rdp", "name": "rdp", "local_port": 3389},
    "Custom TCP": {"kind": "tcp", "name": "", "local_port": None},
}


def _config(plane) -> dict:
    from frp_server_config import load_config
    return load_config(Path(plane.root or "/") / "etc/drlink/config.json")


def _menu(plane, io, title, entries, *, lines=(), once=False, marks=None) -> int:
    """A menu that stays open. An action that is cancelled returns to it; ``once`` ends it with an action that was done.

    ``marks`` returns what is shown behind a label, such as the present state.
    """
    while True:
        settle(io)
        _emit(io, "")
        for line in (lines() if callable(lines) else lines):
            _emit(io, line)
        actions = entries() if callable(entries) else entries
        try:
            choice = _ask_choice(io, title, [label for label, _action in actions] + [DONE], zero="Back", marks=marks() if marks else None)
        except WizardCancelled:
            return 0
        if choice == DONE:
            return 0
        action = next(run for label, run in actions if label == choice)
        before_settings = publishing_state(plane)
        try:
            rewindable(io, action, separate=True)
            if once:
                return 0
        except WizardCancelled:
            after_settings = publishing_state(plane)
            changed = ["%s: %s" % (label, after_settings[key]) for key, label in
                       (("domain", "publication domain"), ("enabled", "web publishing"))
                       if before_settings[key] != after_settings[key]]
            if changed:
                _emit(io, "Back to the menu. Server settings already changed: %s." % "; ".join(changed))
            else:
                _emit(io, "Back to the menu. That step changed nothing.")
        except (ControlPlaneError, ValueError, _certificate_error()) as exc:
            text = str(exc).strip()
            _emit(io, text if text.startswith("ERROR") else "ERROR: " + text)
        except SystemExit as exc:
            if isinstance(exc.code, str):
                _emit(io, exc.code if exc.code.startswith("ERROR") else "ERROR: " + exc.code)


def _certificate_error():
    from drlink_mcp_tls import McpTlsError
    return McpTlsError


def _tool(plane, name, *args, capture=False, extra=None) -> int:
    """Run an installed Server tool as the one-line command does."""
    from drlink_control_cli import _server_dr_tool_path
    path = os.environ.get("FRP_CTL_BIN_DIR")
    path = Path(path) / name if path and (Path(path) / name).exists() else _server_dr_tool_path(name)
    environment = {**os.environ, **(extra or {})}
    if plane.root and str(plane.root) != "/":
        environment["FRP_DEPLOY_TEST_ROOT"] = str(plane.root)
    sys.stdout.flush()
    if os.environ.get("FRP_CTL_DRY_RUN") == "1":
        sys.stdout.write("DISPATCH %s\nDISPATCH_ARGV\t%s\n" % (" ".join((name, *args)), json.dumps([name, *args], ensure_ascii=False)))
        return 0
    done = subprocess.run([sys.executable, str(path), *args], env=environment, check=False, timeout=900,
                          stdin=None if sys.stdin.isatty() else subprocess.DEVNULL, capture_output=capture, text=True)
    if capture and done.returncode:
        raise ControlPlaneError((done.stderr or done.stdout).strip() or "%s failed" % name)
    return done.returncode


def _file_step(io, label, *, check=lambda path: None) -> str:
    def valid(value):
        return check(value) if value and Path(value).is_file() else "There is no such file on this Server."
    return _ask_text(io, label, validate=valid,
                     help_text="A path on this Server, such as /root/ca.pem.")


# -- Server names and web publishing ---------------------------------------
# In a menu the next step is an item of that menu; a command is for the places that are outside of it.
WILDCARD_MENU = "Certificates, then Wildcard certificate"
WILDCARD_COMMAND = "sudo drlink system certificate, then Wildcard certificate"
WEB_PORTS = ["Ports that have to reach this Server from outside:",
             "  HTTPS names                          : TCP/443",
             "  HTTP names                           : TCP/80, when nothing else on this Server uses it",
             "  Certificate of a single name         : TCP/80 (the authority checks the name there, HTTP-01)",
             "  Wildcard certificate by DNS provider : none (checked in DNS, DNS-01)"]


def _dns_name(value, *, clear=False, label="Public hostname"):
    from frp_hostname import normalize_public_hostname
    if clear and value.casefold() == "none":
        return None
    try:
        return None if normalize_public_hostname(value) else "Enter a DNS name such as drlink.example.com."
    except ValueError as exc:
        # The rule is the same for every DNS name of this Server; its text names one of them.
        return str(exc).replace("public hostname", label, 1)


def publishing_state(plane) -> dict:
    """What publishing by hostname needs on this Server: domain, switch, and what DNS and certificates say."""
    from frp_server_config import publication_domain
    config = _config(plane)
    domain, enabled = publication_domain(config), config.get("web_publishing") is True
    return {"config": config, "domain": domain, "enabled": enabled, "ready": bool(domain and enabled)}


def _outside_lines(plane, state, step=WILDCARD_MENU) -> list:
    if not state["domain"]:
        return []
    import drlink_web_check
    try:
        found = drlink_web_check.outside(plane.root, state["config"])
    except (OSError, ValueError, ControlPlaneError, _certificate_error()) as exc:
        return ["DNS and certificates were not checked: %s" % exc]
    lines = []
    for topic, level, text, todo in found:
        if topic != "names":
            lines.append("%-12s: %s" % ({"dns": "DNS"}.get(topic, topic.capitalize()), text))
            if topic == "certificate" and todo:
                todo = ("obtain one that is renewed automatically and that browsers trust: " if level != "ok" else
                        "one that is renewed automatically: ") + step
            if todo:
                lines.append("%-12s: %s" % ("To do" if level != "ok" else "Note", todo))
    return lines + ["DNS says where a name leads; the certificate says whether visitors can trust the answer. Both are needed."]


def _set_server(plane, io, key, value, *, quiet=False, step=WILDCARD_MENU) -> None:
    settle(io)
    # The tool names commands for the next step; in a menu the next step is an item of that menu.
    if _tool(plane, "frp-server-set", key, value, capture=quiet, extra={"DRLINK_GUIDED_SETUP": "1"}):
        raise ControlPlaneError("The setting was not changed.")
    if not quiet and (key, value) != ("publication-domain", "--unset") and (
            key == "publication-domain" or (key, value) == ("web-publishing", "enabled")):
        for line in _outside_lines(plane, publishing_state(plane), step):
            _emit(io, line)


def _ask_domain(io, present):
    return _ask_text(io, "Publication domain%s" % (" (none removes it)" if present else ""), default=present or None,
                     validate=lambda text: _dns_name(text, clear=bool(present), label="Publication domain"),
                     help_text="Automatic names go below it: test01-https.<domain>. One DNS record *.<domain> covers all of them.")


def _domain_step(plane, io, *, quiet=False):
    present = publishing_state(plane)["domain"]
    value = _ask_domain(io, present)
    if value != present:
        _set_server(plane, io, "publication-domain", "--unset" if value.casefold() == "none" else value, quiet=quiet)


def _publishing_switch_step(plane, io):
    state = publishing_state(plane)
    if state["enabled"]:
        if _ask_yes_no(io, "Turn web publishing off? Every published hostname stops answering; the settings stay", default=False):
            _set_server(plane, io, "web-publishing", "disabled")
        return
    for line in WEB_PORTS:
        _emit(io, line)
    _emit(io, "Existing addresses stay.")
    if _ask_yes_no(io, "Turn web publishing on?", default=True):
        _set_server(plane, io, "web-publishing", "enabled")


def _hostname_step(key, label, field, help_text):
    def run(plane, io):
        present = str(_config(plane).get(field) or "")
        value = _ask_text(io, "%s%s" % (label, " (none removes it)" if present else ""), default=present or None,
                          validate=lambda text: _dns_name(text, clear=bool(present), label=label), help_text=help_text)
        if value != present:
            _set_server(plane, io, key, "--unset" if value.casefold() == "none" else value)
    return run


_public_name = _hostname_step("hostname", "Public hostname", "public_hostname",
                              "Shown in the addresses of services with a Port. It has to lead to this Server.")
_bootstrap_name = _hostname_step("bootstrap-hostname", "Bootstrap hostname", "bootstrap_hostname",
                                 "Used in the one-line command of a new enrollment. It has to lead to this Server.")


def prepare_publishing(plane, io) -> None:
    """Domain and switch in one go, for a Wizard that needs hostnames now. The switch itself says what DNS and certificates need.

    They are settings of the Server and take effect before the Review of the service, so they get a confirmation of
    their own: until then nothing is changed.
    """
    before = publishing_state(plane)
    if before["ready"]:
        return
    domain = before["domain"] or _ask_domain(io, None)
    if not domain:
        return
    _emit(io, "")
    _emit(io, "These settings of the whole Server are applied now, before the Review of this service, and stay when you cancel it:")
    if not before["domain"]:
        _emit(io, "  Publication domain : %s" % domain)
    if not before["enabled"]:
        _emit(io, "  Web publishing     : on; HTTPS names are served on TCP/443, HTTP names on TCP/80 when it is free")
    if not _ask_yes_no(io, "Apply them now?", default=True):
        raise WizardCancelled()
    if not before["domain"]:
        _set_server(plane, io, "publication-domain", domain, quiet=not before["enabled"], step=WILDCARD_COMMAND)
    if not before["enabled"]:
        _set_server(plane, io, "web-publishing", "enabled", step=WILDCARD_COMMAND)
    after = publishing_state(plane)
    changed = []
    for key, label in (("domain", "publication domain"), ("enabled", "web publishing")):
        if before[key] != after[key]:
            changed.append("%s: %s" % (label, after[key]))
    if changed:
        io._server_settings_applied = changed
        _emit(io, "Server settings already changed before this Review: %s." % "; ".join(changed))


def _next_setting(plane, state) -> str:
    """The one step that comes next on the way to published web names; they are optional."""
    import drlink_mcp_tls as tls
    try:
        return _next_setting_of(plane, state)
    except (tls.McpTlsError, OSError, ValueError):
        return "Certificates: the stored certificates cannot be read (see Web certificate above)"


def _next_setting_of(plane, state) -> str:
    import drlink_mcp_tls as tls
    if not state["domain"]:
        return "Publication domain, for web services with a name of their own. Hosts with SSH, RDP or AI only need none"
    if not state["enabled"]:
        return "Web publishing on or off"
    stored = tls.wildcard_status(plane.root).get("certificate") or {}
    if stored.get("state") != "STAGED" and not any(r["state"] == "STAGED" for r in _records(plane)):
        return "Check DNS and certificates, then Certificates: HTTPS names need a certificate before they answer"
    if stored.get("state") == "STAGED" and tls.remote_service_trust_problem(plane.root, stored["scope_id"]):
        return "Certificates, then Wildcard certificate, when visitors use ordinary browsers: the one in use is not trusted by them"
    if _nobody_may_connect(plane):
        return "enroll hosts (sudo drlink set enrollment zero-touch); then say who may connect, for each host or under Remote Access"
    return "nothing; enroll hosts with sudo drlink set enrollment zero-touch"


def _web_certificate_line(plane) -> str:
    """The certificate that visitors of published names get now, and whether browsers trust it."""
    import drlink_mcp_tls as tls
    try:
        return _web_certificate_text(plane)
    except (tls.McpTlsError, OSError, ValueError) as exc:
        return "CANNOT BE READ: %s. Look at: sudo drlink system diagnostics" % exc


def _web_certificate_text(plane) -> str:
    import drlink_mcp_tls as tls
    view = tls.wildcard_status(plane.root)
    stored = view.get("certificate") or {}
    if stored.get("state") == "STAGED":
        return "%s, %s; %s" % (view["name"], view["detail"], "a test certificate" if view["state"] == "STAGING" else
                               tls.trust_text(tls.remote_service_trust_problem(plane.root, stored["scope_id"])))
    records = _records(plane)
    single, damaged = [r for r in records if r["state"] == "STAGED"], sum(r["state"] == "INVALID" for r in records)
    broken = "; %d stored certificate(s) DAMAGED, import them again" % damaged if damaged else ""
    if single:
        warned = sum(bool(tls.remote_service_trust_problem(plane.root, r["scope_id"])) for r in single)
        return "%d for single names%s; none for all names%s" % (
            len(single), ", browsers show a warning for %d of them" % warned if warned else ", browsers trust them", broken)
    return "none yet%s%s" % ("; %s" % view["detail"] if view.get("provider") else "", broken)


def run_server_settings_wizard(plane, io=None) -> int:
    def lines():
        state = publishing_state(plane)
        config = state["config"]
        return ["Server settings", "===============",
                "Public hostname    : %s" % (config.get("public_hostname") or "not set; addresses show %s" % (config.get("public_ip") or config.get("public_host") or "-")),
                "Publication domain : %s" % (state["domain"] or "not set; web services cannot get automatic names"),
                "Web publishing     : %s" % ("on" if state["enabled"] else "off"),
                "Web certificate    : %s" % _web_certificate_line(plane),
                "Remote Access      : %s" % _who_line(plane),
                *(["Bootstrap hostname : %s" % config["bootstrap_hostname"]] if config.get("bootstrap_hostname") else []),
                "", "Next: %s" % _next_setting(plane, state)]

    def step(function):
        return lambda io: function(plane, io)

    def check(io):
        for line in _outside_lines(plane, publishing_state(plane)) or ["Set the publication domain first."]:
            _emit(io, line)
    return rewindable(io or wizard._io(), lambda io: _menu(plane, io, "Server settings", [
        ("Public hostname", step(_public_name)), ("Publication domain", step(_domain_step)),
        ("Web publishing on or off", step(_publishing_switch_step)),
        ("Check DNS and certificates", check),
        ("Certificates", lambda io: run_certificate_wizard(plane, io)),
        ("Remote Access: who may connect, for the whole Server", lambda io: _remote_access_menu(plane, io)),
        ("Bootstrap hostname (only when enrollment uses another name)", step(_bootstrap_name))], lines=lines))


REMOTE_STATES = (("enabled", "Apply access rules"), ("disabled", "Block all remote connections"),
                 ("bypassed", "Allow all connections (ignore access rules)"))


def _remote_access_menu(plane, io) -> int:
    """The policy of the whole Server, apart from any enrollment. A number means the same in every state."""
    from drlink_v24_cli import handle_set

    def present():
        return str(v24.get_access_policy(plane, "remote")["enforcement"] or "enabled").lower()

    def lines():
        policy = v24.get_access_policy(plane, "remote")
        rules = plane.conn.execute("SELECT COUNT(*) FROM policy_rules WHERE plane='remote'").fetchone()[0]
        return ["Remote Access: who may connect to the Remote Services of all Managed Hosts",
                "  Now   : %s" % _who_line(plane),
                "  Rules : %d, mode %s" % (rules, str(policy["mode"] or "not set").upper())]

    def change(state):
        def run(io):
            before = _who_line(plane)
            if present() == state:
                _emit(io, "No change. Now: %s" % before)
                return
            settle(io)
            handle_set(plane, ["remote-access", *(("enforcement", "bypass") if state == "bypassed" else (state,))])
            _emit(io, "Before : %s" % before)
            _emit(io, "Now    : %s" % _who_line(plane))
        return run
    return _menu(plane, io, "Remote Access", [(label, change(state)) for state, label in REMOTE_STATES] + [
        ("Add or edit an access rule", lambda io: wizard.run_access_rule_wizard(
            plane, "remote-access", wizard._name_step(plane, io, "remote-access"), io=io))],
        lines=lines, marks=lambda: {label: "current" for state, label in REMOTE_STATES if state == present()})


# -- certificates -----------------------------------------------------------
def _certificate_line(record) -> str:
    return "%s \u2014 %s, until %s%s" % (", ".join(record.get("sans") or ["unreadable record"]), {"STAGED": "stored"}.get(
        record["state"], str(record["state"]).lower()), record.get("not_after") or "-",
                                      ", renewed automatically" if record.get("renewal_mode") == "AUTO_ACME" else "")


def _records(plane) -> list:
    import drlink_mcp_tls as tls
    return tls.remote_service_certificate_status(plane.root)


def _certificate_command(plane, io, *words):
    """The one-line command, with its own confirmation; the record it prints is shown as one line."""
    from drlink_control_cli import _system_certificate
    settle(io)
    return _system_certificate(plane, list(words))


def _pick_record(plane, io, title, usable):
    records = {_certificate_line(r): r for r in _records(plane) if usable(r)}
    if not records:
        raise ControlPlaneError("There is no certificate for this.")
    return records[_ask_choice(io, title, list(records))]


CHAIN_LABEL = "Intermediate CA chain (optional; press Enter if already included in the certificate file)"


def _certificate_files(io, *, issuer_needed) -> list:
    """Certificate, key and, only when the first file does not hold it, the chain. Each file is checked when it is named."""
    import drlink_mcp_tls as tls
    facts = {}

    def certificate(path):
        facts.clear()
        try:
            facts.update(tls.certificate_file_facts(path, strict=issuer_needed))
        except tls.McpTlsError as exc:
            return "This file cannot be used: %s." % exc
        if facts["ca"] and (issuer_needed or not facts["self_signed"] or facts["count"] > 1):
            return "The first certificate in this file is a CA (%s). The certificate of the server has to come first, then the CAs." % (
                facts["subject_cn"] or facts["issuer"])
        if facts["expired"] or facts["not_yet_valid"]:
            return "This certificate is %s (valid from %s until %s)." % (
                "expired" if facts["expired"] else "not valid yet", facts["not_before"], facts["not_after"])
        return "This file cannot be used: %s." % facts["chain_problem"] if facts["chain_problem"] else None

    def private_key(path):
        try:
            tls._validate_key_material(tls._pem_first_cert(Path(files[0]).read_bytes()),
                                       tls._read_remote_service_material(path, secret=True))
        except tls.McpTlsError as exc:
            return "This file cannot be used: %s." % exc
        return None
    files = [_file_step(io, "Certificate file (PEM or fullchain.pem)", check=certificate)]
    files.append(_file_step(io, "Private key file (PEM)", check=private_key))
    if facts["count"] > 1:
        _emit(io, "The certificate file holds its intermediate CA chain already (%d certificates). No other file is needed." % facts["count"])
        return files
    if facts["self_signed"]:
        return files

    def chain(path):
        if not path:
            return ("The certificate file holds only the certificate itself. Enter the file with the CA that signed it: %s" % facts["issuer"]
                    if issuer_needed else None)
        if not Path(path).is_file():
            return "There is no such file on this Server."
        try:
            if issuer_needed:
                tls.review_certificate_import(*files, path)
                return None
            found = tls._pem_certificates(tls._read_remote_service_material(path))
            leaf = tls._pem_first_cert(Path(files[0]).read_bytes())
            problem = "there is no certificate in it" if not found else tls.served_chain_problem(
                found if found[0].split() == leaf.split() else [leaf, *found])
        except tls.McpTlsError as exc:
            problem = exc
        return None if not problem else "This file does not fit: %s. It has to start with the CA that signed the certificate (%s)." % (
            problem, facts["issuer"])
    found = _ask_text(io, CHAIN_LABEL, default="", validate=chain,
                      help_text="The CA certificates between yours and the root, as one PEM file. A fullchain.pem holds them already.")
    return files + ([found] if found else [])


def mcp_import_lines(review, present) -> list:
    """What an MCP certificate from files is, beside the one in use. Claude and ChatGPT trust what browsers trust."""
    import drlink_mcp_tls as tls
    lines = ["Names       : %s" % ", ".join(review["names"]),
             "Issued by   : %s, valid until %s, %d certificate(s) in the chain" % (review["issuer"], review["not_after"], review["certificates"]),
             "AI clients  : %s" % tls.trust_text(review["trust_problem"])]
    if present.get("active_cert_path"):
        problem = tls.public_trust_problem(b"".join(tls._pem_certificates(Path(present["active_cert_path"]).read_bytes())))
        lines.append("In use now  : issued by %s, until %s; %s" % (present["issuer"], present["expires"], tls.trust_text(problem)))
        if review["trust_problem"] and not problem:
            lines.append("Attention   : the certificate in use is trusted publicly. Claude and ChatGPT refuse the new one.")
    return lines


def _mcp_certificate_menu(plane, io):
    import drlink_mcp_tls as tls
    tls.require_public_frontend(plane.root)

    def lines():
        return ["MCP Server certificate: the address AI clients connect to"] + tls.format_status(
            tls.status_view(plane, plane.root)).rstrip("\n").split("\n")

    def entries():
        if not tls.load_state(plane).get("hostname"):
            return [("Set up the name and certificate", lambda io: wizard.run_mcp_server_setup(plane))]
        return [("Check DNS and prerequisites", lambda io: _certificate_command(plane, io, "preflight")),
                ("Request the certificate now", lambda io: _certificate_command(plane, io, "issue")),
                ("Import a certificate from files", import_files),
                ("Renew now if it is due", lambda io: _certificate_command(plane, io, "renew")),
                ("Name and settings", lambda io: wizard.run_mcp_server_setup(plane))]

    def import_files(io):
        words = _certificate_files(io, issuer_needed=False)
        present = tls.status_view(plane, plane.root)
        review = tls.review_mcp_certificate_import(present["hostname"], *words)
        _emit(io, "")
        for line in mcp_import_lines(review, present):
            _emit(io, line)
        if _ask_yes_no(io, "Use this certificate for AI connections now? They may be interrupted for a moment", default=False):
            _certificate_command(plane, io, "import", *words)
    return _menu(plane, io, "MCP Server certificate", entries, lines=lines)


def _wildcard_menu(plane, io):
    import drlink_mcp_tls as tls

    def set_provider(io):
        if not publishing_state(plane)["domain"]:
            _emit(io, "The wildcard certificate is for *.<publication domain>. Set that domain first.")
            _domain_step(plane, io)
            if not publishing_state(plane)["domain"]:
                raise WizardCancelled()
        _ask_choice(io, "DNS provider of the domain", ["Cloudflare"], default="Cloudflare")
        real, test = "A certificate that browsers trust", "A test certificate (staging; browsers do not trust it)"
        choice = _ask_choice(io, "Kind of certificate", [real, test], default=real)
        _emit(io, "The API token is not shown while you enter it, and it goes into a protected file of this Server only. TCP/80 is not needed.")
        _certificate_command(plane, io, "remote-service", "wildcard", "set", "cloudflare", *(["staging"] if choice == test else []))

    def entries():
        view = tls.wildcard_status(plane.root)
        found = [("Change the API token or the kind of certificate" if view.get("provider") else
                  "Set up: obtained and renewed automatically through the DNS provider", set_provider)]
        if view.get("provider"):
            found += [("Test the stored API token", lambda io: _certificate_command(plane, io, "remote-service", "wildcard", "check")),
                      ("Renew now", lambda io: _certificate_command(plane, io, "remote-service", "wildcard", "renew")),
                      ("Remove the provider and its token", lambda io: _certificate_command(plane, io, "remote-service", "wildcard", "remove"))]
        return found + [("Import a wildcard certificate from files", lambda io: _import_names(plane, io))]

    def lines():
        view = tls.wildcard_status(plane.root)
        return ["Wildcard certificate: one for all names below the publication domain",
                "  For    : %s" % (view["name"] or "no publication domain is set"),
                "  State  : %s" % _web_certificate_line(plane).replace("%s, " % view["name"], "", 1) if (view.get("certificate") or {}).get("state") == "STAGED" else
                "  State  : %s" % view["detail"]]
    return _menu(plane, io, "Wildcard certificate", entries, lines=lines)


def _import_names(plane, io):
    import drlink_mcp_tls as tls
    words = _certificate_files(io, issuer_needed=True)
    try:
        review = tls.review_certificate_import(*words)
    except tls.McpTlsError as exc:
        raise ControlPlaneError("%s. Nothing was stored; the certificates in use stay." % exc) from exc
    _emit(io, "")
    _emit(io, "Names       : %s" % ", ".join(review["names"]))
    _emit(io, "Issued by   : %s, valid until %s, %d certificate(s) in the chain" % (review["issuer"], review["not_after"], review["certificates"]))
    _emit(io, "Visitors    : %s" % tls.trust_text(review["trust_problem"]))
    worse, seen = False, set()
    for name in review["names"]:
        try:
            record = tls._select_remote_service_certificate_from_records(
                "drlink-cert-check" + name[1:] if name.startswith("*.") else name, _records(plane))
        except tls.McpTlsError as exc:
            _emit(io, "In use now  : %s: %s" % (name, exc))
            continue
        if record and record["scope_id"] not in seen:
            seen.add(record["scope_id"])
            problem = tls.remote_service_trust_problem(plane.root, record["scope_id"])
            _emit(io, "In use now  : %s; %s" % (_certificate_line(record), tls.trust_text(problem)))
            worse = worse or bool(review["trust_problem"]) and not problem
    if worse:
        _emit(io, "Attention   : browsers trust the certificate in use. With the new one they show a warning.")
    if not _ask_yes_no(io, "Serve these names with this certificate?", default=not worse):
        raise WizardCancelled()
    _certificate_command(plane, io, "remote-service", "import", *words)


def _names_menu(plane, io):
    from drlink_web_publication import publications

    def automatic(io):
        return ["auto-renew"] if _ask_yes_no(io, "Renew it automatically before it ends?", default=True) else []

    def issue(io):
        names = sorted({e["hostname"] for e in publications(plane) if e.get("scheme") == "https" and e.get("tls_mode") == "server"})
        if not names:
            raise ControlPlaneError("No service is published by an HTTPS hostname yet. Publish one first: sudo drlink set managed-host <HOST>")
        name = _ask_choice(io, "Certificate for which name?", names)
        _certificate_command(plane, io, "remote-service", "issue", name, *automatic(io))

    def renew(io):
        record = _pick_record(plane, io, "Renew which certificate?", lambda r: len(r.get("sans") or ()) == 1 and not r["sans"][0].startswith("*.") and r.get("revision"))
        _certificate_command(plane, io, "remote-service", "renew", record["sans"][0], str(record["revision"]), *automatic(io))

    def change(operation, title, usable):
        def run(io):
            record = _pick_record(plane, io, title, usable)
            _certificate_command(plane, io, "remote-service", operation, record["scope_id"], str(record["revision"]))
        return run

    def lines():
        records = _records(plane)
        return ["Certificates of names published by hostname"] + (["  " + _certificate_line(r) for r in records] or ["  none"])
    return _menu(plane, io, "Certificates of published names", [
        ("Request a certificate for one name (over TCP/80)", issue), ("Renew one now", renew),
        ("Import a certificate from files", lambda io: _import_names(plane, io)),
        ("Go back to the previous certificate of a name", change("rollback", "Go back for which names?", lambda r: r.get("rollback_candidate"))),
        ("Withdraw a certificate", change("revoke", "Withdraw which certificate?", lambda r: r["state"] != "REVOKED" and r.get("revision")))], lines=lines)


def _trusts(plane) -> list:
    import drlink_mcp_tls as tls
    return [view["reference"] for view in tls.remote_service_origin_trust_status(plane.root) if view.get("state") != "INVALID"]


def _trust_settings(plane) -> dict:
    import drlink_mcp_tls as tls
    try:
        return tls.origin_trust_settings(plane.root)
    except tls.McpTlsError as exc:
        raise ControlPlaneError(str(exc)) from exc


def _keep_trust(plane, io, name, **settings) -> None:
    import drlink_mcp_tls as tls
    settle(io)
    try:
        tls.set_origin_trust(plane.root, name, **settings)
    except (tls.McpTlsError, ValueError) as exc:
        raise ControlPlaneError(str(exc)) from exc


def _trust_name_step(plane, io, trust) -> str:
    """The name in the certificates that a CA signed: asked once, used for every new service."""
    _emit(io, "This Server also checks which name is in the certificate of the application, such as app.internal.")
    _emit(io, "The name is kept for all services that use %s; a single service can have another one." % trust)
    name = _ask_text(io, "Name in the application's certificate (same = the public hostname of the service)",
                     default=_trust_settings(plane)["names"].get(trust, "same"), validate=_certificate_name_problem)
    _keep_trust(plane, io, trust, tls_name=name)
    return name


def _import_trust(plane, io) -> str:
    """Store a CA once, with the name in its certificates; new HTTPS services use it without another question."""
    import drlink_mcp_tls as tls
    found = []

    def check(path):
        try:
            found[:] = [tls.stored_origin_trust(plane.root, path)]
        except tls.McpTlsError as exc:
            return "This file cannot be used: %s." % exc
        return None
    path = _file_step(io, "CA certificate file (PEM)", check=check)
    known, = found
    if known:
        _emit(io, "This CA is stored already, as %s. It is not stored a second time." % known)
        if known not in _trust_settings(plane)["names"]:
            _trust_name_step(plane, io, known)
        return known
    suggested, number = "app-ca", 1
    while suggested in _trusts(plane):
        number += 1
        suggested = "app-ca-%d" % number
    name = _ask_text(io, "Name for this CA", default=suggested, validate=lambda value: None if re.fullmatch(
        r"[a-z][a-z0-9-]{0,62}", value) else "Use lowercase letters, digits and '-', starting with a letter.")
    if name in _trusts(plane) and not _ask_yes_no(io, "%s exists already. Replace it for every service that uses it?" % name, default=False):
        raise WizardCancelled()
    settle(io)
    before = _new_service_trust(plane)
    try:
        view = tls.stage_remote_service_origin_trust(plane.root, reference=name, ca_path=path)
    except tls.McpTlsError as exc:
        raise ControlPlaneError(str(exc)) from exc
    tls._audit(plane, "remote_service_origin_trust_staged", hostname=view["reference"], extra={"sha256": view["sha256"]},
               purpose="remote-service")
    from drlink_v24_cli import _sync_web
    _sync_web(plane)
    _emit(io, "CA stored as %s." % name)
    _trust_name_step(plane, io, name)
    if before != name and len(_trusts(plane)) > 1:
        chosen = name if _ask_yes_no(io, "Use %s for new HTTPS services%s?" % (
            name, ", in place of %s" % before if before else ""), default=not before) else before
        if chosen:
            _keep_trust(plane, io, chosen, default=True)
    return name


def _new_service_trust(plane) -> str:
    """The stored CA that a new HTTPS service uses without a question; empty when none clearly applies."""
    import drlink_mcp_tls as tls
    try:
        return tls.default_origin(plane.root).get("origin_trust_ref") or ""
    except tls.McpTlsError as exc:
        raise ControlPlaneError(str(exc)) from exc


def _trust_menu(plane, io):
    def pick(io, title):
        return _ask_choice(io, title, _trusts(plane))

    def entries():
        stored = _trusts(plane)
        return [("Import a CA certificate", lambda io: _import_trust(plane, io))] + ([
            ("Name in the certificates of a CA", lambda io: _trust_name_step(plane, io, pick(io, "Which CA?")))] if stored else []) + ([
            ("CA for new HTTPS services", lambda io: _keep_trust(plane, io, pick(io, "New HTTPS services use"), default=True))]
            if len(stored) > 1 else [])

    def lines():
        import drlink_mcp_tls as tls
        shown = ["Origin Trust: the CA that this Server checks an HTTPS application of a host with.",
                 "Store it here once. New HTTPS services use it, from an enrollment as well as from a Managed Host. Services that",
                 "exist keep their own setting. One service can have another CA or name, or pass TLS through: change that service."]
        try:
            present, names = _new_service_trust(plane), tls.origin_trust_settings(plane.root)["names"]
        except (ControlPlaneError, tls.McpTlsError) as exc:
            return shown + ["  %s" % exc]
        return shown + (["  %s: name in the certificates: %s%s" % (
            trust, {"same": "the public hostname"}.get(names.get(trust, "same"), names.get(trust)),
            "; used for new HTTPS services" if trust == present else "") for trust in _trusts(plane)] or ["  Stored: none"]) + (
            ["  To do: choose the CA for new HTTPS services; until then every one asks."] if _trusts(plane) and not present else [])
    return _menu(plane, io, "Origin Trust", entries, lines=lines)


def _certificate_overview(plane) -> list:
    """Each use of a certificate, and what is in use for it now. They are uses, not files that all have to exist."""
    import drlink_mcp_tls as tls
    try:
        view = tls.status_view(plane, plane.root)
        mcp = ("%s: %s" % (view["hostname"], str(view["certificate"]).lower()) if view["hostname"] != "Not configured" else
               "not set up; needed only for AI clients")
        if view["active_cert_path"]:
            mcp += "; " + tls.trust_text(tls.public_trust_problem(b"".join(
                tls._pem_certificates(Path(view["active_cert_path"]).read_bytes()))))
        elif view["hostname"] != "Not configured" and view["last_failure_class"]:
            mcp += "; last failure %s" % view["last_failure_class"]
    except (tls.McpTlsError, OSError, ValueError) as exc:
        mcp = str(exc)
    try:
        trusts = _trusts(plane)
    except (tls.McpTlsError, OSError) as exc:
        trusts = ["CANNOT BE READ: %s" % exc]
    return ["What certificates are used for, and what is in use now:",
            "  Published web names : %s" % _web_certificate_line(plane),
            "  AI connections (MCP): %s" % mcp,
            "  Agent connections   : a CA of this Server, set up by each enrollment; nothing to do here",
            "  HTTPS applications  : %s" % (
                "checked with Origin Trust %s" % ", ".join(trusts) if trusts else
                "no Origin Trust stored; needed only for your own applications that answer with HTTPS"),
            "An Agent knows this Server by that CA once it is enrolled. The first download of the one-line command (curl -k) is not checked."]


def run_certificate_wizard(plane, io=None) -> int:
    if v24.detect_cli_role(plane.root) != "server":
        raise ControlPlaneError("Certificates are managed on the DRLink Server.")

    def lines():
        return ["Certificates", "============", *_certificate_overview(plane)]
    return rewindable(io or wizard._io(), lambda io: _menu(plane, io, "Which certificates?", [
        ("Wildcard certificate (all published names)", lambda io: _wildcard_menu(plane, io)),
        ("Certificates of single published names", lambda io: _names_menu(plane, io)),
        ("MCP Server certificate (AI connections)", lambda io: _mcp_certificate_menu(plane, io)),
        ("Origin Trust (CA of an HTTPS application on a host)", lambda io: _trust_menu(plane, io)),
        ("Check DNS and certificates now", lambda io: [_emit(io, line) for line in _outside_lines(
            plane, publishing_state(plane), "Wildcard certificate, in this menu")
                                                        or ["Set the publication domain first, in the menu Server settings (sudo drlink set server)."]])], lines=lines))


# -- one service, for an enrollment and for a Managed Host -----------------
def origin_step(plane, io, service, *, ask=False) -> None:
    """How this Server checks an HTTPS application, or that it does not see it at all."""
    if service.get("application") != "https":
        for key in ("origin_trust_ref", "origin_tls_name"):
            service.pop(key, None)
        return
    if service.get("public_scheme") != "https":
        service["tls_mode"] = None
    if not ask and not service.get("origin_trust_ref") and service.get("tls_mode") != "passthrough" and _known_origin(plane, io, service):
        service["tls_mode"] = "server" if service.get("public_scheme") == "https" else None
        return
    trusts = _trusts(plane)
    stored = {"Check it with the stored CA %s" % name: name for name in trusts}
    load = "Import the CA that signed it (a PEM file on this Server)"
    through = "Pass TLS through: visitors get the application's own certificate"
    later = "Decide later; the hostname does not answer until then"
    default = (through if service.get("tls_mode") == "passthrough" else
               next((text for text, name in stored.items() if name == service.get("origin_trust_ref")), None))
    _emit(io, "The application answers with a certificate of its own. This Server passes nothing on to one it cannot check.")
    options = list(stored) + [load] + ([through] if service.get("public_scheme") == "https" else []) + [later]
    choice = _ask_choice(io, "Certificate of the %s application" % service["name"], options, default=default)
    if choice == through:
        service.update(tls_mode="passthrough")
        for key in ("origin_trust_ref", "origin_tls_name", "origin_host"):
            service.pop(key, None)
        return
    service["tls_mode"] = "server" if service.get("public_scheme") == "https" else None
    if choice == later:
        service.pop("origin_trust_ref", None)
        return
    changed = service.get("origin_trust_ref")
    service["origin_trust_ref"] = stored[choice] if choice in stored else wizard.aside(
        io, lambda io: _import_trust(plane, io), answer=lambda name: "Check it with the stored CA %s" % name)
    if changed != service["origin_trust_ref"]:
        service.pop("origin_tls_name", None)
    if ask:
        _certificate_name_step(plane, io, service)
    else:
        _trust_name(plane, io, service)


def _known_origin(plane, io, service) -> bool:
    """Use the stored CA that clearly applies. The name in its certificates is asked for once, then kept."""
    trust = _new_service_trust(plane)
    if not trust:
        return False
    service["origin_trust_ref"] = trust
    _trust_name(plane, io, service)
    _emit(io, "%s: this Server checks the certificate of the application with the stored CA %s (name: %s)." % (
        service["name"], trust, service.get("origin_tls_name") or "the public hostname"))
    return True


def _trust_name(plane, io, service) -> None:
    trust = service["origin_trust_ref"]
    name = _trust_settings(plane)["names"].get(trust)
    if name is None:
        name = wizard.aside(io, lambda io: _trust_name_step(plane, io, trust))
    service.pop("origin_tls_name", None)
    if name != "same":
        service["origin_tls_name"] = name


def _certificate_name_problem(value):
    from frp_hostname import normalize_web_origin_fields
    if value == "same":
        return None
    try:
        normalize_web_origin_fields({"origin_tls_name": value}, application="https", tls_mode="server")
    except ValueError as exc:
        return str(exc)
    return None


def _certificate_name_step(plane, io, service) -> None:
    """One service that differs from the others of its CA."""
    present = service.get("origin_tls_name") or _trust_settings(plane)["names"].get(service["origin_trust_ref"], "same")
    name = _ask_text(io, "Name in the certificate of this application (same: the public hostname)",
                     default=present, validate=_certificate_name_problem)
    service.pop("origin_tls_name", None)
    if name != "same":
        service["origin_tls_name"] = name


def _port_step(io, label, default):
    return int(_ask_text(io, label, default=str(default) if default else None, validate=lambda text: None if (
        text.isascii() and text.isdigit() and 1 <= int(text) <= 65535) else "Enter a port from 1 to 65535."))


def _service_name_step(io, label, default, taken):
    def valid(value):
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,31}", value):
            return "Use lowercase letters, digits, '.', '_' or '-', at most 32."
        if value in taken:
            return "Another service of this host is called %s." % value
        try:
            v24.validate_public_name(value, "Remote Service name")
        except ControlPlaneError as exc:
            return str(exc)
        return None
    return _ask_text(io, label, default=default or None, validate=valid,
                     help_text="It is part of the automatic hostname: <Managed Host>-<name>.<publication domain>.")


def _hostname_value_step(plane, io, service):
    from frp_hostname import normalize_requested_hostname
    domain = publishing_state(plane)["domain"]

    def valid(value):
        try:
            normalize_requested_hostname(value)
        except ValueError as exc:
            return str(exc)
        if not domain and (value.casefold() == "auto" or "." not in value):
            return "This Server has no publication domain, so enter a full DNS name."
        return None
    asked = service.get("asked_hostname") or "auto"
    return normalize_requested_hostname(_ask_text(
        io, "Public DNS name (auto, a name such as portal, or a full DNS name)", default=asked, validate=valid,
        help_text="auto is <Managed Host>-<service>.%s; portal is portal.%s." % ((domain or "<publication domain>",) * 2)))


# -- Zero-Touch enrollment --------------------------------------------------
class _Enrollment:
    """The draft of one enrollment. Slow checks are kept beside it, so that going back does not repeat them."""

    def __init__(self, plane):
        self.plane, self.checked, self.names, self.chosen = plane, set(), {}, {}

    def open(self, **which) -> list:
        """Commands that were issued and not used yet, for one Managed Host name or holding one hostname."""
        import drlink_web_enrollment as enrollment
        return [e for e in enrollment.waiting(self.plane.root, _config(self.plane))
                if e["label"].casefold() == which.get("label", e["label"]).casefold()
                and which.get("hostname") in [None, *e["hostnames"]]]

    def preflight(self, platform):
        if platform not in self.checked and os.environ.get("FRP_CTL_DRY_RUN") != "1":
            if _tool(self.plane, "frp-create-client", "--preflight-zero-touch", "--platform", platform):
                raise _Refused()
        self.checked.add(platform)

    def web(self, draft) -> dict:
        """name -> hostname, DNS answer, or the error of that service."""
        import drlink_web_enrollment as enrollment
        asked = [{"name": s["name"], "hostname": s.get("asked_hostname") or "auto"} for s in draft["services"] if s["publication"] == "fqdn"]
        replaced = [e["id"] for e in draft.get("replaces", ())]
        key = json.dumps([draft["name"], asked, replaced])
        if asked and key not in self.names:
            found, config = {}, _config(self.plane)
            for number in range(len(asked)):
                try:
                    answer = enrollment.propose(self.plane, draft["name"], asked[:number + 1], config=config, replaces=replaced)[number]
                except (ValueError, OSError) as exc:
                    answer = {"error": str(exc)}
                found[asked[number]["name"]] = answer
            self.names[key] = found
        return self.names.get(key, {})


class _Refused(Exception):
    """The tool has said why; nothing was issued."""


class _EarlierCancelled(Exception):
    """The operator only wanted the earlier command to stop working."""


def _host_name_step(io, default=None):
    def valid(value):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}", value):
            return "Use letters, digits, spaces, '.', '_' or '-', at most 64, starting with a letter or digit."
        return None
    _emit(io, "This is the name of the machine on this Server. Its OS hostname, and names in your .ssh/config, can be others.")
    return _ask_text(io, "Managed Host name", default=default, validate=valid,
                     help_text="The name you know this machine by. It is part of automatic hostnames.")


def _open_line(entry) -> str:
    until = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(entry["expires_at"]))
    return "%s, valid until %s%s%s" % (entry["shown"], until, ", a host has started with it" if entry["started"] else ", not used yet",
                                       "; holds %s" % ", ".join(entry["hostnames"]) if entry["hostnames"] else "")


def _cancel_enrollments(plane, io, entries) -> None:
    settle(io)
    for entry in entries:
        if _tool(plane, "frp-enrollment-revoke", entry["shown"]):
            raise ControlPlaneError("The earlier command %s could not be cancelled. Nothing new was issued." % entry["shown"])


def _earlier_command_step(plane, io, enrollment, draft) -> None:
    """The Managed Host name already has a command that waits to be used: replace it, cancel it, or take another name."""
    while True:
        waiting = enrollment.open(label=draft["name"])
        draft["replaces"] = []
        if not waiting:
            return
        _emit(io, "")
        _emit(io, "An enrollment command for %s exists already:" % draft["name"])
        for entry in waiting:
            _emit(io, "  %s" % _open_line(entry))
        again, cancel, rename = ("Issue it again: the earlier command stops working when the new one is issued",
                                 "Cancel the earlier command and issue nothing", "Use another Managed Host name")
        choice = _ask_choice(io, "What do you want to do?", [again, cancel, rename])
        if choice == again:
            draft["replaces"] = waiting
            return
        if choice == cancel:
            _cancel_enrollments(plane, io, waiting)
            raise _EarlierCancelled(draft["name"])
        draft["name"] = _host_name_step(io)


def _note_step(io, default=""):
    value = _ask_text(io, "Description (optional; none clears it)" if default else "Description (optional)",
                      default=default, validate=lambda text: None if len(text) <= 1024
                      and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in text) else "At most 1024 printable characters.")
    return "" if value.casefold() == "none" else value


def _proxy_step(io, default=""):
    import frp_zero_touch

    def valid(value):
        try:
            frp_zero_touch.entry_proxy("" if value.casefold() == "none" else value)
        except ValueError as exc:
            return str(exc)
        return None
    prompt = ("Customer proxy URL (Enter keeps it; none = direct connection)" if default else
              "Customer proxy URL (optional; Enter for a direct connection)")
    value = _ask_text(io, prompt, default=default, validate=valid,
                      help_text="Only when the host reaches this Server through an HTTP proxy: http://host:port, without a password.")
    return "" if value.casefold() == "none" else frp_zero_touch.entry_proxy(value)


def _lifetime_step(io, default="1h"):
    def valid(value):
        match = re.fullmatch(r"([1-9][0-9]{0,8})([smhd])", value.lower())
        seconds = int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]] if match else 0
        return None if 0 < seconds <= 86400 else "Enter a time such as 30m, 1h or 24h; at most 24 hours."
    return _ask_text(io, "The command stays valid for", default=default, validate=valid,
                     help_text="30m, 1h, 4h or 24h. It works once, and never longer than 24 hours.").lower()


def _new_service(io, label, taken):
    service = {**KINDS[label], "local_ip": LOOPBACK, "publication": "fqdn" if "application" in KINDS[label] else "port"}
    if not service["name"]:
        service["name"] = _service_name_step(io, "Name of the TCP service", None, taken)
    base, number = service["name"], 1
    while service["name"] in taken:
        number += 1
        service["name"] = "%s-%d" % (base, number)
    service["local_port"] = _port_step(io, "%s port on the host" % (label if label != "Custom TCP" else service["name"]), service["local_port"])
    return service


def _web_readiness_step(plane, io, services, chosen) -> None:
    """Hostnames are the way for web services; without them the operator says what else to do.

    ``chosen`` outlives the steps: going back over this question does not ask it again.
    """
    web = [s for s in services if s["publication"] == "fqdn"]
    if not web or publishing_state(plane)["ready"]:
        return
    key = tuple(s["name"] for s in web)
    if not (wizard.replaying(io) and key in chosen):
        chosen[key] = wizard.aside(io, lambda io: _web_readiness(plane, io, web))
    if chosen[key] == "port":
        for service in web:
            service["publication"] = "port"


def _web_readiness(plane, io, web) -> str:
    state = publishing_state(plane)
    _emit(io, "")
    _emit(io, "%s services get a hostname of their own, such as https://<host>-https.<domain>. This Server is not ready for that:" %
          " and ".join(sorted({s["application"].upper() for s in web})))
    if not state["domain"]:
        _emit(io, "  No publication domain is set, so there is nothing to put the names below.")
    if not state["enabled"]:
        _emit(io, "  Web publishing is off.")
    prepare, port = "Set it up now", "Use a Port instead for these services"
    anyway = "Keep the hostnames and set it up later; they do not answer until then"
    choice = _ask_choice(io, "Web services", [prepare, port] + ([anyway] if state["domain"] else []))
    if choice != prepare:
        return "port" if choice == port else "fqdn"
    prepare_publishing(plane, io)
    if publishing_state(plane)["domain"]:
        return "fqdn"
    _emit(io, "No publication domain was set. The Review shows a Port for these services.")
    return "port"


BY_NAME, BY_PORT = "DNS name (recommended for web services)", "Public TCP port of this Server"


def _publication_step(plane, io, service, chosen) -> None:
    service["publication"] = "fqdn" if _ask_choice(io, "Publication method of %s" % service["name"], [BY_NAME, BY_PORT],
        default=BY_NAME if service["publication"] == "fqdn" else BY_PORT) == BY_NAME else "port"
    _web_readiness_step(plane, io, [service], chosen)


def _origin_text(service) -> str:
    if service.get("tls_mode") == "passthrough":
        return "TLS passes through; visitors get the certificate of the application"
    return "checked with CA %s, name %s" % (service["origin_trust_ref"], service.get("origin_tls_name") or "the public DNS name") if (
        service.get("origin_trust_ref")) else "not set; the name does not answer until it is"


def _service_change_step(plane, io, draft, service, chosen) -> None:
    other = {s["name"] for s in draft["services"] if s is not service}
    method, name = "Publication method (DNS name or public TCP port)", "Public DNS name"
    scheme, origin = "Public URL scheme (HTTP or HTTPS)", "Origin TLS certificate verification"
    present = {"Name": service["name"], "Port on the host": str(service["local_port"]),
               "Where it runs": "the enrolled host itself" if service["local_ip"] == LOOPBACK else service["local_ip"]}
    if "application" in service:
        present[method] = "DNS name" if service["publication"] == "fqdn" else "public TCP port"
        if service["publication"] == "fqdn":
            asked = service.get("asked_hostname") or "auto"
            present.update({name: "automatic" if asked == "auto" else asked, scheme: service["public_scheme"].upper()})
            if service["application"] == "https":
                present[origin] = _origin_text(service)
            else:
                _emit(io, "%s is an HTTP application, so there is no application certificate to check." % service["name"])
        else:
            _emit(io, "With a public TCP port the Server passes the connection on as it is. A DNS name, the URL scheme and certificates "
                      "can be set after the publication method is changed to a DNS name.")
    field = _ask_choice(io, "Change %s" % service["name"], list(present), present=present)
    if field == "Name":
        service["name"] = _service_name_step(io, "Service name", service["name"], other)
    elif field == "Port on the host":
        service["local_port"] = _port_step(io, "Port on the host", service["local_port"])
    elif field == "Where it runs":
        here = "On the enrolled host itself"
        if _ask_choice(io, "Where does %s run?" % service["name"], [here, "On another machine that the host reaches"],
                       default=here if service["local_ip"] == LOOPBACK else None) == here:
            service["local_ip"] = LOOPBACK
        else:
            service["local_ip"] = _target_address_step(io)
    elif field == method:
        _publication_step(plane, io, service, chosen)
        if service["publication"] == "fqdn" and not service.get("origin_trust_ref") and service.get("tls_mode") != "passthrough":
            origin_step(plane, io, service)
    elif field == name:
        service["asked_hostname"] = _hostname_value_step(plane, io, service)
    elif field == scheme:
        service["public_scheme"] = "https" if _ask_choice(io, "Public URL scheme: visitors open the name with", ["https://", "http://"],
            default=service["public_scheme"] + "://") == "https://" else "http"
        service["tls_mode"] = ("server" if service["tls_mode"] != "passthrough" else "passthrough") if service["public_scheme"] == "https" else None
    else:
        origin_step(plane, io, service, ask=True)


def _held_by(plane, enrollment, draft, hostname) -> list:
    """The unused commands that keep a hostname that was asked for."""
    from drlink_web_names import WebNameError, requested_name
    try:
        wanted = requested_name(hostname, publishing_state(plane)["domain"]) if hostname else None
    except WebNameError:
        return []   # the Review says what is wrong with the name
    mine = {e["id"] for e in draft.get("replaces", ())}
    return [{**e, "hostnames": [wanted]} for e in enrollment.open(hostname=wanted) if e["id"] not in mine] if wanted else []


def _enrollment_edit_step(plane, io, draft, enrollment) -> None:
    chosen = enrollment.chosen
    services = {"Service %s (%s, port %s)" % (s["name"], s["kind"].upper(), s["local_port"]): s for s in draft["services"]}
    held = {}
    for hostname in [s.get("asked_hostname") for s in services.values()]:
        for entry in _held_by(plane, enrollment, draft, hostname):
            held["Cancel the unused command that holds %s (%s)" % (entry["hostnames"][0], entry["label"] or entry["shown"])] = entry
    fields = ["Managed Host name", "Description", "Customer proxy", "How long the command is valid", "Add a service"] + list(held) + list(services)
    field = _ask_choice(io, "Change which value?", fields)
    if field == "Managed Host name":
        draft["name"] = _host_name_step(io, draft["name"])
        _earlier_command_step(plane, io, enrollment, draft)
    elif field in held:
        _cancel_enrollments(plane, io, [held[field]])
        enrollment.names.clear()
    elif field == "Description":
        draft["note"] = _note_step(io, draft["note"])
    elif field == "Customer proxy":
        draft["proxy"] = _proxy_step(io, draft["proxy"])
    elif field == "How long the command is valid":
        draft["ttl"] = _lifetime_step(io, draft["ttl"])
    elif field == "Add a service":
        service = _new_service(io, _ask_choice(io, "Kind of service", _kinds(draft)), {s["name"] for s in draft["services"]})
        _web_readiness_step(plane, io, [service], chosen)
        if service["publication"] == "fqdn":
            origin_step(plane, io, service)
        draft["services"].append(service)
    else:
        service, change = services[field], "Change it"
        if _ask_choice(io, field, [change, "Remove it"], default=change) == change:
            _service_change_step(plane, io, draft, service, chosen)
        else:
            draft["services"].remove(service)


def _kinds(draft) -> list:
    return [label for label in KINDS if label != "RDP" or draft["platform"] == "windows"]


def _connect_example(plane, service) -> str:
    from drlink_v24_cli import published_host
    host = published_host(plane)
    port = "<port>"
    return {"ssh": "ssh -p %s <username>@%s" % (port, host), "rdp": "mstsc /v:%s:%s" % (host, port),
            "http": "http://%s:%s" % (host, port), "https": "https://%s:%s" % (host, port)}.get(service["kind"], "%s:%s" % (host, port))


def _covering_certificate(plane, hostname) -> str:
    """Empty when a valid certificate of this Server covers the name; otherwise the reason."""
    import drlink_mcp_tls as tls
    try:
        found = tls._select_remote_service_certificate_from_records(hostname, _records(plane))
    except tls.McpTlsError as exc:
        return str(exc)
    return "" if found else "no certificate on this Server covers this name yet"


def certificate_readiness(plane, hostname) -> tuple:
    """(text, something is to do) about the certificate of one name, the same in every Review."""
    import drlink_mcp_tls as tls
    missing = _covering_certificate(plane, hostname)
    if missing:
        return "NOT READY: %s" % missing, True
    found = tls._select_remote_service_certificate_from_records(hostname, _records(plane))
    problem = tls.remote_service_trust_problem(plane.root, found["scope_id"])
    return ("covers this name, but " if problem else "ready; ") + tls.trust_text(problem), bool(problem)


def web_lines(plane, service, answer, state) -> list:
    """Address and readiness of one web service, for a Review."""
    if answer.get("error"):
        return ["    Address     : NOT POSSIBLE: %s" % answer["error"]]
    lines = ["    Address     : %s://%s%s" % (service["public_scheme"], answer["hostname"], " (automatic)" if answer["hostname_intent"] == "auto" else "")]
    dns = answer.get("dns") or {}
    if dns.get("state") and dns["state"] != "NOT_CHECKED":
        lines.append("    DNS         : %s" % dns["detail"])
    if dns.get("advice"):
        lines.append("    To do       : %s" % dns["advice"])
    if service["public_scheme"] == "https" and service.get("tls_mode") != "passthrough":
        text, todo = certificate_readiness(plane, answer["hostname"])
        lines.append("    Certificate : %s" % text)
        if todo:
            lines.append("    To do       : obtain a certificate that browsers trust: %s" % WILDCARD_COMMAND)
    if service["application"] == "https":
        lines.append("    Application : %s" % (
            "TLS is passed through; visitors get its own certificate" if service.get("tls_mode") == "passthrough" else
            "checked with CA %s%s" % (service["origin_trust_ref"], ", name %s" % service["origin_tls_name"] if service.get("origin_tls_name") else "")
            if service.get("origin_trust_ref") else "NOT READY: its certificate cannot be checked yet. Edit this service to choose how"))
    if not state["enabled"]:
        lines.append("    Not served  : web publishing is off. To do: sudo drlink set server")
    elif service["public_scheme"] == "http" and not _serves_http(plane):
        lines.append("    Not served  : TCP/80 of this Server is used by something else. Edit: Public URL scheme, https://")
    return lines


def _serves_http(plane) -> bool:
    try:
        path = Path(plane.root or "/") / "var/lib/drlink/web/frontend.json"
        return json.loads(path.read_text(encoding="utf-8")).get("http") is not False
    except (OSError, ValueError):
        return True     # not known yet; the check from outside says so later


def _enrollment_review(plane, enrollment, draft) -> list:
    lines = ["Platform         : %s" % {"linux": "Linux", "windows": "Windows", "macos": "macOS"}[draft["platform"]],
             "Managed Host     : %s" % draft["name"], "Description      : %s" % (draft["note"] or "-"),
             "Reaches Server   : %s" % ("through %s" % draft["proxy"] if draft["proxy"] else "directly"),
             "Command valid    : %s, once" % draft["ttl"],
             *["Replaces         : the earlier command %s" % _open_line(entry) for entry in draft.get("replaces", ())],
             "", "Remote Services:"]
    known = plane.conn.execute("SELECT 1 FROM clients WHERE label=? COLLATE NOCASE AND lower(status) NOT IN "
                               "('retired','removed','deleted')", (draft["name"],)).fetchone()
    if known:
        lines.insert(2, "Note             : a Managed Host with this name exists already. Two hosts can share a name, but it is hard to tell them apart.")
    answers, state = enrollment.web(draft), None
    for service in draft["services"]:
        where = "on the host" if service["local_ip"] == LOOPBACK else "on %s, reached through the host" % service["local_ip"]
        lines.append("  %s: %s, port %s %s" % (service["name"], service["kind"].upper(), service["local_port"], where))
        if service["publication"] == "fqdn":
            state = state or publishing_state(plane)
            lines += web_lines(plane, service, answers[service["name"]], state)
        else:
            lines += ["    Address     : %s" % _connect_example(plane, service),
                      "                  The Server assigns the port when the host enrolls, and it stays."]
    return lines + ([""] + _who_lines(plane, planned="" if known else draft["name"]) if draft["services"] else [])


ACCESS_MENU = "sudo drlink set server, then Remote Access"
HOST_ACCESS = "Who may connect to this host"


def _nobody_may_connect(plane) -> bool:
    policy = v24.get_access_policy(plane, "remote")
    return policy["mode"] is None and str(policy["enforcement"]).lower() == "enabled"


def _who_line(plane) -> str:
    """Who reaches Remote Services now, for the whole Server."""
    policy = v24.get_access_policy(plane, "remote")
    state = str(policy["enforcement"]).lower()
    if state == "disabled":
        return "nobody; all remote connections are blocked"
    if state == "bypassed":
        return "EVERYONE who reaches an address; all connections are allowed and the access rules are ignored (bypass)"
    if policy["mode"] is None:
        return "nobody yet; there is no access rule"
    if str(policy["mode"]).lower() == "blacklist":
        return "everyone who reaches an address, except what an access rule blocks (BLACKLIST)"
    return "only what an access rule allows; everything else is blocked (WHITELIST)"


def _who_lines(plane, *, host=None, planned="") -> list:
    """For the Review of something new: who will reach it. Nothing here changes the policy."""
    policy = v24.get_access_policy(plane, "remote")
    state, mode = str(policy["enforcement"]).lower(), str(policy["mode"] or "").lower()
    lines = ["Who may connect  : %s" % _who_line(plane)]
    if state == "enabled" and mode != "blacklist":
        lines.append("  This host      : BLOCKED until an access rule allows a source%s" % (
            "" if not mode else ". Existing rules cover it only if they name it, its group or its address"))
    lines.append("  Policy         : stays as it is. It is for the whole Server: %s" % ACCESS_MENU)
    if state == "enabled":
        lines.append("  Next           : %s: sudo drlink set managed-host %s, then %s" % (
            "after it has connected" if host is None else "after Apply", shlex.quote(host or planned) if host or planned else "<HOST>", HOST_ACCESS))
    return lines


def _service_access(plane, row) -> tuple:
    """(what a Rule has to name, text, its destination in the policy) of one published service: who reaches it now, by the
    decision that the Server enforces."""
    from drlink_runtime_policy import _destination_for_service
    row = dict(row)
    destination = _destination_for_service(plane, row)
    return (row.get("destination_name") or "") if row.get("target_mode") == "routed" else destination, _who_reaches(plane, row, destination), destination


def _rules_about(plane, row, destination) -> list:
    """Stored Rules that name this service, enabled or not, by the matching that the Server enforces."""
    from drlink_control_plane import canonical_ip, membership_eligible
    if not destination:
        return []
    named, address = plane.get_object(destination), destination
    try:
        address = str(canonical_ip(destination))
    except ValueError:
        if named and named["type"] == "managed_endpoint":
            address = next((a["address"] for a in plane.endpoint_addresses(named["name"])
                            if a["active"] and membership_eligible(a["address"])), destination)
    return [rule for rule in plane.conn.execute("SELECT * FROM policy_rules WHERE plane='remote' ORDER BY name COLLATE NOCASE").fetchall()
            if v24.rule_matches_service(plane, rule["id"], "tcp", row["target_port"]) and any(
                plane._ref_covers_destination(d["ref_kind"], d["ref_id"], address, named) for d in plane.conn.execute(
                    "SELECT ref_kind, ref_id FROM rule_destinations WHERE rule_id=?", (rule["id"],)))]


def _rule_note(plane, rule) -> str:
    import drlink_rule_expiry as rx
    view = plane._rule_view(rule)
    return "from %s to %s, service %s, %s" % (", ".join(view["sources"]) or "-", ", ".join(view["destinations"]) or "-",
                                            v24._rule_service_public_name(plane, rule["id"]) or "-", rx.row_status(rule))


def _who_reaches(plane, row, destination) -> str:
    found = plane.compile_remote_access(destination, "tcp", row["target_port"]) if destination else {"policy": "whitelist", "sources": []}
    now = time.time()
    sources = [s["net"] for s in found["sources"] if s.get("until") is None or s["until"] > now]
    shown = ", ".join(sources[:6]) + (" and %d more" % (len(sources) - 6) if len(sources) > 6 else "")
    if found["policy"] == "open":
        return "everyone who reaches the address; the access rules are ignored now (bypass)"
    if found["policy"] == "blacklist":
        return "everyone who reaches the address%s" % (", except %s" % shown if sources else "")
    return "only %s" % shown if sources else "nobody"


def _host_access_menu(plane, io, client) -> int:
    """Who reaches the services of one host, and an access rule for exactly one of them."""
    name = client["label"] or client["id"]

    def lines():
        found = ["%s: %s" % (HOST_ACCESS, name)]
        for item in _services(plane, client):
            found.append("  %-16s %s" % (item["name"], _service_access(plane, item["row"])[1]))
        return found + (["  no Remote Service"] if len(found) == 1 else []) + ["Whole Server: %s" % _who_line(plane)]

    def rule(io):
        item = _pick_service(io, _services(plane, client), "Which service?")
        row = item["row"]
        destination = _service_access(plane, row)[0]
        if not destination or not row["object_name"]:
            raise ControlPlaneError("%s cannot be named in a rule now. Look at it first: Show details." % item["name"])
        if row["target_mode"] == "routed":
            _emit(io, "%s runs on another machine, %s. The rule is about port %s of that machine, whichever Managed Host leads there." % (
                item["name"], destination, row["target_port"]))
        else:
            also = [s["name"] for s in _services(plane, client) if s["row"]["id"] != row["id"] and s["row"]["target_mode"] != "routed"
                    and s["row"]["target_port"] == row["target_port"]]
            if also:
                _emit(io, "The rule is about port %s of this host, so it covers %s as well." % (row["target_port"], " and ".join(also)))
        about = {"Edit %s" % found["name"]: found for found in _rules_about(plane, row, _service_access(plane, row)[2])}
        if about:
            _emit(io, "These access rules name %s already. A rule applies to everything that it names, also to other services and hosts." % item["name"])
            add = "Add a new rule"
            choice = _ask_choice(io, "Access rules about %s" % item["name"], list(about) + [add],
                                 notes={label: _rule_note(plane, found) for label, found in about.items()})
            if choice != add:
                wizard.run_access_rule_wizard(plane, "remote-access", about[choice]["name"], io=io)
                return
        base = re.sub(r"[^A-Za-z0-9._-]+", "-", "%s-%s" % (name, item["name"])).strip("-.")[:56] or "rule"
        taken = {n.casefold() for n in wizard._stored_names(plane, "remote-access")}
        suggested, number = base, 1
        while suggested.casefold() in taken or suggested.casefold() in v24.RESERVED_TOKENS:
            number += 1
            suggested = "%s-%d" % (base, number)

        def valid(value):
            try:
                v24.validate_public_name(value)
            except ControlPlaneError as exc:
                return str(exc)
            if value.casefold() in v24.RESERVED_TOKENS:
                return "This word stands for the policy itself. Enter another name."
            return "%s exists already. Enter another name." % value if value.casefold() in taken else None
        chosen = _ask_text(io, "Name of the new access rule", default=suggested, validate=valid)
        wizard.run_access_rule_wizard(plane, "remote-access", chosen, io=io, target=(destination, row["object_name"]))

    def entries():
        blacklist = str(v24.get_access_policy(plane, "remote")["mode"] or "").lower() == "blacklist"
        return [("Block a source for one service" if blacklist else "Allow a source to connect to one service", rule)] if (
            _services(plane, client)) else []
    return _menu(plane, io, HOST_ACCESS, entries, lines=lines)


def _same_application(services):
    seen = {}
    for service in services:
        other = seen.setdefault((service["local_ip"], service["local_port"]), service)
        if other is not service and "fqdn" in (service["publication"], other["publication"]):
            return other["name"], service["name"]
    return None


def _issue(plane, draft, answers) -> int:
    ports, web = [], []
    for service in draft["services"]:
        if service["publication"] == "fqdn":
            answer = answers[service["name"]]
            item = {key: service.get(key) for key in ("name", "application", "local_ip", "local_port", "public_scheme", "tls_mode",
                                                      "origin_host", "origin_tls_name", "origin_trust_ref") if service.get(key) is not None}
            web.append({**item, "hostname": answer["hostname"], "hostname_intent": answer["hostname_intent"]})
        else:
            preset = service["kind"] if service["kind"] in ("ssh", "http", "https") else "custom"
            ports.append({"id": service["name"], "name": service["name"].upper() if service["name"] == service["kind"] else service["name"],
                          "protocol": "tcp", "local_ip": service["local_ip"], "local_port": service["local_port"], "preset": preset, "enabled": True})
    # The installer for macOS is the one for Linux; it finds out by itself.
    args = ["--one-line", "--reviewed", "--platform", "windows" if draft["platform"] == "windows" else "linux", "--ttl", draft["ttl"],
            "--client-name", draft["name"], "--note", draft["note"]]
    if draft["proxy"]:
        args += ["--proxy", draft["proxy"]]
    with tempfile.TemporaryDirectory(prefix="drlink-enrollment-") as directory:
        for flag, items in (("--services-file", ports), ("--web-services-file", web)):
            if items or flag == "--services-file":
                path = Path(directory) / (flag[2:] + ".json")
                path.write_text(json.dumps(items) + "\n", encoding="utf-8")
                args += [flag, str(path)]
                if os.environ.get("FRP_CTL_DRY_RUN") == "1":
                    sys.stdout.write("%s %s\n" % ("SERVICES_JSON" if flag == "--services-file" else "WEB_SERVICES_JSON", json.dumps(items)))
        return _tool(plane, "frp-create-client", *args)


def run_enrollment_wizard(plane, io=None) -> int:
    """``set enrollment zero-touch``: platform, host, services, Review, one line for the host."""
    enrollment = _Enrollment(plane)
    initial_publishing = publishing_state(plane)

    def run(io):
        _emit(io, "Connect a Managed Host")
        _emit(io, "======================")
        platforms = {"Linux": "linux", "Windows": "windows", "macOS": "macos"}
        platform = platforms[_ask_choice(io, "Platform", list(platforms))]
        enrollment.preflight("windows" if platform == "windows" else "linux")
        _emit(io, "")
        _emit(io, "Managed Host details")
        _emit(io, "====================")
        draft = {"platform": platform, "name": _host_name_step(io), "services": []}
        _earlier_command_step(plane, io, enrollment, draft)
        draft.update(note=_note_step(io), proxy=_proxy_step(io), ttl=_lifetime_step(io))
        kinds = _kinds(draft)
        for label in _ask_several(io, "Remote Services of %s" % draft["name"], kinds,
                                  chosen=["RDP" if platform == "windows" else "SSH"],
                                  none="No Remote Service (management and AI only)"):
            draft["services"].append(_new_service(io, label, {s["name"] for s in draft["services"]}))
        _web_readiness_step(plane, io, draft["services"], enrollment.chosen)
        for service in draft["services"]:
            if service["publication"] == "fqdn":
                origin_step(plane, io, service)
        while True:
            lines = _enrollment_review(plane, enrollment, draft)
            action = wizard._review_menu(io, WizardSession("enrollment", draft["name"], "create"), lines)
            if action == "cancel":
                raise WizardCancelled()
            answers = enrollment.web(draft)
            if action == "apply":
                failed = [name for name, answer in answers.items() if answer.get("error")]
                twice = _same_application(draft["services"])
                if failed:
                    _emit(io, "ERROR: %s has no address yet. Edit the service first." % ", ".join(failed))
                elif twice:
                    _emit(io, "ERROR: %s and %s lead to the same port of the same machine. Change or remove one." % twice)
                else:
                    _cancel_enrollments(plane, io, [e for e in draft["replaces"] if e["id"] in {
                        w["id"] for w in enrollment.open(label=e["label"])}])
                    code = _issue(plane, draft, answers)
                    if code == 0 or not wizard.is_terminal(io):
                        return draft, code
                    _emit(io, "Nothing was issued. Edit what the error names, or Cancel.")
                continue
            _enrollment_edit_step(plane, io, draft, enrollment)

    try:
        # Prepared answers on standard input work as well; the end of them cancels.
        draft, code = rewindable(io or (wizard._io() if wizard.wizard_available() else wizard.TtyIO()), run)
    except WizardCancelled:
        current = publishing_state(plane)
        changed = []
        for key, label in (("domain", "publication domain"), ("enabled", "web publishing")):
            if current[key] != initial_publishing[key]:
                changed.append("%s: %s" % (label, current[key]))
        message = "Cancelled. No enrollment was issued.\n"
        message += ("Server settings already changed: " + "; ".join(changed) + ".\n"
                    if changed else wizard._cancel_message())
        sys.stdout.write(message)
        if io is not None or wizard.wizard_available():
            return 0
        sys.stderr.write("ERROR: no TTY for interactive menu, and the prepared answers ended before Apply.\n")
        return 1
    except _Refused:
        return 1
    except _EarlierCancelled as exc:
        sys.stdout.write("The earlier command for %s does not work any more. No new enrollment was issued.\n" % exc)
        return 0
    if code == 0:
        again = plane.conn.execute("SELECT 1 FROM clients WHERE label=? COLLATE NOCASE AND lower(status) NOT IN "
                                   "('retired','removed','deleted')", (draft["name"],)).fetchone()
        sys.stdout.write("Next:\n  1. Run the line above on %s%s.\n  2. After it connects, on this Server: sudo drlink set managed-host%s\n"
                         "     It shows the address of each service%s.\n" % (
            draft["name"], " in an administrator PowerShell" if draft["platform"] == "windows" else "",
            "   (choose the new host; another one has the same name)" if again else " " + shlex.quote(draft["name"]),
            ". Choose \"%s\" to allow a source; until then nobody can connect" % HOST_ACCESS if draft["services"] and str(
                v24.get_access_policy(plane, "remote")["enforcement"]).lower() == "enabled" and str(
                v24.get_access_policy(plane, "remote")["mode"] or "").lower() != "blacklist" else ""))
    return code


# -- one Managed Host -------------------------------------------------------
def _services(plane, client) -> list:
    """Every Remote Service of the host as the lists show it, with its record."""
    import drlink_web_publication as web
    from drlink_v24_cli import _SERVICE_ROWS, published_host, service_view
    rows = plane.conn.execute(_SERVICE_ROWS + "AND s.client_id = ? ORDER BY s.name", (client["id"],)).fetchall()
    states, outside, host, moving = web.status(plane), web.external(plane), published_host(plane), web.moving(plane)
    found = []
    for row in rows:
        endpoint, status = service_view(plane, client, row, states, outside, host)
        found.append({"row": row, "name": row["name"], "endpoint": endpoint, "status": status, "move": moving.get(row["id"]),
                      "fqdn": row["publication_mode"] == "fqdn"})
    return found


def _host_groups(plane, client) -> dict:
    inventory = v24._managed_host_group_inventory(plane)
    mine = (inventory.get("clients") or {}).get(client["id"], {}).get("group_ids") or []
    return {gid: group["name"] for gid, group in (inventory.get("groups") or {}).items() if gid in mine}


def _await_request(plane, io, client, request, seconds=45) -> None:
    """The change is stored as a request; say whether the Agent has done it, instead of assuming so."""
    if plane.managed_host_connectivity(client) != "connected":
        _emit(io, "Stored. %s is not connected now; its Agent applies the change when it is back." % (client["label"] or client["id"]))
        return
    _emit(io, "Stored. Waiting for the Agent to apply it...")
    until = time.monotonic() + (seconds if str(plane.root or "/") == "/" else 0)
    while True:
        row = plane.conn.execute("SELECT status,reason FROM managed_remote_service_requests WHERE id=?", (request["id"],)).fetchone()
        if row is None or row["status"] != "PENDING" or time.monotonic() >= until:
            break
        time.sleep(1)
    status = row["status"] if row is not None else "UNKNOWN"
    selector = plane.host_selector(client["id"])
    if status == "PENDING":
        _emit(io, "Not applied yet. Look again: sudo drlink show managed-host %s remote-services" % selector)
    elif status == "FAILED":
        if row["reason"] == "ACTIVATION_PENDING":
            explanation = v24.managed_remote_service_failure_explanation(plane, client["id"], dict(row))
            _emit(io, explanation or "The Agent saved this request but activation is pending; it will retry.")
        else:
            _emit(io, "ERROR: the Agent did not apply it (%s). See: sudo drlink show managed-host %s remote-services" % (
                row["reason"] or "no reason given", selector))
    elif status == "APPLIED":
        _emit(io, "Applied by the Agent.")
    else:
        _emit(io, "The request result is unknown; inspect the current state: sudo drlink show managed-host %s remote-services" % selector)


def _tcp_object(plane, service) -> tuple:
    """(name, exists): the Service Object for this kind and port, an existing one when it fits."""
    application = service.get("application") or "tcp"
    rows = plane.conn.execute("SELECT name FROM service_objects WHERE type='tcp' AND port=? AND application=? ORDER BY "
                              "CASE WHEN name=? THEN 0 ELSE 1 END, name", (service["local_port"], application, service["kind"])).fetchall()
    if rows:
        return rows[0]["name"], True
    base, number = "%s-%d" % (service["kind"], service["local_port"]), 1
    name = base
    while v24.get_service_object(plane, name) or plane.conn.execute("SELECT 1 FROM service_groups WHERE name=? COLLATE NOCASE", (name,)).fetchone():
        number += 1
        name = "%s-%d" % (base, number)
    return name, False


def _destination_step(plane, io) -> str:
    """``this-host``, a stored Network Object, or a new address; the caller makes an object of that."""
    here, address = "On this host itself", "Another IP address or DNS name"
    if _ask_choice(io, "Where does the application run?", [here, "On another machine that the host reaches"], default=here) == here:
        return "this-host"
    objects = {"%s \u2014 %s" % (row["name"], row["value"]): row["name"] for row in v24.list_network_objects(plane)
               if row["type"] in ("ip", "fqdn")}
    choice = _ask_choice(io, "Which machine?", list(objects) + [address])
    return objects[choice] if choice in objects else _target_address_step(io)


def _target_address_step(io) -> str:
    def valid(value):
        try:
            v24.enrolled_destination_reference(value)
        except (ControlPlaneError, ValueError) as exc:
            return str(exc)
        return None
    return _ask_text(io, "Its IP address or DNS name", validate=valid)


@contextmanager
def _objects_for(plane, destination, service):
    """Prepare dependency definitions without storing them before the primary Review."""
    drafts = []
    if destination != "this-host" and plane.get_object(destination) is None:
        target, name = v24.enrolled_destination_reference(destination)
        if name and plane.get_object(name) is None:
            try:
                import ipaddress
                ipaddress.ip_address(target)
                kind = "ip"
            except ValueError:
                kind = "fqdn"
            drafts.append({"kind": "network-object", "name": name, "type": kind, "value": target})
        destination = name or "this-host"
    name, exists = _tcp_object(plane, service)
    if not exists:
        drafts.append({"kind": "service-object", "name": name, "type": "tcp", "port": service["local_port"],
                       **({"application": service["application"]} if service.get("application") else {})})
    yield destination, name, drafts


def _add_service(plane, io, client, chosen) -> None:
    services = _services(plane, client)
    taken = {item["name"].casefold() for item in services}
    service = _new_service(io, _ask_choice(io, "Kind of service", list(KINDS)), taken)
    service["name"] = _service_name_step(io, "Service name", service["name"], taken)
    destination = _destination_step(plane, io)
    if service["publication"] == "fqdn":
        _publication_step(plane, io, service, chosen)
    selector = plane.host_selector(client["id"])
    with _objects_for(plane, destination, service) as (target, name, drafts):
        if service["publication"] == "fqdn":
            wizard._reviewed_web_wizard(plane, io, service["name"], client=client, initial={
                "destination": target, "service": name, "enabled": True}, new_objects=drafts,
                also_shown=_who_lines(plane, host=selector))
            _say_who(plane, io, client, service["name"])
            return
        action = wizard._review_menu(io, WizardSession("remote-service", service["name"], "create"), [
            "Managed Host : %s" % (client["label"] or client["id"]), "Name         : %s" % service["name"],
            "Runs         : %s, port %s" % ("on the host itself" if target == "this-host" else "on %s" % destination, service["local_port"]),
            "Address      : %s" % _connect_example(plane, service), "               The Server assigns the port, and it stays.",
            *_who_lines(plane, host=selector)])
        if action == "edit":
            wizard.back(io)
        if action != "apply":
            raise WizardCancelled()
        settle(io)
        result = v24.queue_managed_remote_service(plane, client["id"], service["name"], destination=target,
                                                  service=name, enabled=True, new_objects=drafts)
    _await_request(plane, io, client, result)
    _show_one(plane, io, client, service["name"])
    _say_who(plane, io, client, service["name"])


def _say_who(plane, io, client, name) -> None:
    for item in _services(plane, client):
        if item["name"].casefold() == name.casefold():
            _emit(io, "Who may connect to %s: %s. To change it: %s, in this menu" % (name, _service_access(plane, item["row"])[1], HOST_ACCESS))


def _pick_service(io, services, title):
    if not services:
        raise ControlPlaneError("This host has no Remote Service that can be chosen here.")
    labels = {"%s \u2014 %s, %s" % (s["name"], s["endpoint"], s["status"]): s for s in services}
    return labels[_ask_choice(io, title, list(labels))]


def _show_one(plane, io, client, name) -> None:
    for item in _services(plane, client):
        if item["name"].casefold() == name.casefold():
            _emit(io, "%s: %s \u2014 %s" % (item["name"], item["endpoint"], item["status"]))


def _change_service(plane, io, client) -> None:
    item = _pick_service(io, [s for s in _services(plane, client)], "Change which service?")
    if item["fqdn"]:
        wizard._reviewed_web_wizard(plane, io, item["name"], client=client)
    else:
        wizard.run_managed_remote_service_wizard(plane, client["id"], item["name"])


def _move_to_port(plane, io, client, item, shown) -> None:
    """The other way round, started on the command line: finishing withdraws the hostname, cancelling closes the Port."""
    import drlink_web_publication as web
    from drlink_v24_cli import _sync_web
    url, port = web.move_url(item["move"]), item["row"]["public_port"]
    _emit(io, "%s answers as %s and on Port %s. It is being moved to the Port." % (item["name"], url, port))
    finish, cancel = "Finish: check the Port now, then withdraw the hostname", "Cancel the move: keep the hostname, close the Port"
    choice = _ask_choice(io, "Move of %s" % item["name"], [finish, cancel, "Leave both as they are"])
    if choice == finish:
        settle(io)
        result = web.finish_move(plane, client["id"], item["name"], reviewed=shown)
        _emit(io, "%s keeps Port %s. %s is withdrawn." % (result["name"], result["port"], result["hostname"]))
        _sync_web(plane)
    elif choice == cancel and _ask_yes_no(io, "Close Port %s again? %s stays" % (port, url), default=False):
        settle(io)
        web.cancel_move(plane, client["id"], item["name"], reviewed=shown)
        _emit(io, "%s keeps %s. Port %s is released as soon as the Agent has removed it." % (item["name"], url, port))
        _sync_web(plane)


BEGIN_MOVE = "Move a web service from its Port to a hostname"


def _finish_label(services) -> str:
    return "Finish or cancel the move of %s" % ", ".join(s["name"] for s in services)


def _move_label(plane, client) -> str:
    """A move that was begun is offered by name until it is decided; a finished one never again."""
    begun = [s for s in _services(plane, client) if s["move"]]
    return _finish_label(begun) if begun else BEGIN_MOVE


def _move_service(plane, io, client) -> None:
    """From a Port to a hostname. Both answer until the hostname is proven and the operator finishes."""
    import drlink_web_check
    import drlink_web_names as names
    import drlink_web_publication as web
    from drlink_v24_cli import _sync_web
    every = _services(plane, client)
    begun = [s for s in every if s["move"]]
    movable = [s for s in every if not s["fqdn"] and not s["move"] and s["row"]["object_type"] == "tcp"
               and s["row"]["object_application"] in ("http", "https")]
    if not begun and not movable:
        _emit(io, "Nothing to move.")
        for s in every:
            _emit(io, "  %-16s %s \u2014 %s" % (s["name"], s["endpoint"], "published by hostname already; it has no Port" if s["fqdn"] else
                                            "not a web service, so it keeps its Port"))
        return
    if begun and movable:
        another = "Move another web service from its Port to a hostname"
        if _ask_choice(io, "Moves", [_finish_label(begun), another]) == another:
            begun = []
    if begun:
        item = begun[0] if len(begun) == 1 else _pick_service(io, begun, "Which unfinished move?")
    else:
        item = _pick_service(io, movable, "Which web service with a Port?")
    if item["move"] and item["move"]["state"] == "FINISHING":
        _emit(io, "%s: the move to %s is decided. The Agent is releasing the other address; there is nothing left to do here." % (
            item["name"], web.move_url(item["move"])))
        return
    if item["move"]:
        # What the questions are about. Nothing is done when somebody else changed it meanwhile.
        shown = {"id": item["row"]["id"], "to": item["move"].get("to", "hostname"), "state": item["move"]["state"],
                 "hostname": item["move"]["hostname"], "port": item["row"]["public_port"], "since": item["move"].get("since", 0)}
        if shown["to"] == "port":
            return _move_to_port(plane, io, client, item, shown)
        hostname = item["move"]["hostname"]
        seen = web.external(plane).get(hostname) or {}
        _emit(io, "%s answers on its Port and as https://%s." % (item["name"], hostname))
        _emit(io, "From outside: %s" % drlink_web_check.describe(seen))
        if seen.get("advice"):
            _emit(io, "To do: %s" % seen["advice"])
        finish, cancel = "Finish: check the hostname now, then release the Port", "Cancel the move: keep the Port, withdraw the hostname"
        choice = _ask_choice(io, "Move of %s" % item["name"], [finish, cancel, "Leave both as they are"])
        if choice == finish:
            settle(io)
            result = web.finish_move(plane, client["id"], item["name"], reviewed=shown)
            _emit(io, "https://%s is verified. Port %s is released as soon as the Agent has removed it." % (result["hostname"], result["port"]))
            _sync_web(plane)
        elif choice == cancel and _ask_yes_no(io, "Withdraw https://%s and end its connections? The Port stays" % hostname, default=False):
            settle(io)
            result = web.cancel_move(plane, client["id"], item["name"], reviewed=shown)
            _emit(io, "%s is published on Port %s only." % (result["name"], result["port"]))
            _sync_web(plane)
        return
    if not publishing_state(plane)["ready"]:
        wizard.aside(io, lambda io: prepare_publishing(plane, io))
        if not publishing_state(plane)["ready"]:
            raise WizardCancelled()
    application = item["row"]["object_application"]
    service = {"name": item["name"], "application": application, "public_scheme": "https", "tls_mode": "server", "publication": "fqdn"}
    if application == "https":
        _trusted_origin(plane, io, service)
    while True:
        try:
            answer = names.preview(plane, client["id"], item["name"], service.get("asked_hostname") or "auto", config=_config(plane))
        except ControlPlaneError as exc:
            answer = {"error": str(exc)}
        action = wizard._review_menu(io, WizardSession("move", item["name"], "create"), [
            "Move %s from its Port to a hostname" % item["name"], "    Now         : %s" % item["endpoint"],
            *web_lines(plane, service, answer, publishing_state(plane)),
            "", "Both answer after Apply. The Port is released only when you finish the move, and only after the hostname is verified from outside.",
            "Remote Access Rules stay as they are and apply to both."])
        if action == "cancel":
            raise WizardCancelled()
        if action == "edit":
            service["asked_hostname"] = _hostname_value_step(plane, io, service)
            continue
        if answer.get("error"):
            _emit(io, "ERROR: Choose another hostname with Edit.")
            continue
        break
    settle(io)
    result = web.start_move(plane, client["id"], item["name"], hostname=service.get("asked_hostname") or "auto",
                            origin={k: service[k] for k in ("origin_trust_ref", "origin_tls_name") if service.get(k)})
    _emit(io, "%s is now also published as https://%s. Port %s keeps working." % (result["name"], result["hostname"], result["port"]))
    _emit(io, "Open the hostname once from outside. Then finish or cancel the move in this menu: %s" % _finish_label([item]))
    _sync_web(plane)


def _trusted_origin(plane, io, service) -> None:
    """A move keeps TLS on this Server, so the application's CA has to be known."""
    if _known_origin(plane, io, service):
        return
    stored = {"Check it with the stored CA %s" % name: name for name in _trusts(plane)}
    load = "Import the CA that signed it (a PEM file on this Server)"
    _emit(io, "%s is an HTTPS application. This Server checks its certificate before it passes a visitor on." % service["name"])
    choice = _ask_choice(io, "Certificate of the application", list(stored) + [load])
    service["origin_trust_ref"] = stored[choice] if choice in stored else wizard.aside(
        io, lambda io: _import_trust(plane, io), answer=lambda name: "Check it with the stored CA %s" % name)
    _trust_name(plane, io, service)


def _delete_service(plane, io, client) -> None:
    from drlink_v24_cli import _sync_web
    from drlink_web_publication import move_states
    moves = {move["id"]: move for move in move_states(plane, client["id"])}
    for move in moves.values():
        way = ("%s to a Port" if move["to"] == "port" else "its Port to %s") % move["hostname"]
        _emit(io, "%s: being moved from %s, so it cannot be deleted now. %s" % (
            move["name"], way, "The Agent is finishing the move; delete it after that." if move["state"] == "FINISHING" else
            "Finish or cancel the move first, in this menu or with: sudo drlink set managed-host %s remote-service %s move cancel" % (
                plane.host_selector(client["id"]), move["name"])))
    item = _pick_service(io, [s for s in _services(plane, client) if not s["move"] and s["row"]["id"] not in moves], "Delete which service?")
    if not _ask_yes_no(io, "Delete %s? %s stops answering and its address is given up" % (item["name"], item["endpoint"]), default=False):
        raise WizardCancelled()
    settle(io)
    pending = v24.pending_web_managed_record(plane, client["id"], item["name"])
    if pending:
        v24.change_pending_web_managed(plane, client["id"], item["name"], {}, cancel=True, observed=pending)
        _sync_web(plane)
        _emit(io, "Remote Service deleted: %s" % item["name"])
        return
    existing = v24._managed_remote_service_definition(plane, client["id"], item["name"])
    _await_request(plane, io, client, v24.queue_managed_remote_service(plane, client["id"], item["name"], delete=True, expected_definition=existing))


def _groups_menu(plane, io, client) -> int:
    from drlink_ai_access_setup import _group_tool
    label = client["label"] or client["id"]

    def add(io):
        mine = _host_groups(plane, client)
        others = {name: gid for gid, name in v24.list_ai_managed_host_groups(plane).items() if gid not in mine}
        choice = _ask_choice(io, "Add %s to which group?" % label, list(others), allow_create=[("group", "+ Create a new group")])
        if choice == "+create:group":
            from frp_client_registry import validate_group_name

            def valid(name):
                try:
                    validate_group_name(name)
                except ValueError as exc:
                    return str(exc)
                return "This group exists already." if name.casefold() in {n.casefold() for n in others} else None
            choice = _ask_text(io, "New group name", validate=valid)
            settle(io)
            _group_tool(plane, "create", choice)
            others = {name: gid for gid, name in v24.list_ai_managed_host_groups(plane).items()}
        rules = [row["name"] for row in plane.conn.execute(
            "SELECT name FROM ai_policy_rules WHERE enabled=1 AND destination_ref_kind=? AND destination_ref_id=? ORDER BY name",
            (v24.MANAGED_HOST_GROUP_KIND, others[choice]))]
        if rules and not _ask_yes_no(io, "AI Access Rules that cover this group: %s. Their AI Identities reach %s from then on. Add it?" % (
                ", ".join(rules), label), default=False):
            raise WizardCancelled()
        settle(io)
        _group_tool(plane, "add-member", "--yes", client["id"], others[choice])
        _emit(io, "%s is in group %s." % (label, choice))

    def remove(io):
        mine = {name: gid for gid, name in _host_groups(plane, client).items()}
        if not mine:
            raise ControlPlaneError("%s is in no group." % label)
        choice = _ask_choice(io, "Take %s out of which group?" % label, list(mine))
        if not _ask_yes_no(io, "Take %s out of %s? AI Access through that group ends at once" % (label, choice), default=False):
            raise WizardCancelled()
        settle(io)
        _group_tool(plane, "remove-member", client["id"], mine[choice])
        _emit(io, "%s is no longer in group %s." % (label, choice))
    return _menu(plane, io, "Groups of %s" % label, [("Add to a group", add), ("Take out of a group", remove)], once=True,
                 lines=lambda: ["Groups: %s" % (", ".join(_host_groups(plane, client).values()) or "none")])


class _Retired(Exception):
    """The host is gone, and so is its menu."""


def run_managed_host_wizard(plane, host=None, io=None) -> int:
    """``set managed-host <HOST>``: everything about one host that is managed on the Server."""
    from drlink_ai_readiness import managed_hosts, show_host_access
    from drlink_web_publication import move_url

    chosen = {}
    import drlink_execution_accounts as accounts

    def run(io):
        name = host
        if name is None:
            hosts = {"%s %s \u2014 %s" % (name, wizard.os_hostname(client), plane.managed_host_connectivity(client)): client["id"]
                     for name, client in managed_hosts(plane)}
            if not hosts:
                _emit(io, "No Managed Host is enrolled yet. Enroll one: sudo drlink set enrollment zero-touch")
                return 0
            name = hosts[_ask_choice(io, "Managed Host", list(hosts), aliases={text.rsplit(" (OS hostname", 1)[0].casefold(): text for text in hosts})]
        client = plane.require_client(name)

        def lines():
            current = plane.require_client(client["id"])
            found = ["Managed Host: %s %s, %s" % (current["label"] or current["id"], wizard.os_hostname(current), plane.managed_host_connectivity(current)),
                     "Groups      : %s" % (", ".join(_host_groups(plane, current).values()) or "none"),
                     "AI execution: %s" % accounts.short_state(plane, current), "Remote Services:"]
            for item in _services(plane, current):
                found.append("  %-16s %s \u2014 %s%s" % (item["name"], item["endpoint"], item["status"],
                                                      ", also %s (move not finished)" % move_url(item["move"]) if item["move"] else ""))
            return found + (["  none"] if len(found) == 4 else [])

        def details(io):
            from drlink_v24_cli import handle_show
            handle_show(plane, ["managed-host", client["id"], "remote-services"])
            sys.stdout.write(show_host_access(plane, client))
        def retire(io):
            from drlink_v24_cli import handle_unset
            settle(io)
            if handle_unset(plane, ["managed-host", client["id"]]) == 0:
                raise _Retired()
        return _menu(plane, io, "Manage %s" % (client["label"] or client["id"]), lambda: [
            ("Add a Remote Service", lambda io: _add_service(plane, io, client, chosen)),
            ("Change a Remote Service", lambda io: _change_service(plane, io, client)),
            (HOST_ACCESS, lambda io: _host_access_menu(plane, io, client)),
            (_move_label(plane, client), lambda io: _move_service(plane, io, client)),
            ("Delete a Remote Service", lambda io: _delete_service(plane, io, client)),
            ("Groups", lambda io: _groups_menu(plane, io, client)),
            (accounts.MENU, lambda io: accounts.menu(plane, io, client)),
            ("Show details and AI Access readiness", details),
            ("Retire this Managed Host", retire)], lines=lines)
    try:
        return rewindable(io or wizard._io(), run)
    except _Retired:
        return 0
    except WizardCancelled:
        sys.stdout.write(wizard._cancel_message())
        return 0
