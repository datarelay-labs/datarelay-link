#!/usr/bin/env python3
"""One process for one command: installation role, inventory, grammar and the command itself.

``tools/frpctl`` hands every command over to this module. What the control plane
answers, and every help, usage and role message, is answered here; the remaining
commands (menus, installers, updates) go back to frpctl together with what was
already found out, so that no step runs twice.

This file has to be readable for Python 3.6: that is where a newer one is looked for.
"""
import json
import os
import re
import sys
from pathlib import Path

OLDEST = (3, 7)
ROOT_NAMES = ("FRP_CTL_TEST_ROOT", "FRP_CLIENT_TEST_ROOT", "FRP_DEPLOY_TEST_ROOT", "FRP_UPDATE_ROOT")
INSTALLED = ("client", "partial_client", "server", "partial_server")


def test_root():
    return next((os.environ[name] for name in ROOT_NAMES if os.environ.get(name)), "")


def read_role(root):
    from frp_doctor import Paths, detect_role

    return detect_role(Paths(root))["role"]


def _rows(state, key):
    """Ids and names of one legacy JSON store; None when it is damaged."""
    store = (state or {}).get(key) or {}
    if not isinstance(store, dict):
        return None
    found = []
    for identifier, entry in store.items():
        found.append(str(identifier).strip())
        if isinstance(entry, dict):
            found.append(str(entry.get("name") or "").strip())
    return [text for text in found if text]


def _shortest(identifier, identifiers, start=8):
    length = min(start, len(identifier)) or 1
    while length <= len(identifier):
        if sum(1 for other in identifiers if other.startswith(identifier[:length])) == 1:
            return identifier[:length]
        length += 1
    return identifier


def _is_file(path):
    try:
        return path.is_file()
    except OSError:
        return False


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _legacy_server(payload, cfg, root):
    """Names from the JSON files of releases before the control database."""
    def mapped(raw):
        path = Path(str(raw or ""))
        return Path(root + str(path)) if root and raw and not str(path).startswith(root) else path

    complete = True
    data = _load(cfg) or {}
    registry = str(data.get("registry_file") or "")
    if registry and _is_file(mapped(registry)):
        state = _load(mapped(registry)) or {}
        clients, groups = state.get("clients") or {}, state.get("groups") or {}
        complete = isinstance(clients, dict) and isinstance(groups, dict)
        clients = {str(k): v for k, v in clients.items() if isinstance(v, dict)} if isinstance(clients, dict) else {}
        if isinstance(groups, dict):
            payload["groups"] += [text for k, v in groups.items() if isinstance(v, dict) for text in (str(k), str(v.get("name") or ""))]
        for identifier, client in clients.items():
            short = _shortest(identifier, clients)
            if not short or re.search(r"[\r\n]", short):
                continue
            label, host = (str(client.get(key) or "").strip() for key in ("label", "hostname"))
            payload["names"].append(short)
            payload["clients"].append({"id": short, "full_id": identifier, "label": label, "hostname": host})
            services = sorted(str(s) for s in (client.get("services") or {}) if s and not re.search(r"[\r\n]", str(s)))
            payload["services"].update({name: services for name in (short, identifier, label, host) if name})
    else:
        complete = bool(registry) and payload["role"] not in ("server", "partial_server")
    # Without one of these files nothing is missing: SQLite holds that state since 2.4.
    for key, default, store, target in (
        ("egress_control_file", "/var/lib/drlink/egress-control.json", "egress_profiles", "egress"),
        ("access_control_file", "/var/lib/drlink/access-control.json", "access_lists", "access_lists"),
        ("service_profiles_file", "/var/lib/drlink/service-profiles.json", "profiles", "service_profiles"),
    ):
        path = mapped(data.get(key) or default)
        if _is_file(path):
            try:
                rows = _rows(_load(path), store)
            except (OSError, ValueError, AttributeError):
                rows = None
            complete = complete and rows is not None
            payload[target] += rows or []
    return complete


def inventory(role, root, cfg_path, state_path):
    """What the grammar and Tab need to know: names on this host, and whether that is all."""
    payload = {key: [] for key in ("names", "clients", "local_services", "groups", "egress", "access_lists", "service_profiles")}
    payload.update(role=role, services={})
    complete = True
    cfg, state = Path(cfg_path), Path(state_path)
    if _is_file(cfg):
        try:
            complete = _legacy_server(payload, cfg, root)
        except (OSError, ValueError, AttributeError, TypeError):
            complete = False
    elif role in ("server", "partial_server"):
        complete = False
    if _is_file(state):
        try:
            services = (_load(state) or {}).get("services") or {}
            complete = complete and isinstance(services, dict)
            payload["local_services"] = sorted(str(s) for s in services if s) if isinstance(services, dict) else []
        except (OSError, ValueError, AttributeError):
            complete = False
    elif role in ("client", "partial_client"):
        complete = False
    for key in ("names", "groups", "egress", "access_lists", "service_profiles"):
        payload[key] = sorted({item for item in payload[key] if item})
    payload["inventory_warning"] = not complete
    # The files above are only for an older release and for isolated fixtures. A
    # current Server or Agent completes from the same database as its show commands.
    try:
        from frp_ctl_grammar import read_only_completion_inventory

        current = read_only_completion_inventory(role, root)
        if current is not None:
            payload.update(current)
            payload["inventory_warning"] = bool(current.get("inventory_warning"))
    except Exception:
        # Never offer names of an older state after the real one could not be read.
        payload.update(names=[], clients=[], services={}, local_services=[], groups=[], inventory={}, inventory_warning=True)
    return payload


def read_inventory(role, root):
    from frp_doctor import Paths

    given = os.environ.get("FRP_CTL_GRAMMAR_PAYLOAD")  # the REPL reads it once
    if given:
        return json.loads(given)
    paths = Paths(root)
    return inventory(role, root, paths.p("/etc/drlink/config.json"), paths.p("/etc/frp/client-state.json"))


def _command_words(tokens):
    """The words of a command in any case; names and values stay as they were written."""
    import frp_cli_catalog as catalog

    known = {tuple(command["path"][:length]) for command in catalog.COMMANDS for length in range(1, len(command["path"]) + 1)}
    words = [str(token).lower() for token in tokens]
    length = next((n for n in range(len(words), 0, -1) if tuple(words[:n]) in known), 0)
    return words[:length] + list(tokens[length:])


def match(tokens, role, root):
    import frp_ctl_grammar as grammar

    tokens = _command_words(tokens)
    known = read_inventory(role, root)
    return grammar.match(tokens, known.get("role") or role, names=known.get("names") or [],
                         clients=known.get("clients") or [])


def _install_state_unreadable():
    """State directories this user cannot read: frpctl then says to retry with sudo."""
    for path in ("/etc/drlink", "/var/lib/drlink", "/etc/frp"):
        directory = os.path.join(test_root() or "/", path.lstrip("/"))
        if os.path.isdir(directory) and not os.access(directory, os.R_OK | os.X_OK):
            return True
    return False


def answer(role, result):
    """The exit code of a command that is finished here; None for one that frpctl runs."""
    status, message = result.get("status"), str(result.get("message") or "")
    if status == "error":
        usage = "do not use --options" in message
        sys.stderr.write(message + "\n" if usage else "ERROR: %s\n" % message)
        return 2 if usage or message.startswith("unexpected argument") else int(result.get("exit_code") or 1)
    if status == "incomplete":
        sys.stdout.write(message + "\n")
        return 0 if os.environ.get("FRP_CTL_REPL") == "1" else 2
    if status == "ok" and result.get("action") == "context_help":
        sys.stdout.write("\n%s\n\n" % message.rstrip())
        return 0
    if role not in INSTALLED:
        tokens = [str(token).lower() for token in result.get("tokens") or []]
        if role == "uninstalled" and tokens in (["show", "status"], ["system", "version"], ["menu"]) \
                and not _install_state_unreadable():
            # A status or menu needs an installation; the version question is answered as it is.
            out, code = (sys.stdout, 0) if tokens == ["system", "version"] else (sys.stderr, 1)
            out.write(("" if code == 0 else "ERROR: ")
                      + "This host has no completed DRLink installation. "
                        "Run the installer, or use 'system diagnostics' to inspect the setup.\n")
            return code
        return None
    if status == "role":
        sys.stderr.write((message or "ERROR: that command is not available on this host role.") + "\n")
        return 1
    if status != "ok":
        return None
    if result.get("action") == "control_plane":
        os.environ["DRLINK_CONFIRM"] = ""  # an inherited approval is not the operator's
        import drlink_control_cli

        try:
            return drlink_control_cli.main(result.get("tokens") or []) or 0
        except Exception as exc:
            sys.stderr.write("ERROR: %s\n" % exc)
            return 1
    return None


CHOSEN_KINDS = {"managed-host": "Managed Host", "managed-host-group": "Managed Host Group", "enrollment": "enrollment"}


def _choose_to_unset(kind, frpctl, role, root):
    """What ``unset KIND`` without a selector is about; None when there is nothing or the person stops."""
    from drlink_v24_wizard import choose_to_delete

    if kind == "enrollment":
        from importlib.machinery import SourceFileLoader

        tool = SourceFileLoader("frp_enrollments", os.path.join(os.path.dirname(frpctl), "frp-enrollments"))
        rows = {}
        for row in tool.load_module().stored_rows():
            rows["%s  %s  %s  %s" % (row["id"], row["state"], row["type"], row["label"])] = row["id"]
    else:
        known = read_inventory(role, root)
        if kind == "managed-host":
            rows = {"%s (%s)" % (host["label"] or host["hostname"] or "-", host["id"]): host.get("full_id") or host["id"]
                    for host in known.get("clients") or []}
        else:
            from frp_client_registry import load_server_registry, sorted_groups

            rows = {"%s (%s)" % (group["name"], gid): gid for gid, group in sorted_groups(load_server_registry(root)[2])}
    return rows.get(choose_to_delete(CHOSEN_KINDS[kind], list(rows)))


def in_json(tokens, role, root):
    """The answer of a read-only command as one JSON object, a refusal included."""
    import drlink_cli_json as output

    result = match(tokens, role, root)
    status, message = result.get("status"), result.get("message") or "Unknown command."
    if status == "ok" and result.get("action") != "context_help":
        reply = output.answer(tokens, role, root)
    else:
        kind, code = ("ROLE", 1) if status == "role" else ("USAGE", 2)
        reply = output.envelope(tokens, role, code, error=output.failure(kind, message))
    print(json.dumps(reply, indent=2, default=str))
    return reply["exit_code"]


def newer_python():
    import shutil
    import subprocess

    for minor in range(13, OLDEST[1] - 1, -1):
        found = shutil.which("python3.%d" % minor)
        if found and subprocess.call([found, "-c", ""]) == 0:
            return found
    return None


def main(argv):
    if argv[:1] == ["--payload"]:
        json.dump(inventory(*argv[1:5]), sys.stdout)
        return 0
    if argv[:1] == ["--match"]:  # role, status, action and all of it, a line each
        root = test_root()
        role = read_role(root)
        result = match(argv[1:], role, root)
        for line in (role, result.get("status") or "", result.get("action") or "", json.dumps(result)):
            print(line)
        return 0
    frpctl, tokens = argv[0], argv[1:]
    if tokens == ["--version"]:
        tokens = ["system", "version"]
    root = test_root()
    role = read_role(root)
    if role == "conflict" and tokens[:2] != ["system", "diagnostics"]:
        sys.stderr.write("ERROR: conflicting Server and Agent role markers; only read-only system diagnostics is available.\n")
        return 1
    tokens = _command_words(tokens)
    if tokens[-1:] == ["--json"] and tokens[:2] != ["system", "diagnostics"]:
        return in_json(tokens[:-1], role, root)
    if len(tokens) == 2 and tokens[0] == "unset" and tokens[1] in CHOSEN_KINDS and role in ("server", "partial_server"):
        from drlink_v24_wizard import wizard_available

        if wizard_available():
            try:
                chosen = _choose_to_unset(tokens[1], frpctl, role, root)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                sys.stderr.write("ERROR: the %s list could not be read: %s\nNo changes were applied.\n" % (CHOSEN_KINDS[tokens[1]], exc))
                return 1
            if chosen is None:
                return 0
            tokens.append(chosen)
    approved = tokens[-1:] == ["--yes"]
    result = match(tokens[:-1] if approved else tokens, role, root)
    result["tokens"] = tokens[:-1] if approved else tokens
    if approved:
        import frp_cli_catalog as catalog

        command = catalog.find(tokens[:-1])
        if result.get("status") == "ok" and not (command and catalog.accepts_yes(command)):
            result = {"status": "error", "exit_code": 2, "message": "--yes answers the question of a command that changes the "
                      "configuration. This command asks nothing, or asks only in a terminal."}
        elif result.get("action") == "control_plane":
            import drlink_control_cli

            drlink_control_cli.approve_this_command()
    code = answer(role, result)
    if code is not None:
        sys.stdout.flush()
        return code
    os.execvp("bash", ["bash", frpctl, "--approved" if approved else "--matched", role, result.get("status") or "",
                        result.get("action") or "", json.dumps(result)] + tokens)


if __name__ == "__main__":
    if sys.version_info < OLDEST:
        better = newer_python()
        if better is None:
            sys.exit("ERROR: python3 3.7 or newer is required.")
        os.execv(better, [better] + sys.argv)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.dont_write_bytecode = os.geteuid() != 0  # compiling the modules takes longer than most commands
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
