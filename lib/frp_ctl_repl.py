#!/usr/bin/env python3
"""Zero-flicker frpctl line editor.

Uses the stdlib readline module only. Never writes a history file.
Never runs eval, bash -c, or the command dispatcher from Tab.

Tab shows ambiguous next-token candidates on the first press. Repeated Tab
on the same line does not reprint the same list. Unique matches complete
inline. The input buffer is never cleared or rewritten by Tab.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import sys
import tempfile
import time

try:
    import readline
except ImportError:  # pragma: no cover
    readline = None

_LOG = logging.getLogger(__name__)


def readline_backend():
    """Identify the actual Python readline backend (not the OS name).

    Returns ``gnu``, ``libedit``, or ``unknown``. Detection prefers module
    metadata over ``uname`` so Homebrew GNU Readline on macOS and
    libedit-backed builds elsewhere are handled correctly.
    """
    if readline is None:
        return "unknown"
    doc = (getattr(readline, "__doc__", "") or "").lower()
    if "libedit" in doc or "editline" in doc:
        return "libedit"
    if "gnu readline" in doc or "gnu's readline" in doc:
        return "gnu"
    # GNU readline exposes this; libedit/editline typically does not.
    if getattr(readline, "_READLINE_LIBRARY_VERSION", None):
        return "gnu"
    return "unknown"


def _load_grammar():
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import frp_ctl_grammar as grammar  # noqa: WPS433

    return grammar


class LineEditor:
    def __init__(self, payload):
        self.grammar = _load_grammar()
        self.payload = payload
        self.role = payload.get("role") or "unknown"
        self.names = payload.get("names") or []
        self.clients = payload.get("clients") or []
        self.services = payload.get("services") or {}
        self.local_services = payload.get("local_services") or []
        self.groups = payload.get("groups") or []
        self.egress_profiles = payload.get("egress") or []
        self.access_lists = payload.get("access_lists") or []
        self.service_profiles = payload.get("service_profiles") or []
        self.inventory = payload.get("inventory") or {}
        self._matches = []
        self._listed = []
        self._last_display_key = None
        # libedit (macOS) has no usable display-matches hook, so the completer prints the
        # candidate help itself.  FRP_CTL_COMPLETION_LISTING=direct forces this on GNU Readline
        # (used by the PTY test to exercise the path on Linux).
        self._direct_listing = os.environ.get("FRP_CTL_COMPLETION_LISTING") == "direct"
        self.prompt = os.environ.get("FRP_CTL_PROMPT") or "drlink> "

    def _completion_kwargs(self):
        return {
            "inventory": self.inventory,
            "groups": self.groups,
            "egress_profiles": self.egress_profiles,
            "access_lists": self.access_lists,
            "service_profiles": self.service_profiles,
        }

    @staticmethod
    def _open_quote(line):
        """Where the quote begins that the line has not closed yet, or -1."""
        start = -1
        escaped = False
        for index, char in enumerate(line):
            if escaped:
                escaped = False
            elif char == "\\" and start >= 0:
                escaped = True
            elif char == '"':
                start = -1 if start >= 0 else index
        return start

    def _typed(self, candidate, line, text, quote, *, whole=True):
        """What replaces ``text``, the part of ``line`` after its last space.

        A name with a space needs quotes. Readline knows only the word after the space,
        so of a quoted name it gets what follows the words that are there already.
        """
        if quote < 0:
            quoted = self.grammar.quote_token(candidate)
            return quoted + " " if whole else candidate if quoted == candidate else quoted[:-1]
        begun = len(line) - len(text or "") - quote - 1
        end = '" ' if whole else ""
        return candidate[begun:] + end if begun >= 0 else '"' + candidate + end

    def completer(self, text, state):
        if state == 0:
            line = readline.get_line_buffer() if readline else (text or "")
            quote = self._open_quote(line)
            trailing = bool(line) and line[-1:] in " \t" and quote < 0
            cands = self.grammar.completion_candidates(
                line + '"' if quote >= 0 else line,
                self.role,
                self.names,
                self.services,
                self.local_services,
                trailing=trailing,
                **self._completion_kwargs(),
            )
            # Unique -> replace current word (append space). Longer common
            # prefix -> extend only. Fully ambiguous -> return candidates so
            # readline can display them via the display hook.
            if not cands:
                self._matches = []
                parts = line.rstrip().split()
                is_access_rule_prefix = (
                    len(parts) >= 3 and parts[0] == "set"
                    and parts[1] in ("remote-access", "internet-access", "ai-access")
                )
                is_remote_service_name = (
                    self.role in ("client", "partial_client")
                    and parts[:2] == ["set", "remote-service"]
                    and (len(parts) == 2 and trailing or len(parts) >= 3 and not trailing)
                )
                if is_access_rule_prefix or is_remote_service_name:
                    body = self.grammar.format_tab_candidates(
                        line, [], self.role, names=self.names, clients=self.clients
                    )
                    if body:
                        sys.stdout.write("\n%s\n\n%s%s" % (body, self.prompt, line))
                        sys.stdout.flush()
            elif len(cands) == 1:
                self._matches = [self._typed(cands[0], line, text, quote)]
                self._last_display_key = None
            else:
                shared = cands[0]
                for item in cands[1:]:
                    while shared and not item.startswith(shared):
                        shared = shared[:-1]
                prefix = (text or "") if quote < 0 else line[quote + 1:]
                if shared and shared != prefix and len(shared) > len(prefix):
                    self._matches = [self._typed(shared, line, text, quote, whole=False)]
                    self._last_display_key = None
                else:
                    self._listed = list(cands)
                    self._matches = list(cands) if quote < 0 else [
                        self._typed(item, line, text, quote, whole=False) for item in cands]
                    if self._direct_listing:
                        self._print_candidates_directly(line, cands)
                        self._matches = []
        try:
            return self._matches[state]
        except IndexError:
            return None

    def _candidate_body(self, line, cleaned):
        """Format candidate help in grammar order for LINE."""
        # Readline may alphabetize matches; restore grammar order for display.
        preferred = self.grammar.completion_candidates(
            line,
            self.role,
            self.names,
            self.services,
            self.local_services,
            trailing=bool(line) and line[-1:] in " \t",
            **self._completion_kwargs(),
        )
        if preferred:
            rank = {name: idx for idx, name in enumerate(preferred)}
            cleaned.sort(key=lambda item: (rank.get(item, 10**6), item.lower()))
        body = self.grammar.format_tab_candidates(
            line,
            cleaned,
            self.role,
            names=self.names,
            clients=self.clients,
        )
        return body

    def _print_candidates_directly(self, line, cands):
        """Print the candidate help and redraw the prompt (no display hook available)."""
        body = self._candidate_body(line, cands)
        if body:
            sys.stdout.write("\n%s\n\n%s%s" % (body, self.prompt, line))
            sys.stdout.flush()

    def display_matches(self, _substitution, matches, _longest):
        """Print candidates above the prompt; leave the buffer intact."""
        if readline is None:
            return
        cleaned = []
        for item in (self._listed if len(self._listed) == len(matches or []) else matches) or []:
            text = str(item).rstrip()
            if text:
                cleaned.append(text)
        if len(cleaned) <= 1:
            return
        line = readline.get_line_buffer() or ""
        key = (line, tuple(cleaned))
        if key == self._last_display_key:
            # Same line / same candidates: do not spam the list again.
            return
        self._last_display_key = key
        body = self._candidate_body(line, cleaned)
        if not body:
            return
        sys.stdout.write("\n")
        sys.stdout.write(body)
        if not body.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.write("\n")
        # Python's input()+readline often does not redisplay the prompt after a
        # custom completion display hook. Reprint prompt + exact buffer so the
        # operator can keep editing without flicker or buffer loss.
        sys.stdout.write(self.prompt)
        sys.stdout.write(line)
        sys.stdout.flush()

    def bind(self):
        if readline is None:
            return False
        backend = readline_backend()
        if backend == "libedit":
            self._direct_listing = True
        try:
            if backend == "libedit":
                # libedit/editline uses bind syntax, not GNU "tab: complete".
                # Without this, Tab inserts a literal tab and the incomplete
                # token is executed as a command (e.g. "statu" → Unknown).
                for stmt in (
                    "bind -e",
                    "bind '^I' rl_complete",
                    "bind '\\t' rl_complete",
                ):
                    try:
                        readline.parse_and_bind(stmt)
                    except Exception as exc:
                        _LOG.debug("readline binding %r unsupported (%s)", stmt, type(exc).__name__)
            else:
                # GNU Readline (and unknown backends that accept GNU syntax).
                for stmt in (
                    "set show-all-if-ambiguous on",
                    "set show-all-if-unmodified on",
                    "set page-completions off",
                    "set completion-query-items 999999",
                    "set bell-style none",
                    "set horizontal-scroll-mode off",
                    "tab: complete",
                ):
                    try:
                        readline.parse_and_bind(stmt)
                    except Exception as exc:
                        _LOG.debug("readline setting %r unsupported (%s)", stmt, type(exc).__name__)
                if backend == "unknown":
                    # Also attempt libedit Tab binding when detection is unsure.
                    for stmt in ("bind -e", "bind '^I' rl_complete"):
                        try:
                            readline.parse_and_bind(stmt)
                        except Exception as exc:
                            _LOG.debug("libedit fallback binding %r unsupported (%s)", stmt, type(exc).__name__)
            readline.set_completer(self.completer)
            readline.set_completer_delims(" \t")
            hook = getattr(readline, "set_completion_display_matches_hook", None)
            if hook is not None and not self._direct_listing:
                hook(self.display_matches)
        except Exception as exc:
            _LOG.debug("readline completion setup failed (%s); retrying minimal setup", type(exc).__name__)
            try:
                readline.set_completer(self.completer)
                readline.set_completer_delims(" \t")
                hook = getattr(readline, "set_completion_display_matches_hook", None)
                if hook is not None and not self._direct_listing:
                    hook(self.display_matches)
            except Exception as exc:
                _LOG.debug("minimal readline completion setup failed (%s)", type(exc).__name__)
                return False
        try:
            readline.clear_history()
        except Exception as exc:
            _LOG.debug("readline history reset unavailable (%s)", type(exc).__name__)
        try:
            readline.set_history_length(1000)
        except Exception as exc:
            _LOG.debug("readline history length unavailable (%s)", type(exc).__name__)
        return True


def _looks_secret(grammar, line):
    try:
        return grammar.looks_secret(line)
    except Exception as exc:
        _LOG.debug("secret history classification unavailable (%s)", type(exc).__name__)
        return True


# Set/unset resources are taken from the canonical command catalog so newly
# added resources cannot retain stale completion inventory in the same REPL.
_MUTATING_SYSTEM_PREFIXES = (
    ("system", "apply", "configuration"),
    ("system", "synchronize"),
    ("system", "restore"),
    ("system", "rollback"),
    ("system", "backup"),
    ("system", "update", "product"),
    ("system", "update", "engine"),
    ("system", "pause"),
    ("system", "resume"),
    ("system", "restart"),
    ("system", "autostart", "enable"),
    ("system", "autostart", "disable"),
    ("system", "uninstall"),
    ("system", "certificate", "issue"),
    ("system", "certificate", "import"),
    ("system", "certificate", "renew"),
)


def _should_refresh_inventory(tokens):
    if not tokens:
        return False
    tokens = [str(token).lower() for token in tokens]
    root = tokens[0]
    if root == "menu":
        return True
    if root in ("set", "unset"):
        return any(
            len(cmd["path"]) >= 2 and not cmd.get("hidden")
            and tuple(tokens[:2]) == tuple(cmd["path"][:2])
            for cmd in _load_grammar().CATALOG.COMMANDS
        )
    return any(tuple(tokens[:len(prefix)]) == prefix
               for prefix in _MUTATING_SYSTEM_PREFIXES)


def _refresh_editor_inventory(editor, frpctl_bin):
    """Reload completion inventory after a successful mutating command."""
    env = os.environ.copy()
    env.pop("FRP_CTL_GRAMMAR_PAYLOAD", None)
    env.pop("FRP_CTL_SOURCED", None)
    try:
        proc = subprocess.run(
            [frpctl_bin, "--print-grammar-payload"],
            env=env,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        # Completion is best-effort. Never trap the operator in a stale or
        # unresponsive snapshot after the mutation itself has completed.
        return False
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return False
    try:
        payload = json.loads(proc.stdout)
    except Exception:
        return False
    if not isinstance(payload, dict):
        return False
    editor.payload = payload
    editor.role = payload.get("role") or editor.role
    editor.names = payload.get("names") or []
    editor.clients = payload.get("clients") or []
    editor.services = payload.get("services") or {}
    editor.local_services = payload.get("local_services") or []
    editor.groups = payload.get("groups") or []
    editor.egress_profiles = payload.get("egress") or []
    editor.access_lists = payload.get("access_lists") or []
    editor.service_profiles = payload.get("service_profiles") or []
    editor.inventory = payload.get("inventory") or {}
    return True


def _new_failure_note() -> str:
    """Side channel the backend writes to when its failure already carries its own guidance."""
    try:
        handle, path = tempfile.mkstemp(prefix="drlink-repl-failure-")
        os.close(handle)
        return path
    except OSError:
        return ""


def _failure_note_reported(path: str) -> bool:
    try:
        return bool(path) and os.path.getsize(path) > 0
    except OSError:
        return False


def _drop_failure_note(path: str) -> bool:
    """Remove the per-command failure note; True only when a note file was actually removed."""
    if not path:
        return False
    try:
        os.unlink(path)
    except OSError:
        return False
    return True


def _needs_generic_failure_line(returncode, tokens, reported: bool = False) -> bool:
    """The generic block is for failures that explained nothing; reported failures already did."""
    if reported:
        return False
    return returncode not in (0, 130) and tokens[0] not in ("?", "help")


# Returning to the earlier state - configuration, service, connection - takes this long at most.
RECOVERY_SECONDS = 90


def _end_command(proc):
    """Interrupt the command like Ctrl+C in a shell and let every process of it finish its recovery.

    The first process ending says nothing about the others. Pressing Ctrl+C again ends them at once.
    """
    def send(number):
        try:
            os.killpg(proc.pid, number)
            return True
        except (ProcessLookupError, PermissionError):  # macOS: EPERM when only ended processes are left
            return False

    send(signal.SIGINT)
    started, told = time.monotonic(), False
    try:
        while time.monotonic() - started < RECOVERY_SECONDS:
            proc.poll()
            if not send(0):
                return
            if not told and time.monotonic() - started > 2:
                told = True
                sys.stderr.write("\nWaiting until the command has cleaned up. Press Ctrl+C again to end it at once.\n")
            time.sleep(0.05)
    except KeyboardInterrupt:
        sys.stderr.write("\nEnding the command now.\n")
    send(signal.SIGKILL)
    proc.wait()


def _run_backend(argv, env):
    # Isolate the command tree so Ctrl+C can cancel every descendant without
    # signalling the interactive CLI or other operator sessions.
    proc = subprocess.Popen(argv, env=env, start_new_session=True)
    try:
        proc.wait()
    except KeyboardInterrupt:
        _end_command(proc)
        sys.stderr.write("\nCommand interrupted. Check the current state before retrying.\n")
        return None
    return proc


def run_repl(frpctl_bin, payload):
    grammar = _load_grammar()
    editor = LineEditor(payload)
    editor.bind()
    if payload.get("inventory_warning"):
        sys.stderr.write(
            "WARNING: completion inventory could not be loaded; "
            "Tab candidates may be incomplete. Run: system diagnostics\n"
        )
    if payload.get("group_inventory_warning"):
        sys.stderr.write(
            "WARNING: Managed Host Group inventory unavailable; group Tab candidates "
            "are omitted. Run: system diagnostics\n"
        )
    hist = []
    while True:
        try:
            line = input(editor.prompt)
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print()
            continue
        # Any submitted line resets Tab duplicate-suppression state.
        editor._last_display_key = None
        stripped = line.strip()
        if not stripped:
            continue
        if _looks_secret(grammar, line):
            if readline is not None:
                try:
                    n = readline.get_current_history_length()
                    if n and readline.get_history_item(n) == line:
                        readline.remove_history_item(n - 1)
                except Exception as exc:
                    _LOG.debug("secret history entry removal failed (%s)", type(exc).__name__)
        else:
            hist.append(line)
            if readline is not None:
                try:
                    n = readline.get_current_history_length()
                    last = readline.get_history_item(n) if n else None
                    if last != line:
                        readline.add_history(line)
                except Exception as exc:
                    _LOG.debug("readline history update failed (%s)", type(exc).__name__)
        try:
            tokens = grammar.tokenize(line)
        except grammar.ParseError as exc:
            sys.stderr.write("ERROR: %s\n" % exc)
            continue
        if not tokens:
            continue
        if tokens[0].startswith("!") or tokens[0] in grammar.SHELL_REJECT:
            sys.stderr.write("ERROR: arbitrary shell execution is not allowed.\n")
            continue
        if tokens == ["exit"]:
            return 0
        if tokens == ["system", "history"]:
            if not hist:
                print("(no session history)")
            else:
                for idx, item in enumerate(hist, start=1):
                    print("%5s  %s" % (idx, item))
            continue
        env = os.environ.copy()
        env["FRP_CTL_REPL"] = "1"
        env.pop("FRP_CTL_GRAMMAR_PAYLOAD", None)  # as it was at the start; a host may have come or gone
        env.pop("FRP_CTL_SOURCED", None)
        env.pop("FRP_CTL_TEST_INPUT", None)
        note = _new_failure_note()
        if note:
            env["FRP_CTL_REPL_FAILURE_NOTE"] = note
        try:
            proc = _run_backend([frpctl_bin] + tokens, env=env)
        except OSError as exc:
            sys.stderr.write(
                "ERROR: could not run the Data Relay Link CLI backend: %s\n" % exc
            )
            continue
        finally:
            reported = _failure_note_reported(note)
            _drop_failure_note(note)
        if proc is None:
            continue
        # Successful uninstall of the active product role exits the REPL cleanly
        # before any deleted backend can be invoked again.
        if proc.returncode == 75:
            return 0
        if _should_refresh_inventory(tokens) and (proc.returncode == 0 or reported):
            if not _refresh_editor_inventory(editor, frpctl_bin):
                sys.stderr.write(
                    "WARNING: completion inventory may be stale because it could "
                    "not be refreshed. Run: system diagnostics\n"
                )
        if _needs_generic_failure_line(proc.returncode, tokens, reported):
            print()
            print("Command failed with exit code %s." % proc.returncode)
            print()
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        if readline is None:
            print("READLINE_UNAVAILABLE")
            return 1
        print("READLINE_OK")
        print("READLINE_BACKEND=%s" % readline_backend())
        return 0
    frpctl_bin = os.environ.get("FRPCTL_BIN") or "drlink"
    if "--frpctl" in argv:
        idx = argv.index("--frpctl")
        if idx + 1 < len(argv):
            frpctl_bin = argv[idx + 1]
    payload = {}
    raw = os.environ.get("FRP_CTL_GRAMMAR_PAYLOAD") or ""
    if "--payload-fd" in argv:
        # A pipe: the names of a large installation do not fit into one environment string.
        with os.fdopen(int(argv[argv.index("--payload-fd") + 1]), encoding="utf-8") as stream:
            raw = stream.read()
    if raw.strip():
        payload = json.loads(raw)
    elif not sys.stdin.isatty():
        incoming = sys.stdin.read()
        if incoming.strip():
            payload = json.loads(incoming)
    if readline is None:
        sys.stderr.write("ERROR: Python readline is unavailable.\n")
        return 2
    return run_repl(frpctl_bin, payload)


if __name__ == "__main__":
    raise SystemExit(main())
