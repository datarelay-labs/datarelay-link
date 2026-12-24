#!/usr/bin/env python3
"""Install, upgrade and remove the optional Data Relay Link Web package.

An install either completes or leaves the previous files, account and service
state in place. Everything that can be refused is checked before the first
change. A journal written before the first replacement lets the next run undo
an install that was cut off by a crash or power loss.

Runs on every Python that Core supports (3.7+), so an unsuitable host gets an
explanation instead of a syntax error.
"""
from __future__ import annotations

import argparse
import ast
import fcntl
import http.client
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

ACCOUNT = "drlink-console"
SERVICE = "drlink-web.service"
CORE_UNITS = ("drlink-console-core.socket", "drlink-console-core.service")
CORE_SOCKET = "/run/drlink-console/core.sock"
CORE_LIB = "usr/local/lib/drlink"
CORE_DB = "var/lib/drlink/drlink.db"
SHARE = "usr/local/share/drlink-web"
STATE = "var/lib/drlink-console"
STATIC = "usr/local/share/drlink-web/"
MARKER = SHARE + "/build.json"
MANIFEST = "lib/web-project-files.manifest"
# The Core schema this package was built for. A test keeps it equal to Core's.
CORE_SCHEMA_VERSION = 5
# Requires-Python of the pinned Foundation wheel.
MIN_PYTHON = (3, 10)
DEFAULT_PYTHON = "/usr/bin/python3"
PYTHONS = (DEFAULT_PYTHON,) + tuple("/usr/bin/python3.%d" % n for n in (14, 13, 12, 11, 10))
STAGED = ".drlink-console-new"


class InstallError(Exception):
    """A refusal or failure with an operator-readable reason."""


def _fsync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path: Path, data: bytes, mode: int) -> None:
    """Write durable bytes to a new file; never follow an existing name."""
    if path.is_symlink() or path.exists():
        path.unlink()
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fchmod(handle.fileno(), mode)
        os.fsync(handle.fileno())


def _json(value) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _top_level_names(tree: ast.Module):
    """Names a module defines, or None when a star import hides them."""
    names = set()
    pending = list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    return None
                names.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.For)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                names.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))
        for field in ("body", "orelse", "finalbody"):
            if isinstance(node, (ast.If, ast.Try, ast.For, ast.With)):
                pending.extend(getattr(node, field, []))
        if isinstance(node, ast.Try):
            for handler in node.handlers:
                pending.extend(handler.body)
    return names


class ConsoleInstaller:
    def __init__(self, root: str = "", systemctl=None, account_tool=None):
        self.live = not root
        self.root = Path(root or "/")
        self.state = self.root / STATE
        self.journal = self.state / "journal.json"
        self.record_path = self.state / "install.json"
        # None: this run must not touch services or accounts.
        self.systemctl = systemctl
        self.account_tool = account_tool
        self.restarted = True

    def at(self, rel: str) -> Path:
        return self.root / rel

    # -- shared state ----------------------------------------------------

    def lock(self):
        if self.state.is_symlink():
            raise InstallError("%s must not be a symbolic link." % self.state)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        handle = open(str(self.state / "lock"), "a")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            raise InstallError("Another Web install or uninstall is running.")
        return handle

    def record(self) -> dict:
        try:
            value = json.loads(self.record_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            raise InstallError("The Web install record %s is unreadable." % self.record_path)
        files = value.get("files") if isinstance(value, dict) else None
        if not isinstance(files, list) or not all(self.safe(name) for name in files):
            raise InstallError("The Web install record %s is invalid." % self.record_path)
        return value

    @staticmethod
    def safe(name) -> bool:
        """Only names this package may ever own; a record cannot widen that."""
        return (
            isinstance(name, str)
            and re.fullmatch(r"[A-Za-z0-9._/-]+", name) is not None
            and not any(part in ("", ".", "..") for part in name.split("/"))
            and (
                re.fullmatch(CORE_LIB + r"/(drlink[-_](web|console)([-_][a-z0-9_-]+)?\.py"
                             r"|drlink_foundation_security\.py"
                             r"|datarelay_onprem_security-[A-Za-z0-9._-]+\.whl)", name) is not None
                or re.fullmatch(r"usr/local/bin/drlink-web-[a-z-]+", name) is not None
                or re.fullmatch(r"etc/systemd/system/drlink-(web|console-core)\.(service|socket)", name) is not None
                or name.startswith(SHARE + "/")
            )
        )

    # -- package ---------------------------------------------------------

    def load_package(self, package: Path) -> list:
        manifest = package / MANIFEST
        if not manifest.is_file():
            raise InstallError("Web package manifest is missing.")
        rows, seen = [], set()
        for raw in manifest.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 4:
                raise InstallError("invalid Web manifest row: %s" % parts[0])
            src, dest, mode, kind = parts
            if src.startswith("/") or ".." in src.split("/") or not self.safe(dest):
                raise InstallError("unsafe Web manifest path: %s" % dest)
            if mode not in ("0644", "0755"):
                raise InstallError("unsupported Web manifest mode: %s" % mode)
            if kind not in ("python", "systemd", "static"):
                raise InstallError("unsupported Web manifest kind: %s" % kind)
            if dest in seen:
                raise InstallError("duplicate Web manifest path: %s" % dest)
            seen.add(dest)
            source = package / src
            if source.is_symlink() or not source.is_file():
                raise InstallError("missing Web package file: %s" % src)
            data = source.read_bytes()
            if kind == "python" and not src.endswith(".whl"):
                try:
                    compile(data, src, "exec", dont_inherit=True, flags=ast.PyCF_ONLY_AST)
                except (SyntaxError, ValueError):
                    raise InstallError("damaged Web package file: %s" % src)
            elif not data:
                raise InstallError("damaged Web package file: %s" % src)
            rows.append({"src": src, "dest": dest, "mode": int(mode, 8), "kind": kind, "data": data})
        if not rows:
            raise InstallError("Web package manifest is empty.")
        return rows

    @staticmethod
    def identity(package: Path) -> dict:
        ref = os.environ.get("DRLINK_WEB_SOURCE_REF", "")
        head = os.environ.get("DRLINK_WEB_SOURCE_HEAD", "")
        version = ""
        if (package / "VERSION").is_file():
            for line in (package / "VERSION").read_text(encoding="utf-8").splitlines():
                if line.startswith("PROJECT_VERSION="):
                    version = line.split("=", 1)[1].strip()
                    break
        if not head and (package / ".git").exists() and shutil.which("git"):
            proc = subprocess.run(
                ["git", "-C", str(package), "rev-parse", "HEAD"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True,
            )
            if proc.returncode == 0:
                head = proc.stdout.strip()
                ref = ref or head
        if not head and (package / "release-manifest.json").is_file():
            try:
                data = json.loads((package / "release-manifest.json").read_text(encoding="utf-8"))
            except ValueError:
                raise InstallError("Web package release-manifest.json is damaged.")
            ref = ref or str(data.get("immutable_source_ref") or data.get("git_ref") or "")
            head = str(data.get("source_head") or "")
            version = version or str(data.get("project_version") or "")
        if not re.fullmatch(r"[0-9a-fA-F]{40}", head) or not ref:
            raise InstallError("Web package exact source identity is unavailable.")
        if not version:
            raise InstallError("Web package version is unavailable.")
        return {
            "schema_version": 1,
            "project_version": version,
            "source_ref": ref,
            "source_head": head.lower(),
            "bundle_sha256": os.environ.get("DRLINK_WEB_BUNDLE_SHA256", ""),
        }

    # -- Core compatibility ----------------------------------------------

    def _core_tree(self, module: str) -> ast.Module:
        path = self.at(CORE_LIB) / (module + ".py")
        try:
            return ast.parse(path.read_bytes())
        except FileNotFoundError:
            raise InstallError(
                "Installed Core has no %s module. Update Core to the version of this Web package first." % module)
        except (SyntaxError, ValueError):
            raise InstallError("Installed Core module %s is damaged." % module)

    def check_core(self, rows: list, identity: dict) -> dict:
        db = self.at(CORE_DB)
        if not db.is_file():
            raise InstallError("Data Relay Link Core must be installed before the optional Web package.")
        try:
            core = json.loads((self.at(CORE_LIB) / "release-manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise InstallError("Installed Core version record is missing or damaged. Update Core first.")
        version = str(core.get("project_version") or "")
        if version != identity["project_version"]:
            raise InstallError(
                "Web package %s does not match installed Core %s. Install the Web package of the same version."
                % (identity["project_version"], version or "(unknown)"))

        schema = None
        for node in self._core_tree("drlink_control_db").body:
            if (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
                    and node.targets[0].id == "SCHEMA_VERSION"):
                schema = ast.literal_eval(node.value)
        if schema != CORE_SCHEMA_VERSION:
            raise InstallError("Installed Core uses database schema %s; this Web package needs %d."
                               % (schema, CORE_SCHEMA_VERSION))
        try:
            conn = sqlite3.connect("file:%s?mode=ro" % db, uri=True, timeout=10)
            try:
                current = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise InstallError("Core database schema cannot be read: %s" % exc)
        # An older database is migrated by Core itself on first open.
        if int(current or 0) > CORE_SCHEMA_VERSION:
            raise InstallError("Core database schema %s is newer than this Web package supports (%d)."
                               % (current, CORE_SCHEMA_VERSION))

        own = {Path(row["dest"]).stem for row in rows if row["dest"].startswith(CORE_LIB + "/")}
        needed = {}
        for row in rows:
            if row["kind"] != "python" or row["src"].endswith(".whl"):
                continue
            for node in ast.walk(ast.parse(row["data"])):
                if isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    needed.setdefault(node.module, set()).update(alias.name for alias in node.names)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        needed.setdefault(alias.name, set())
        for module in sorted(needed):
            if not re.match(r"(drlink|frp)_", module) or module in own:
                continue
            offered = _top_level_names(self._core_tree(module))
            missing = sorted(needed[module] - offered) if offered is not None else []
            if missing:
                raise InstallError("Installed Core module %s does not provide %s. Update Core first."
                                   % (module, ", ".join(missing)))
        return {"project_version": version, "source_head": str(core.get("source_head") or core.get("git_ref") or "")}

    @staticmethod
    def select_python() -> str:
        for candidate in PYTHONS:
            if not os.access(candidate, os.X_OK):
                continue
            proc = subprocess.run(
                [candidate, "-I", "-c", "import sys, ssl, sqlite3; sys.exit(sys.version_info < %r)" % (MIN_PYTHON,)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if proc.returncode == 0:
                return candidate
        raise InstallError("Web Management needs Python %d.%d or newer in /usr/bin. Core is unaffected." % MIN_PYTHON)

    @staticmethod
    def use_python(rows: list, python: str) -> None:
        if python == DEFAULT_PYTHON:
            return
        for row in rows:
            if row["kind"] == "systemd":
                row["data"] = row["data"].replace(
                    b"ExecStart=" + DEFAULT_PYTHON.encode() + b" ", b"ExecStart=" + python.encode() + b" ")
            elif row["data"].startswith(b"#!/usr/bin/env python3\n"):
                row["data"] = b"#!" + python.encode() + b"\n" + row["data"].split(b"\n", 1)[1]

    # -- transaction -----------------------------------------------------

    def _check_destination(self, rel: str) -> None:
        target = self.at(rel)
        for path in (target, target.parent, self.at(SHARE), self.at(CORE_LIB)):
            if path.is_symlink():
                raise InstallError("%s is a symbolic link; it will not be replaced." % path)
        if target.exists() and not target.is_file():
            raise InstallError("%s is not a regular file." % target)

    def _begin(self, paths: list, record: dict) -> dict:
        """Copy what will change and make the undo record durable."""
        backup = self.state / "backup"
        if backup.exists():
            shutil.rmtree(str(backup))
        backup.mkdir(mode=0o700)
        entries, dirs = [], []
        for index, rel in enumerate(paths):
            target = self.at(rel)
            entry = {"path": rel, "saved": None}
            if target.exists():
                entry["saved"] = str(index)
                entry["mode"] = target.stat().st_mode & 0o777
                _write(backup / str(index), target.read_bytes(), 0o600)
            entries.append(entry)
            parent = target.parent
            while not parent.exists():
                name = str(parent.relative_to(self.root))
                if name not in dirs:
                    dirs.append(name)
                parent = parent.parent
        _fsync_dir(backup)
        journal = {
            "schema_version": 1, "entries": entries,
            "dirs": sorted(dirs, key=lambda name: -name.count("/")),
            "account_absent": bool(self.account_tool and not self.account_tool("exists")),
            "service": self.service_state(),
            "record": record,
        }
        pending = self.state / "journal.new"
        _write(pending, _json(journal), 0o600)
        os.replace(str(pending), str(self.journal))
        _fsync_dir(self.state)
        return journal

    def _save_record(self, record: dict) -> None:
        if record:
            pending = self.state / "install.new"
            _write(pending, _json(record), 0o600)
            os.replace(str(pending), str(self.record_path))
        elif self.record_path.exists():
            self.record_path.unlink()
        _fsync_dir(self.state)

    def _commit(self) -> None:
        """Removing the journal is the one step that ends a transaction."""
        self.journal.unlink()
        _fsync_dir(self.state)
        shutil.rmtree(str(self.state / "backup"), ignore_errors=True)

    def _undo(self) -> None:
        journal = json.loads(self.journal.read_text(encoding="utf-8"))
        backup = self.state / "backup"
        self.stop()
        if journal.get("service", {}).get("known") and not journal["service"]["enabled"]:
            self._ctl("disable", SERVICE)
        for entry in journal["entries"]:
            if not self.safe(entry["path"]):
                raise InstallError("The interrupted install record is invalid.")
            target = self.at(entry["path"])
            staged = target.with_name("." + target.name + STAGED)
            if staged.is_symlink() or staged.exists():
                staged.unlink()
            if entry["saved"] is None:
                if target.exists():
                    target.unlink()
            else:
                _write(staged, (backup / entry["saved"]).read_bytes(), int(entry["mode"]))
                os.replace(str(staged), str(target))
        for name in journal["dirs"]:
            try:
                self.at(name).rmdir()
            except OSError:
                pass  # absent, or something else now lives there
        if journal.get("account_absent") and self.account_tool and self.account_tool("exists"):
            self.account_tool("remove")
        self.clear_socket()
        self._save_record(journal["record"])
        self._ctl("daemon-reload")
        if journal.get("service", {}).get("active"):
            self.restarted = self._ctl("start", SERVICE)
        self._commit()

    def recover(self) -> bool:
        """Undo an install that never committed."""
        if not self.journal.exists():
            return False
        signals = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
        signal.pthread_sigmask(signal.SIG_BLOCK, signals)
        try:
            self._undo()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise InstallError("An interrupted Web install could not be undone: %s" % exc)
        finally:
            signal.pthread_sigmask(signal.SIG_UNBLOCK, signals)
        return True

    # -- services --------------------------------------------------------

    def _ctl(self, *args) -> bool:
        return self.systemctl is None or self.systemctl(*args)

    def service_state(self) -> dict:
        if self.systemctl is None:
            return {"known": False, "active": False, "enabled": False}
        return {
            "known": True,
            "active": self.systemctl("is-active", "--quiet", SERVICE),
            "enabled": self.systemctl("is-enabled", "--quiet", SERVICE),
        }

    def stop(self) -> None:
        if self.systemctl is None:
            return
        self.systemctl("stop", SERVICE)
        for unit in CORE_UNITS:
            self.systemctl("stop", unit)
            # A broken build may have used up systemd's start limit.
            self.systemctl("reset-failed", unit)
        self.systemctl("reset-failed", SERVICE)
        if self.systemctl("is-active", "--quiet", SERVICE):
            raise InstallError("Web Management did not stop.")

    def clear_socket(self) -> None:
        """systemd creates the socket's directory but never removes it."""
        if self.at("etc/systemd/system/drlink-console-core.socket").exists():
            return
        sock = self.at(CORE_SOCKET.lstrip("/"))
        try:
            sock.unlink()
        except OSError:
            pass
        try:
            sock.parent.rmdir()
        except OSError:
            pass  # absent, or something else lives there

    def healthy(self, seconds: float = 20) -> bool:
        """The frontend stays up and the Core process answers a request."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            conn = http.client.HTTPConnection("drlink-console", timeout=5)
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                conn.sock.settimeout(5)
                conn.sock.connect(str(self.at(CORE_SOCKET.lstrip("/"))))
                conn.request("GET", "/healthz", headers={
                    "X-Drlink-Console-Peer": "127.0.0.1", "X-Drlink-Console-Tls": "0"})
                # A management ACL may answer 403; that is a working Core process.
                if conn.getresponse().status < 500 and self.systemctl("is-active", "--quiet", SERVICE):
                    return True
            except (OSError, http.client.HTTPException):
                pass
            finally:
                conn.close()
            time.sleep(0.5)
        return False

    # -- operations ------------------------------------------------------

    def install(self, package: Path) -> dict:
        with self.lock():
            if self.recover():
                print("INTERRUPTED_WEB_INSTALL=ROLLED_BACK")
            rows = self.load_package(package)
            identity = self.identity(package)
            core = self.check_core(rows, identity)
            self.use_python(rows, self.select_python())
            rows.append({"dest": MARKER, "mode": 0o644, "data": _json(identity)})
            previous = self.record()
            names = [row["dest"] for row in rows]
            obsolete = [name for name in previous.get("files", []) if name not in names]
            for name in names + obsolete:
                self._check_destination(name)
            first = not self.at("etc/systemd/system/" + SERVICE).exists()

            journal = self._begin(names + obsolete, previous)
            try:
                staged = []
                for row in rows:
                    target = self.at(row["dest"])
                    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    if row["dest"].startswith(STATIC):
                        # The console account reads these, also after a strict umask.
                        for folder in (self.at(STATIC), target.parent):
                            folder.chmod(0o755)
                    new = target.with_name("." + target.name + STAGED)
                    _write(new, row["data"], row["mode"])
                    staged.append((new, target))
                if journal["account_absent"]:
                    self.account_tool("create")
                if journal["service"]["active"]:
                    self.stop()
                for new, target in staged:
                    os.replace(str(new), str(target))
                for name in obsolete:
                    if self.at(name).exists():
                        self.at(name).unlink()
                for parent in {target.parent for _, target in staged}:
                    _fsync_dir(parent)
                if not self._ctl("daemon-reload"):
                    raise InstallError("systemd did not accept the Web units.")
                if first and not self._ctl("enable", SERVICE):
                    raise InstallError("Web Management could not be enabled.")
                # An upgrade keeps a deliberately stopped console stopped.
                if self.systemctl is not None and (first or journal["service"]["active"]):
                    if not self.systemctl("start", SERVICE) or not self.healthy():
                        raise InstallError("Web Management did not become healthy after the change.")
                record = {
                    "schema_version": 1, "files": names, "web": identity, "core": core,
                    "account_created": bool(journal["account_absent"] or previous.get("account_created")),
                }
                self._save_record(record)
            except BaseException as exc:
                self.recover()
                if isinstance(exc, InstallError):
                    raise InstallError("%s Previous Web state was restored%s." % (
                        exc, "" if self.restarted else ", but %s did not start again" % SERVICE))
                raise
            self._commit()
            return record

    def uninstall(self, package: Path) -> None:
        with self.lock():
            self.recover()
            record = self.record()
            names = list(record.get("files", []))
            # Packages before the install record, or a damaged one, still list
            # their files in the manifest beside the uninstaller.
            if (package / MANIFEST).is_file():
                names += [row.split()[1] for row in (package / MANIFEST).read_text(encoding="utf-8").splitlines()
                          if len(row.split()) == 4 and not row.startswith("#")]
            self._ctl("disable", SERVICE)
            self.stop()
            for name in dict.fromkeys(names):
                if not self.safe(name):
                    raise InstallError("unsafe Web manifest path: %s" % name)
                target = self.at(name)
                if target.is_symlink() or target.is_file():
                    target.unlink()
            share = self.at(SHARE)
            if share.is_symlink():
                share.unlink()
            elif share.exists():
                shutil.rmtree(str(share))
            self._ctl("daemon-reload")
            self.clear_socket()
            if record.get("account_created") and self.account_tool and self.account_tool("exists"):
                self.account_tool("remove")
            # Last: until here an interrupted uninstall can simply be repeated.
            shutil.rmtree(str(self.state))


def _systemctl(*args) -> bool:
    proc = subprocess.run(["systemctl"] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, timeout=120)
    if proc.returncode and args[0] not in ("is-active", "is-enabled", "stop", "disable", "reset-failed"):
        sys.stderr.write(proc.stderr)
    return proc.returncode == 0


def _account(action: str) -> bool:
    if action == "exists":
        return subprocess.run(["getent", "passwd", ACCOUNT], stdout=subprocess.DEVNULL).returncode == 0
    if action == "remove":
        return subprocess.run(["userdel", ACCOUNT], stderr=subprocess.DEVNULL).returncode == 0
    proc = subprocess.run([
        "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
        "--shell", "/sbin/nologin", "--comment", "Data Relay Link Web Management", ACCOUNT,
    ])
    if proc.returncode:
        raise InstallError("The %s account could not be created." % ACCOUNT)
    return True


def _interrupted(signum, _frame):
    raise InstallError("Interrupted by signal %d." % signum)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Data Relay Link optional Web package")
    parser.add_argument("action", choices=("install", "uninstall"))
    parser.add_argument("--package", default=str(Path(__file__).resolve().parent.parent))
    args = parser.parse_args(argv)
    root = os.environ.get("DRLINK_WEB_INSTALL_ROOT", "")
    if not root and os.geteuid() != 0:
        print("ERROR: %s-web.sh requires root." % args.action, file=sys.stderr)
        return 2
    skip = os.environ.get("DRLINK_WEB_INSTALL_SKIP_SYSTEMD", "0") == "1"
    systemd = not root and not skip and shutil.which("systemctl") is not None
    installer = ConsoleInstaller(
        root, systemctl=_systemctl if systemd else None, account_tool=None if root else _account)
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, _interrupted)
    try:
        if args.action == "uninstall":
            installer.uninstall(Path(args.package))
            # Operator/MFA records and /var/lib/drlink/web-auth.key belong to Core.
            print("DRLINK_WEB_UNINSTALL=PASS")
            print("CORE_STATE_PRESERVED=YES")
            return 0
        record = installer.install(Path(args.package))
    except (InstallError, OSError, subprocess.SubprocessError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 1
    if record["core"]["source_head"].lower() != record["web"]["source_head"]:
        print("WARNING: Web and Core have the same version but were built from different commits.", file=sys.stderr)
    print("DRLINK_WEB_INSTALL=PASS")
    print("LISTEN_DEFAULT=127.0.0.1:8741")
    print("FIRST_ADMIN_BOOTSTRAP=/usr/local/bin/drlink-web-bootstrap")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
