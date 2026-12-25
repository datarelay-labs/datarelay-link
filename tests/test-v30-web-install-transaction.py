#!/usr/bin/env python3
"""A Web install completes or leaves the previous Web and Core exactly as they were."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import drlink_console_install as subject
import drlink_control_db
from drlink_console_install import ConsoleInstaller, InstallError

HEAD = "a" * 40
UNIT = "etc/systemd/system/drlink-web.service"


class Systemd:
    """Remembers unit state the way systemctl reports it."""

    def __init__(self):
        self.active, self.enabled, self.calls, self.fail = False, False, [], set()

    def __call__(self, verb, *rest):
        self.calls.append((verb,) + rest)
        if verb in self.fail:
            return False
        if rest and rest[-1] == "drlink-web.service":
            if verb == "is-active":
                return self.active
            if verb == "is-enabled":
                return self.enabled
            if verb in ("start", "stop"):
                self.active = verb == "start"
            if verb in ("enable", "disable"):
                self.enabled = verb == "enable"
        return True


class Accounts:
    def __init__(self, present=False):
        self.present = present

    def __call__(self, action):
        if action != "exists":
            self.present = action == "create"
        return self.present


# SQLite makes these beside the database when anyone, even read-only, opens it.
SQLITE_FILES = ("var/lib/drlink/drlink.db-shm", "var/lib/drlink/drlink.db-wal")


def snapshot(root: Path, skip=("var/lib/drlink-console",)) -> dict:
    found = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if rel in SQLITE_FILES or any(rel == name or rel.startswith(name + "/") for name in skip):
            continue
        if path.is_symlink():
            found[rel] = ("link", os.readlink(path))
        elif path.is_dir():
            found[rel] = ("dir",)
        else:
            found[rel] = (path.stat().st_mode & 0o777, hashlib.sha256(path.read_bytes()).hexdigest())
    return found


def files(found: dict) -> dict:
    return {name: value for name, value in found.items() if value != ("dir",)}


class WebInstallTransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.TemporaryDirectory(prefix="drlink-web-txn-")
        cls.core = Path(cls.base.name, "core")
        subprocess.run([sys.executable, str(ROOT / "scripts/stage-core-fixture.py"), str(cls.core)], check=True)
        cls.package = Path(cls.base.name, "package")
        rows = [line.split() for line in (ROOT / subject.MANIFEST).read_text().splitlines()
                if line.strip() and not line.startswith("#")]
        cls.dests = [row[1] for row in rows]
        for name in ["VERSION", subject.MANIFEST] + [row[0] for row in rows]:
            (cls.package / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, cls.package / name)

    @classmethod
    def tearDownClass(cls):
        cls.base.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="drlink-web-txn-case-")
        self.root = Path(self.temp.name, "root")
        shutil.copytree(self.core, self.root)
        self.next = Path(self.temp.name, "package")
        shutil.copytree(self.package, self.next)
        self.systemd, self.accounts = Systemd(), Accounts()
        self.env = mock.patch.dict(os.environ, {
            "DRLINK_WEB_SOURCE_HEAD": HEAD, "DRLINK_WEB_SOURCE_REF": "v3-test", "DRLINK_WEB_BUNDLE_SHA256": "b" * 64})
        self.env.start()
        # Durability needs a real power cut to test; the waits only slow this down.
        self.sync = mock.patch.object(subject.os, "fsync")
        self.sync.start()
        self.core_only = snapshot(self.root)

    def tearDown(self):
        self.sync.stop()
        self.env.stop()
        self.temp.cleanup()

    def installer(self, healthy=True) -> ConsoleInstaller:
        item = ConsoleInstaller(str(self.root), systemctl=self.systemd, account_tool=self.accounts)
        item.healthy = lambda seconds=20: healthy
        return item

    def change_package(self) -> None:
        with open(self.next / "web/dist/styles.css", "a", encoding="utf-8") as handle:
            handle.write("/* next */\n")

    def assertRefused(self, text, installer=None):
        with self.assertRaises(InstallError) as caught:
            (installer or self.installer()).install(self.next)
        self.assertIn(text, str(caught.exception))
        self.assertFalse((self.root / subject.STATE / "journal.json").exists())

    # -- normal life -----------------------------------------------------

    def test_first_install_enables_and_starts(self):
        self.installer().install(self.next)
        for name in self.dests:
            self.assertTrue((self.root / name).is_file(), name)
        self.assertTrue(self.systemd.active and self.systemd.enabled and self.accounts.present)
        marker = json.loads((self.root / subject.MARKER).read_text())
        self.assertEqual((marker["source_head"], marker["source_ref"], marker["project_version"]),
                         (HEAD, "v3-test", "3.0.0"))
        after = snapshot(self.root)
        self.assertEqual({k: after[k] for k in self.core_only}, self.core_only, "Core changed")

    def test_upgrade_restarts_a_running_console_and_removes_obsolete_files(self):
        self.installer().install(self.next)
        manifest = self.next / subject.MANIFEST
        kept = [l for l in manifest.read_text().splitlines() if "favicon.svg" not in l]
        manifest.write_text("\n".join(kept) + "\n")
        self.change_package()
        self.systemd.calls.clear()
        self.installer().install(self.next)
        verbs = [c[0] for c in self.systemd.calls if c[-1] == "drlink-web.service"]
        self.assertLess(verbs.index("stop"), verbs.index("start"))
        self.assertFalse((self.root / "usr/local/share/drlink-web/favicon.svg").exists())
        self.assertIn("/* next */", (self.root / "usr/local/share/drlink-web/styles.css").read_text())

    def test_upgrade_keeps_a_stopped_disabled_console_stopped(self):
        self.installer().install(self.next)
        self.systemd.active = self.systemd.enabled = False
        self.change_package()
        self.installer().install(self.next)
        self.assertFalse(self.systemd.active or self.systemd.enabled)

    def test_uninstall_returns_to_core_only_and_repeats(self):
        self.installer().install(self.next)
        self.installer().uninstall(self.next)
        self.assertEqual(files(snapshot(self.root, skip=())), files(self.core_only))
        self.assertFalse(self.systemd.active or self.systemd.enabled or self.accounts.present)
        self.installer().uninstall(self.next)
        self.assertEqual(files(snapshot(self.root, skip=())), files(self.core_only))

    def test_the_socket_directory_of_systemd_goes_with_the_package(self):
        directory = self.root / "run/drlink-console"

        def listen():
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "core.sock").touch()

        self.installer().install(self.next)
        listen()
        self.change_package()
        self.installer().install(self.next)
        self.assertTrue((directory / "core.sock").exists())
        self.installer().uninstall(self.next)
        self.assertFalse(directory.exists())
        self.installer().install(self.next)
        listen()
        (directory / "other").touch()
        self.installer().uninstall(self.next)
        self.assertEqual([path.name for path in directory.iterdir()], ["other"])

    def test_uninstall_keeps_an_account_it_did_not_create(self):
        self.accounts.present = True
        self.installer().install(self.next)
        self.installer().uninstall(self.next)
        self.assertTrue(self.accounts.present)

    def test_uninstall_after_an_install_without_a_record(self):
        self.installer().install(self.next)
        shutil.rmtree(self.root / subject.STATE)
        self.installer().uninstall(self.next)
        self.assertEqual(files(snapshot(self.root, skip=())), files(self.core_only))

    # -- refusals happen before any change -------------------------------

    def refuse_unchanged(self, text):
        before = snapshot(self.root)
        self.assertRefused(text)
        self.assertEqual(snapshot(self.root), before)
        self.assertFalse(any(c[0] in ("stop", "start", "enable", "daemon-reload") for c in self.systemd.calls))
        self.assertFalse(self.accounts.present)

    def test_refuses_another_core_version(self):
        path = self.root / "usr/local/lib/drlink/release-manifest.json"
        data = json.loads(path.read_text())
        data["project_version"] = "2.4.0"
        path.write_text(json.dumps(data))
        self.refuse_unchanged("does not match installed Core 2.4.0")

    def test_refuses_missing_core(self):
        (self.root / subject.CORE_DB).unlink()
        self.refuse_unchanged("Core must be installed before")

    def test_refuses_core_without_a_needed_module(self):
        (self.root / "usr/local/lib/drlink/drlink_management_service.py").unlink()
        self.refuse_unchanged("no drlink_management_service module")

    def test_refuses_core_without_a_needed_function(self):
        path = self.root / "usr/local/lib/drlink/drlink_management_service.py"
        path.write_text(path.read_text().replace("class ManagementQueryService", "class Renamed"))
        self.refuse_unchanged("does not provide ManagementQueryService")

    def test_refuses_another_core_schema(self):
        path = self.root / "usr/local/lib/drlink/drlink_control_db.py"
        current = drlink_control_db.SCHEMA_VERSION
        text = path.read_text()
        other = text.replace("\nSCHEMA_VERSION = %d\n" % current, "\nSCHEMA_VERSION = %d\n" % (current + 1))
        self.assertNotEqual(other, text)
        path.write_text(other)
        self.refuse_unchanged("uses database schema %d" % (current + 1))

    def test_refuses_a_newer_database(self):
        conn = sqlite3.connect(self.root / subject.CORE_DB)
        columns = [r[1] for r in conn.execute("PRAGMA table_info(schema_migrations)")]
        conn.execute("INSERT INTO schema_migrations(%s) VALUES (%s)" % (
            ",".join(columns), ",".join("99" if c == "version" else "'x'" for c in columns)))
        conn.commit()
        conn.close()
        self.refuse_unchanged("schema 99 is newer")

    def test_refuses_a_damaged_package(self):
        for name in ("lib/drlink_web_service.py", "web/dist/app.js"):
            with self.subTest(name):
                original = (self.next / name).read_bytes()
                (self.next / name).unlink()
                self.refuse_unchanged("missing Web package file")
                (self.next / name).write_bytes(b"def (" if name.endswith(".py") else b"")
                self.refuse_unchanged("damaged Web package file")
                (self.next / name).write_bytes(original)

    def test_refuses_paths_outside_the_web_package(self):
        manifest = self.next / subject.MANIFEST
        original = manifest.read_text()
        for dest in ("usr/local/lib/drlink/drlink_control_db.py", "usr/local/lib/drlink/drlink_webhooks.py",
                     "usr/local/lib/drlink/drlink-webhook-delivery.py", "etc/passwd",
                     "usr/local/share/drlink-web/../../../../etc/passwd"):
            with self.subTest(dest):
                manifest.write_text(original + "VERSION %s 0644 static\n" % dest)
                self.refuse_unchanged("unsafe Web manifest path")

    def test_refuses_a_symlink_destination(self):
        outside = Path(self.temp.name, "outside.py")
        outside.write_text("untouched\n")
        (self.root / "usr/local/lib/drlink/drlink-web.py").symlink_to(outside)
        self.refuse_unchanged("symbolic link")
        self.assertEqual(outside.read_text(), "untouched\n")

    def test_refuses_without_a_supported_python(self):
        with mock.patch.object(subject, "PYTHONS", ("/nonexistent/python3",)):
            self.refuse_unchanged("needs Python 3.10")

    def test_refuses_without_source_identity(self):
        with mock.patch.dict(os.environ, {"DRLINK_WEB_SOURCE_HEAD": "", "DRLINK_WEB_SOURCE_REF": ""}):
            self.refuse_unchanged("exact source identity")

    def test_only_one_install_runs(self):
        with self.installer().lock():
            self.assertRefused("Another Web install")

    # -- failures restore ------------------------------------------------

    def test_failed_first_install_leaves_core_only(self):
        self.assertRefused("Previous Web state was restored", self.installer(healthy=False))
        self.assertEqual(snapshot(self.root), self.core_only)
        self.assertFalse(self.systemd.active or self.systemd.enabled or self.accounts.present)

    def test_replacement_and_health_failures_restore(self):
        self.installer().install(self.next)
        before = snapshot(self.root)
        record = (self.root / subject.STATE / "install.json").read_bytes()
        self.change_package()
        real = os.replace
        count = len(self.dests) + 1
        # First, early, middle and last replacement, then the health check.
        for failing in (0, 1, count // 2, count - 1, count):
            with self.subTest(step=failing):
                seen = []

                def replace(source, target):
                    # Journal and undo writes are not part of the counted steps.
                    if failing < count and str(source).endswith(subject.STAGED) and not seen_failure:
                        if len(seen) == failing:
                            seen_failure.append(1)
                            raise OSError(28, "No space left on device")
                        seen.append(target)
                    return real(source, target)

                seen_failure = []
                with mock.patch.object(subject.os, "replace", replace):
                    if failing == count:
                        self.assertRefused("not become healthy", self.installer(healthy=False))
                    else:
                        with self.assertRaises(OSError):
                            self.installer().install(self.next)
                self.assertEqual(snapshot(self.root), before)
                self.assertEqual((self.root / subject.STATE / "install.json").read_bytes(), record)
                self.assertTrue(self.systemd.active and self.systemd.enabled)

    def test_power_loss_is_undone_by_the_next_run(self):
        self.installer().install(self.next)
        before = snapshot(self.root)
        self.change_package()
        # No handler runs after a power loss: leave the journal in place.
        cut = self.installer()
        cut.recover = lambda: False
        cut.healthy = lambda seconds=20: False
        with self.assertRaises(InstallError):
            cut.install(self.next)
        self.assertNotEqual(snapshot(self.root), before)
        self.assertTrue(self.installer().recover())
        self.assertEqual(snapshot(self.root), before)
        self.assertFalse(self.installer().recover())
        self.installer().install(self.next)
        self.assertIn("/* next */", (self.root / "usr/local/share/drlink-web/styles.css").read_text())

    def test_a_strict_umask_leaves_the_pages_readable(self):
        entry = str(self.next / "lib/drlink_console_install.py")
        subprocess.run(["sh", "-c", 'umask 077; exec "$@"', "sh", sys.executable, entry, "install"], check=True,
                       env=dict(os.environ, DRLINK_WEB_INSTALL_ROOT=str(self.root)), stdout=subprocess.DEVNULL)
        pages = self.root / "usr/local/share/drlink-web"
        for path in [pages, *pages.rglob("*")]:
            self.assertEqual(path.stat().st_mode & 0o777, 0o755 if path.is_dir() else 0o644, path)

    def test_sigterm_restores(self):
        env = dict(os.environ, DRLINK_WEB_INSTALL_ROOT=str(self.root))
        entry = str(self.next / "lib/drlink_console_install.py")
        subprocess.run([sys.executable, entry, "install"], env=env, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        before = snapshot(self.root)
        self.change_package()
        # Hold the install open in the middle of the replacements.
        slow = ("import sys,time;sys.path.insert(0,%r);import drlink_console_install as m;r=m.os.replace;n=[]\n"
                "def f(a,b):\n r(a,b);n.append(1)\n if len(n)==6: print('READY',flush=True);time.sleep(30)\n"
                "m.os.replace=f;sys.exit(m.main(['install','--package',%r]))"
                % (str(self.next / "lib"), str(self.next)))
        proc = subprocess.Popen([sys.executable, "-c", slow], env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        self.assertEqual(proc.stdout.readline().strip(), "READY")
        self.assertNotEqual(snapshot(self.root), before)
        proc.send_signal(signal.SIGTERM)
        _, errors = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 1, errors)
        self.assertIn("Previous Web state was restored", errors)
        self.assertEqual(snapshot(self.root), before)

    # -- contracts -------------------------------------------------------

    def test_required_schema_is_the_core_schema(self):
        self.assertEqual(subject.CORE_SCHEMA_VERSION, drlink_control_db.SCHEMA_VERSION)

    def test_web_and_core_own_different_files(self):
        core = {line.split()[1] for line in (ROOT / "lib/server-project-files.manifest").read_text().splitlines()
                if len(line.split()) == 5 and not line.startswith("#")}
        self.assertFalse(core & set(self.dests))
        self.assertFalse([name for name in core if ConsoleInstaller.safe(name)])
        self.assertFalse([name for name in self.dests if not ConsoleInstaller.safe(name)])

    def test_other_interpreter_reaches_units_and_scripts(self):
        installer = self.installer()
        rows = installer.load_package(self.next)
        installer.use_python(rows, "/usr/bin/python3.11")
        for row in rows:
            if row["dest"].endswith(".service"):
                self.assertIn(b"ExecStart=/usr/bin/python3.11 ", row["data"])
            self.assertFalse(row["data"].startswith(b"#!/usr/bin/env python3\n"), row["dest"])


if __name__ == "__main__":
    unittest.main()
