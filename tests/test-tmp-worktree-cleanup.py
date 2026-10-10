#!/usr/bin/env python3
"""Isolated Git fixtures for the dev-drlink /tmp worktree cleanup contract."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "drlink_tmp_cleanup", ROOT / "tools/cleanup_tmp_worktrees.py"
)
assert spec and spec.loader
cleanup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cleanup)
installer_spec = importlib.util.spec_from_file_location(
    "drlink_tmp_installer", ROOT / "tools/install_tmp_worktree_cleanup.py"
)
assert installer_spec and installer_spec.loader
installer = importlib.util.module_from_spec(installer_spec)
installer_spec.loader.exec_module(installer)


def git(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True, capture_output=True, text=True,
    )
    return result.stdout.strip()


class TmpWorktreeCleanupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.owner = tempfile.TemporaryDirectory(prefix="drlink-worktree-cleanup-tests-")
        self.addCleanup(self.owner.cleanup)
        self.root = Path(self.owner.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.name", "Temp Fixture")
        git(self.repo, "config", "user.email", "fixture@example.test")
        (self.repo / "README").write_text("no production state\n")
        git(self.repo, "add", "README")
        git(self.repo, "commit", "-q", "-m", "fixture")
        self.remote_head = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", self.remote_head)
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.lock_dir = self.root / "state"
        self._counter = 0

    def make_checkout(self, *, age_hours: int = 80, name: str = "drlink-v3-fixture") -> Path:
        self._counter += 1
        path = self.tmp / ("%s-%02d" % (name, self._counter))
        git(self.repo, "worktree", "add", "-q", "--detach", str(path), "HEAD")
        self.age(path, age_hours)
        return path

    def age(self, path: Path, hours: int) -> None:
        when = time.time() - hours * 3600
        for file in (path, path / ".git"):
            os.utime(file, (when, when))
        for member in ("index", "logs/HEAD"):
            raw = git(path, "rev-parse", "--git-path", member)
            file = Path(raw)
            if not file.is_absolute():
                file = path / file
            if file.exists():
                os.utime(file, (when, when))

    def args(self, *, apply: bool = True, max_removals: int = 20):
        return type("Options", (), dict(
            repo=str(self.repo),
            tmp_root=str(self.tmp),
            lock_dir=str(self.lock_dir),
            min_age_hours=48,
            max_removals=max_removals,
            apply=apply,
        ))()

    def test_default_preview_does_not_remove_old_clean_remote_checkout(self):
        path = self.make_checkout()
        self.assertEqual(cleanup.run(self.args(apply=False)), 0)
        self.assertTrue(path.is_dir())
        self.assertEqual(cleanup.run(self.args(apply=True)), 0)
        self.assertFalse(path.exists())
        self.assertEqual(len(cleanup.worktrees(self.repo)), 1)

    def test_modified_generated_artifacts_preserved(self):
        path = self.make_checkout()
        # Even files that can be regenerated must not be destroyed by cron:
        # the current repo's work admission forbids automatic dirty cleanup.
        (path / "SHA256SUMS").write_text("generated digest in progress\n")
        self.age(path, 80)
        self.assertEqual(cleanup.run(self.args()), 0)
        self.assertTrue(path.is_dir())
        self.assertEqual((path / "SHA256SUMS").read_text(),
                         "generated digest in progress\n")

    def test_untracked_and_ignored_evidence_preserved(self):
        for ignored in (False, True):
            with self.subTest(ignored=ignored):
                path = self.make_checkout()
                if ignored:
                    (path / ".gitignore").write_text("proof.log\n")
                    # Record .gitignore in base/remote to keep checkout pristine
                    # except for a deliberate ignored proof file.
                    git(path, "add", ".gitignore")
                    git(path, "commit", "-q", "-m", "fixture-ignore")
                    git(self.repo, "update-ref", "refs/remotes/origin/main", git(path, "rev-parse", "HEAD"))
                    self.age(path, 80)
                    (path / "proof.log").write_text("keep provenance\n")
                else:
                    (path / "proof.log").write_text("keep evidence\n")
                self.age(path, 80)
                self.assertEqual(cleanup.run(self.args()), 0)
                self.assertTrue(path.is_dir())

    def test_recent_and_local_only_commits_preserved(self):
        recent = self.make_checkout(age_hours=1)
        old = self.make_checkout()
        git(old, "commit", "-q", "--allow-empty", "-m", "local-only")
        self.age(old, 80)
        self.assertEqual(cleanup.run(self.args()), 0)
        self.assertTrue(recent.exists())
        self.assertTrue(old.exists())

    def test_hidden_unpushed_reflog_commit_is_preserved(self):
        path = self.make_checkout()
        git(path, "commit", "-q", "--allow-empty", "-m", "unpublished-moment")
        unpublished = git(path, "rev-parse", "HEAD")
        git(path, "reset", "--hard", self.remote_head)
        self.age(path, 80)
        self.assertEqual(git(path, "rev-parse", "HEAD"), self.remote_head)
        self.assertIn(unpublished, git(path, "reflog", "show", "--format=%H", "HEAD"))
        self.assertEqual(cleanup.run(self.args()), 0)
        self.assertTrue(path.is_dir())

    def test_locked_and_non_disposable_paths_preserved(self):
        locked = self.make_checkout()
        git(self.repo, "worktree", "lock", str(locked), "--reason", "qualification")
        other = self.make_checkout(name="unrelated-checkout")
        self.assertEqual(cleanup.run(self.args()), 0)
        self.assertTrue(locked.exists())
        self.assertTrue(other.exists())

    def test_batch_limit_caps_deletion_of_clean_checkouts(self):
        paths = [self.make_checkout() for _ in range(3)]
        self.assertEqual(cleanup.run(self.args(max_removals=1)), 0)
        self.assertEqual(sum(not path.exists() for path in paths), 1)
        self.assertEqual(cleanup.run(self.args(max_removals=1)), 0)
        self.assertEqual(sum(not path.exists() for path in paths), 2)

    def test_active_process_and_batch_limit(self):
        a = self.make_checkout()
        b = self.make_checkout()
        proc = subprocess.Popen(["sleep", "30"], cwd=a)
        try:
            self.assertEqual(cleanup.run(self.args(max_removals=1)), 0)
            self.assertTrue(a.exists())
            self.assertFalse(b.exists())
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        self.assertEqual(cleanup.run(self.args()), 0)
        self.assertFalse(a.exists())

    def test_cron_install_preserves_unrelated_jobs_and_is_idempotent(self):
        preexisting = (
            "# BEGIN other-project\n"
            "15 18 * * * /usr/bin/python3 /home/aella/other.py\n"
            "# END other-project\n"
        )
        block = installer.cron_block(
            Path("/home/aella"), Path("/home/aella/datarelay-link-dev")
        )
        self.assertIn("35 18 * * *", block)
        self.assertIn("--min-age-hours 72 --max-removals 10 --apply", block)
        updated, changed = installer.with_block(preexisting, block)
        self.assertTrue(changed)
        self.assertTrue(updated.startswith(preexisting))
        self.assertEqual(updated.count(installer.START), 1)
        same, changed_again = installer.with_block(updated, block)
        self.assertFalse(changed_again)
        self.assertEqual(same, updated)

    def test_cron_conflicting_existing_policy_fails_closed(self):
        block = installer.cron_block(
            Path("/home/aella"), Path("/home/aella/datarelay-link-dev")
        )
        modified = block.replace("--max-removals 10", "--max-removals 90")
        with self.assertRaises(RuntimeError):
            installer.with_block(modified, block)
        with self.assertRaises(RuntimeError):
            installer.with_block(block + block, block)

    def test_unsupported_flags_fail_before_cleanup(self):
        a = self.make_checkout()
        opts = self.args()
        opts.min_age_hours = 0
        with self.assertRaises(ValueError):
            cleanup.run(opts)
        self.assertTrue(a.is_dir())


if __name__ == "__main__":
    unittest.main()
