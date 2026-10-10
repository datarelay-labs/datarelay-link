#!/usr/bin/env python3
"""Conservative maintenance of detached DRLink test checkouts; dry-run by default.

Never deletes arbitrary /tmp files, source changes, untracked/ignored evidence,
local-only commits, live/locked worktrees, or worktrees from another Git repo.
For ordinary developer-created test checkouts use git worktree remove after
source/qualification artifacts have been recorded outside the checkout.
"""
from __future__ import annotations

import argparse
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import time

MIN_AGE_HOURS = 48
MAX_REMOVALS = 20
# Only our known disposable *checkout* naming families, not test state dirs.
PREFIXES = ("drlink-v3-", "drlink-v300-")


def git(*args: str, cwd: Path, timeout: int = 30) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args], capture_output=True, timeout=timeout
    )


def worktrees(repo: Path) -> list[dict[str, object]]:
    result = git("worktree", "list", "--porcelain", "-z", cwd=repo)
    if result.returncode:
        raise RuntimeError("git worktree list failed: " + result.stderr.decode(errors="replace")[:240])
    entries: list[dict[str, object]] = []
    current: dict[str, object] = {}
    for raw in result.stdout.split(b"\0"):
        line = raw.decode("utf-8", "surrogateescape")
        if not line:
            if current:
                entries.append(current)
                current = {}
        elif line.startswith("worktree "):
            current["path"] = Path(line[9:])
        elif line.startswith("HEAD "):
            current["head"] = line[5:]
        elif line == "detached":
            current["detached"] = True
        elif line.startswith("locked") or line.startswith("prunable"):
            current["blocked"] = True
        elif line.startswith("branch "):
            current["branch"] = line[7:]
    if current:
        entries.append(current)
    return entries


def is_busy(candidate: Path) -> bool:
    """Check same-user process argv, cwd and file descriptors; fail closed."""
    prefix = os.fsencode(str(candidate) + "/")
    exact = os.fsencode(str(candidate))
    proc = Path("/proc")
    if not proc.is_dir():
        return True
    for entry in proc.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            uid = entry.stat().st_uid
        except (OSError, PermissionError):
            continue
        if uid != os.geteuid():
            continue
        for which in ("cwd", "exe"):
            try:
                target = os.fsencode(os.readlink(entry / which))
            except (OSError, PermissionError):
                continue
            if target == exact or target.startswith(prefix):
                return True
        try:
            arguments = (entry / "cmdline").read_bytes()
        except (OSError, PermissionError):
            arguments = b""
        if exact in arguments:
            return True
        try:
            descriptors = list((entry / "fd").iterdir())
        except (OSError, PermissionError):
            descriptors = []
        for descriptor in descriptors:
            try:
                target = os.fsencode(os.readlink(descriptor))
            except (OSError, PermissionError):
                continue
            if target == exact or target.startswith(prefix):
                return True
    return False


def safe_age_hours(path: Path, repo: Path, now: float) -> float:
    """Use newest checkout metadata, not merely the parent directory mtime."""
    stamps = [path.stat().st_mtime, (path / ".git").stat().st_mtime]
    # git status may rewrite the index during an inspection; using index
    # mtime would make a previously eligible checkout falsely "recent" on
    # the mandatory recheck and prevent every scheduled cleanup.
    for item in ("logs/HEAD",):
        result = git("rev-parse", "--git-path", item, cwd=path)
        if result.returncode:
            raise RuntimeError("checkout git metadata unavailable")
        metadata = Path(os.fsdecode(result.stdout).strip())
        if not metadata.is_absolute():
            metadata = path / metadata
        if metadata.exists():
            stamps.append(metadata.stat().st_mtime)
    return max(0.0, (now - max(stamps)) / 3600)


def remote_reachable(repo: Path, head: str, refs: list[str]) -> bool:
    # A detached-only/local commit may contain important unpushed work.
    # Ask Git once instead of spawning a merge-base process per remote ref.
    if not refs:
        return False
    result = git(
        "for-each-ref", "--contains", head, "--count=1",
        "--format=%(refname)", "refs/remotes", cwd=repo,
    )
    return result.returncode == 0 and bool(result.stdout.strip())


def examine(repo: Path, tmp: Path, entry: dict[str, object],
            now: float, min_hours: float, refs: list[str]) -> str:
    path = entry.get("path")
    if not isinstance(path, Path) or not path.is_absolute():
        return "invalid-path"
    if path == repo or path == tmp:
        return "active-or-temp-root"
    try:
        relative = path.relative_to(tmp)
    except ValueError:
        return "outside-temp-root"
    if not relative.parts or not relative.parts[0].startswith(PREFIXES):
        return "not-disposable-prefix"
    if len(relative.parts) > 2 or (len(relative.parts) == 2 and relative.parts[1] != "source"):
        return "not-recognized-checkout-shape"
    if entry.get("blocked") or not entry.get("detached") or entry.get("branch"):
        return "locked-or-branch"
    if path.is_symlink() or not path.is_dir() or (path / ".git").is_symlink():
        return "missing-or-aliased-path"
    if path.stat().st_uid != os.geteuid():
        return "different-owner"
    if safe_age_hours(path, repo, now) < min_hours:
        return "too-recent"
    status = git("status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching",
                 cwd=path)
    if status.returncode or status.stdout.strip():
        # Includes modified generated artifacts; they need explicit human disposal.
        return "dirty-untracked-or-ignored"
    head = entry.get("head")
    if not isinstance(head, str) or not remote_reachable(repo, head, refs):
        return "not-on-remote"
    # The current HEAD can be remote-backed while a previously checked-out
    # unpublished commit survives ONLY in this worktree's HEAD reflog.
    # Removing its worktree would discard that recovery handle.
    history = git("reflog", "show", "--format=%H", "HEAD", cwd=path)
    if history.returncode:
        return "reflog-unreadable"
    commits = {line.strip() for line in history.stdout.decode().splitlines() if line.strip()}
    if not commits or len(commits) > 100:
        return "reflog-empty-or-unbounded"
    if any(not remote_reachable(repo, commit, refs) for commit in commits):
        return "unpublished-worktree-reflog"
    if is_busy(path):
        return "process-in-use"
    return "eligible"


def run(args: argparse.Namespace) -> int:
    repo = Path(args.repo).absolute()
    tmp = Path(args.tmp_root).absolute()
    if not repo.is_dir() or repo.is_symlink() or not tmp.is_dir() or tmp.is_symlink():
        raise ValueError("repo and temp root must be real directories")
    top = git("rev-parse", "--show-toplevel", cwd=repo)
    if top.returncode or Path(os.fsdecode(top.stdout).strip()) != repo:
        raise ValueError("repo must be the exact registered Git checkout root")
    if args.min_age_hours < 24 or not 1 <= args.max_removals <= 100:
        raise ValueError("minimum age >=24 hours and max removals 1..100 required")

    lock_dir = Path(args.lock_dir).expanduser()
    lock_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if lock_dir.is_symlink():
        raise ValueError("cleanup lock dir cannot be a symlink")
    lock_fd = os.open(str(lock_dir / "run.lock"), os.O_RDWR | os.O_CREAT |
                      getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("SKIP already-running cleanup")
            return 0
        remote_refs = git("for-each-ref", "--format=%(refname)",
                          "refs/remotes", cwd=repo)
        if remote_refs.returncode:
            raise RuntimeError("cannot read remote-tracking references")
        refs = [
            ref for ref in remote_refs.stdout.decode().splitlines()
            if ref.startswith("refs/remotes/") and not ref.endswith("/HEAD")
        ]
        if not refs:
            raise RuntimeError("no remote-tracking refs; do not delete local-only history")
        now = time.time()
        eligible = 0
        removed = 0
        inspected = 0
        for entry in worktrees(repo):
            path = entry.get("path")
            if not isinstance(path, Path):
                continue
            try:
                result = examine(repo, tmp, entry, now, args.min_age_hours, refs)
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
                result = "inspection-error:" + type(exc).__name__
            if result == "outside-temp-root" or result == "not-disposable-prefix":
                continue
            inspected += 1
            if result != "eligible":
                print("PRESERVE", str(path), result, flush=True)
                continue
            eligible += 1
            if not args.apply:
                print("DRY_RUN_ELIGIBLE", str(path), flush=True)
                continue
            if removed >= args.max_removals:
                print("PRESERVE", str(path), "batch-limit", flush=True)
                continue
            # Re-check at the last possible moment. Never force-remove.
            try:
                again = examine(repo, tmp, entry, time.time(), args.min_age_hours, refs)
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
                again = "inspection-error:" + type(exc).__name__
            if again != "eligible":
                print("PRESERVE", str(path), "changed-during-run:" + again, flush=True)
                continue
            result = git("worktree", "remove", "--", str(path), cwd=repo, timeout=120)
            if result.returncode:
                print("PRESERVE", str(path), "git-remove-refused:" +
                      result.stderr.decode(errors="replace").strip()[:160], flush=True)
                continue
            removed += 1
            print("REMOVED", str(path), flush=True)
        print("SUMMARY mode=%s inspected=%d eligible=%d removed=%d" %
              ("apply" if args.apply else "dry-run", inspected, eligible, removed),
              flush=True)
        return 0
    finally:
        os.close(lock_fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="exact DRLink registered Git worktree")
    parser.add_argument("--tmp-root", default="/tmp")
    parser.add_argument("--lock-dir", default=str(Path.home() / ".local/state/drlink-tmp-cleanup"))
    parser.add_argument("--min-age-hours", type=float, default=MIN_AGE_HOURS)
    parser.add_argument("--max-removals", type=int, default=MAX_REMOVALS)
    parser.add_argument("--apply", action="store_true", help="otherwise only display eligible paths")
    args = parser.parse_args()
    try:
        return run(args)
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print("CLEANUP_BLOCKED", type(exc).__name__, str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
