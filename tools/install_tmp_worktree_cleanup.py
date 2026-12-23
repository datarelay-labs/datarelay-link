#!/usr/bin/env python3
"""Install the unprivileged DRLink detached-worktree cron, preserving other jobs."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

START = "# BEGIN datarelay-link tmp-worktree-cleanup"
END = "# END datarelay-link tmp-worktree-cleanup"


def existing_crontab() -> str:
    result = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    if result.returncode == 0:
        return result.stdout
    if result.returncode == 1 and "no crontab for" in result.stderr.lower():
        return ""
    raise RuntimeError("Unable to read existing user crontab: " + result.stderr.strip())


def cron_block(home: Path, primary: Path) -> str:
    installed = home / ".local/bin/drlink-tmp-worktree-cleanup.py"
    output = home / ".local/state/drlink-tmp-cleanup/cron.log"
    if any(" " in str(p) or "\n" in str(p) for p in (installed, primary, output)):
        raise ValueError("Cron paths must have no whitespace.")
    # dev-drlink system timezone is UTC; 18:35 UTC == 03:35 KST.
    line = ("35 18 * * * /usr/bin/python3 %s --repo %s --tmp-root /tmp "
            "--min-age-hours 72 --max-removals 10 --apply >> %s 2>&1" %
            (installed, primary, output))
    return START + "\n" + line + "\n" + END + "\n"


def with_block(existing: str, block: str) -> tuple[str, bool]:
    starts = existing.count(START)
    ends = existing.count(END)
    if starts != ends or starts > 1:
        raise RuntimeError("Conflicting cleanup marker; preserve existing crontab.")
    if starts:
        if block.strip() not in existing:
            raise RuntimeError("Cleanup entry already installed with differing configuration.")
        return existing, False
    text = existing.rstrip("\n") + ("\n" if existing.strip() else "")
    return text + block, True


def install(source: Path, primary: Path, *, apply: bool) -> int:
    home = Path.home()
    target = home / ".local/bin/drlink-tmp-worktree-cleanup.py"
    state = home / ".local/state/drlink-tmp-cleanup"
    if not source.is_file() or source.is_symlink():
        raise ValueError("Cleanup source is missing or aliased.")
    if not primary.is_dir() or primary.is_symlink():
        raise ValueError("Stable Git repository must exist.")
    git = subprocess.run(
        ["git", "-C", str(primary), "rev-parse", "--show-toplevel"],
        capture_output=True, text=True,
    )
    if git.returncode or git.stdout.strip() != str(primary):
        raise ValueError("Stable repository path is not a Git worktree root.")
    before = existing_crontab()
    block = cron_block(home, primary)
    updated, changed = with_block(before, block)
    print("INSTALL_PREVIEW changed=%s apply=%s" % (changed, apply))
    print(block, end="")
    if not apply:
        return 0
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if state.is_symlink():
        raise ValueError("Unsafe cleanup state directory.")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink() or target.parent.is_symlink():
        raise ValueError("Unsafe cleanup install target.")
    fd, temporary = tempfile.mkstemp(dir=str(target.parent), prefix=".drlink-cleanup-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(source.read_bytes())
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o755)
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    # Back up every actual crontab mutation, including unrelated entries.
    if changed:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = state / ("crontab.before-" + stamp + ".txt")
        backup.write_text(before, encoding="utf-8")
        backup.chmod(0o600)
        installed = subprocess.run(
            ["crontab", "-"], input=updated, text=True, capture_output=True,
        )
        if installed.returncode:
            raise RuntimeError("crontab install failed: " + installed.stderr.strip())
    after = existing_crontab()
    if after != updated:
        raise RuntimeError("Installed crontab does not match expected contents.")
    print("INSTALL_VERIFIED changed=%s script=%s" % (changed, target))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--primary-repo", type=Path, default=Path("/home/aella/datarelay-link-dev")
    )
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        return install(Path(__file__).with_name("cleanup_tmp_worktrees.py"),
                       args.primary_repo, apply=args.apply)
    except (OSError, RuntimeError, ValueError) as exc:
        print("INSTALL_BLOCKED %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
