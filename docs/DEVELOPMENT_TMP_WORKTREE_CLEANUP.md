# Development /tmp worktree housekeeping

**Scope:** developer-created *Data Relay Link* detached Git worktrees under `/tmp/drlink-v3-*` and `/tmp/drlink-v300-*`. This does not clean arbitrary `/tmp` entries, production state, Git clones belonging to other projects, or standalone Git clones.

## Scheduled dev-drlink policy

- OS: `dev-drlink`, unprivileged `aella` cron, server timezone **UTC**.
- Run daily at **18:35 UTC (03:35 Asia/Seoul)**, separately from the existing Ubuntu-mirror standalone-clone cleanup at 18:15 UTC.
- Deletion **requires all**: registered detached worktree; owner matches `aella`; recognized `/tmp` checkout shape; Git worktree not locked/prunable/branched; at least **72 hours** old; **no tracked changes, untracked or ignored files**; detached HEAD reachable from a known remote-tracking ref; and no visible same-user process holds the checkout.
- Strict `git worktree remove` without `--force`, never `rm -rf`; at most **10 removals per day**. Uncommitted generated artifacts are preserved by automation even if they are rebuildable. Cleanup under `flock` rejects overlapping runs. Each path is checked twice.
- The standalone-clone `ubuntu-mirror-automation` cron task explicitly rejects linked worktrees, so the two tasks do not overlap.
- **Out of scope:** unpushed DRLink commits, active worktrees, dirty test files, stash, release evidence, user-created arbitrary folders, system cleaners, PRs/CI. An old worktree that is dirty or not remote-backed is intentionally retained for manual review.

The version-controlled implementation is `tools/cleanup_tmp_worktrees.py`; the installed standalone copy is `~/.local/bin/drlink-tmp-worktree-cleanup.py`. The cron entry calls the installed copy so moving a development branch does not break the schedule.

## Operator commands

```bash
# Read-only preview (default)
python3 ~/.local/bin/drlink-tmp-worktree-cleanup.py \
  --repo /home/aella/datarelay-link-dev --min-age-hours 72 --max-removals 10

# Manually execute the same safe scheduled policy
python3 ~/.local/bin/drlink-tmp-worktree-cleanup.py \
  --repo /home/aella/datarelay-link-dev --min-age-hours 72 --max-removals 10 --apply

# Confirm timer and execution evidence
crontab -l
systemctl is-active cron
tail -50 ~/.local/state/drlink-tmp-cleanup/cron.log
```

The cron job should run at **18:35 UTC** with a redirected persistent log at `~/.local/state/drlink-tmp-cleanup/cron.log`. The installer preserves unrelated crontab entries and records the previous crontab at `~/.local/state/drlink-tmp-cleanup/crontab.before-*.txt`.

**Regression:** `python3 tests/test-tmp-worktree-cleanup.py` covers preview/apply, active processes, 72-hour age, local-only HEAD, locked/branched worktrees, batch bounds, untracked files, ignored evidence, and dirty generated-artifact preservation. A successful isolated fixture test is not proof that a future scheduled run has occurred.
