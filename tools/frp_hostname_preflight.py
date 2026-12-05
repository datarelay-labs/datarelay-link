#!/usr/bin/env python3
"""Read-only upgrade preflight for legacy .local/localhost service hostnames."""
from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path
from urllib.parse import quote


def count_legacy_rows(db_path: Path) -> int:
    uri = "file:" + quote(str(db_path.resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=2)
    try:
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        total = 0
        for table in ("published_services", "agent_remote_services"):
            if table not in tables:
                continue
            columns = {row[1] for row in conn.execute("PRAGMA table_info(%s)" % table)}
            if "public_hostname" not in columns:
                continue
            total += int(conn.execute(
                "SELECT COUNT(*) FROM %s WHERE lower(rtrim(public_hostname, '.')) = 'localhost' "
                "OR lower(rtrim(public_hostname, '.')) LIKE '%%.localhost' "
                "OR lower(rtrim(public_hostname, '.')) LIKE '%%.local'" % table
            ).fetchone()[0])
        return total
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    args = parser.parse_args()
    if not args.db.exists():
        print("HOSTNAME_POLICY_PREFLIGHT=NOT_APPLICABLE (database absent)")
        return 0
    try:
        count = count_legacy_rows(args.db)
    except (OSError, sqlite3.Error) as exc:
        print("HOSTNAME_POLICY_PREFLIGHT=WARNING database unreadable (%s)" %
              type(exc).__name__)
        return 0
    if count:
        print("HOSTNAME_POLICY_PREFLIGHT=WARNING legacy_local_rows=%d; review DNS/TLS before migration; rows preserved" % count)
    else:
        print("HOSTNAME_POLICY_PREFLIGHT=PASS legacy_local_rows=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
