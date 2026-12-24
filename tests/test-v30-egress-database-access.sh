#!/usr/bin/env bash
# The egress services may only read the control database. They must start and read it
# also when SQLite has removed its side files.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"; trap 'chmod -R u+rwX "$WORK"; rm -rf "$WORK"' EXIT
pass() { echo "PASS $1"; }; fail() { echo "FAIL $1" >&2; exit 1; }
DB="$WORK/db/drlink.db"; mkdir "$WORK/db" "$WORK/bin"
printf '#!/bin/sh\necho "$@" >>"%s/chown.log"\n' "$WORK" >"$WORK/bin/chown"; chmod +x "$WORK/bin/chown"
PYTHONPATH="$ROOT/lib" python3 - "$DB" <<'PY'
import sys, drlink_control_db as DB
from pathlib import Path
conn = DB.connect(Path(sys.argv[1])); DB.initialize(conn); conn.close()
PY
[[ "$(ls "$WORK/db")" == drlink.db ]] || fail "fixture: the side files are still there"
read_as_gateway() {
  chmod a-w "$WORK"/db/*; chmod 0550 "$WORK/db"; local rc=0
  PYTHONPATH="$ROOT/lib" python3 - "$DB" >"$WORK/read.txt" 2>&1 <<'PY' || rc=$?
import sys, drlink_control_db as DB
from pathlib import Path
DB.connect_read_only(Path(sys.argv[1])).execute("SELECT COUNT(*) FROM policy_rules").fetchone()
DB.connect(Path(sys.argv[1]), create=False).execute("SELECT COUNT(*) FROM policy_rules").fetchone()
PY
  chmod 0750 "$WORK/db"; chmod u+w "$WORK"/db/*; return $rc
}
[[ $EUID -eq 0 ]] || { read_as_gateway && fail "fixture: a reader can do without the side files"; }
prepare() { PATH="$WORK/bin:$PATH" bash -c "$(sed -n "s#^ExecStartPre=+/bin/sh -c '\(d=/var/lib/drlink/drlink.db;.*\)'\$#\1#p" "$1" | sed "s#/var/lib/drlink/drlink.db#$DB#")"; }
for unit in drlink-egress drlink-tcp-egress frp-egress-gateway; do
  file="$ROOT/server/$unit.service"
  grep -E '^(ReadOnly|ReadWrite)Paths=' "$file" | grep -qE 'db-(wal|shm)' && fail "$unit needs a side file to start"
  [[ "$(grep -n '^ExecStartPre=+' "$file" | cut -d: -f1)" -lt "$(grep -n '^ExecStart=' "$file" | cut -d: -f1)" ]] || fail "$unit has no preparation"
  rm -f "$DB-wal" "$DB-shm" "$WORK/chown.log"; prepare "$file"
  read_as_gateway || { cat "$WORK/read.txt" >&2; fail "$unit cannot read after the preparation"; }
  [[ "$(sort "$WORK/chown.log" | tr '\n' ' ')" == "root:drlink-egress $DB root:drlink-egress $DB-shm root:drlink-egress $DB-wal " ]] || fail "$unit grants"
done
pass "EGRESS_STARTS_WITHOUT_SIDE_FILES"
# Side files in use are never replaced: a writer keeps its data.
PYTHONPATH="$ROOT/lib" python3 - "$DB" "$ROOT" "$WORK" <<'PY' || fail "a file in use was replaced"
import os, re, subprocess, sys
from pathlib import Path
import drlink_control_db as DB
db, root, work = sys.argv[1:]
conn = DB.connect(Path(db)); conn.execute("INSERT INTO system_meta(key,value) VALUES('side-file-test','1')")
before = [os.stat(db + s).st_ino for s in ("-wal", "-shm")]
line = [l for l in open(root + "/server/drlink-egress.service") if l.startswith("ExecStartPre=+")][0]
script = re.search(r"-c '(.*)'$", line.strip()).group(1).replace("/var/lib/drlink/drlink.db", db)
subprocess.run(["/bin/sh", "-c", script], check=True, env=dict(os.environ, PATH=work + "/bin:" + os.environ["PATH"]))
assert before == [os.stat(db + s).st_ino for s in ("-wal", "-shm")]
assert DB.connect_read_only(Path(db)).execute("SELECT value FROM system_meta WHERE key='side-file-test'").fetchone()[0] == "1"
PY
pass "SIDE_FILES_IN_USE_KEPT"
# systemd before 231 has no "+" prefix; before 232 the sandbox lines are left out as well.
bash -c '. "$1/lib/frp-common.sh"; frp_systemd_supports_service_hardening() { return 1; }; frp_write_compatible_systemd_unit "$1/server/drlink-egress.service" "$2/old.service"' _ "$ROOT" "$WORK"
grep -qE '^ExecStartPre=\+|^ProtectSystem=' "$WORK/old.service" && fail "old systemd gets a new directive"
[[ "$(grep -c '^ExecStartPre=/bin/sh' "$WORK/old.service")" == 2 ]] || fail "old systemd lost the preparation"
pass "OLD_SYSTEMD_UNIT"

# The program directory of an earlier version, or of a strict umask, is opened for reading.
grant() {
  sed -n '/^frp_server_grant_program_dirs() {/,/^}/p' "$ROOT/install-server.sh" | sed 's/\${EUID} -eq 0/1 -eq 1/' >"$WORK/grant.sh"
  bash -c 'set -euo pipefail; . "$1/grant.sh"; T="$1/tree"; ACL="$2"
    getent() { :; }; frp_server_fs() { printf "%s%s" "$T" "$1"; }
    chgrp() { :; }
    setfacl() { [[ "$ACL" == yes ]] && touch "$3.ok"; }
    chmod() { [[ "$ACL" == broken ]] || touch "$2.ok"; }
    frp_service_user_can_traverse() { [[ "$2" == list && -e "$1.ok" ]]; }
    frp_server_grant_program_dirs' _ "$WORK" "$1"
}
mkdir -p "$WORK/tree/usr/local/lib/drlink/data/egress-recipes"
for how in yes no; do
  find "$WORK/tree" -name '*.ok' -delete; grant "$how" || fail "program directory is not opened (access list: $how)"
  [[ "$(find "$WORK/tree" -name '*.ok' | wc -l)" == 3 ]] || fail "a program directory was left out"
done
find "$WORK/tree" -name '*.ok' -delete
grant broken 2>"$WORK/grant.txt" && fail "an unreadable program directory is accepted"
grep -q 'drlink-egress cannot read' "$WORK/grant.txt" || fail "no reason for the unreadable directory"
pass "PROGRAM_DIRECTORY_READABLE"
