#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
(cd "$ROOT/third_party/frp/v0.72.1" && sha256sum -c SHA256SUMS)
# The Windows archive holds the official frpc.exe and nothing that an Agent does not run.
python3 - "$ROOT/third_party/frp/v0.72.1" <<'PY'
import hashlib, json, pathlib, sys, zipfile
root = pathlib.Path(sys.argv[1])
row = next(r for r in json.loads((root / "QUALIFICATION.json").read_text())["supported_platforms"] if r["platform"] == "windows")
archive = zipfile.ZipFile(root / "binaries" / row["filename"])
names = {n.rsplit("/", 1)[-1]: n for n in archive.namelist()}
assert sorted(names) == ["LICENSE", "frpc.exe"], names
assert hashlib.sha256(archive.read(names["frpc.exe"])).hexdigest() == row["frpc_exe_sha256"]
assert archive.read(names["LICENSE"]) == (root / "LICENSE").read_bytes()
print("PASS WINDOWS_ARCHIVE_HOLDS_THE_OFFICIAL_CLIENT_ONLY")
PY
