#!/usr/bin/env python3
"""Keep the R1 result's source commit explicitly attributable."""
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "8ef23914"
EXPECTED = "972562db724d1be07a8878324d6778507cb1e7febb5531961446ef00f18e1110"


def main():
    evidence = json.loads((ROOT / "experiments/r1-rust-egress-poc/evidence/order-python-rust.json").read_text())
    assert evidence["experiment_files_sha256"]["experiments/r1-rust-egress-poc/src/main.rs"] == EXPECTED
    readme = (ROOT / "experiments/r1-rust-egress-poc/README.md").read_text()
    assert COMMIT in readme and EXPECTED in readme
    source = subprocess.run(
        ["git", "show", COMMIT + ":experiments/r1-rust-egress-poc/src/main.rs"],
        cwd=ROOT, check=True, capture_output=True,
    ).stdout
    assert hashlib.sha256(source).hexdigest() == EXPECTED
    print("R1_EVIDENCE_SOURCE_COMMIT=PASS")


if __name__ == "__main__":
    main()
