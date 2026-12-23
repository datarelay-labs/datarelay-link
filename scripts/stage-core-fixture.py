#!/usr/bin/env python3
"""Lay this checkout's Core out in a disposable root.

The Web installer refuses a host without a matching Core, so tests and the
private Web package check need one. Never point this at a real host root.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def stage(target: Path) -> None:
    if target.resolve() == Path("/"):
        raise SystemExit("refusing to stage a fixture over the host root")
    for raw in (ROOT / "lib/server-project-files.manifest").read_text(encoding="utf-8").splitlines():
        parts = raw.split()
        if len(parts) != 5 or parts[0] != "project" or not parts[1].startswith("usr/local/lib/drlink/"):
            continue
        destination = target / parts[1]
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / parts[3], destination)
    sys.path.insert(0, str(ROOT / "lib"))
    from drlink_control_plane import ControlPlane

    ControlPlane(str(target)).close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    stage(parser.parse_args().root)
