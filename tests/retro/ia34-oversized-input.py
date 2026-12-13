#!/usr/bin/env python3
"""Retro-detection verifier for IA-34: an oversized ConfigurationBundle file is refused.

Written against the public reader only, so it runs on the commit before the fix (where the
size bound and its constant do not exist) and fails there by violating the invariant."""
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
from drlink_configuration_bundle import BundleError, read_bundle_from_path_or_stdin  # noqa: E402

LIMIT = 1024 * 1024
path = Path(tempfile.mkdtemp(prefix="retro-ia34-")) / "big.yaml"
path.write_text("#" * (LIMIT + 1), encoding="utf-8")
try:
    read_bundle_from_path_or_stdin(str(path))
except BundleError as exc:
    assert "too large" in str(exc), "refused for the wrong reason: %s" % exc
else:
    raise AssertionError("an oversized ConfigurationBundle file was accepted")
print("OK: oversized ConfigurationBundle input is refused")
