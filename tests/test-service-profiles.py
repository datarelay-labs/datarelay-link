#!/usr/bin/env python3
"""Unit coverage for Service Profiles helpers."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_prof():
    path = ROOT / "lib" / "frp_service_profiles.py"
    spec = importlib.util.spec_from_file_location("frp_service_profiles", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PROF = load_prof()


class ServiceProfilesTests(unittest.TestCase):
    def test_forbidden_fields_rejected(self):
        with self.assertRaises(PROF.ProfileError):
            PROF.reject_forbidden_fields({"remote_port": 6001})
        with self.assertRaises(PROF.ProfileError):
            PROF.reject_forbidden_fields({"client_id": "abc"})
        with self.assertRaises(PROF.ProfileError):
            PROF.reject_forbidden_fields({"access_list_id": "acl_1"})


if __name__ == "__main__":
    unittest.main()
