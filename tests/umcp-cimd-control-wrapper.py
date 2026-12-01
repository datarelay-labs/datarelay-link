#!/usr/bin/env python3
"""Test-only local HTTPS destination seam for Rust MCP CIMD integration tests."""
import os
import runpy
import socket
import ssl
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane  # noqa: E402

TEST_HOST = "cimd.test"
TEST_PEER = "1.1.1.1"
TEST_PORT = int(os.environ["DRLINK_UMCP_CIMD_TEST_PORT"])

_resolve = ControlPlane._cimd_resolve_validated_ips


def _resolve_for_test(self, hostname):
    if str(hostname).lower() == TEST_HOST:
        return [TEST_PEER]
    return _resolve(self, hostname)


ControlPlane._cimd_resolve_validated_ips = _resolve_for_test
ControlPlane._cimd_ssl_context = lambda self: ssl._create_unverified_context()

_connect = socket.create_connection


def _connect_for_test(address, *args, **kwargs):
    if address == (TEST_PEER, TEST_PORT):
        address = ("127.0.0.1", TEST_PORT)
    return _connect(address, *args, **kwargs)


socket.create_connection = _connect_for_test
runpy.run_path(str(ROOT / "lib/drlink_mcp_control.py"), run_name="__main__")
