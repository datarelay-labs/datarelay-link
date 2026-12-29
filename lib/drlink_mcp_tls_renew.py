#!/usr/bin/env python3
"""Oneshot MCP TLS renewal entrypoint for systemd timer."""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _load():
    here = Path(__file__).resolve().parent
    candidates = [here, Path("/usr/local/lib/drlink")]
    env = os.environ.get("DRLINK_TEST_ROOT")
    if env:
        candidates.insert(0, Path(env) / "usr/local/lib/drlink")
    for path in candidates:
        if (path / "drlink_mcp_tls.py").is_file():
            sys.path.insert(0, str(path))
            break
    import drlink_mcp_tls as mcp_tls  # noqa: E402
    from drlink_control_plane import ControlPlane  # noqa: E402

    return mcp_tls, ControlPlane


def main() -> int:
    mcp_tls, ControlPlane = _load()
    root = os.environ.get("DRLINK_TEST_ROOT") or None
    plane = ControlPlane(root)
    try:
        try:
            result = mcp_tls.renew_if_due(plane, root, reload=True)
        except (OSError, ValueError, TypeError, mcp_tls.McpTlsError) as exc:
            result = {"reason": "failed", "failure_class": "INVALID_ACTIVE_MATERIAL", "detail": str(exc)}
            sys.stdout.write("MCP TLS renewal: failed (invalid active certificate material)\n")
        reason = "renewed" if result.get("renewed") else result.get("reason") or "skipped"
        if result.get("failure_class"):
            reason += " (%s%s)" % (result["failure_class"], ": " + result["detail"] if result.get("detail") else "")
        sys.stdout.write("MCP TLS renewal: %s\n" % reason)
        web=mcp_tls.renew_remote_service_acme_if_due(plane)
        sys.stdout.write("Remote Service ACME renewal: renewed=%d failed=%d deferred=%d\n" %
                         (web["renewed"],web["failed"],web["deferred"]))
        try:
            mcp_tls.clear_left_dns_records(root)
            if mcp_tls.wildcard_missing(root):
                mcp_tls.obtain_wildcard(plane)
                web["renewed"]+=1
                sys.stdout.write("Wildcard certificate obtained.\n")
        except (OSError,ValueError,mcp_tls.McpTlsError) as exc:
            web["failed"]+=getattr(exc,"failure_class","")!="TLS_LOCK_TIMEOUT"
            sys.stdout.write("Wildcard certificate: %s\n" % exc)
        if web["renewed"]:
            import drlink_web_manager
            drlink_web_manager.sync(root)
        return 1 if result.get("reason") == "failed" or web["failed"] else 0
    finally:
        plane.close()


if __name__ == "__main__":
    raise SystemExit(main())
