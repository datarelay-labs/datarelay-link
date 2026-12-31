#!/usr/bin/env python3
"""Agent runtime sync must keep the saved customer proxy on the Link Control dial.

Real-host finding (ubuntu24, proxy-path Zero-Touch): the installer's shell
renderer wrote ``transport.proxyURL``, but the Agent runtime renderer
(drlink_v24_runtime.render_frpc_toml_text, run by the post-enrollment Remote
Service activation and by every later sync) rewrote frpc.toml without it, so
frpc dialed the FRP server directly while ``show proxy`` still reported the
customer proxy.  A saved customer proxy must never be silently dropped, and a
corrupt proxy store must fail closed instead of falling back to Direct.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "server"))

import drlink_agent_proxy as AP  # noqa: E402
import drlink_v24_runtime as runtime  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "runtime_allocator_fixture", ROOT / "tests" / "test-v24-runtime-allocator.py")
_fixture = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_fixture)

PROXY_URL = "http://alice:p%40ss@10.10.10.100:8080"
SERVICES = {"ssh": {"id": "ssh", "remote_port": 6003, "local_port": 22, "local_ip": "127.0.0.1"}}


def _save_proxy(tmp, url=PROXY_URL):
    p = Path(tmp, "etc/frp/agent-proxy.json")
    p.write_text(json.dumps({"version": 1, "url": url}), encoding="utf-8")
    os.chmod(p, 0o600)
    return p


class RenderTextTests(unittest.TestCase):
    def render(self, **kw):
        return runtime.render_frpc_toml_text(
            server="203.0.113.9", server_port=443, token="tok", host_id="h",
            services=SERVICES, **kw)

    def test_no_customer_proxy_renders_no_proxy_line(self):
        self.assertNotIn("proxyURL", self.render())

    def test_customer_proxy_renders_native_frp_proxy_line_before_proxies(self):
        cfg = AP.parse_proxy_url(PROXY_URL)
        text = self.render(customer_proxy=cfg)
        line = 'transport.proxyURL = "%s"' % PROXY_URL
        self.assertIn(line, text.splitlines())
        self.assertLess(text.index(line), text.index("[[proxies]]"))
        self.assertIn("transport.tls.enable = true", text)


class ApplyRuntimeProxyTests(unittest.TestCase):
    setUp = _fixture.RuntimeApplyRemoveTests.setUp
    tearDown = _fixture.RuntimeApplyRemoveTests.tearDown

    def toml(self):
        return Path(self.tmp, "etc/frp/frpc.toml").read_text(encoding="utf-8")

    def test_apply_keeps_saved_customer_proxy_in_frpc_toml(self):
        _save_proxy(self.tmp)
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)
        self.assertTrue(result["ok"], result)
        lines = self.toml().splitlines()
        self.assertIn('transport.proxyURL = "%s"' % PROXY_URL, lines)
        self.assertLess(lines.index('transport.proxyURL = "%s"' % PROXY_URL),
                        lines.index("[[proxies]]"))
        self.assertEqual(oct(os.stat(Path(self.tmp, "etc/frp/frpc.toml")).st_mode & 0o777), "0o600")

    def test_apply_without_saved_proxy_stays_direct(self):
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)
        self.assertTrue(result["ok"], result)
        self.assertNotIn("proxyURL", self.toml())

    def test_unset_proxy_removes_line_on_next_apply(self):
        store = _save_proxy(self.tmp)
        self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)["ok"])
        self.assertIn("proxyURL", self.toml())
        store.unlink()
        self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)["ok"])
        self.assertNotIn("proxyURL", self.toml())

    def test_corrupt_proxy_store_fails_closed_and_keeps_previous_config(self):
        _save_proxy(self.tmp)
        self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)["ok"])
        good = self.toml()
        Path(self.tmp, "etc/frp/agent-proxy.json").write_text("{not json", encoding="utf-8")
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)
        self.assertFalse(result["ok"], result)
        self.assertIn("proxy", result["error"].lower())
        self.assertEqual(self.toml(), good)
        self.assertIn("proxyURL", self.toml())

    def _assert_fail_closed_with_store(self, make_store):
        _save_proxy(self.tmp)
        self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)["ok"])
        good = self.toml()
        store = Path(self.tmp, "etc/frp/agent-proxy.json")
        store.unlink()
        make_store(store)
        result = runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)
        self.assertFalse(result["ok"], result)
        self.assertIn("proxy", result["error"].lower())
        self.assertEqual(self.toml(), good)
        self.assertIn("proxyURL", self.toml())

    def test_proxy_store_that_is_a_directory_fails_closed(self):
        self._assert_fail_closed_with_store(lambda store: store.mkdir())

    def test_proxy_store_that_is_a_dangling_symlink_fails_closed(self):
        self._assert_fail_closed_with_store(
            lambda store: store.symlink_to(Path(self.tmp, "etc/frp/does-not-exist")))

    def test_proxy_store_os_error_fails_closed_without_raising(self):
        from unittest import mock

        _save_proxy(self.tmp)
        self.assertTrue(runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)["ok"])
        good = self.toml()
        with mock.patch.object(AP, "load_proxy", side_effect=PermissionError("denied")):
            result = runtime.apply_agent_runtime(self.plane, root=self.tmp, force_reapply=True)
        self.assertFalse(result["ok"], result)
        self.assertIn("proxy", result["error"].lower())
        self.assertEqual(self.toml(), good)


if __name__ == "__main__":
    unittest.main()
