#!/usr/bin/env python3
"""HSI publication suffix is separate from all existing control authorities."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_server_config as config
import frp_ctl_grammar as grammar


class PublicationDomainTests(unittest.TestCase):
    def test_old_control_host_helper_is_retired(self):
        self.assertFalse(hasattr(config, "access_host"))

    def test_dns_public_ip_comparison_uses_canonical_address(self):
        with mock.patch.object(config, "resolve_dns_addresses", return_value=(["2001:db8::1"], "")):
            result = config.assess_dns("web.example.com", "2001:DB8:0:0::1")
        self.assertEqual(result["status"], "READY", result)

    def test_config_and_public_grammar(self):
        cfg = {"public_ip":"192.0.2.8","public_hostname":"access.example.com",
               "bootstrap_hostname":"bootstrap.example.com",
               "allocator_public_url":"https://control.example.com:6099/enroll"}
        prior = dict(cfg)
        config.set_publication_domain(cfg,"WEB.Example.COM.")
        self.assertEqual(config.publication_domain(cfg),"web.example.com")
        self.assertEqual({k:v for k,v in cfg.items() if k != "publication_domain"},prior)
        self.assertEqual(config.set_publication_domain(cfg,""),"web.example.com")
        self.assertEqual(cfg,prior)
        for bad in ("https://example.com","*.example.com","192.0.2.8","localhost","host.local", "bad_domain"):
            with self.subTest(bad=bad), self.assertRaises(config.ConfigError) as caught:
                config.set_publication_domain(cfg,bad)
            self.assertIn("publication domain", str(caught.exception))
            self.assertNotIn("public hostname", str(caught.exception))
        self.assertEqual(cfg,prior)
        result=grammar.match(["set","server","publication-domain","web.example.com"],"server")
        self.assertEqual(result["action"],"set_server_publication_domain")
        self.assertEqual(grammar.match(["unset","server","publication-domain"],"server")["action"],
                         "unset_server_publication_domain")
        self.assertNotEqual(grammar.match(["set","server","publication-domain","web.example.com"],"agent")["status"],"ok")
        self.assertIn("publication-domain",grammar.completion_candidates("set server ","server",[],[],[]))

    def test_tool_uses_existing_config_and_does_not_change_authorities(self):
        with tempfile.TemporaryDirectory(prefix="drlink-domain-") as directory:
            root=Path(directory)
            path=root/"etc/drlink/config.json"
            path.parent.mkdir(parents=True)
            original={"role":"server","public_ip":"192.0.2.8",
                      "public_hostname":"access.example.com",
                      "allocator_public_url":"https://control.example.com:6099/enroll"}
            path.write_text(json.dumps(original))
            env=dict(os.environ,FRP_DEPLOY_TEST_ROOT=directory,PYTHONDONTWRITEBYTECODE="1")
            def call(*args):
                return subprocess.run([sys.executable,str(ROOT/"tools/frp-server-set"),"publication-domain",*args],
                    env=env,capture_output=True,text=True,timeout=10)
            result=call("Web.Example.COM")
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(path.read_text()),dict(original,publication_domain="web.example.com"))
            self.assertIn("No services were restarted",result.stdout)
            self.assertNotEqual(call("https://invalid.example").returncode,0)
            self.assertEqual(json.loads(path.read_text()),dict(original,publication_domain="web.example.com"))
            self.assertEqual(call("--unset").returncode,0)
            self.assertEqual(json.loads(path.read_text()),original)


if __name__ == "__main__":
    unittest.main()
