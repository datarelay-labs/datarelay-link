#!/usr/bin/env python3
"""HSI publication suffix is separate from all existing control authorities."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import frp_server_config as config
import frp_ctl_grammar as grammar


class PublicationDomainTests(unittest.TestCase):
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
        for bad in ("https://example.com","*.example.com","192.0.2.8","localhost","host.local"):
            with self.subTest(bad=bad), self.assertRaises(config.ConfigError):
                config.set_publication_domain(cfg,bad)
        self.assertEqual(cfg,prior)
        result=grammar.match(["set","server","publication-domain","web.example.com"],"server")
        self.assertEqual(result["action"],"set_server_publication_domain")
        self.assertEqual(grammar.match(["unset","server","publication-domain"],"server")["action"],
                         "unset_server_publication_domain")
        self.assertNotEqual(grammar.match(["set","server","publication-domain","web.example.com"],"agent")["status"],"ok")
        self.assertIn("publication-domain",grammar.completion_candidates("set server ","server",[],[],[]))

    def test_web_relay_pool_public_contract_and_atomic_tool(self):
        result=grammar.match(["set","server","web-relay-pool","18000","18009"],"server")
        self.assertEqual((result["action"],result["start"],result["end"]),
                         ("set_server_web_relay_pool",18000,18009))
        self.assertEqual(grammar.match(["unset","server","web-relay-pool"],"server")["action"],
                         "unset_server_web_relay_pool")
        self.assertIn("web-relay-pool",grammar.completion_candidates("set server ","server",[],[],[]))
        for bad in (["18000"],["18000","18001"],["x","18009"],["18009","18000"]):
            self.assertNotEqual(grammar.match(["set","server","web-relay-pool",*bad],"server")["status"],"ok")
        self.assertNotEqual(grammar.match(["set","server","web-relay-pool","18000","18009"],"agent")["status"],"ok")
        with tempfile.TemporaryDirectory(prefix="drlink-relay-pool-") as directory:
            root=Path(directory)
            path=root/"etc/drlink/config.json"
            path.parent.mkdir(parents=True)
            original={"role":"server","public_ip":"192.0.2.8"}
            path.write_text(json.dumps(original))
            env=dict(os.environ,FRP_DEPLOY_TEST_ROOT=directory,PYTHONDONTWRITEBYTECODE="1")
            def call(*args):
                return subprocess.run([sys.executable,str(ROOT/"tools/frp-server-set"),"web-relay-pool",*args],
                    env=env,capture_output=True,text=True,timeout=10)
            outcome=call("18000","18009")
            self.assertEqual(outcome.returncode,0,outcome.stderr)
            self.assertEqual(json.loads(path.read_text()),dict(original,web_relay_port_start=18000,web_relay_port_end=18009))
            self.assertIn("No listeners or services",outcome.stdout)
            before=path.read_bytes()
            self.assertNotEqual(call("6000","7000").returncode,0)
            self.assertEqual(path.read_bytes(),before)
            self.assertEqual(call("--unset").returncode,0)
            self.assertEqual(json.loads(path.read_text()),original)

    def test_public_pool_review_is_read_only_and_apply_rechecks_current_ownership(self):
        set_cmd=["set","server","web-relay-pool","18000","18009"]
        unset_cmd=["unset","server","web-relay-pool"]
        self.assertEqual(grammar.match(set_cmd+["review"],"server")["action"],"review_server_web_relay_pool")
        self.assertEqual(grammar.match(unset_cmd+["review"],"server")["action"],"review_unset_server_web_relay_pool")
        self.assertNotEqual(grammar.match(set_cmd+["review"],"agent")["status"],"ok")
        self.assertNotEqual(grammar.match(["unset","server","publication-domain","review"],"server")["status"],"ok")
        self.assertIn("review",grammar.completion_candidates(" ".join(set_cmd)+" ","server",[],[],[]))
        self.assertIn("review",grammar.completion_candidates(" ".join(unset_cmd)+" ","server",[],[],[]))
        with tempfile.TemporaryDirectory(prefix="drlink-relay-review-") as directory:
            root=Path(directory)
            config_file=root/"etc/drlink/config.json"
            config_file.parent.mkdir(parents=True)
            config_file.write_text('{"role":"server","public_ip":"192.0.2.8"}')
            registry=root/"var/lib/drlink/runtime/client-inventory.json"
            registry.parent.mkdir(parents=True)
            registry.write_text('{"clients":{},"reserved":[]}')
            env=dict(os.environ,FRP_CTL_TEST_ROOT=directory,FRP_DEPLOY_TEST_ROOT=directory,
                     FRP_CTL_BIN_DIR=str(ROOT/"tools"),PYTHONDONTWRITEBYTECODE="1")
            def call(command):
                return subprocess.run(["bash",str(ROOT/"tools/drlink"),*command],env=env,
                    text=True,capture_output=True,timeout=15)
            before=(config_file.read_bytes(),config_file.stat().st_ino,config_file.stat().st_mtime_ns)
            reviewed=call(set_cmd+["review"])
            self.assertEqual(reviewed.returncode,0,reviewed.stderr)
            self.assertEqual(json.loads(reviewed.stdout),{"state":"REVIEWED_ONLY","applied":False,
                "live_listener_proof":"NOT_TESTED","current_pool":None,"proposed_pool":[18000,18009]})
            self.assertEqual((config_file.read_bytes(),config_file.stat().st_ino,config_file.stat().st_mtime_ns),before)
            self.assertEqual(list(root.rglob("*.db")),[])
            registry.write_text('{"clients":{},"reserved":[18005]}')
            for args in (set_cmd+["review"],set_cmd):
                rejected=call(args)
                self.assertNotEqual(rejected.returncode,0)
                self.assertIn("existing public reservation",rejected.stdout+rejected.stderr)
                self.assertEqual(config_file.read_bytes(),before[0])
            registry.write_text('{"clients":{},"reserved":[]}')
            applied=call(set_cmd)
            self.assertEqual(applied.returncode,0,applied.stdout+applied.stderr)
            configured=config_file.read_bytes()
            pending_remove=call(unset_cmd+["review"])
            self.assertEqual(pending_remove.returncode,0,pending_remove.stderr)
            self.assertEqual(json.loads(pending_remove.stdout),{"state":"REVIEWED_ONLY","applied":False,
                "live_listener_proof":"NOT_TESTED","current_pool":[18000,18009],"proposed_pool":None})
            self.assertEqual(config_file.read_bytes(),configured)

    def test_internal_qualification_respects_public_inventory_outside_explicit_pool(self):
        from drlink_control_plane import ControlPlane
        from frp_control_locks import ExclusiveFileLock, lifecycle_lock_path
        with tempfile.TemporaryDirectory(prefix="drlink-qual-port-") as directory:
            root=Path(directory)
            path=root/"etc/drlink/config.json"
            path.parent.mkdir(parents=True)
            original={"role":"server","public_ip":"192.0.2.8","deployment_mode":"single443",
                      "web_relay_port_start":18000,"web_relay_port_end":18009}
            path.write_text(json.dumps(original))
            ControlPlane(directory).close()
            registry=root/"var/lib/drlink/runtime/client-inventory.json"
            registry.parent.mkdir(parents=True)
            registry.write_text(json.dumps({"clients":{},"reserved":[18480]}))
            proposed={**original,"web_relay_qualification_http_port":18480}
            with ExclusiveFileLock(lifecycle_lock_path(root)):
                with self.assertRaisesRegex(config.ConfigError,"existing public reservation"):
                    config.atomic_write_config(path,proposed)
                self.assertEqual(json.loads(path.read_text()),original)
                registry.write_text(json.dumps({"clients":{},"reserved":[]}))
                config.atomic_write_config(path,proposed)
                self.assertEqual(json.loads(path.read_text()),proposed)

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
