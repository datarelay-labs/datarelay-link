#!/usr/bin/env python3
"""Process-level regression: unrelated proxy edits preserve live children."""
import os
import json
import time
from unittest.mock import patch
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lib'))
from drlink_frpc_supervisor import Supervisor, split_config, live_status, private_write

HEADER='serverAddr = "localhost"\nauth.token = "test-only"\n'
def proxy(name, port):
    return '\n[[proxies]]\nname = "%s"\ntype = "tcp"\nlocalPort = 1\nremotePort = %d\n' % (name, port)

class Isolation(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.config=self.root/'frpc.toml'
        # A genuine long-lived child, not a mocked restart counter.
        self.binary=self.root/'child'
        self.binary.write_text('#!/usr/bin/env python3\nimport time\nprint("login to server success",flush=True)\ntime.sleep(60)\n')
        self.binary.chmod(0o700)
        self.s=Supervisor(self.config, self.root/'runtime', str(self.binary));self.addCleanup(self.s.close)
    def apply(self, text):
        self.config.write_text(text);self.s.reconcile()
    def test_unrelated_create_disable_enable_delete_keeps_original_pid(self):
        base=HEADER+proxy('original',6000); self.apply(base)
        pid=self.s.children['original'].process.pid
        for text in (base+proxy('second',6001),base,base+proxy('second',6001),base):
            self.apply(text)
            self.assertEqual(self.s.children['original'].process.pid,pid)
            self.assertIsNone(self.s.children['original'].process.poll())
    def test_retirement_guard_stops_exact_child_and_blocks_stale_config_replay(self):
        import drlink_frpc_supervisor as supervisor
        name="one-aaaaaaaa-rs-portal"
        sibling="one-aaaaaaaa-rs-other"
        base=HEADER+proxy(name,6000).replace("localPort = 1",'localIP = "127.0.0.1"\nlocalPort = 1')
        base+=proxy(sibling,6001).replace("localPort = 1",'localIP = "127.0.0.1"\nlocalPort = 1')
        self.apply(base)
        old=self.s.children[name].process
        keep=self.s.children[sibling].process
        intent={"name":"portal","proxy_name":name,"target_host":"127.0.0.1","target_port":1,"port":6000}
        records={"portal":{"intent":intent}}
        with patch.object(supervisor,"installed_port_retirement_records",return_value=records):
            # DB guard is observed even when the old TOML remains on disk.
            self.s.reconcile()
            self.assertIsNotNone(old.poll())
            self.assertEqual(set(self.s.children),{sibling})
            self.assertIs(self.s.children[sibling].process,keep)
            self.assertFalse(self.s.config_hash)
            # Stale configuration replay cannot start the retired child.
            self.apply(base)
            self.assertEqual(set(self.s.children),{sibling})
            self.assertIs(self.s.children[sibling].process,keep)
            clean=supervisor.suppress_retired_proxy_config(base,records)
            self.apply(clean)
            self.assertTrue(self.s.config_hash)
            self.assertIs(self.s.children[sibling].process,keep)
            with self.assertRaisesRegex(ValueError,"conflicts"):
                supervisor.suppress_retired_proxy_config(base.replace(name,"foreign"),records)
            with self.assertRaisesRegex(ValueError,"conflicts"):
                supervisor.suppress_retired_proxy_config(base.replace("localPort = 1","localPort = 2",1),records)
            # A fresh supervisor process cannot resurrect the old child either.
            self.s.close()
            self.s=Supervisor(self.config,self.root/"fresh-runtime",str(self.binary))
            self.addCleanup(self.s.close)
            self.apply(base)
            self.assertEqual(set(self.s.children),{sibling})

    def test_edit_restarts_only_edited_proxy_and_rollback_preserves_other(self):
        base=HEADER+proxy('a',6000)+proxy('b',6001);self.apply(base)
        a=self.s.children['a'].process.pid;b=self.s.children['b'].process.pid
        self.apply(HEADER+proxy('a',6000)+proxy('b',6002))
        self.assertEqual(self.s.children['a'].process.pid,a)
        self.assertNotEqual(self.s.children['b'].process.pid,b)
        self.apply(base);self.assertEqual(self.s.children['a'].process.pid,a)
    def test_common_change_replaces_all(self):
        self.apply(HEADER+proxy('a',6000));old=self.s.children['a'].process.pid
        self.apply(HEADER.replace('localhost','127.0.0.1')+proxy('a',6000))
        self.assertNotEqual(self.s.children['a'].process.pid,old)
    def test_invalid_duplicate_preserves_generation(self):
        self.apply(HEADER+proxy('a',6000));pid=self.s.children['a'].process.pid
        self.config.write_text(HEADER+proxy('a',6000)+proxy('a',6001))
        with self.assertRaises(ValueError):self.s.reconcile()
        self.assertEqual(self.s.children['a'].process.pid,pid)
    def test_private_configs_and_dead_child_not_ready(self):
        self.apply(HEADER+proxy('a',6000))
        self.assertEqual(self.s.directory.stat().st_mode&0o777,0o700)
        for p in self.s.directory.glob('*.toml'):self.assertEqual(p.stat().st_mode&0o777,0o600)
        c=self.s.children['a'];c.connected=True;c.ready=True
        c.process.terminate();c.process.wait(timeout=3)
        self.assertFalse(self.s.snapshot()['children']['a']['ready'])

    def test_connection_epochs_are_independent_and_fail_closed(self):
        self.apply(HEADER+proxy('a',6000)+proxy('b',6001))
        a=self.s.children['a'];b=self.s.children['b']
        a.consume(b'login to server success\n[a] start proxy success\n')
        b.consume(b'login to server success\n[b] start proxy success\n')
        self.assertTrue(a.ready and b.ready)
        b.consume(b'session closed\n')
        self.assertTrue(a.ready);self.assertFalse(b.ready)
        b.consume(b'[b] start proxy success\n')
        self.assertFalse(b.ready)
    def test_live_proof_rejects_stale_wrong_config_dead_and_wrong_parent(self):
        # Test the actual /proc binding, not a fake active-service bit.
        self.s.directory=self.root/'runtime-proxies';self.s.directory.mkdir(mode=0o700)
        self.apply(HEADER+proxy('a',6000))
        c=self.s.children['a'];c.connected=True;c.ready=True
        with patch.dict(os.environ,{'INVOCATION_ID':'a'*32}):snap=self.s.snapshot()
        status=self.s.directory/'status.json'
        private_write(status,json.dumps(snap));self.assertIsNotNone(live_status(self.config,'a'*32))
        for key,value in [('updated',time.time()-5),('config_hash','wrong'),('start','wrong')]:
            bad=dict(snap);bad[key]=value;private_write(status,json.dumps(bad))
            self.assertIsNone(live_status(self.config,'a'*32))
        private_write(status,json.dumps(snap));status.chmod(0o644)
        self.assertIsNone(live_status(self.config,'a'*32));status.chmod(0o600)
        c.process.terminate();c.process.wait(timeout=3)
        self.assertIsNone(live_status(self.config,'a'*32))

    def test_atomic_config_event_and_unchanged_generation_not_reparsed(self):
        self.apply(HEADER+proxy('a',6000))
        if self.s._watch.fd is None:
            self.skipTest("inotify unavailable")
        self.s._tick()
        # Drain the initial config write / child log before measuring idle.
        self.s._wait()
        self.s._tick()
        with patch.object(self.s, 'reconcile', wraps=self.s.reconcile) as reconcile:
            for _ in range(5):
                self.s._tick()
            self.assertEqual(reconcile.call_count,0)
            tmp=self.config.with_suffix('.new')
            tmp.write_text(HEADER+proxy('a',6000)+proxy('b',6001))
            os.replace(tmp,self.config)
            deadline=time.monotonic()+2
            while 'b' not in self.s.children and time.monotonic()<deadline:
                self.s._wait()
                self.s._tick()
            self.assertIn('b',self.s.children)
            self.assertGreaterEqual(reconcile.call_count,1)

    def test_heartbeat_reduces_status_writes_and_keeps_readiness_fresh(self):
        self.apply(HEADER+proxy('a',6000))
        c=self.s.children['a']
        c.connected=c.ready=True
        with patch.dict(os.environ,{'INVOCATION_ID':'a'*32}):
            with patch('drlink_frpc_supervisor.private_write',wraps=private_write) as write:
                self.s._publish()
                for _ in range(20):
                    self.s._publish()
                self.assertEqual(write.call_count,1)
                c.ready=False
                self.s._publish()
                self.assertEqual(write.call_count,2)
                self.s._next_status=0
                self.s._publish()
                self.assertEqual(write.call_count,3)

    def test_lost_watch_fallback_and_invalid_config_fail_closed(self):
        self.apply(HEADER+proxy('a',6000))
        original=self.s.children['a'].process.pid
        if self.s._watch.fd is not None:
            self.s._unregister(self.s._watch.fd)
            self.s._watch.close()
        self.config.write_text(HEADER+proxy('a',6000)+proxy('a',6001))
        self.s._next_check=0
        snap=self.s._tick()
        self.assertEqual(snap['config_hash'],'')
        self.assertEqual(self.s.children['a'].process.pid,original)
        self.config.write_text(HEADER+proxy('a',6000)+proxy('b',6001))
        self.s._next_check=0
        self.s._tick()
        self.assertIn('b',self.s.children)
        self.assertEqual(self.s.children['a'].process.pid,original)

    def test_dead_child_restarts_only_after_backoff(self):
        self.apply(HEADER+proxy('a',6000)+proxy('b',6001))
        a=self.s.children['a'].process.pid
        b=self.s.children['b'].process.pid
        self.s.children['b'].process.terminate()
        self.s.children['b'].process.wait(timeout=3)
        self.s._next_check=0
        self.s._tick()
        self.assertNotIn('b',self.s.children)
        self.assertEqual(self.s.config_hash,'')
        self.s._tick()
        self.assertNotIn('b',self.s.children)
        self.s.retry_after['b']=time.monotonic()-1
        self.s._tick()
        self.assertNotEqual(self.s.children['b'].process.pid,b)
        self.assertEqual(self.s.children['a'].process.pid,a)

if __name__=='__main__':unittest.main()
