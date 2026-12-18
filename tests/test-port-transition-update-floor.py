#!/usr/bin/env python3
"""Port transition software compatibility: current trusted updater only."""
import base64
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from contextlib import closing

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"lib"))
from frp_server_config import (assert_server_execution_candidate_compatible,
                               assert_server_execution_payload_compatible)
from drlink_v24_runtime import (assert_agent_execution_candidate_compatible,
                                assert_agent_execution_payload_compatible)

class PortTransitionUpdateFloor(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.db=self.root/"var/lib/drlink/drlink.db"
        self.db.parent.mkdir(parents=True)
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("CREATE TABLE system_meta(key TEXT PRIMARY KEY,value TEXT)")
            conn.commit()
        self.installed=self.root/"usr/local/lib/drlink/frp_frontend.py"
        self.installed.parent.mkdir(parents=True)
        self.state=self.root/"state.json"
        self.state.write_text("{}")
        self.source=self.root/"candidate"
        self.source.mkdir()
        self.payload=self.root/"payload"
        self.payload.mkdir()
    def retain(self,key):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("INSERT INTO system_meta VALUES (?,?)",(key,"{}"))
            conn.commit()
    def assert_candidate(self,path,bundle=False):
        assert_server_execution_candidate_compatible(self.root,path,bundle=bundle)
        assert_agent_execution_candidate_compatible(self.state,path,bundle=bundle,
            port_db=self.db,installed_module=self.installed)
    def assert_payload(self):
        assert_server_execution_payload_compatible(self.root,self.payload)
        assert_agent_execution_payload_compatible(self.state,self.payload,
            port_db=self.db,installed_module=self.installed)
    def write_modules(self,version):
        code="PORT_TRANSITION_RESTORE_FLOOR = %d\n"%version
        for path in (self.source/"lib/frp_frontend.py",self.payload/"usr/local/lib/drlink/frp_frontend.py"):
            path.parent.mkdir(parents=True,exist_ok=True);path.write_text(code)
    def test_legacy_without_history_allowed(self):
        self.assert_candidate(self.source)
        self.assert_payload()
    def test_retained_server_history(self):
        self.retain("port_web_finalization_hold:example")
        for version in (0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25):
            self.write_modules(version)
            with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
                assert_server_execution_candidate_compatible(self.root,self.source)
            with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
                assert_server_execution_payload_compatible(self.root,self.payload)
        self.write_modules(26)
        assert_server_execution_candidate_compatible(self.root,self.source)
        assert_server_execution_payload_compatible(self.root,self.payload)
    def test_retained_agent_guard(self):
        self.retain("port_web_agent_execution:example")
        for version in (0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25):
            self.write_modules(version)
            with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
                assert_agent_execution_candidate_compatible(self.state,self.source,
                    port_db=self.db,installed_module=self.installed)
            with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
                assert_agent_execution_payload_compatible(self.state,self.payload,
                    port_db=self.db,installed_module=self.installed)
        self.write_modules(26)
        self.assert_candidate(self.source);self.assert_payload()
    def test_bundle_inspection_is_data_only(self):
        self.retain("port_web_cutover:example")
        bundle=self.root/"candidate.sh"
        for version in (10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26):
            data=base64.b64encode(("PORT_TRANSITION_RESTORE_FLOOR = %d\n"%version).encode()).decode()
            bundle.write_text("#!/bin/bash\nexit 97\nbase64 -d >\"$TMP/lib/frp_frontend.py\" <<'B64'\n"+data+"\nB64\n")
            if version<26:
                with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
                    self.assert_candidate(bundle,bundle=True)
            else:self.assert_candidate(bundle,bundle=True)
    def test_orphan_rollback_lane_receipt_requires_current_floor_and_reviewed_restore(self):
        from frp_frontend import port_transition_restore_inventory
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("INSERT INTO system_meta VALUES (?,?)",
                ("web_relay_lease:example",'{"rollback_publication_authority":{}}'))
            conn.commit()
            with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                port_transition_restore_inventory(conn)
        self.write_modules(11)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_candidate(self.source)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_payload()
        self.write_modules(26)
        self.assert_candidate(self.source);self.assert_payload()

    def test_orphan_reverse_recovery_requires_reviewed_restore(self):
        from frp_frontend import port_transition_restore_inventory
        self.retain("port_web_rollback_recovery:example")
        with closing(sqlite3.connect(self.db)) as conn:
            with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                port_transition_restore_inventory(conn)
        self.write_modules(14)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_candidate(self.source)
        self.write_modules(26)
        self.assert_candidate(self.source);self.assert_payload()

    def test_native_boot_claim_requires_current_floor_and_reviewed_restore(self):
        from frp_frontend import port_transition_restore_inventory
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("INSERT INTO system_meta VALUES (?,?)",
                ("web_relay_lease:example",'{"runtime_claim":{"native_boot":{}}}'))
            conn.commit()
            with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                port_transition_restore_inventory(conn)
        self.write_modules(16)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_candidate(self.source)
        self.write_modules(26)
        self.assert_candidate(self.source);self.assert_payload()

    def test_restart_selection_requires_current_floor_and_reviewed_restore(self):
        from frp_frontend import port_transition_restore_inventory
        self.retain("port_web_rollback_restart:example")
        with closing(sqlite3.connect(self.db)) as conn:
            with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                port_transition_restore_inventory(conn)
        self.write_modules(23)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_candidate(self.source)
        self.write_modules(26)
        self.assert_candidate(self.source);self.assert_payload()

    def test_restart_registration_requires_new_floor_and_reviewed_restore(self):
        from frp_frontend import port_transition_restore_inventory
        self.retain("port_web_agent_rollback_restart:example")
        with closing(sqlite3.connect(self.db)) as conn:
            with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                port_transition_restore_inventory(conn)
        self.write_modules(23)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_candidate(self.source)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_payload()
        self.write_modules(26)
        self.assert_candidate(self.source);self.assert_payload()

    def test_restart_retired_history_requires_new_floor_and_reviewed_restore(self):
        from frp_frontend import port_transition_restore_inventory
        for key in ("port_web_rollback_restart_history:example:old","port_web_agent_rollback_restart_history:example:old"):
            self.retain(key)
        with closing(sqlite3.connect(self.db)) as conn:
            with self.assertRaisesRegex(ValueError,"requires reviewed recovery"):
                port_transition_restore_inventory(conn)
        self.write_modules(23)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_candidate(self.source)
        with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
            self.assert_payload()
        self.write_modules(26)
        self.assert_candidate(self.source);self.assert_payload()

    def test_lost_history_fails_closed(self):
        self.installed.write_text("PORT_TRANSITION_RESTORE_FLOOR = 26\n")
        self.db.unlink()
        for stage in ("missing","empty","corrupt"):
            if stage=="empty":self.db.touch()
            if stage=="corrupt":self.db.write_bytes(b"not sqlite")
            with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
                assert_server_execution_candidate_compatible(self.root,self.source)
            with self.assertRaisesRegex(ValueError,"PORT_TRANSITION_FLOOR"):
                assert_agent_execution_payload_compatible(self.state,self.payload,
                    port_db=self.db,installed_module=self.installed)

if __name__=="__main__":unittest.main()
