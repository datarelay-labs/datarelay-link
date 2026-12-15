#!/usr/bin/env python3
"""Test-only RDP wire/receipt regressions; no real host or credentials."""
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent / "lib"))
import real_e2e_windows_rdp as rdp


class Stream:
    def __init__(self, response):
        self.response=io.BytesIO(response)
        self.sent=b""
    def sendall(self, data):
        self.sent+=data
    def recv(self, size):
        return self.response.read(min(size,2))


class RdpReadiness(unittest.TestCase):
    def setUp(self):
        self.before=dict(admin=True,installed=False,legacy=False,identity=None,allow=0,
                         owned_listener=False,term_service="Stopped",
                         security=dict(port=3389,policy_deny=None,policy_source=0,
                                       start_mode="Manual",nla=1,firewall=[]))
        self.after=copy.deepcopy(self.before)
        self.after.update(installed=True,allow=1,owned_listener=True,term_service="Running",
                          identity=dict(machine_id="fixture",host_id="fixture-host",
                                        install_status="installed",auto_enable_rdp=True,
                                        enabled=True,local_ip="127.0.0.1",local_port=3389,
                                        remote_port=60101))

    def test_fragmented_negotiation(self):
        stream=Stream(bytes.fromhex("030000130ed000000000000200080008000000"))
        self.assertEqual(rdp.negotiate(stream),"CredSSP-extended")
        self.assertEqual(stream.sent,rdp.REQUEST)

    def test_negotiation_rejects_refusal_and_weak_or_truncated_response(self):
        for raw in ("030000130ed000000000000300080008000000",
                    "030000130ed000000000000200080000000000",
                    "030000130ed0","48545450"):
            with self.subTest(raw=raw),self.assertRaises(ValueError):
                rdp.negotiate(Stream(bytes.fromhex(raw)))

    def test_actual_state_and_allocated_port(self):
        rdp.require_baseline(self.before)
        self.assertEqual(rdp.verify_after(self.before,self.after),60101)

    def test_baseline_denies_existing_agent_or_rdp_enabled(self):
        for field,value in (("installed",True),("legacy",True),("allow",1),
                            ("owned_listener",True),("admin",False)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                rdp.require_baseline(dict(self.before,**{field:value}))

    def test_security_changes_and_incomplete_or_wrong_scope_fail(self):
        for field,value in (("nla",0),("port",3390),("policy_source",1),("firewall",[{"Enabled":True}])):
            after=copy.deepcopy(self.after)
            after["security"][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                rdp.verify_after(self.before,after)
        for field,value in (("auto_enable_rdp",False),("local_port",22),("install_status","enrolled_incomplete"),
                            ("remote_port",True),("remote_port",0)):
            after=copy.deepcopy(self.after)
            after["identity"][field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):
                rdp.verify_after(self.before,after)

    def test_receipt_ignores_diagnostics_but_rejects_ambiguity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"receipt"
            path.write_text("OpenSSH warning\n"+json.dumps(self.before)+"\n")
            self.assertEqual(rdp.read_receipt(path),self.before)
            with path.open("a") as out:
                out.write(json.dumps(self.before)+"\n")
            with self.assertRaises(ValueError):
                rdp.read_receipt(path)


if __name__=="__main__":
    unittest.main(verbosity=2)
