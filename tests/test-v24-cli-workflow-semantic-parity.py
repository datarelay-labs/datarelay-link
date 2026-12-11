#!/usr/bin/env python3
"""Targeted CLI/AI user-workflow fixes for v2.4.0 final findings.

Covers:
  - Remote / Internet Access test semantic equivalence (Object identity ≠ match key)
  - Object / Group references subviews
  - Managed Host agent / addresses subviews
  - AI Access rule detail completeness
  - Bundle security-impact merged final state
  - Agent show status runtime visibility
"""
from __future__ import annotations

import io
import os
import socket
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

from drlink_control_plane import ControlPlane, ControlPlaneError
import drlink_control_cli as cli
import drlink_v24 as v24
from drlink_v24_bundle import prepare_v24_plan
import frp_cli_catalog as catalog


def _server_root(tmp: str) -> None:
    Path(tmp, "etc/drlink").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/drlink/config.json").write_text('{"role": "server"}\n', encoding="utf-8")


def _agent_root(tmp: str, hostname: str = "agent-host") -> None:
    Path(tmp, "etc/frp").mkdir(parents=True, exist_ok=True)
    Path(tmp, "etc/frp/client-state.json").write_text(
        '{\n  "machine_id": "aabbccddeeff00112233445566778899",\n'
        '  "hostname": "%s",\n  "label": "%s"\n}\n' % (hostname, hostname),
        encoding="utf-8",
    )
    Path(tmp, "etc/frp/frpc.toml").write_text("[common]\n", encoding="utf-8")
    Path(tmp, "etc/frp/client-identity.key").write_text("x", encoding="utf-8")


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drlink-wf-")
        _server_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_CONFIRM"] = "yes"
        self.plane = ControlPlane(self.tmp)

    def tearDown(self):
        self.plane.close()
        for key in ("DRLINK_CONFIRM", "FRP_DEPLOY_TEST_ROOT", "DRLINK_TEST_RUNTIME_UNIT"):
            os.environ.pop(key, None)

    def _run(self, *tokens):
        buf = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(buf), redirect_stderr(err):
            rc = cli.dispatch(list(tokens), root=self.tmp, plane=self.plane)
        return rc, buf.getvalue(), err.getvalue()


class RemoteAccessSemanticParity(_Base):
    def test_internet_access_discovers_application_proxy_endpoint(self):
        Path(self.tmp, 'etc/drlink/config.json').write_text('{"role":"server","public_hostname":"relay.example.test","egress_listen_port":6112}')
        rc, out, err = self._run('show', 'internet-access')
        self.assertEqual(rc, 0, err)
        self.assertIn('http://relay.example.test:6112', out)
        self.assertNotIn('http://0.0.0.0:', out)

    def test_user_intent_equivalent_ip_and_service_objects(self):
        # Intent: "Check whether this IP can reach this web service."
        # Rule references Object A / Service A; test uses Object B / Service B
        # with identical runtime values.
        v24.set_network_object(self.plane, "src-a", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "src-b", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "dst-host", type="ip", value="198.51.100.50", oneshot=True)
        v24.set_service_object(self.plane, "svc-a", type="tcp", port=8443, oneshot=True)
        v24.set_service_object(self.plane, "svc-b", type="tcp", port=8443, oneshot=True)
        v24.set_access_rule(
            self.plane,
            "remote",
            "allow-admin-web",
            mode="whitelist",
            source="src-a",
            destination="dst-host",
            service="svc-a",
            enabled=True,
            oneshot=True,
        )
        rc, out, _err = self._run(
            "test",
            "remote-access",
            "source",
            "src-b",
            "destination",
            "dst-host",
            "service",
            "svc-b",
        )
        self.assertEqual(rc, 0)
        self.assertIn("ALLOW", out)
        self.assertIn("allow-admin-web", out)
        # Runtime path agrees
        runtime = self.plane.evaluate_remote_access("198.51.100.10", "198.51.100.50", "tcp", 8443)
        self.assertEqual(runtime["action"], "ALLOW")

    def test_group_source_and_disabled_rule(self):
        v24.set_network_object(self.plane, "office", type="ip", value="203.0.113.10", oneshot=True)
        v24.set_network_object(self.plane, "alias", type="ip", value="203.0.113.10", oneshot=True)
        v24.set_network_group(self.plane, "admins", members=["office"], oneshot=True)
        v24.set_network_object(self.plane, "prod", type="ip", value="198.51.100.8", oneshot=True)
        v24.set_service_object(self.plane, "ssh-alt", type="tcp", port=22, oneshot=True)
        v24.set_service_group(self.plane, "shell", members=["ssh"], oneshot=True)
        v24.set_access_rule(
            self.plane,
            "remote",
            "admin-ssh",
            mode="blacklist",
            source="admins",
            destination="prod",
            service="shell",
            enabled=True,
            oneshot=True,
        )
        rc, out, _err = self._run(
            "test",
            "remote-access",
            "source",
            "alias",
            "destination",
            "prod",
            "service",
            "ssh-alt",
        )
        self.assertEqual(rc, 0)
        self.assertIn("DENY", out)
        # Disable matching rule → BLACKLIST no match → ALLOW
        v24.set_access_rule(self.plane, "remote", "admin-ssh", enabled=False, oneshot=False)
        rc2, out2, _err = self._run(
            "test",
            "remote-access",
            "source",
            "alias",
            "destination",
            "prod",
            "service",
            "ssh-alt",
        )
        self.assertEqual(rc2, 0)
        self.assertIn("ALLOW", out2)


class CancelledRuleAttributeMutation(_Base):
    def test_last_whitelist_rule_disable_cancel_has_nonzero_exit(self):
        """A public CLI cancel must not report success to automation."""
        v24.set_network_object(self.plane, "cancel-source", type="ip", value="192.0.2.151", oneshot=True)
        v24.set_network_object(self.plane, "cancel-destination", type="ip", value="10.254.204.151", oneshot=True)
        v24.set_access_rule(
            self.plane, "remote", "cancel-last-allow",
            mode="whitelist", source="cancel-source",
            destination="cancel-destination", service="ssh",
            enabled=True, oneshot=True,
        )
        revision_before = self.plane.current_revision()
        self.assertTrue(self.plane._get_rule("remote", "cancel-last-allow")["enabled"])
        with mock.patch.dict(os.environ, {"DRLINK_CONFIRM": ""}), mock.patch("sys.stdin", io.StringIO("")):
            rc, out, err = self._run(
                "unset", "remote-access", "cancel-last-allow", "enabled"
            )
        self.assertNotEqual(rc, 0, "Cancelled public mutation must not exit successfully")
        self.assertIn("Cancelled.", out)
        self.assertIn("No changes were applied.", out)
        self.assertNotIn("Traceback", out + err)
        self.assertEqual(self.plane.current_revision(), revision_before)
        self.assertTrue(self.plane._get_rule("remote", "cancel-last-allow")["enabled"])



class InternetAccessSemanticParity(_Base):
    def test_unavailable_proxy_is_not_advertised_as_runtime_ready(self):
        v24.set_network_object(self.plane,"audit-src",type="ip",value="192.0.2.8",oneshot=True)
        v24.set_network_object(self.plane,"audit-dst",type="ip",value="1.1.1.1",oneshot=True)
        v24.set_access_rule(self.plane,"internet","audit-policy",mode="whitelist",source="audit-src",
            destination="audit-dst",service="https",enabled=True,oneshot=True)
        with mock.patch("frp_egress_control.listen_bind",side_effect=ValueError("not configured")):
            rc,out,err=self._run("show","internet-access")
        self.assertEqual(rc,0,err)
        self.assertIn("Policy readiness : READY",out)
        self.assertIn("Runtime readiness: UNAVAILABLE",out)
        self.assertIn("system diagnostics",out)

    def test_nonpublic_destination_error_explains_real_reason(self):
        v24.set_network_object(self.plane,"audit-src",type="ip",value="192.0.2.8",oneshot=True)
        v24.set_network_object(self.plane,"audit-dst",type="ip",value="192.0.2.9",oneshot=True)
        rc,out,err=self._run("set","internet-access","audit-policy","mode","whitelist",
            "source","audit-src","destination","audit-dst","service","https","enabled")
        self.assertNotEqual(rc,0)
        self.assertIn("not a public Internet Access destination",err)
        self.assertIn("show network-object audit-dst",err)

    def test_fqdn_resolution_failure_is_reported_without_allow(self):
        v24.set_network_object(self.plane, "agent-src", type="ip", value="10.10.10.20", oneshot=True)
        v24.set_network_object(self.plane, "audit-fqdn", type="fqdn", value="example.com", oneshot=True)
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("fixture DNS unavailable")):
            rc, out, err = self._run(
                "test", "internet-access", "source", "agent-src",
                "destination", "audit-fqdn", "service", "https",
            )
        self.assertEqual(rc, 1)
        self.assertNotIn("ALLOW", out)
        self.assertIn("could not resolve destination 'example.com'", err)
        self.assertIn("fixture DNS unavailable", err)
        self.assertIn("No changes were applied.", err)

    def test_user_intent_equivalent_fqdn_objects(self):
        # Intent: "Would traffic to example.com be denied?"
        # WHITELIST references audit-fqdn; test with another-object (same FQDN).
        v24.set_network_object(self.plane, "agent-src", type="ip", value="10.10.10.20", oneshot=True)
        v24.set_network_object(self.plane, "audit-fqdn", type="fqdn", value="example.com", oneshot=True)
        v24.set_network_object(self.plane, "another-object", type="fqdn", value="example.com", oneshot=True)
        v24.set_access_rule(
            self.plane,
            "internet",
            "allow-example",
            mode="whitelist",
            source="agent-src",
            destination="audit-fqdn",
            service="https",
            enabled=True,
            oneshot=True,
        )
        # Public tests resolve FQDN candidates just as the gateway does. Keep
        # this semantic regression deterministic instead of depending on DNS.
        def resolve(hostname, port, *, type):
            self.assertEqual(hostname, "example.com")
            self.assertIsNone(port)
            self.assertEqual(type, socket.SOCK_STREAM)
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     "", ("93.184.216.34", 0))]

        with mock.patch("socket.getaddrinfo", side_effect=resolve) as resolver:
            rc_named, out_named, _err = self._run(
                "test", "internet-access", "source", "agent-src",
                "destination", "audit-fqdn", "service", "https",
            )
            rc_alias, out_alias, _err = self._run(
                "test", "internet-access", "source", "agent-src",
                "destination", "another-object", "service", "https",
            )
        self.assertEqual(resolver.call_count, 2)
        self.assertEqual(rc_named, 0)
        self.assertEqual(rc_alias, 0)
        self.assertIn("ALLOW", out_named)
        self.assertIn("ALLOW", out_alias)
        runtime = self.plane.evaluate_internet_access(
            "10.10.10.20", "example.com", 443, "https",
            candidate_ips=["93.184.216.34"],
        )
        self.assertEqual(runtime["action"], "ALLOW")

    def test_whitelist_and_equivalent_ip_service(self):
        v24.set_network_object(self.plane, "src-a", type="ip", value="8.8.8.8", oneshot=True)
        v24.set_network_object(self.plane, "src-b", type="ip", value="8.8.8.8", oneshot=True)
        v24.set_network_object(self.plane, "dst-a", type="ip", value="1.1.1.1", oneshot=True)
        v24.set_network_object(self.plane, "dst-b", type="ip", value="1.1.1.1", oneshot=True)
        v24.set_service_object(self.plane, "web-a", type="tcp", port=443, oneshot=True)
        v24.set_service_object(self.plane, "web-b", type="tcp", port=443, oneshot=True)
        v24.set_access_rule(
            self.plane,
            "internet",
            "allow-web",
            mode="whitelist",
            source="src-a",
            destination="dst-a",
            service="web-a",
            enabled=True,
            oneshot=True,
        )
        rc, out, _err = self._run(
            "test",
            "internet-access",
            "source",
            "src-b",
            "destination",
            "dst-b",
            "service",
            "web-b",
        )
        self.assertEqual(rc, 0)
        self.assertIn("ALLOW", out)


class MissingNetworkSelectorRecovery(_Base):
    def _policy_test_objects(self):
        v24.set_network_object(self.plane, "office", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "target", type="ip", value="198.51.100.20", oneshot=True)
        v24.set_network_group(self.plane, "empty-net", members=[], oneshot=True)
        v24.set_service_object(self.plane, "dns-udp", type="udp", port=53, oneshot=True)
        v24.set_service_group(self.plane, "empty-services", members=[], oneshot=True)
        v24.set_service_group(self.plane, "udp-services", members=["dns-udp"], oneshot=True)
        v24.set_service_group(self.plane, "mixed-services", members=["https", "dns-udp"], oneshot=True)
        self.plane.upsert_client("a" * 32, label="managed-target", hostname="managed-target", addresses=[{"address": "198.51.100.21", "family": "ipv4"}])
        v24.set_network_group(self.plane, "managed-targets", members=["managed-target"], oneshot=True)

    def test_invalid_policy_selectors_supply_recovery_without_changes(self):
        self._policy_test_objects()
        before = list(self.plane.conn.iterdump())
        cases = (
            ("remote-access", "empty-net", "target", "https", "show network-group"),
            ("internet-access", "office", "empty-net", "https", "show network-group"),
            ("remote-access", "office", "target", "empty-services", "show service-group"),
            ("internet-access", "office", "target", "dns-udp", "show service-objects"),
            ("internet-access", "office", "managed-target", "https", "show network-objects"),
            ("internet-access", "office", "managed-targets", "https", "show network-objects"),
        )
        for plane, source, destination, service, recovery in cases:
            with self.subTest(plane=plane, source=source, destination=destination, service=service):
                rc, out, err = self._run("test", plane, "source", source, "destination", destination, "service", service)
                message = out + err
                self.assertNotEqual(rc, 0)
                self.assertIn("Expected:", message)
                self.assertIn(recovery, message)
                self.assertIn("No changes were applied.", message)
                self.assertEqual(list(self.plane.conn.iterdump()), before)

    def test_remote_udp_objects_and_groups_never_report_allow(self):
        self._policy_test_objects()
        before = list(self.plane.conn.iterdump())
        for service in ("dns-udp", "udp-services", "mixed-services"):
            with self.subTest(service=service):
                rc, out, err = self._run("test", "remote-access", "source", "office", "destination", "target", "service", service)
                message = out + err
                self.assertNotEqual(rc, 0)
                self.assertNotIn("Result: ALLOW", message)
                self.assertIn("UDP", message)
                self.assertIn("Expected:", message)
                self.assertIn("show service-objects", message)
                self.assertIn("No changes were applied.", message)
                self.assertEqual(list(self.plane.conn.iterdump()), before)

    def test_access_tests_explain_missing_selectors_without_changes(self):
        v24.set_network_object(self.plane, "office", type="ip", value="198.51.100.10", oneshot=True)
        before = list(self.plane.conn.iterdump())
        for plane in ("internet-access", "remote-access"):
            for source, destination in (("office", "missing-destination"), ("missing-source", "198.51.100.20")):
                with self.subTest(plane=plane, source=source):
                    rc, out, err = self._run("test", plane, "source", source, "destination", destination, "service", "https")
                    message = out + err
                    self.assertNotEqual(rc, 0)
                    self.assertIn("was not found", message)
                    self.assertIn("Expected:", message)
                    self.assertIn("Network Object", message)
                    self.assertIn("show network-objects", message)
                    self.assertIn("show network-groups", message)
                    self.assertIn("No changes were applied.", message)
                    self.assertEqual(list(self.plane.conn.iterdump()), before)


class ObjectReferenceSubviews(_Base):
    def test_show_references_for_objects_and_groups(self):
        # Intent: "Show me what is using this Service Object before I delete it."
        v24.set_network_object(self.plane, "office", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "prod", type="ip", value="198.51.100.20", oneshot=True)
        v24.set_network_object(self.plane, "ext-site", type="fqdn", value="example.org", oneshot=True)
        v24.set_network_group(self.plane, "admins", members=["office"], oneshot=True)
        v24.set_service_object(self.plane, "web-https", type="tcp", port=443, oneshot=True)
        v24.set_service_group(self.plane, "web", members=["web-https"], oneshot=True)
        v24.set_access_rule(
            self.plane,
            "remote",
            "rule-a",
            mode="whitelist",
            source="admins",
            destination="prod",
            service="web",
            enabled=True,
            oneshot=True,
        )
        v24.set_access_rule(
            self.plane,
            "internet",
            "rule-b",
            mode="whitelist",
            source="office",
            destination="ext-site",
            service="web-https",
            enabled=True,
            oneshot=True,
        )
        # Catalog must accept references (was: unexpected argument)
        self.assertIsNone(catalog.strict_error(["show", "service-object", "web-https", "references"]))
        self.assertIsNone(catalog.strict_error(["show", "network-object", "office", "references"]))
        self.assertIsNone(catalog.strict_error(["show", "network-group", "admins", "references"]))
        self.assertIsNone(catalog.strict_error(["show", "service-group", "web", "references"]))

        rc, out, _err = self._run("show", "service-object", "web-https", "references")
        self.assertEqual(rc, 0)
        self.assertIn("Internet Access:", out)
        self.assertIn("rule-b", out)
        self.assertIn("Service Groups:", out)
        self.assertIn("web", out)

        rc2, out2, _err = self._run("show", "network-object", "office", "references")
        self.assertEqual(rc2, 0)
        self.assertIn("Network Groups:", out2)
        self.assertIn("admins", out2)

        rc3, out3, _err = self._run("show", "network-group", "admins", "references")
        self.assertEqual(rc3, 0)
        self.assertIn("Remote Access:", out3)
        self.assertIn("rule-a", out3)

        rc4, out4, _err = self._run("show", "service-group", "web", "references")
        self.assertEqual(rc4, 0)
        self.assertIn("Remote Access:", out4)

        rc5, out5, _err = self._run("show", "network-object", "prod", "references")
        # prod is referenced; empty case:
        v24.set_network_object(self.plane, "orphan", type="ip", value="198.51.100.99", oneshot=True)
        rc6, out6, _err = self._run("show", "network-object", "orphan", "references")
        self.assertEqual(rc6, 0)
        self.assertIn("None", out6)


class ManagedHostSubviews(_Base):
    def test_agent_and_addresses_views(self):
        client = self.plane.upsert_client(
            "host-1",
            label="ubuntu-prod",
            hostname="ubuntu-prod",
            connected=True,
            addresses=[
                {
                    "address": "10.0.0.5",
                    "address_family": "ipv4",
                    "interface_name": "eth0",
                    "scope": "private",
                    "active": True,
                }
            ],
        )
        self.assertTrue(client)
        rc, out, _err = self._run("show", "managed-host", "ubuntu-prod", "agent")
        self.assertEqual(rc, 0)
        self.assertIn("Connection", out)
        self.assertIn("Connected", out)
        self.assertIn("Last seen", out)
        self.assertIn("Not reported to Server", out)
        self.assertNotIn("Managed Host: ubuntu-prod\nHostname:", out)

        rc2, out2, _err = self._run("show", "managed-host", "ubuntu-prod", "addresses")
        self.assertEqual(rc2, 0)
        self.assertIn("10.0.0.5", out2)

        rc_bad, _out_bad, err_bad = self._run("show", "managed-host", "ubuntu-prod", "bogus-view")
        self.assertEqual(rc_bad, 1)
        self.assertIn("Unknown Managed Host view", err_bad)


class AIAccessDetail(_Base):
    def test_show_ai_access_includes_destination_and_permission(self):
        self.plane.set_ai_principal("chatgpt-support", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'verified' WHERE name = 'chatgpt-support'"
        )
        self.plane.conn.commit()
        v24.set_network_object(self.plane, "prod-host", type="ip", value="198.51.100.8", oneshot=True)
        v24.set_permission_object(self.plane, "read-only", permissions=["host-info"], oneshot=True)
        v24.set_ai_access_rule(
            self.plane,
            "support-read",
            mode="whitelist",
            source="chatgpt-support",
            destination="prod-host",
            permission="read-only",
            enabled=True,
            oneshot=True,
        )
        rc, out, _err = self._run("show", "ai-access", "support-read")
        self.assertEqual(rc, 0)
        self.assertIn("AI Access Rule: support-read", out)
        self.assertIn("Source", out)
        self.assertIn("chatgpt-support", out)
        self.assertIn("Destination", out)
        self.assertIn("prod-host", out)
        self.assertIn("Permission", out)
        self.assertIn("read-only", out)
        self.assertIn("Enabled", out)

    def test_partial_edit_enable_disable_updates_only_enabled(self):
        self.plane.set_ai_principal("chatgpt-support", enabled=True)
        self.plane.conn.execute(
            "UPDATE ai_principals SET credential_status = 'verified' WHERE name = 'chatgpt-support'"
        )
        self.plane.conn.commit()
        v24.set_network_object(self.plane, "prod-host", type="ip", value="198.51.100.8", oneshot=True)
        v24.set_permission_object(self.plane, "read-only", permissions=["host-info"], oneshot=True)
        v24.set_ai_access_rule(
            self.plane,
            "support-read",
            mode="whitelist",
            source="chatgpt-support",
            destination="prod-host",
            permission="read-only",
            enabled=True,
            oneshot=True,
        )
        before = self.plane.conn.execute(
            "SELECT enabled, source_identity_id, destination_ref_id, permission_ref_id "
            "FROM ai_policy_rules WHERE name = 'support-read'"
        ).fetchone()
        rc, _out, err = self._run("set", "ai-access", "support-read", "disabled")
        self.assertEqual(rc, 0, err)
        after = self.plane.conn.execute(
            "SELECT enabled, source_identity_id, destination_ref_id, permission_ref_id "
            "FROM ai_policy_rules WHERE name = 'support-read'"
        ).fetchone()
        self.assertEqual(int(after["enabled"]), 0)
        self.assertEqual(after["source_identity_id"], before["source_identity_id"])
        self.assertEqual(after["destination_ref_id"], before["destination_ref_id"])
        self.assertEqual(after["permission_ref_id"], before["permission_ref_id"])


class BundleSecurityImpact(_Base):
    def test_merged_whitelist_does_not_false_deny_all(self):
        # Authoritative WHITELIST already has enabled Rules; Bundle adds one disabled Rule.
        v24.set_network_object(self.plane, "src", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "dst", type="ip", value="198.51.100.20", oneshot=True)
        v24.set_access_rule(
            self.plane,
            "remote",
            "existing-allow",
            mode="whitelist",
            source="src",
            destination="dst",
            service="ssh",
            enabled=True,
            oneshot=True,
        )
        plan = prepare_v24_plan(
            self.plane,
            """configurationBundle:
  context: server
  remoteAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: draft-disabled
        source: src
        destination: dst
        service: https
        enabled: false
""",
        )
        text = "\n".join(plan.security_impact)
        self.assertNotIn("DENY ALL", text)

    def test_real_deny_all_transition_still_warned(self):
        v24.set_network_object(self.plane, "src", type="ip", value="198.51.100.10", oneshot=True)
        v24.set_network_object(self.plane, "dst", type="ip", value="198.51.100.20", oneshot=True)
        v24.set_access_rule(
            self.plane,
            "remote",
            "only-allow",
            mode="whitelist",
            source="src",
            destination="dst",
            service="ssh",
            enabled=True,
            oneshot=True,
        )
        plan = prepare_v24_plan(
            self.plane,
            """configurationBundle:
  context: server
  remoteAccess:
    mode: whitelist
    enforcement: enabled
    rules:
      - name: only-allow
        state: absent
""",
        )
        text = "\n".join(plan.security_impact)
        self.assertIn("DENY ALL", text)




class NetworkObjectInvalidValuePrivacy(_Base):
    """S-014/S-024: invalid IP/CIDR/FQDN must fail closed without echoing paste."""

    def test_network_object_invalid_input_never_echoes_original(self):
        marker = "TEST_ONLY_SECRET_MARKER_88_DO_NOT_ECHO"
        cases = (
            ("ip", "token:" + marker, "Invalid host value"),
            ("cidr", "192.0.2.0/" + marker, "Invalid network value"),
            ("fqdn", "https://user:" + marker + "@api.example.com/v1", "Invalid FQDN value"),
        )
        initial_revision = self.plane.current_revision()
        for name, (kind, raw, guide) in enumerate(cases):
            with self.subTest(kind=kind):
                rc, out, err = self._run(
                    "set", "network-object", "rev88-input-error", "type", kind, "value", raw
                )
                text = out + err
                self.assertNotEqual(rc, 0)
                self.assertIn(guide, text)
                self.assertNotIn(marker, text)
                self.assertNotIn(raw, text)
                self.assertNotIn("Traceback", text)
                self.assertIsNone(self.plane.get_object("rev88-input-error"))
                self.assertEqual(self.plane.current_revision(), initial_revision)
        rc, _out, err = self._run(
            "set", "network-object", "rev88-input-error", "type", "fqdn", "value", "API.Example.COM."
        )
        self.assertEqual(rc, 0, err)
        record = self.plane.get_object("rev88-input-error")
        self.assertIsNotNone(record)
        normalized = self.plane.conn.execute(
            "SELECT normalized FROM object_values WHERE object_id = ?", (record["id"],)
        ).fetchone()
        self.assertEqual(normalized["normalized"], "api.example.com")


class ServiceObjectPortInputRecovery(_Base):
    """Real CLI mistakes must yield safe, actionable port guidance."""

    def test_non_numeric_and_out_of_range_cli_reject_without_ghost_state(self):
        for raw in ("badport", "65536", "0"):
            with self.subTest(raw=raw):
                rc, out, err = self._run(
                    "set", "service-object", "r87-bad-port", "type", "tcp", "port", raw
                )
                detail = out + err
                self.assertNotEqual(rc, 0)
                self.assertIn("Service Object port must be an integer from 1 to 65535", detail)
                self.assertNotIn("invalid literal", detail)
                self.assertNotIn(raw, detail)
                self.assertIsNone(v24.get_service_object(self.plane, "r87-bad-port"))
        rc, _out, err = self._run(
            "set", "service-object", "r87-bad-port", "type", "tcp", "port", "8443"
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(v24.get_service_object(self.plane, "r87-bad-port")["port"], 8443)

    def test_existing_valid_port_survives_bad_cli_edit_and_direct_caller(self):
        v24.set_service_object(self.plane, "r87-corrected-port", type="tcp", port=8443, oneshot=True)
        before = self.plane.current_revision()
        rc, out, err = self._run(
            "set", "service-object", "r87-corrected-port", "port", "non_numeric_value"
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("Service Object port must be an integer from 1 to 65535", out + err)
        self.assertNotIn("non_numeric_value", out + err)
        with self.assertRaisesRegex(ControlPlaneError, "Service Object port must be an integer from 1 to 65535"):
            v24.set_service_object(self.plane, "r87-corrected-port", port="badport", oneshot=True)
        self.assertEqual(self.plane.current_revision(), before)
        self.assertEqual(v24.get_service_object(self.plane, "r87-corrected-port")["port"], 8443)
        rc, _out, err = self._run(
            "set", "service-object", "r87-corrected-port", "port", "8444"
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(v24.get_service_object(self.plane, "r87-corrected-port")["port"], 8444)


class AgentShowStatusRuntime(_Base):
    def test_paused_inventory_and_offline_endpoint_remain_truthful(self):
        self.plane.close()
        Path(self.tmp, 'etc/drlink/config.json').unlink()
        _agent_root(self.tmp)
        import json
        state_path = Path(self.tmp, 'etc/frp/client-state.json')
        state = json.loads(state_path.read_text())
        state['frp_server'] = '203.0.113.31'
        state_path.write_text(json.dumps(state))
        self.plane = ControlPlane(self.tmp)
        v24.set_remote_service_agent(self.plane, 'paused-web', destination='this-host', service='http', enabled=True, oneshot=True, root=self.tmp, server_reachable=False)
        self.plane.conn.execute("UPDATE agent_remote_services SET status='HEALTHY', runtime_verified=1, endpoint_host='127.0.0.1', endpoint_port=6001, pending_allocation=0")
        self.plane.conn.commit()
        from drlink_agent_lifecycle import set_lifecycle_intent
        set_lifecycle_intent('paused', self.tmp)
        for tokens in (('show', 'remote-services'), ('show', 'remote-service', 'paused-web')):
            rc, out, err = self._run(*tokens)
            self.assertEqual(rc, 0, err)
            self.assertIn('PAUSED', out)
            self.assertNotIn('DEGRADED', out)
            if len(tokens) == 3:
                self.assertIn('Reason: Agent runtime is intentionally paused.', out)
            self.assertNotIn('HEALTHY', out)
            self.assertIn('203.0.113.31:6001', out)
            self.assertNotIn('127.0.0.1:6001', out)

    def test_doctor_transition_and_untested_runtime_do_not_report_clean_pass(self):
        import frp_doctor as doctor
        for active in ('activating', 'deactivating', 'unknown'):
            report = doctor.Report()
            doctor.check_unit(report, {'systemd_usable': True, 'units': {'frpc': {'active': active}}}, 'frpc', 'frpc_service', 'drlink-client.service')
            self.assertNotEqual(report.overall(), 'PASS', active)
        report = doctor.Report()
        doctor.check_unit(report, {'systemd_usable': True, 'units': {'frpc': {'active': 'failed'}}}, 'frpc', 'frpc_service', 'drlink-client.service')
        self.assertEqual(report.overall(), 'FAIL')

    def test_agent_status_distinguishes_runtime_failure(self):
        # Intent: "Is the Agent actually healthy?"
        self.plane.close()
        self.tmp = tempfile.mkdtemp(prefix="drlink-agent-")
        _agent_root(self.tmp)
        os.environ["FRP_DEPLOY_TEST_ROOT"] = self.tmp
        os.environ["DRLINK_TEST_RUNTIME_UNIT"] = "failed:start-limit-hit"
        self.plane = ControlPlane(self.tmp)
        out = self.plane.format_status()
        self.assertIn("Control DB", out)
        self.assertIn("Agent Runtime", out)
        self.assertIn("Critical", out)
        self.assertIn("failed", out.lower())
        self.assertIn("Remote Services", out)
        self.assertIn("Server", out)
        with mock.patch.object(v24, 'detect_server_reachable', return_value=True):
            current = self.plane.format_status()
        self.assertIn('Management reachable; Agent transport unverified', current)
        self.assertNotIn('Server          : Connected', current)


class AgentPausedRemoteServiceMutation(_Base):
    def test_create_while_paused_does_not_activate_runtime(self):
        v24.set_service_object(
            self.plane, "paused-mutation-http", type="tcp", port=18080, oneshot=True
        )
        self.plane.close()
        _agent_root(self.tmp)
        self.plane = ControlPlane(self.tmp)
        from drlink_agent_lifecycle import load_lifecycle_intent, set_lifecycle_intent
        import drlink_v24_runtime as runtime
        set_lifecycle_intent("paused", self.tmp)
        with mock.patch.object(runtime, "apply_agent_runtime", return_value={"ok": True}) as apply:
            v24.set_remote_service_agent(
                self.plane,
                "paused-mutation-web",
                destination="this-host",
                service="paused-mutation-http",
                enabled=True,
                oneshot=True,
                root=self.tmp,
                server_reachable=True,
            )
        self.assertFalse(apply.called, "Remote Service mutation must preserve paused runtime intent")
        row = self.plane.conn.execute(
            "SELECT status, reason, endpoint_port FROM agent_remote_services WHERE name = ?",
            ("paused-mutation-web",),
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertIsNotNone(row["endpoint_port"])
        self.assertEqual(load_lifecycle_intent(self.tmp), "paused")
        self.assertEqual(str(row["status"]).upper(), "DEGRADED")
        self.assertIn("intentionally paused", row["reason"].lower())
        v24.set_remote_service_agent(
            self.plane,
            "paused-mutation-web",
            destination="this-host",
            service="paused-mutation-http",
            enabled=False,
            oneshot=True,
            root=self.tmp,
            server_reachable=True,
        )
        self.assertFalse(apply.called, "Disabling while paused must not restart the runtime")
        row = self.plane.conn.execute(
            "SELECT enabled, status FROM agent_remote_services WHERE name = ?",
            ("paused-mutation-web",),
        ).fetchone()
        self.assertEqual(int(row["enabled"]), 0)
        self.assertEqual(str(row["status"]).upper(), "DISABLED")
        self.assertEqual(load_lifecycle_intent(self.tmp), "paused")


class EnrollmentCreationSemantics(_Base):
    def _enrollments(self):
        return [dict(r) for r in self.plane.conn.execute(
            "SELECT id, kind, status FROM enrollments ORDER BY created_at, id")]

    def test_set_enrollment_issues_one_enrollment_of_requested_kind(self):
        """Requirement: `set enrollment <kind>` persists exactly one issued enrollment of that kind."""
        self.assertEqual(self._enrollments(), [])
        rc, out, err = self._run("set", "enrollment", "manual")
        self.assertEqual(rc, 0, err)
        rows = self._enrollments()
        self.assertEqual([(r["kind"], r["status"]) for r in rows], [("manual", "issued")])
        self.assertTrue(rows[0]["id"].startswith("enr"))
        rc, out, err = self._run("set", "enrollment")
        self.assertEqual(rc, 0, err)
        kinds = sorted(r["kind"] for r in self._enrollments())
        self.assertEqual(kinds, ["manual", "manual"])
        self.assertEqual(len({r["id"] for r in self._enrollments()}), 2)


if __name__ == "__main__":
    unittest.main()
