"""A Control DB with two Agents that each publish one name. ``self.root`` is set by the test."""
import json
import os

import drlink_web_publication as publication
from drlink_control_plane import ControlPlane

NOW = "2026-01-01T00:00:00Z"


class Publications:
    def populate(self):
        self.plane = ControlPlane(self.root)
        self.addCleanup(lambda: self.plane.close())
        self.conn = self.plane.conn
        self.views = publication.views_dir(self.root)
        self.views.mkdir(parents=True)
        self.config = self.root / "etc/drlink/config.json"
        self.config.parent.mkdir(parents=True, exist_ok=True)
        self.config.write_text(json.dumps({"control_plane_root": str(self.root)}))
        with self.change():
            self.insert("access_policies", plane="remote", mode="whitelist", enforcement="enabled")
            self.insert("service_objects", id="web", name="web", type="tcp", port=8080)
            self.insert("objects", id="src", name="src", type="network")
            self.insert("object_values", object_id="src", value="10.0.0.0/24", normalized="10.0.0.0/24")
            for n in (1, 2):
                self.agent("agent%d" % n, n)
            self.publish("s1", "agent1", "one.example.com")
            self.publish("s2", "agent2", "two.example.com")
            self.rule("allow", ["host-agent1", "host-agent2"], ["src"])

    def change(self):
        plane = self

        class Change:
            def __enter__(self):
                plane.conn.execute("PRAGMA foreign_keys=OFF")
                plane.conn.execute("BEGIN IMMEDIATE")

            def __exit__(self, kind, *_):
                plane.conn.execute("ROLLBACK" if kind else "COMMIT")
        return Change()

    def insert(self, table, **values):
        for c in self.conn.execute("PRAGMA table_info(%s)" % table).fetchall():
            if c["name"] not in values and c["notnull"] and c["dflt_value"] is None:
                values[c["name"]] = 1 if "INT" in c["type"].upper() else NOW
        self.conn.execute("INSERT OR REPLACE INTO %s (%s) VALUES (%s)" % (
            table, ",".join(values), ",".join("?" * len(values))), tuple(values.values()))

    def agent(self, name, n):
        self.insert("clients", id=name, hostname=name, label=name, status="active", trust_status="trusted")
        self.insert("objects", id="host-" + name, name=name, type="managed_endpoint")
        self.insert("managed_endpoints", id="me-" + name, object_id="host-" + name, client_id=name)
        lane = publication.lane_id(name)
        self.lane(name, {"address": "127.80.0.%d" % (n + 1), "control_name": lane + ".agent.invalid",
                         "gate": lane * 3, "ports": {"s%d" % i: 65000 + i for i in range(1, 9)}})

    def lane(self, owner, extra):
        lane = publication.lane_id(owner)
        path = self.views / (lane + ".json")
        path.with_suffix(".new").write_text(json.dumps({
            "schema": 1, "lane": lane, "owner": owner, "server_epoch": publication.server_epoch(self.plane),
            "control_port": 64999, "identity": "one", **extra}))
        os.replace(path.with_suffix(".new"), path)

    def publish(self, sid, owner, hostname):
        self.insert("published_services", id=sid, client_id=owner, name=sid, service_type="tcp", target_mode="self",
                    target_host="127.0.0.1", target_port=8080, public_port=None, enabled=0, released=0,
                    publication_mode="fqdn", public_hostname=hostname, publication_intent_json=json.dumps({
                        "application": "http", "public_scheme": "https", "tls_mode": "server",
                        "hostname_intent": "explicit", "desired_enabled": True}))
        self.insert("remote_service_meta", service_id=sid, service_object_id="web", destination_name=owner,
                    destination_client_id=owner, pending_allocation=1, delete_pending=0, runtime_verified=0)

    def rule(self, rid, destinations, sources):
        self.insert("policy_rules", id=rid, name=rid, plane="remote", enabled=1, action="allow")
        for table, refs in (("rule_destinations", destinations), ("rule_sources", sources)):
            for ref in refs:
                self.insert(table, rule_id=rid, ref_kind="object", ref_id=ref)
        self.insert("rule_service_refs", rule_id=rid, ref_kind="service_object", ref_id="web")

