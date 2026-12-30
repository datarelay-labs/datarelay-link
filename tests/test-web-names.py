#!/usr/bin/env python3
"""Names of published web services: how they are chosen, checked against DNS, and replaced."""
import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "tests")]
import drlink_dns as dns  # noqa: E402
import drlink_web_check as check  # noqa: E402
import drlink_web_names as web_names  # noqa: E402
import drlink_web_publication as publication  # noqa: E402
from drlink_control_db import ControlPlaneError  # noqa: E402
from drlink_control_plane import ControlPlane  # noqa: E402
from frp_hostname import normalize_requested_hostname  # noqa: E402
from web_publishing_fixture import Publications  # noqa: E402

HERE, OTHER = "192.0.2.8", "198.51.100.9"
DOMAIN = "web.example.com"


class Zone:
    """Public DNS as a table: name -> addresses, or an exception."""

    def __init__(self, records=None, wildcard=None):
        self.records, self.wildcard, self.asked = dict(records or {}), wildcard, []

    def __call__(self, name):
        self.asked.append(name)
        found = self.records.get(name, self.wildcard if name.endswith("." + DOMAIN) else None)
        if isinstance(found, Exception):
            raise found
        if isinstance(found, dict):
            return {"exists": True, "aliases": [], "addresses": [], **found}
        return {"exists": found is not None, "aliases": [], "addresses": list(found or [])}


class Reviewed(Publications, unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.populate()
        self.settings = {"control_plane_root": str(self.root), "public_ip": HERE, "publication_domain": DOMAIN, "web_publishing": True,
                         "bootstrap_dir": str(self.root / "bootstrap")}
        self.config.write_text(json.dumps(self.settings))

    def test_the_automatic_name_of_the_review_is_not_exchanged_silently(self):
        shown, _intent = web_names.choose(self.plane, "agent1", "wiki", config=self.settings)
        review = web_names.Review(checked=False)
        review.expected = shown
        self.assertEqual(web_names.choose(self.plane, "agent1", "wiki", config=self.settings, reviewed=review)[0], shown)
        with self.change():
            self.publish("s3", "agent2", shown)
        with self.assertRaisesRegex(web_names.WebNameTaken, "was taken meanwhile") as taken:
            web_names.choose(self.plane, "agent1", "wiki", config=self.settings, reviewed=review)
        self.assertNotEqual(taken.exception.hostname, shown)

    def test_two_enrollments_are_not_promised_one_name(self):
        import drlink_web_enrollment as enrollment
        import importlib.util

        allocator_path = ROOT / "server" / "frp-port-allocator.py"
        spec = importlib.util.spec_from_file_location("allocator_for_web_ticket_test", allocator_path)
        allocator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(allocator)

        services = [{"name": "wiki", "hostname": "host9-wiki." + DOMAIN}]
        enrollment.refuse_taken_names(self.root, self.settings, services, "host9")
        (self.root / "bootstrap").mkdir()
        (self.root / "bootstrap/one.json").write_text(json.dumps(
            {"expires_at": int(time.time()) + 600, "enrollment_id": "e1", "web_services": services}))
        with self.assertRaisesRegex(web_names.WebNameError, "already used by this Server"):
            enrollment.refuse_taken_names(self.root, self.settings, services, "host9")
        enrollment_dir = self.root / "enrollments"
        ticket_services = [{"name": "wiki", "hostname": "host9-wiki." + DOMAIN,
                            "hostname_intent": "explicit", "application": "http",
                            "public_scheme": "http", "local_port": 8080}]
        with self.assertRaisesRegex(web_names.WebNameError, "already used by this Server"):
            allocator.issue_bootstrap_ticket(
                enrollment_dir, self.root / "bootstrap", [], 600, cfg=self.settings,
                label="host10", entry_platform="linux", web_services=ticket_services,
            )


    def reserved(self, **record):
        (self.root / "bootstrap").mkdir(exist_ok=True)
        (self.root / "bootstrap/one.json").write_text(json.dumps({
            "id": "t1", "enrollment_id": "11586f1a603d1b9b", "label": "test09", "expires_at": int(time.time()) + 600,
            "web_services": [{"name": "wiki", "hostname": "portal." + DOMAIN}], **record}))

    def test_a_name_that_an_open_enrollment_holds_says_who_holds_it_and_how_to_free_it(self):
        self.reserved()
        with self.assertRaises(web_names.WebNameError) as refused:
            web_names.choose(self.plane, "agent1", "wiki", config=self.settings, hostname="portal")
        text = str(refused.exception)
        self.assertIn("already used by this Server", text)
        for part in ("test09", "11586f1a603d1b9b", "sudo drlink unset enrollment 11586f1a603d1b9b", "not used yet"):
            self.assertIn(part, text)
        # A person sees the same text in the Wizard and on the command line.
        with self.assertRaisesRegex(ControlPlaneError, "unset enrollment 11586f1a603d1b9b"):
            web_names.preview(self.plane, "agent1", "wiki", "portal", config=self.settings)
        # Without a name the enrollment is still found by its ID.
        self.reserved(label="")
        with self.assertRaises(web_names.WebNameError) as refused:
            web_names.choose(self.plane, "agent1", "wiki", config=self.settings, hostname="portal")
        self.assertNotIn("for  ", str(refused.exception))
        self.assertIn("unset enrollment 11586f1a603d1b9b", str(refused.exception))

    def test_the_advice_is_true_and_only_for_a_name_that_an_enrollment_holds(self):
        self.reserved(revoked_at=1)          # what unset enrollment leaves
        self.assertEqual(web_names.choose(self.plane, "agent1", "wiki", config=self.settings, hostname="portal")[0], "portal." + DOMAIN)
        self.reserved(expires_at=1)
        self.assertEqual(web_names.choose(self.plane, "agent1", "wiki", config=self.settings, hostname="portal")[0], "portal." + DOMAIN)
        self.reserved()
        self.assertEqual(web_names.choose(self.plane, "agent1", "wiki", config=self.settings, hostname="portal",
                                          enrollment="11586f1a603d1b9b")[0], "portal." + DOMAIN, "its own name")
        with self.assertRaises(web_names.WebNameError) as refused:
            web_names.choose(self.plane, "agent2", "wiki", config=self.settings, hostname="one.example.com")
        self.assertNotIn("enrollment", str(refused.exception))

    def test_an_agent_is_not_told_about_the_enrollment_of_another_host(self):
        import drlink_mgmt_sync as mgmt
        from types import SimpleNamespace

        self.reserved()
        with self.assertRaises(ControlPlaneError) as refused:
            mgmt.server_preview_web_name(self.plane, SimpleNamespace(machine_id="agent1"),
                                         {"protocol_version": 1, "preview": {"name": "wiki", "hostname": "portal"}})
        text = str(refused.exception)
        self.assertIn("already used by this Server", text)
        self.assertIn("administrator of the Server", text)
        self.assertNotIn("11586f1a603d1b9b", text)
        self.assertNotIn("test09", text)


class Names(unittest.TestCase):
    def test_format(self):
        name = web_names.automatic_name
        self.assertEqual(name("linux114", "web", "remote.isoc.ooo"), "linux114-web.remote.isoc.ooo")
        self.assertEqual(name("Linux 114_A", "Grafana.UI", "remote.isoc.ooo", 3), "linux-114-a-grafana-ui-3.remote.isoc.ooo")
        self.assertEqual(name("서버", "웹", "a.example"), "host-service.a.example")
        for host, service in (("h" * 80, "web"), ("web", "s" * 80), ("h" * 80, "s" * 80), ("h" * 30 + "-" * 40, "s" * 64)):
            for number in (1, 2, 999):
                label = name(host, service, DOMAIN, number).partition(".")[0]
                self.assertLessEqual(len(label), 63)
                self.assertEqual(normalize_requested_hostname(label), label)
                self.assertTrue(label.startswith(host[0]) and service[0] in label)
        long = "x" * 60 + "." + "y" * 60 + "." + "z" * 60 + "." + "w" * 55
        self.assertLessEqual(len(name("h" * 80, "s" * 80, long, 12)), 253)

    def test_what_an_operator_types(self):
        want = web_names.requested_name
        self.assertIsNone(want("auto", DOMAIN))
        self.assertIsNone(want(None, DOMAIN))
        self.assertEqual(want("Portal", DOMAIN), "portal." + DOMAIN)
        self.assertEqual(want("portal.other.org.", DOMAIN), "portal.other.org")
        self.assertEqual(want("a.b", DOMAIN), "a.b")
        with self.assertRaisesRegex(ValueError, "publication-domain"):
            want("portal", "")
        for bad in ("none", "", "-x", "a_b", "*.x.org", "192.0.2.1"):
            with self.assertRaises(ValueError):
                want(bad, DOMAIN)
        self.assertEqual(normalize_requested_hostname("portal"), "portal")
        self.assertEqual(normalize_requested_hostname("portal", DOMAIN), "portal." + DOMAIN)


class Dns(unittest.TestCase):
    def test_classification_tells_apart_what_needs_different_action(self):
        slow = dns.DnsError(dns.NO_ANSWER, "slow")
        zone = Zone({"here": [HERE], "six": [HERE, "2001:db8::1"], "both": [HERE, OTHER], "other": [OTHER], "slow": slow,
                     "alias": {"aliases": ["old.example.net"], "addresses": [OTHER]},
                     "dangling": {"aliases": ["gone.example.net"]}, "mail": {}})
        look = dns.Lookup({HERE}, resolver=zone)
        states = {n: look(n)["state"] for n in ("here", "six", "both", "other", "slow", "alias", "dangling", "mail", "none")}
        self.assertEqual(states, {"here": dns.HERE, "six": dns.PARTLY, "both": dns.PARTLY, "other": dns.ELSEWHERE,
                                  "slow": dns.NO_ANSWER, "alias": dns.ELSEWHERE, "dangling": dns.NOT_SET,
                                  "mail": dns.NO_ADDRESS, "none": dns.NOT_SET})
        self.assertIn("old.example.net", look("alias")["detail"])
        self.assertEqual(dns.Lookup({HERE, "2001:db8::1"}, resolver=zone)("six")["state"], dns.HERE)

    def test_wire(self):
        """A real exchange with a small DNS server, with an alias, a foreign answer and a refusal."""
        def name(text):
            return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"

        def serve(sock):
            while True:
                try:
                    data, peer = sock.recvfrom(2048)
                except OSError:
                    return
                number, asked, at = data[:2], *dns._name(data, 12)
                kind = struct.unpack("!H", data[at:at + 2])[0]
                question, answers = data[12:at + 4], []
                if asked == "www.example.org" and kind == dns.A:
                    answers = [(b"\xc0\x0c", 5, name("web.example.net")), (name("web.example.net"), 1, socket.inet_aton(OTHER))]
                if asked == "txt.example.org" and kind == dns.TXT:
                    answers = [(b"\xc0\x0c", 16, b"\x03one\x03two"), (b"\xc0\x0c", 16, b"\x05three")]
                code = 3 if asked.startswith("missing") else 2 if asked.startswith("broken") else 0
                sock.sendto(b"\0\0" + data[2:], peer)     # an answer to another question is ignored
                sock.sendto(number + struct.pack("!HHHHH", 0x8180 | code, 1, len(answers), 0, 0) + question + b"".join(
                    owner + struct.pack("!HHIH", kind, 1, 60, len(value)) + value for owner, kind, value in answers), peer)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        threading.Thread(target=serve, args=(sock,), daemon=True).start()
        port, connect = sock.getsockname()[1], socket.socket.connect
        with mock.patch.object(socket.socket, "connect", lambda s, address: connect(s, (address[0], port))):
            found = dns.resolve("www.example.org", ["127.0.0.1"], 2)
            self.assertEqual((found["aliases"], found["addresses"]), (["web.example.net"], [OTHER]))
            self.assertEqual(sorted(dns.texts("txt.example.org", "127.0.0.1")), ["onetwo", "three"])
            self.assertFalse(dns.resolve("missing.example.org", ["127.0.0.1"], 2)["exists"])
            with self.assertRaises(dns.DnsError) as caught:
                dns.resolve("broken.example.org", ["127.0.0.1"], 2)
            self.assertEqual(caught.exception.state, dns.FAILED)

    def test_the_one_record_for_all_services(self):
        self.assertEqual(dns.required_records(DOMAIN, {"public_host": HERE}), ["*.%s.  A  %s" % (DOMAIN, HERE)])
        self.assertEqual(dns.required_records(DOMAIN, {"public_host": "link.example.net"}),
                         ["*.%s.  CNAME  link.example.net." % DOMAIN])


class OwnAddresses(unittest.TestCase):
    """What belongs to this Server is the base of every verdict."""

    def test_a_server_whose_own_name_does_not_resolve_calls_nothing_foreign(self):
        def silent(name):
            raise dns.DnsError(dns.NO_ANSWER, "no answer")
        config = {"public_host": "link.example.com", "public_ip": "link.example.com"}
        with self.assertRaisesRegex(dns.DnsError, "link.example.com of this Server cannot be resolved"):
            dns.server_addresses(config, resolver=silent)
        self.assertIn(HERE, dns.server_addresses({**config, "public_ip": HERE}, resolver=silent), "the address is known anyway")
        with mock.patch.object(dns, "resolve", silent), mock.patch("frp_server_config.load_config", return_value=config):
            lookup = dns.for_server("/")
        lookup.resolver = lambda name: {"addresses": [HERE], "aliases": [], "exists": True}
        self.assertEqual(lookup("app." + DOMAIN)["state"], dns.FAILED)


class Published(Publications, unittest.TestCase):
    """Two Agents, ``agent1`` and ``agent2``, on a Server with a publication domain."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.populate()
        self.config.write_text(json.dumps({"control_plane_root": str(self.root), "public_ip": HERE, "public_host": HERE,
                                           "publication_domain": DOMAIN, "web_publishing": True}))
        with self.change():
            self.conn.execute("UPDATE service_objects SET application='http' WHERE id='web'")
        self.zone = Zone(wildcard=[HERE])
        self.use(self.zone)

    def use(self, zone):
        patch = mock.patch("drlink_dns.for_server", return_value=dns.Lookup({HERE}, resolver=zone))
        patch.start()
        self.addCleanup(patch.stop)
        return zone

    def reserve(self, owner="agent1", name="portal", **kwargs):
        with self.change():     # one binding per destination and service
            self.insert("service_objects", id="obj-" + name, name="obj-" + name, type="tcp", port=8080, application="http")
        kwargs.setdefault("enabled", True)
        return self.plane.reserve_pending_web_publication(owner, name, destination="this-host", service="obj-" + name, **kwargs)

    def names(self):
        return sorted(e["hostname"] for e in publication.publications(self.plane) if publication.servable(e))


class Assignment(Published):
    def test_numbers_and_no_renumbering(self):
        first = self.reserve()
        self.assertEqual(first["public_hostname"], "agent1-portal." + DOMAIN)
        self.assertEqual((first["hostname_intent"], first["dns"]["state"]), ("auto", dns.HERE))
        with self.change():
            self.conn.execute("UPDATE clients SET label='agent1' WHERE id='agent2'")
        self.assertEqual(self.reserve("agent2")["public_hostname"], "agent1-portal-2." + DOMAIN)
        self.plane.cancel_pending_web_publication("agent1", "portal", expected_version={
            "id": first["id"], "generation": first["generation"]}, expected_epoch=publication.server_epoch(self.plane))
        self.assertEqual(self.reserve("agent2", hostname="auto")["public_hostname"], "agent1-portal-2." + DOMAIN)

    def test_a_renamed_host_keeps_its_urls(self):
        first = self.reserve()
        with self.change():
            self.conn.execute("UPDATE clients SET label='renamed' WHERE id='agent1'")
        again = self.reserve(enabled=False)
        self.assertEqual((again["id"], again["public_hostname"]), (first["id"], first["public_hostname"]))
        self.assertEqual(self.reserve(name="second")["public_hostname"], "renamed-second." + DOMAIN)

    def test_a_name_with_its_own_dns_entry_elsewhere_is_left_alone(self):
        self.zone.records["agent1-portal." + DOMAIN] = [OTHER]
        self.assertEqual(self.reserve()["public_hostname"], "agent1-portal-2." + DOMAIN)
        # An operator may still take such a name, and is told what is wrong with it.
        chosen = self.reserve(name="www", hostname="agent1-portal")
        self.assertEqual((chosen["public_hostname"], chosen["hostname_intent"]), ("agent1-portal." + DOMAIN, "explicit"))
        self.assertEqual(chosen["dns"]["state"], dns.ELSEWHERE)
        self.assertIn("Correct the DNS record", chosen["dns"]["advice"])

    def test_a_missing_or_wrong_wildcard_is_not_a_claim_on_one_name(self):
        for wildcard, state in ((None, dns.NOT_SET), ([OTHER], dns.ELSEWHERE)):
            self.use(Zone(wildcard=wildcard))
            name = "wild%d" % bool(wildcard)
            got = self.reserve(name=name)
            self.assertEqual((got["public_hostname"], got["dns"]["state"]), ("agent1-%s.%s" % (name, DOMAIN), state))
            self.assertIn("*." + DOMAIN, got["dns"]["advice"])

    def test_silent_dns_names_nothing_automatically(self):
        self.use(Zone(wildcard=dns.DnsError(dns.NO_ANSWER, "DNS did not answer in time")))
        with self.assertRaisesRegex(ControlPlaneError, "cannot be checked"):
            self.reserve()
        self.assertIsNone(self.conn.execute("SELECT 1 FROM published_services WHERE name='portal'").fetchone())
        self.assertEqual(self.reserve(hostname="portal")["dns"]["state"], dns.NO_ANSWER)
        self.assertEqual(len(self.names()), 3, "services that already work are not concerned")

    def test_a_deleted_port_service_does_not_hold_its_name(self):
        with self.change():
            self.insert("published_services", id="old1", client_id="agent1", name="again", service_type="tcp",
                        target_mode="self", target_host="127.0.0.1", target_port=8080, public_port=6009, enabled=1,
                        released=0, publication_mode="port", public_hostname="again.example.com")
        with self.assertRaisesRegex(ControlPlaneError, "already uses a Port.*move start"):
            self.reserve(name="again", hostname="again.example.com")
        with self.change():
            self.conn.execute("UPDATE published_services SET released=1, enabled=0 WHERE id='old1'")
        got = self.reserve(name="again", hostname="again.example.com")
        self.assertEqual(got["public_hostname"], "again.example.com")
        rows = [tuple(r) for r in self.conn.execute(
            "SELECT id='old1',publication_mode,public_port,released FROM published_services WHERE name='again'")]
        self.assertEqual(rows, [(0, "fqdn", None, 0)])

    def test_names_of_this_server_are_taken(self):
        for name in ("one.example.com", "ONE.example.com"):
            with self.assertRaisesRegex(ControlPlaneError, "already used by this Server"):
                self.reserve(hostname=name)

    def test_requests_at_the_same_time_get_different_names(self):
        for n in range(8):
            with self.change():
                self.agent("host%d" % n, n + 10)
                self.conn.execute("UPDATE clients SET label='same' WHERE id=?", ("host%d" % n,))
                self.insert("service_objects", id="obj-web", name="obj-web", type="tcp", port=8080, application="http")
        got, errors, start = [], [], threading.Barrier(8)

        def one(n):
            plane = ControlPlane(self.root)
            try:
                start.wait(10)
                for _ in range(4):
                    try:
                        got.append(plane.reserve_pending_web_publication(
                            "host%d" % n, "web", destination="this-host", service="obj-web", enabled=True)["public_hostname"])
                        return
                    except ControlPlaneError as exc:    # "taken by another request. Run the command again"
                        if "Run the command again" not in str(exc):
                            raise
            except Exception as exc:
                errors.append(exc)
            finally:
                plane.close()
        threads = [threading.Thread(target=one, args=(n,)) for n in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(got), sorted(["same-web." + DOMAIN] + ["same-web-%d.%s" % (n, DOMAIN) for n in range(2, 9)]))

    def test_dns_is_asked_before_the_transaction(self):
        busy = []
        self.use(lambda name: busy.append(self.conn.in_transaction) or {"exists": True, "aliases": [], "addresses": [HERE]})
        self.reserve()
        self.assertTrue(busy)
        self.assertEqual(set(busy), {False})

    def test_preview_takes_nothing(self):
        config = json.loads(self.config.read_text())
        before = self.plane.current_revision()
        shown = web_names.preview(self.plane, "agent1", "portal", "auto", config=config)
        self.assertEqual((shown["hostname"], shown["hostname_intent"]), ("agent1-portal." + DOMAIN, "auto"))
        self.assertEqual(web_names.preview(self.plane, "agent1", "portal", "shop", config=config)["hostname"], "shop." + DOMAIN)
        self.assertEqual(self.plane.current_revision(), before)
        self.assertEqual(self.reserve()["public_hostname"], shown["hostname"])


class Replacement(Published):
    def ports(self):
        lane = json.loads(next(p for p in self.views.glob("*.json")
                               if json.loads(p.read_text())["owner"] == "agent1").read_text())
        for entry in publication.publications(self.plane):
            if entry["owner_id"] == "agent1":
                lane["ports"].setdefault(entry["key"], 65100 + len(lane["ports"]))
        self.lane("agent1", {k: lane[k] for k in ("address", "control_name", "gate", "ports")})

    def routes(self):
        self.ports()
        _, views, problems = publication.compile_views(self.plane, self.root)
        self.assertEqual(problems, {})
        return {r["host"]: (r["id"], r["proxy"], r["port"]) for r in views[publication.lane_id("agent1")]["routes"]}

    def test_the_old_name_serves_unchanged_until_the_new_one_is_verified(self):
        first = self.reserve()
        old, before = first["public_hostname"], self.routes()
        changed = self.reserve(hostname="shop")
        self.assertEqual((changed["id"], changed["public_hostname"], changed["previous_hostname"]),
                         (first["id"], "shop." + DOMAIN, old))
        during = self.routes()
        self.assertEqual(during[old], before[old], "nothing about the working name moves")
        self.assertEqual(during["one.example.com"], before["one.example.com"])
        self.assertTrue(during["shop." + DOMAIN][1].endswith(before[old][1]))
        self.assertNotEqual(during["shop." + DOMAIN][2], during[old][2])
        with self.assertRaisesRegex(ControlPlaneError, "already used"):
            self.reserve("agent2", "thief", hostname=old)
        self.assertFalse(web_names.retire_previous(self.plane, first["id"], old), "only the successor withdraws it")
        self.assertTrue(web_names.retire_previous(self.plane, first["id"], "shop." + DOMAIN))
        after = self.routes()
        self.assertNotIn(old, after)
        self.assertEqual(after["shop." + DOMAIN], during["shop." + DOMAIN], "its connections stay")
        self.assertEqual(self.reserve("agent2", "thief", hostname=old)["public_hostname"], old)

    def test_an_agent_is_told_which_of_its_stored_names_are_still_to_come(self):
        def coming(connection):
            return publication.preparing(self.plane, "agent1", connection)

        def given():
            return {"services": [{"name": e["proxy_name"], "host": e["target_host"], "port": e["target_port"]}
                                 for e in publication.publications(self.plane) if e["owner_id"] == "agent1"]}
        self.reserve("agent2", "other")
        self.reserve()
        before = given()
        self.assertEqual(coming(None), sorted(s["name"] for s in before["services"]))
        self.assertEqual(coming(before), [])
        self.reserve(hostname="shop")
        new = coming(before)
        self.assertEqual(len(new), 1)
        self.assertTrue(new[0].endswith("-rs-portal") and new[0] not in [s["name"] for s in before["services"]], new)
        self.assertEqual(coming(given()), [])
        late = given()
        late["services"][0]["port"] += 1
        self.assertEqual(coming(late), [late["services"][0]["name"]], "a changed target is still to come too")

    def test_taking_a_change_back(self):
        first = self.reserve()
        before = self.routes()
        self.reserve(hostname="shop")
        self.reserve(hostname="market")
        self.assertEqual(self.names().count("shop." + DOMAIN), 0, "a name that never worked is not kept")
        self.assertIn(first["public_hostname"], self.names())
        self.reserve(hostname="auto")
        self.assertEqual(self.routes(), before)
        self.assertEqual(self.reserve()["hostname_intent"], "auto")

    def test_a_disabled_service_has_nothing_to_keep(self):
        self.reserve(enabled=False)
        self.assertNotIn("previous_hostname", self.reserve(hostname="shop", enabled=False))

    def test_deleting_the_service_ends_both(self):
        self.reserve()
        last = self.reserve(hostname="shop")
        self.plane.cancel_pending_web_publication("agent1", "portal", expected_version={
            "id": last["id"], "generation": last["generation"]}, expected_epoch=publication.server_epoch(self.plane))
        self.assertEqual(web_names.names(self.plane), {})
        self.assertEqual(self.names(), ["one.example.com", "two.example.com"])

    def watch(self, result):
        watcher = check.Watcher(self.root)
        with mock.patch.object(check, "examine", side_effect=lambda plane, entries, **_: {
                e["hostname"]: {"hostname": e["hostname"], "checked_at": 1, **result} for e in entries}):
            watcher.round()
        return watcher

    def test_only_verification_withdraws_it(self):
        first = self.reserve()
        self.reserve(hostname="shop")
        for state in (check.DNS_NOT_SET, check.DNS_ELSEWHERE, check.TLS_FAILED, check.UNREACHABLE, check.NOT_ALLOWED,
                      check.NOT_READY, check.DNS_UNKNOWN):
            self.watch({"state": state, "detail": "no"})
            self.assertIn(first["public_hostname"], self.names(), state)
        self.watch({"state": check.VERIFIED, "detail": "yes"})
        self.assertNotIn(first["public_hostname"], self.names())
        self.assertEqual(publication.external(self.plane)["shop." + DOMAIN]["state"], check.VERIFIED)


class Rounds(Published):
    def test_a_change_is_looked_at_soon_and_a_new_certificate_at_once(self):
        looked, state = [], {"state": check.SERVICE_FAILED, "detail": "no"}
        watcher = check.Watcher(self.root)
        import drlink_mcp_tls as tls
        store = tls._remote_service_store(self.root)
        store.mkdir(parents=True, exist_ok=True)

        def examine(plane, entries, **_):
            looked.append(clock[0])
            return {e["hostname"]: {"hostname": e["hostname"], "checked_at": 1, **state} for e in entries}
        clock = [100.0]
        with mock.patch.object(check, "examine", examine):
            while clock[0] < 200:
                watcher.round(clock[0])
                clock[0] += 1
            self.assertEqual(looked, [100, 103, 109, 121, 145, 175])
            state = {"state": check.VERIFIED, "detail": ""}
            del looked[:]
            while clock[0] < 400:
                watcher.round(clock[0])
                clock[0] += 1
            self.assertEqual(looked, [205])
            (store / "x.json").write_text("{}")
            watcher.round(clock[0])
            self.assertEqual(looked, [205, 400])


class FromOutside(unittest.TestCase):
    ENTRY = {"hostname": "a." + DOMAIN, "scheme": "https", "tls_mode": "server", "id": "s", "key": "s"}

    def run_check(self, zone, seen=None, ready=("INGRESS_READY", ""), root="/nonexistent", since=0):
        visits = []

        def go(address, name, **_):
            visits.append(address)
            answer = (seen or {}).get(address, {"state": check.VERIFIED, "detail": ""})
            return dict(answer)
        with mock.patch.object(dns, "local_addresses", return_value={HERE}):
            result = check.check(root, self.ENTRY, dns.Lookup({HERE, "192.0.2.9"}, resolver=zone), ready=ready, go=go, since=since)
        return result, visits

    def test_dns_decides_first(self):
        for addresses, state in ((None, check.DNS_NOT_SET), ([OTHER], check.DNS_ELSEWHERE), ([HERE, OTHER], check.DNS_ELSEWHERE),
                                 (dns.DnsError(dns.NO_ANSWER, "slow"), check.DNS_UNKNOWN)):
            result, visits = self.run_check(Zone(wildcard=addresses))
            self.assertEqual((result["state"], visits), (state, []))
        self.assertEqual(self.run_check(Zone(wildcard=[HERE]), ready=("PENDING_INGRESS", "why"))[0]["detail"], "why")

    def test_every_address_must_work(self):
        down = {"state": check.UNREACHABLE, "detail": "no"}
        self.assertEqual(self.run_check(Zone(wildcard=[HERE]))[0]["state"], check.VERIFIED)
        self.assertEqual(self.run_check(Zone(wildcard=[HERE]), {HERE: down})[0]["state"], check.UNREACHABLE)
        # Its own public address behind a router: the same door is tried from inside.
        result, visits = self.run_check(Zone(wildcard=["192.0.2.9"]), {"192.0.2.9": down})
        self.assertEqual((result["state"], visits), (check.VERIFIED, ["192.0.2.9", "127.0.0.1"]))
        result, _ = self.run_check(Zone(wildcard=[HERE, "192.0.2.9"]), {"192.0.2.9": {"state": check.TLS_FAILED, "detail": "x"}})
        self.assertEqual(result["state"], check.TLS_FAILED)

    def test_a_server_that_policy_denies_waits_for_a_real_visitor(self):
        denied = {HERE: {"state": check.NOT_ALLOWED, "detail": "policy"}}
        with tempfile.TemporaryDirectory() as root:
            log = Path(root) / check.VISITORS
            log.parent.mkdir(parents=True)
            now = time.time()
            rows = [{"timestamp": now - 300, "hostname": self.ENTRY["hostname"], "decision": "ALLOW"},
                    {"timestamp": now - 100, "hostname": "b." + DOMAIN, "decision": "ALLOW"},
                    {"timestamp": now - 100, "hostname": self.ENTRY["hostname"], "decision": "DENY"}]
            log.write_text("".join(json.dumps(r) + "\n" for r in rows))
            self.assertEqual(self.run_check(Zone(wildcard=[HERE]), denied, root=root, since=now - 200)[0]["state"], check.NOT_ALLOWED)
            self.assertEqual(self.run_check(Zone(wildcard=[HERE]), denied, root=root, since=now - 350)[0]["state"], check.VERIFIED)
            with mock.patch.object(check, "VISITOR_SECONDS", 200):
                self.assertEqual(self.run_check(Zone(wildcard=[HERE]), denied, root=root)[0]["state"], check.NOT_ALLOWED,
                                 "a visit of long ago says nothing about now")
            result = self.run_check(Zone(wildcard=[HERE]), denied, root=root)[0]
            self.assertTrue(check.current(result))
            self.assertFalse(check.current(result, now=now + check.STALE), "too old to give up what works today")
            self.assertNotIn("verified from", check.describe(result))
            # The tunnel did not answer the next visitor: the earlier visit counts no longer.
            log.write_text(log.read_text() + json.dumps({
                "timestamp": now - 50, "hostname": self.ENTRY["hostname"], "decision": "DENY",
                "reason": "SERVICE_UNAVAILABLE"}) + "\n")
            self.assertEqual(self.run_check(Zone(wildcard=[HERE]), denied, root=root)[0]["state"], check.NOT_ALLOWED)

    def test_the_relay_and_the_service_are_told_apart(self):
        def answer(raw):
            ours, theirs = socket.socketpair()
            with ours, theirs:
                theirs.sendall(raw)
                theirs.shutdown(socket.SHUT_WR)
                return check._exchange(ours, "a.example.com")[0]
        self.assertEqual(answer(b"HTTP/1.1 404 Not Found\r\nContent-Length: 25\r\n\r\nService is not published\n"), check.NOT_READY)
        self.assertEqual(answer(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 24\r\n\r\nAccess is not permitted\n"), check.NOT_ALLOWED)
        self.assertEqual(answer(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 23\r\n\r\nService is unavailable\n"), check.SERVICE_FAILED)
        self.assertEqual(answer(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnone"), check.VERIFIED)
        self.assertEqual(answer(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"), check.VERIFIED)
        self.assertEqual(answer(b"HTTP/1.1 421 Misdirected Request\r\n\r\n"), check.TLS_FAILED)
        self.assertEqual(answer(b""), check.SERVICE_FAILED)
        self.assertEqual(answer(b"HTTP/1.1 502 Bad Gateway\r\nServer: nginx\r\nContent-Length: 4\r\n\r\n<htm"), check.SERVICE_FAILED)

    def test_words(self):
        self.assertIn("not checked", check.describe({}))
        self.assertIn("no recent check", check.describe({"state": check.VERIFIED, "checked_at": 1}))
        self.assertNotIn("verified from", check.describe({"state": check.DNS_NOT_SET, "detail": "DNS has no record"}))


class Report(Published):
    def outside(self, zone):
        return {t: (level, text, todo) for t, level, text, todo in check.outside(
            self.root, json.loads(self.config.read_text()), lookup=dns.Lookup({HERE}, resolver=zone))}

    def test_what_the_operator_still_has_to_do(self):
        level, text, todo = self.outside(Zone())["dns"]
        self.assertEqual(level, "problem")
        self.assertIn("*.%s.  A  %s" % (DOMAIN, HERE), todo)
        found = self.outside(Zone(wildcard=[HERE]))
        self.assertEqual((found["dns"][0], found["dns"][2]), ("ok", ""))
        self.assertIn("wildcard set cloudflare", found["certificate"][2])
        self.assertNotIn("names", found)

    def test_names_that_work_on_their_own_records_are_no_problem(self):
        path = self.root / "var/lib/drlink/web/external.json"
        good = {"state": check.VERIFIED, "checked_at": 1}
        path.write_text(json.dumps({"a.b": good}))
        self.assertEqual(self.outside(Zone())["dns"][0], "hint")
        path.write_text(json.dumps({"a.b": good, "c.d": {"state": check.DNS_NOT_SET, "detail": "DNS has no record", "checked_at": 1}}))
        found = self.outside(Zone())
        self.assertEqual((found["dns"][0], found["names"][0]), ("problem", "problem"))
        self.assertIn("1 of 2", found["names"][1])
        self.assertIn("c.d: DNS is not set", found["names"][1])


if __name__ == "__main__":
    unittest.main()
