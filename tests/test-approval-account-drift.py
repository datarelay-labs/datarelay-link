#!/usr/bin/env python3
"""Approved local execution account: unrelated account churn must not revoke approval.

Regression: the approval evidence used to bind the raw file metadata (inode, size, mtime,
ctime) of /etc/passwd, /etc/group and /etc/nsswitch.conf, so creating or deleting any
unrelated local account (a temporary test account, a package install, an unrelated
operator action) invalidated the approval of an unrelated, unchanged account such as the
Link execution account. The evidence now binds only what defines the approved account.

The deterministic cases need no privilege and change no account. The live cases create
and delete real OS accounts, so they run only on a dedicated CI runner or test host that
is explicitly marked and has no Link installation; they never run on a shared host.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import drlink_mcp_full_control as full

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "svc:x:1001:1001:Service account:/home/svc:/bin/bash\n"
    "other:x:1002:1002::/home/other:/bin/sh\n"
)
GROUP = (
    "root:x:0:\n"
    "svc:x:1001:\n"
    "ops:x:2000:svc,other\n"
    "other:x:1002:\n"
)
NSS = "# comment\npasswd: files systemd\ngroup: files systemd\ninitgroups: files\nhosts: files dns\n"
HOME = [64769, 4242, 1001, 7]


def digest(passwd=PASSWD, group=GROUP, nss=NSS, home=HOME, name="svc"):
    return full._account_evidence(name, passwd, group, nss, list(home))


class AccountEvidenceTests(unittest.TestCase):
    def test_unrelated_account_creation_and_deletion_do_not_change_evidence(self):
        base = digest()
        created_passwd = PASSWD + "tmpuser:x:1500:1500::/home/tmpuser:/bin/sh\n"
        created_group = GROUP + "tmpuser:x:1500:\n" + "tmpgrp:x:1501:tmpuser\n"
        self.assertEqual(digest(created_passwd, created_group), base)
        # Deleting an unrelated account that sits before the approved account moves its
        # line, which must not matter either.
        removed = PASSWD.replace("root:x:0:0:root:/root:/bin/bash\n", "")
        self.assertEqual(digest(removed, GROUP), base)
        # An unrelated member is added to and removed from a group the account is NOT in.
        extra = GROUP.replace("other:x:1002:\n", "other:x:1002:tmpuser\n")
        self.assertEqual(digest(created_passwd, extra), base)
        # Membership churn of other accounts inside the account's own supplementary group.
        churn = GROUP.replace("ops:x:2000:svc,other", "ops:x:2000:svc,other,tmpuser")
        self.assertEqual(digest(created_passwd, churn), base)
        # Password field, GECOS and unrelated file text are not account identity.
        reshaped = PASSWD.replace("svc:x:1001:1001:Service account:", "svc:!:1001:1001:Renamed GECOS:")
        self.assertEqual(digest(reshaped), base)
        self.assertEqual(digest(nss="passwd:   files   systemd # note\n"
                                    "group: files systemd\ninitgroups: files\nhosts: dns\n"), base)

    def test_real_changes_to_the_approved_account_change_evidence(self):
        base = digest()
        changed = {
            "uid": PASSWD.replace("svc:x:1001:1001:", "svc:x:1003:1001:"),
            "primary gid": PASSWD.replace("svc:x:1001:1001:", "svc:x:1001:1002:"),
            "home": PASSWD.replace(":/home/svc:", ":/srv/svc:"),
            "shell": PASSWD.replace("/home/svc:/bin/bash", "/home/svc:/usr/sbin/nologin"),
        }
        for label, text in changed.items():
            with self.subTest(label):
                self.assertNotEqual(digest(text), base)
        # Supplementary group membership gained, lost, or a group renamed or renumbered.
        for label, text in {
            "gained": GROUP.replace("other:x:1002:\n", "other:x:1002:svc\n"),
            "lost": GROUP.replace("ops:x:2000:svc,other", "ops:x:2000:other"),
            "renamed": GROUP.replace("ops:x:2000:", "wheel:x:2000:"),
            "renumbered": GROUP.replace("ops:x:2000:", "ops:x:2100:"),
            "private group renamed": GROUP.replace("svc:x:1001:", "svc2:x:1001:"),
        }.items():
            with self.subTest(label):
                self.assertNotEqual(digest(group=text), base)
        # The account's NSS provider order is part of what makes the record local.
        for label, nss in {
            "passwd provider": NSS.replace("passwd: files systemd", "passwd: sss files"),
            "group provider": NSS.replace("group: files systemd", "group: sss files"),
            "initgroups": NSS.replace("initgroups: files", "initgroups: sss"),
        }.items():
            with self.subTest(label):
                self.assertNotEqual(digest(nss=nss), base)

    def test_deleted_or_ambiguous_account_is_denied_and_recreation_needs_same_home(self):
        base = digest()
        gone = PASSWD.replace("svc:x:1001:1001:Service account:/home/svc:/bin/bash\n", "")
        with self.assertRaises(full.FullControlDenied):
            digest(gone)
        with self.assertRaises(full.FullControlDenied):
            digest(PASSWD + "svc:x:1009:1009::/home/svc:/bin/sh\n")
        with self.assertRaises(full.FullControlDenied):
            digest("svc:x:1001:1001:short\n")
        # Recreated with the same record but a new home directory (new inode, or a reused
        # inode number with a new generation, or a different owner) is a different account.
        for label, home in {
            "new inode": [HOME[0], HOME[1] + 1, HOME[2], HOME[3]],
            "reused inode, new generation": [HOME[0], HOME[1], HOME[2], HOME[3] + 1],
            "other device": [HOME[0] + 1, HOME[1], HOME[2], HOME[3]],
            "other owner": [HOME[0], HOME[1], 0, HOME[3]],
        }.items():
            with self.subTest(label):
                self.assertNotEqual(digest(home=home), base)


@unittest.skipUnless(sys.platform.startswith("linux"), "local Linux identity evidence")
class ApprovalVerificationTests(unittest.TestCase):
    """Real resolver, approved profile and launch boundary against the current account."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="drlink-approval-drift-")
        self.root = Path(self.temp.name)
        self.name = pwd.getpwuid(os.geteuid()).pw_name
        spec = {"administrative": os.geteuid() == 0, "roots": [str(self.root)], "cwd": str(self.root)}
        self.profile = full.approve_execution_profile(self.name, {self.name: spec})

    def tearDown(self):
        self.temp.cleanup()

    def test_approval_survives_unrelated_file_rewrites_but_not_account_changes(self):
        full.approved_execution_account(self.profile).launch_options()
        # Same evidence presented through different file metadata: still approved.
        real = full._local_account_source()
        churned = {key: value[:3] + [value[3] + 1, value[4] + 1] for key, value in real.items()}
        with patch.object(full, "_local_account_source", return_value=churned):
            full.approved_execution_account(self.profile).launch_options()
        # A change to the approved account itself is still denied.
        for field, value in (("shell", "/changed/shell"), ("home", "/changed/home")):
            actual = full._local_account_identity(self.name)
            actual[field] = value
            with patch.object(full, "_local_account_identity", return_value=actual):
                with self.assertRaisesRegex(full.FullControlDenied, "identity changed"):
                    full.approved_execution_account(self.profile).launch_options()
        tampered = copy.deepcopy(self.profile)
        tampered["accounts"][self.name]["identity"]["source"] = "f" * 64
        with self.assertRaisesRegex(full.FullControlDenied, "identity changed"):
            full.approved_execution_account(tampered)

    def refused(self, **change):
        profile = copy.deepcopy(self.profile)
        profile["accounts"][self.name]["identity"].update(change)
        accounts, refused = full.approved_accounts(profile)
        self.assertEqual((accounts, list(refused)), ({}, [self.name]))
        return profile, refused[self.name]

    def test_an_approval_bound_to_the_account_files_is_refused_at_once(self):
        """It would hold until any other account changes, and then end without a visible reason."""
        _profile, reason = self.refused(source=full.identity_digest(full._local_account_source()))
        self.assertIn("an earlier test build recorded the approval", reason)

    def test_a_refusal_says_what_changed(self):
        self.assertEqual(full.approved_accounts(self.profile)[1], {})
        self.assertIn("(login shell)", self.refused(shell="/bin/other")[1])
        self.assertIn("(groups)", self.refused(groups=sorted({os.getegid(), 4242424}))[1])

    def test_the_caller_is_not_sent_to_the_access_rules(self):
        import drlink_mcp_bridge as bridge
        service = next(kind for kind in vars(bridge).values() if hasattr(kind, "_changed_approval"))
        profile, _reason = self.refused(shell="/bin/other")
        denied = {"reason_code": "NO_COMPLETE_EXECUTION_GRANT"}
        text = service._changed_approval(full, profile, None, denied)
        self.assertIn("login shell", text)
        self.assertIn("AI Access is not the cause", text)
        self.assertIn("sudo drlink system execution configure", text)
        for approved, decision in ((self.profile, denied), (profile, {"reason_code": "AI_ACCESS_DENIED"}), (None, denied)):
            self.assertIsNone(service._changed_approval(full, approved, None, decision))

    def screen(self, action, profile, answers=()):
        import drlink_v24_wizard as wizard
        saved, lines, answers = [], [], list(answers)

        class Screen(wizard.WizardIO):
            def ask(self, prompt):
                lines.append(prompt)
                return answers.pop(0)

            def write(self, text):
                lines.append(text)
        record = {"generation": profile["generation"], "profile": profile}
        store = (None, lambda _root, **given: saved.append(given), ValueError)
        with patch.object(wizard, "_local_execution_record", return_value=("server", record)), \
                patch.object(wizard, "_local_execution_store", return_value=store):
            result = wizard._local_execution_review(type("Plane", (), {"root": None})(), Screen(), action)
        return result, "".join(lines), saved

    def test_the_owner_sees_a_refused_approval_and_renews_it_with_the_same_scope(self):
        text = self.screen("status", self.profile)[1]
        self.assertIn("Current approval: approved\n", text)
        self.assertNotIn("REFUSED", text)
        profile, reason = self.refused(shell="/bin/other")
        text = self.screen("status", profile)[1]
        self.assertIn("Current approval: approved, but refused now", text)
        self.assertIn("REFUSED %s: %s" % (self.name, reason), text)
        self.assertIn("roots %s; initial directory %s" % (self.root, self.root), text)
        # Approve again as it was, Apply
        result, text, saved = self.screen("configure", profile, ["1", "1"])
        self.assertIn("1) Approve again as it was: %s\n" % self.name, text)
        self.assertEqual(result, 0, text)
        self.assertEqual(saved[0]["accounts"][self.name]["roots"], [str(self.root)])
        self.assertEqual(saved[0]["accounts"][self.name]["cwd"], str(self.root))


def _dedicated_host() -> str | None:
    """Return a reason when real OS-account mutation must not run here."""
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return "needs a Linux root fixture"
    if os.environ.get("GITHUB_ACTIONS") != "true" and os.environ.get("DRLINK_DEDICATED_TEST_HOST") != "1":
        return "creates and deletes real OS accounts: only on a dedicated CI runner or test host"
    for marker in ("/etc/drlink/config.json", "/usr/local/lib/drlink/frp_frontend.py"):
        if os.path.exists(marker):
            return "Link is installed on this host"
    return None


_LIVE_SKIP_REASON = _dedicated_host()
if _LIVE_SKIP_REASON is not None and os.environ.get("DRLINK_REQUIRE_LIVE_ACCOUNT_TEST") == "1":
    # The CI step that runs this file as root on an ephemeral runner sets this flag so a
    # silent skip cannot pass for the live useradd/userdel proof.
    raise SystemExit("live account churn test required but unavailable: " + _LIVE_SKIP_REASON)


@unittest.skipIf(_LIVE_SKIP_REASON is not None, _LIVE_SKIP_REASON or "")
class LiveAccountChurnTests(unittest.TestCase):
    """Real useradd/userdel on a dedicated host (never on a shared Link host)."""

    def run_cmd(self, *argv, check=True):
        return subprocess.run(argv, check=check, capture_output=True, text=True)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="drlink-live-account-")
        self.base = Path(self.temp.name)
        self.suffix = "%d" % os.getpid()
        self.approved = "drlkapp" + self.suffix
        self.unrelated = "drlkoth" + self.suffix
        self.created = []
        self.addCleanup(self.cleanup_accounts)
        self.add_user(self.approved)
        spec = {"administrative": False, "roots": [str(self.base)], "cwd": str(self.base)}
        self.profile = full.approve_execution_profile(self.approved, {self.approved: spec})

    def add_user(self, name, *extra):
        self.run_cmd("useradd", "-m", "-s", "/bin/sh", *extra, name)
        self.created.append(name)

    def drop_user(self, name):
        self.run_cmd("userdel", name, check=False)

    def cleanup_accounts(self):
        for name in set(self.created):
            self.drop_user(name)
            shutil.rmtree("/home/" + name, ignore_errors=True)
        for leftover in Path("/home").glob("%s.old*" % self.approved):
            shutil.rmtree(leftover, ignore_errors=True)
        self.temp.cleanup()

    def assert_approved(self):
        account = full.approved_execution_account(self.profile)
        account.launch_options()
        self.assertEqual(account.name, self.approved)

    def assert_denied(self):
        with self.assertRaisesRegex(full.FullControlDenied, "identity changed|unavailable|not qualified"):
            account = full.approved_execution_account(self.profile)
            account.launch_options()

    def test_unrelated_account_creation_and_deletion_keep_approval(self):
        self.assert_approved()
        self.add_user(self.unrelated)
        self.assert_approved()
        self.drop_user(self.unrelated)
        self.assert_approved()

    def test_account_change_deletion_and_recreation_stay_denied(self):
        self.assert_approved()
        self.run_cmd("usermod", "-s", "/usr/sbin/nologin", self.approved)
        self.assert_denied()
        self.run_cmd("usermod", "-s", "/bin/sh", self.approved)
        self.assert_approved()
        # Delete, keep the old home aside, and recreate under the same name.
        self.drop_user(self.approved)
        self.assert_denied()
        home = "/home/" + self.approved
        shutil.move(home, home + ".old")
        self.add_user(self.approved)
        self.assert_denied()


if __name__ == "__main__":
    unittest.main()
