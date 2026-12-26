#!/usr/bin/env python3
"""Runs the steps of release-attest.yml from the list of files to the integrity gate, for each kind of ref.

The attestation service and ``gh`` are replaced by one that knows exactly the files that the
workflow hands to the attest step, so a file that is verified without being attested fails here.
"""
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/release-attest.yml").read_text(encoding="utf-8")
COMMIT = "c" * 40
GH = """#!%s
import hashlib, json, os, sys
assert sys.argv[1:3] == ["attestation", "verify"], sys.argv
subject, bundle = sys.argv[3], json.load(open(sys.argv[sys.argv.index("--bundle") + 1]))
if hashlib.sha256(open(subject, "rb").read()).hexdigest() not in bundle["digests"]:
    sys.exit("no attestation for " + subject)
print(json.dumps([{"verificationResult": {"signature": {"certificate": {
    "sourceRepositoryDigest": bundle["commit"], "sourceRepositoryRef": bundle["ref"]}}}}]))
""" % sys.executable


def steps():
    """name -> text of every step; the workflow has one ``- name:`` for each."""
    parts = re.split(r"(?m)^      - (?=name: )", WORKFLOW)[1:]
    return {part.split("\n", 1)[0][len("name: "):].strip(): part for part in parts}


def script(step):
    return textwrap.dedent(re.search(r"(?ms)^        run: \|\n(.*?)(?=^ {0,8}\S|\Z)", step).group(1))


class ReleaseAttestSubjects(unittest.TestCase):
    def run_steps(self, ref, channel, *, subject_path=None, commit=COMMIT):
        every = steps()
        collect = next(s for s in every.values() if "tee subject-list.txt" in s)
        attest = next(s for s in every.values() if "uses: actions/attest-build-provenance@" in s)
        verify, gate = every["Verify attestation (authoritative)"], every["Release integrity gate"]
        pattern = subject_path or re.search(r"(?m)^ +subject-path: (\S.*)$", attest).group(1)
        with tempfile.TemporaryDirectory(prefix="drlink-attest-") as tmp:
            base = Path(tmp)
            for name in ("bootstrap-client.sh", "bootstrap-server.sh", "bootstrap-server-online.sh", "bootstrap-server-core.tar",
                         "bootstrap-client.ps1", "uninstall-client.sh", "uninstall-server.sh", "sbom.spdx.json"):
                (base / "dist").mkdir(exist_ok=True)
                (base / "dist" / name).write_text(name)
            (base / "SHA256SUMS").write_text("sums")
            (base / "release-manifest.json").write_text("{}")
            (base / "evidence.json").write_text('{"kept": true}')
            (base / "scripts").mkdir()
            # Its own test covers what the projection writes; here it only has to replace the manifest.
            (base / "scripts/project-stable-release.py").write_text(
                "import sys\nopen(sys.argv[sys.argv.index('--output') + 1], 'w').write('{\"stable\": true}')\n")
            (base / "bin").mkdir()
            (base / "bin/gh").write_text(GH)
            (base / "bin/gh").chmod(0o755)
            env = {**os.environ, "PATH": "%s:%s" % (base / "bin", os.environ["PATH"]), "INPUT_REF": ref,
                   "QUALIFICATION_EVIDENCE_PATH": "evidence.json" if channel == "stable" else "",
                   **dict.fromkeys(re.findall(r"(?m)^          ([A-Z0-9_]+): \$\{\{", collect), "x"), "GH_TOKEN": "none"}
            env.update(INPUT_REF=ref, QUALIFICATION_EVIDENCE_PATH="evidence.json" if channel == "stable" else "",
                       BUNDLE_PATH="bundle.json", RELEASE_COMMIT=COMMIT, EXPECTED_TAG=ref, CHANNEL=channel)

            def run(step):
                text = re.sub(r"\$\{\{.*?\}\}", "x", script(step))
                return subprocess.run(["bash", "-e", "-c", text], cwd=base, env=env, capture_output=True, text=True)
            done = run(collect)
            self.assertEqual(done.returncode, 0, done.stderr)
            attested = [p for part in pattern.split("\n") for p in glob.glob(str(base / part.strip())) if os.path.isfile(p)]
            (base / "bundle.json").write_text(json.dumps({
                "digests": [hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in attested],
                "commit": commit, "ref": "refs/tags/" + ref}))
            listed = {line.split("/", 1)[1] for line in (base / "subject-list.txt").read_text().split()}
            checked = run(verify)
            passed = run(gate) if checked.returncode == 0 else checked
            return listed, passed

    def test_a_stable_tag_reaches_the_gate(self):
        listed, result = self.run_steps("v2.4.0", "stable")
        self.assertIn("qualification-evidence.source.json", listed)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RELEASE_INTEGRITY=PASS", result.stdout)

    def test_candidates_and_development_commits_reach_the_gate(self):
        for ref, channel in (("v2.4.0-rc.1", "rc"), ("d" * 40, "development")):
            with self.subTest(ref=ref):
                listed, result = self.run_steps(ref, channel)
                self.assertNotIn("qualification-evidence.source.json", listed)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_file_that_was_not_attested_stops_a_stable_tag(self):
        _listed, result = self.run_steps("v2.4.0", "stable", subject_path="release-subjects/bootstrap-*")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no attestation for release-subjects/", result.stderr)

    def test_an_attestation_of_another_commit_stops_the_release(self):
        _listed, result = self.run_steps("v2.4.0", "stable", commit="e" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("!= release commit", result.stderr)


if __name__ == "__main__":
    unittest.main()
