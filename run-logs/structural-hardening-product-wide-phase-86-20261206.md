# Phase 86 — live R2 TEST acceptance and package evidence accuracy (2026-12-06)

## Exact-source R2 evidence

Source under test: `d7efc1158c70437e1e90f8c13ce686e8044c5484`.

- GitHub Actions workflow `47664119372` (`Package distribution R2 test namespace`) completed successfully. It used only `test/pr-339/d7efc1158c70437e1e90f8c13ce686e8044c5484/47664119372/`.
- Manifest SHA-256: `c9c18c3b5a99127a8a7b7771f563f84d1e654725747c319e42444c2753bbc097`.
- Linux downloaded the manifest and every declared object from `https://download.datarelay.run`; each package's observed byte length and SHA-256 matched its manifest entry. The workflow then executed the downloaded online Server bootstrap into a private `FRP_SERVER_TEST_ROOT` and verified `frps`, `drlink`, config, source head and FRP version. It performed no shared-host or systemd action.
- Read-only `stable/channel.json` returned 404. No stable/latest pointer was written. Secret hygiene passed after upload and across 1,043 scanned files. The seven-day receipt artifact is `15993807920` (archive digest `ec3e95c654f9c4e1371767036ff481614c7384007b2ed964844d3c071e39ef76`).
- Windows and macOS jobs both completed successfully. Each downloaded and verified its selected three package/runtime objects against the pinned manifest and ran the workflow's help-level bootstrap checks. Their receipt secret scans passed. These jobs do not constitute full Agent installation/update/rollback.

## Exact-head CI on `d7efc115`

- lint/Fast PR `47664127054`: SUCCESS.
- Engineering System `47664127344`: SUCCESS.
- Windows `47664127064`: SUCCESS, including PowerShell 5.1 and 7.
- macOS `47664127077`: SUCCESS; Apple Silicon was skipped by its host guard.
- P0 derived synchronization `47664127076`: SKIPPED by policy.
- The complete local non-Docker suite was not part of this lint run. `pull_request_target` retains its separate `BLOCKED_PLATFORM_POLICY` disposition.

## Package guide correction

The old guide incorrectly described the Linux Server workflow as a `--help` smoke check. It now states that the workflow installs the downloaded Server into an isolated runner root and distinguishes that from Windows/macOS Agent bootstrap help checks. Added a regression assertion tying those statements to the workflow's test root and installed Server binary.

- RED/GREEN: first assertion draft used the wrong shell-test spelling and failed before product behavior was tested; corrected the fixture to assert the actual `test -x "$test_root/usr/local/bin/frps"` command. `bash tests/test-release-docs.sh` then passed with `RELEASE_DOCS_TEST=PASS`.
- `git diff --check`: PASS.
- Source/test commit: `fb018db2c113e38784cf6e2fef20727895496851`.
- Deterministic artifact build: `bash scripts/build-release-artifacts.sh` PASS, source bound to `fb018db2`.
- Artifact commit: `a4c34f4b1960bb52747f203f7899fa26840eea7f`.
- `bash tests/test-change-closure-artifacts.sh` at `a4c34f4b`: PASS for bundle parity, checksum parity, manifest provenance, ordering and derived-artifact integrity. Manifest source `fb018db2` correctly precedes artifact-only HEAD `a4c34f4b`.

## Exact residual IDs

- All 244 behavioral-closure rows remain tracked; only S4 is formally closed. A1–A15 final independent proof, N-002, N-003, N-006 and full behavioral proof remain OPEN/PARTIAL.
- MHJ-0..5 remain OPEN/PARTIAL for remote/native Agent, external MCP clients, disconnect/restart and PTY/ConPTY acceptance.
- HSI-0..4 remain OPEN/PARTIAL for owner-authenticated application origin/cookie/redirect/refresh and forwarded-client-IP behavior. Owner-app browser cases remain NOT_RUN where unavailable.
- PKG-0..5 are partial: this exact R2 run proves upload/download/integrity, isolated Linux Server install and cross-platform package downloads. Full Agent install/update/rollback on Windows/macOS and final-candidate acceptance remain OPEN. Stable/official publication remains NOT_RUN and unauthorized.
- F-014/F-012 final exact-source review, P-1/P-4, retirement 12/12, restore 17/17, package hashes, final current-head full non-Docker suite and final exact-head gate remain outstanding.
- External Full User E2E remains owner-run/NOT_RUN; Apple Silicon and Docker distro matrix remain NOT_RUN; P0 is policy-skipped; `pull_request_target` is BLOCKED_PLATFORM_POLICY.

No final-gate file was created. No frozen candidate, other worktree, shared host, production, credential, permission, live configuration, stable R2 namespace, merge or release action occurred.
