# Structural hardening product-wide — Phase 136

## Ambiguous AI Access Rule selector completion

- Added a deterministic grammar regression asserting that the prefix `share` retains both `shared-alpha` and `shared-alpine` candidates.
- Added a real PTY regression using the isolated dispatcher. Two Tab presses display both matching names and never dispatch the partially entered mutation.
- **Focused verification:** `python3 tests/test-ai-access-rule-discovery.py` PASS (15 tests); `bash tests/test-frpctl-pty-completion.sh` PASS on GNU Readline, including `PTY_AMBIGUOUS_AI_ACCESS_RULE_PREFIX=PASS` and final `FRPCTL_PTY_COMPLETION_TEST=PASS`; `git diff --check` PASS before commit.
- No product implementation change was needed: existing completion preserved both candidates and the REPL safely exposed them. This phase closes the GNU Readline ambiguous-selector behavior criterion with direct evidence; it does not establish macOS/libedit or live inventory freshness.
- **Source/test commit:** `afba496d26539226bc23a7dd249d1eced8a4ebb4` (`Test ambiguous AI access rule completion`), pushed to PR #339 branch.
- **Exact-head GitHub evidence:** combined status `statuses=[]`; pull_request workflow runs `workflow_runs=[]`. No CI PASS is claimed.

## Exact residual IDs

CLI-DISC-001..008 remain open for installed role-specific inventory freshness, complete parser/help/?/menu/docs parity, path-option behavior and filesystem existence, novice Server/Agent journeys, and full frozen-candidate defect collection. The ambiguous-selector criterion is proven only for the isolated GNU Readline fixture; native macOS/libedit remains unverified. The 244 structural behavioral rows (only S4 formally closed), A1–A15 and N-002/N-003/N-006 re-audit, P0 #302, remaining ACR/SRE, MHJ-0..5, HSI-0..4, PKG-0..5 and final frozen-candidate qualification remain open as tracked.

**Next action:** continue the owner-ordered CLI simplification / Remote Service / CLI-DISC sequence, then reselect independent unfinished roadmap work. No full qualification is run before the candidate freeze.
