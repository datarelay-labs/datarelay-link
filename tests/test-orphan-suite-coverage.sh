#!/usr/bin/env bash
# Meta-test: every tests/test-*.{sh,py} must be invoked by run-all.sh unless
# allowlisted (E2E / special infrastructure / intentionally separate).
# Also: every tests/windows/test-*.ps1 must be listed by tests/windows/run-all.ps1.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_ALL="$ROOT/tests/run-all.sh"
RUN_FAST="$ROOT/tests/run-fast-pr.sh"
WIN_RUN_ALL="$ROOT/tests/windows/run-all.ps1"
ALLOWLIST="$ROOT/tests/orphan-test-allowlist.txt"

[[ -f "$RUN_ALL" ]] || { echo "FAIL: missing run-all.sh"; exit 1; }
[[ -f "$RUN_FAST" ]] || { echo "FAIL: missing run-fast-pr.sh"; exit 1; }
[[ -f "$ALLOWLIST" ]] || { echo "FAIL: missing orphan-test-allowlist.txt"; exit 1; }
[[ -f "$WIN_RUN_ALL" ]] || { echo "FAIL: missing tests/windows/run-all.ps1"; exit 1; }

mapfile -t ALLOWED < <(grep -vE '^\s*(#|$)' "$ALLOWLIST" | sed 's/\r$//' | sort -u)
declare -A allow
for a in "${ALLOWED[@]}"; do allow["$a"]=1; done

run_all_text="$(cat "$RUN_ALL")"
run_fast_text="$(cat "$RUN_FAST")"
win_run_all_text="$(cat "$WIN_RUN_ALL")"

# These user-facing regressions must run on the Fast PR candidate, not only in
# the longer run-all suite. The PTY case covers actual CLI discovery; UX-02/03
# protect the existing Remote Service wizard and show/status diagnostics.
for required_fast_test in \
  test-frpctl-pty-completion.sh \
  test-cli-navigation-consistency.py \
  test-ai-access-rule-discovery.py \
  test-v24-ux02-remote-service-wizard.py \
  test-v24-managed-remote-service-wizard.py \
  test-v24-ux03-service-diagnosis.py \
  test-v24-ux03-remote-service-show-diagnosis.py \
  test-v24-restore-client-inventory.py \
  test-v24-managed-host-retirement.py \
  test-batch-transaction-ownership.py \
  test-release-recovery-dual-role-audit-docs-closure.py; do
  if ! grep -qF "$required_fast_test" <<<"$run_fast_text"; then
    echo "FAIL: required candidate-gate regression is not registered in run-fast-pr.sh: $required_fast_test" >&2
    exit 1
  fi
done

for required_fast_case in \
  test_every_navigation_action_has_a_purpose_description \
  test_navigation_commands_and_workflows_resolve_to_implementations \
  test_help_commands_matches_role_and_hidden_catalog_inventory \
  test_every_public_command_path_token_is_reachable_by_tab_for_its_role \
  test_question_help_exposes_every_public_path_and_role_argument_choice \
  test_question_help_exposes_every_tail_field_and_enum_for_role \
  test_question_help_exposes_every_positional_argument_stage \
  test_public_positional_selector_candidates_match_role_and_acceptance \
  test_tail_fields_and_enumerated_values_are_reachable_by_tab \
  test_quoted_paths_with_spaces_remain_one_argument_and_bad_quotes_fail_closed; do
  if ! grep -qF "$required_fast_case" <<<"$run_fast_text"; then
    echo "FAIL: CLI navigation contract case is not registered in run-fast-pr.sh: $required_fast_case" >&2
    exit 1
  fi
done

# A registered shell test need not have the executable bit. The macOS
# glob must use Bash, as do the explicit platform CI runners.
if ! grep -qFx '  bash "$macos_test"' <<<"$run_all_text"; then
  echo "FAIL: run-all macOS shell tests must use bash, not direct execution" >&2
  exit 1
fi

covered_by_glob() {
  local f="$1"
  # run-all uses: for macos_test in ./tests/test-macos-*.sh; do
  if [[ "$f" == test-macos-*.sh ]] && grep -q 'test-macos-\*\.sh' <<<"$run_all_text"; then
    return 0
  fi
  return 1
}

mapfile -t FOUND < <(
  cd "$ROOT"
  find tests -maxdepth 1 -type f \( -name 'test-*.sh' -o -name 'test-*.py' -o -name 'test_*.py' \) \
    | sed 's|^tests/||' | sort
)

missing=()
for f in "${FOUND[@]}"; do
  if [[ "$f" == "test-orphan-suite-coverage.sh" ]]; then
    continue
  fi
  in_all=0
  in_fast=0
  grep -qE "(^|[[:space:]/\"'])${f//./\\.}" <<<"$run_all_text" && in_all=1 || true
  grep -qE "(^|[[:space:]/\"'])${f//./\\.}" <<<"$run_fast_text" && in_fast=1 || true
  if ((in_fast && !in_all)) && ! covered_by_glob "$f" && [[ -z "${allow[$f]:-}" ]]; then
    missing+=("$f (run-fast-pr only; add to run-all or document exception)")
    continue
  fi
  if ((in_all || in_fast)); then
    continue
  fi
  if covered_by_glob "$f"; then
    continue
  fi
  if [[ -n "${allow[$f]:-}" ]]; then
    continue
  fi
  missing+=("$f")
done

# A test that is always skipped is no test. One that is skipped without root must run in the root job.
python3 - "$ROOT/tests" <<'PY'
import ast, pathlib, re, sys

root = pathlib.Path(sys.argv[1])
privileged = (root / 'run-privileged.sh').read_text(encoding='utf-8')


def called(node):
    if isinstance(node, ast.Call):
        node = node.func
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ''


def always_skipped(node):
    if any(called(item) == 'skip' for item in node.decorator_list):
        return True
    if isinstance(node, ast.ClassDef) or not (node.name.startswith('test') or node.name in ('setUp', 'setUpClass')):
        return False
    return any(isinstance(item, ast.Raise) and called(item.exc) == 'SkipTest'
               or isinstance(item, ast.Expr) and called(item.value) == 'skipTest' for item in node.body)


def needs_root(text, python):
    if python:
        reasons = [value.value for node in ast.walk(ast.parse(text)) if isinstance(node, ast.Call)
                   and called(node) in ('skipUnless', 'skipIf', 'skipTest', 'SkipTest')
                   for value in ast.walk(node) if isinstance(value, ast.Constant) and isinstance(value.value, str)]
    else:
        reasons = re.findall(r'(?m)^.*\bSKIP .*$', text)
    return any(re.search(r'(?<!non-)\broot\b', reason) for reason in reasons)


always, unregistered = [], []
for path in sorted([*root.glob('test[-_]*.py'), *root.glob('test-*.sh')]):
    text = path.read_text(encoding='utf-8')
    python = path.suffix == '.py'
    if python:
        always += ['%s:%s:%s' % (path.name, node.lineno, node.name) for node in ast.walk(ast.parse(text))
                   if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and always_skipped(node)]
    if path.name != 'test-orphan-suite-coverage.sh' and needs_root(text, python) \
            and not re.search(r'(?<![\w-])(?:test-)?%s(?![\w-])' % re.escape(path.stem[len('test-'):]), privileged):
        unregistered.append(path.name)
if always:
    print('FAIL: always skipped: ' + ', '.join(always), file=sys.stderr)
if unregistered:
    print('FAIL: skipped without root and not in run-privileged.sh: ' + ', '.join(unregistered), file=sys.stderr)
sys.exit(bool(always or unregistered))
PY

mapfile -t WIN_FOUND < <(
  cd "$ROOT"
  find tests/windows -maxdepth 1 -type f -name 'test-*.ps1' \
    | sed 's|^tests/windows/||' | sort
)

win_missing=()
for f in "${WIN_FOUND[@]}"; do
  if grep -qF "'$f'" <<<"$win_run_all_text" || grep -qF "\"$f\"" <<<"$win_run_all_text"; then
    continue
  fi
  if [[ -n "${allow[windows/$f]:-}" || -n "${allow[$f]:-}" ]]; then
    continue
  fi
  win_missing+=("windows/$f")
done

if ((${#missing[@]})) || ((${#win_missing[@]})); then
  echo "FAIL: tests not invoked by platform runners and not allowlisted:" >&2
  printf '  %s\n' "${missing[@]}" "${win_missing[@]}" >&2
  exit 1
fi
echo "ORPHAN_TEST_CHECK=PASS (${#FOUND[@]} top-level + ${#WIN_FOUND[@]} windows candidates)"
