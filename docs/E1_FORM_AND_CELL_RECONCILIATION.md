# E1 form and cell reconciliation

Comparison is the recomputed `cli_e2e_companion.variants()` catalog from the current joined A3/A4 source against the supplied earlier `$F/E1/forms-44f09a44.json`. `$F/E1/forms-now.json` was refreshed from the current source on 2026-12-27 with:

```sh
python3 - <<'PY'
import json
from pathlib import Path
import sys
sys.path.insert(0, "tools")
import cli_e2e_companion
Path("/home/aella/claude-fix-20261227/E1/forms-now.json").write_text(json.dumps(cli_e2e_companion.variants(), indent=2, sort_keys=True) + "\n")
PY
```

The current catalog has **1009 forms and 1654 role/platform cells**. The old list had **1007 forms and 1655 cells**. Semantic form changes remove 10 role cells (4 `system diagnostics control-plane`, 4 `system diagnostics mcp`, and one cell each for the old AI Access and Internet Access examples) and add 9 (4 `system diagnostics runtime`, plus five one-cell forms for updated AI Access, Internet Access and Managed Host usage/refusal). The net change is −1 cell. This is a source-catalog change, not a reason to drop coverage. Mission-plan tests assert all **116 scenario IDs**, all **359 criteria**, and every catalog form exactly once in the plan; document-parity tests require all **135 public command paths** in both Full and CLI-only contracts. These checks do not claim any live scenario PASS.

**2026-12-29:** `set remote-access enforcement bypass` and `set remote-access enforcement enforce` add 14 forms and 18 cells: the catalog now has 1023 forms and 1672 cells for 137 command paths.

**2027-01-03:** the help of `show remote-access` and `show internet-access` names the `<RULE>` that both commands always took. That adds 2 forms and 2 cells: 1025 forms and 1674 cells for the same 137 command paths.

## Added form IDs

| ID | Type/form | Cells | Scenario | Cause |
|---|---|---|---|---|
| `set.ai-access#31` | `set ai-access with an unknown word or option: exit code 2 and the right form` (refuse) | server | U-013 | A4 command inventory added the malformed-form refusal as a discoverable CLI variant. |
| `set.managed-host#18` | `set managed-host on the wrong role: exit code 1 and where to run it` (refuse) | linux, windows, macos | O-012 | A3/A4 final grammar catalog added the host selector examples/refusal to the public path inventory. |
| `set.managed-host#19` | `set managed-host with an unknown word or option: exit code 2 and the right form` (refuse) | server | U-013 | A3/A4 final grammar catalog added the host selector examples/refusal to the public path inventory. |

## Removed form IDs

| ID | Type/form | Cells | Scenario | Cause |
|---|---|---|---|---|
| `system.diagnostics#11` | `system diagnostics with an unknown word or option: exit code 2 and the right form` (refuse) | server, linux, windows, macos | U-013 | `system diagnostics mcp` is AI/MCP-only and is excluded from the 102-ID Direct CLI profile (CA-146/CA-166). |

## Changed forms and cells

| ID | Earlier form/type/cells | Current form/type/cells | Cause |
|---|---|---|---|
| `set.ai-access#10` | `set ai-access managed-run source automation-ai destination ubuntu-prod permission command-exec job-timeout 1800 enabled` (use); cells `server`; owner `DA-04` | `set ai-access managed-run source automation-ai destination ubuntu-prod permission run-commands job-timeout 1800 enabled` (use); cells `server`; owner `DA-04` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#23` | `set ai-access … expires` (field); cells `server`; owner `DA-04` | `set ai-access … job-timeout inherit` (field); cells `server`; owner `DA-04` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#24` | `set ai-access … enabled` (field); cells `server`; owner `DA-04` | `set ai-access … expires` (field); cells `server`; owner `DA-04` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#25` | `set ai-access … disabled` (field); cells `server`; owner `DA-04` | `set ai-access … enabled` (field); cells `server`; owner `DA-04` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#26` | `set ai-access: default No and end of input change nothing` (confirm); cells `server`; owner `DA-04` | `set ai-access … disabled` (field); cells `server`; owner `DA-04` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#27` | `set ai-access: --yes answers, an inherited variable does not` (confirm); cells `server`; owner `DA-04` | `set ai-access: default No and end of input change nothing` (confirm); cells `server`; owner `DA-04` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#28` | `set ai-access ?, help and Tab show the form and change nothing` (help); cells `server`; owner `U-013` | `set ai-access: --yes answers, an inherited variable does not` (confirm); cells `server`; owner `DA-04` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#29` | `set ai-access on the wrong role: exit code 1 and where to run it` (refuse); cells `linux, windows, macos`; owner `O-012` | `set ai-access ?, help and Tab show the form and change nothing` (help); cells `server`; owner `U-013` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.ai-access#30` | `set ai-access with an unknown word or option: exit code 2 and the right form` (refuse); cells `server`; owner `U-013` | `set ai-access on the wrong role: exit code 1 and where to run it` (refuse); cells `linux, windows, macos`; owner `O-012` | A4 finalized AI Access permission and job-timeout grammar; the executable form now says `run-commands`, and `job-timeout inherit` is a value field. |
| `set.internet-access#07` | `set internet-access allow-update source office destination updates.example.com expires 2026-12-31T09:00:00+09:00` (use); cells `server`; owner `A-005` | `set internet-access allow-update source office destination update-server service https expires 2026-12-31T09:00:00+09:00 enabled` (use); cells `server`; owner `A-005` | A3/A4 finalized Internet Access rule grammar with a Service Object and explicit enabled state. |
| `set.managed-host#02` | `set managed-host ubuntu-prod group edge` (use); cells `server`; owner `A-001` | `set managed-host ubuntu-prod` (use); cells `server`; owner `A-001` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#03` | `set managed-host ubuntu-prod remote-service https` (use); cells `server`; owner `O-004` | `set managed-host ubuntu-prod group edge` (use); cells `server`; owner `A-001` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#04` | `set managed-host ubuntu-prod remote-service portal service https publication fqdn enabled` (use); cells `server`; owner `O-004` | `set managed-host ubuntu-prod remote-service https` (use); cells `server`; owner `O-004` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#05` | `set managed-host <HOST> remote-service <NAME> move start hostname auto` (use); cells `server`; owner `S-017` | `set managed-host ubuntu-prod remote-service portal service https publication fqdn enabled` (use); cells `server`; owner `O-004` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#06` | `set managed-host <HOST> remote-service <NAME> move finish` (use); cells `server`; owner `S-017` | `set managed-host <HOST> remote-service <NAME> move start hostname auto` (use); cells `server`; owner `S-017` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#07` | `set managed-host <HOST> remote-service <NAME> move cancel` (use); cells `server`; owner `S-017` | `set managed-host <HOST> remote-service <NAME> move finish` (use); cells `server`; owner `S-017` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#08` | `set managed-host <HOST> group <GROUP>` (use); cells `server`; owner `A-001` | `set managed-host <HOST> remote-service <NAME> move cancel` (use); cells `server`; owner `S-017` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#09` | `set managed-host <HOST> remote-service <NAME>` (use); cells `server`; owner `O-004` | `set managed-host <HOST>` (use); cells `server`; owner `A-001` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#10` | `set managed-host <HOST> remote-service <NAME> destination this-host service https enabled` (use); cells `server`; owner `O-004` | `set managed-host <HOST> group <GROUP>` (use); cells `server`; owner `A-001` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#11` | `set managed-host <HOST> remote-service <NAME> destination this-host service https hostname app.example.com enabled` (use); cells `server`; owner `O-004` | `set managed-host <HOST> remote-service <NAME>` (use); cells `server`; owner `O-004` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#12` | `set managed-host <HOST> remote-service <NAME> hostname none` (use); cells `server`; owner `O-004` | `set managed-host <HOST> remote-service <NAME> destination this-host service https enabled` (use); cells `server`; owner `O-004` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#13` | `set managed-host … group` (value); cells `server`; owner `A-001` | `set managed-host <HOST> remote-service <NAME> destination this-host service https hostname app.example.com enabled` (use); cells `server`; owner `O-004` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#14` | `set managed-host … remote-service` (value); cells `server`; owner `O-004` | `set managed-host <HOST> remote-service <NAME> hostname none` (use); cells `server`; owner `O-004` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#15` | `set managed-host ?, help and Tab show the form and change nothing` (help); cells `server`; owner `U-013` | `set managed-host … group` (value); cells `server`; owner `A-001` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#16` | `set managed-host on the wrong role: exit code 1 and where to run it` (refuse); cells `linux, windows, macos`; owner `O-012` | `set managed-host … remote-service` (value); cells `server`; owner `O-004` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `set.managed-host#17` | `set managed-host with an unknown word or option: exit code 2 and the right form` (refuse); cells `server`; owner `U-013` | `set managed-host ?, help and Tab show the form and change nothing` (help); cells `server`; owner `U-013` | A3/A4 finalized Managed Host selector and move examples; insertion of the direct host form shifts later numbered variants. |
| `system.diagnostics#02` | `system diagnostics mcp` (use); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics runtime` (use); cells `server, linux, windows, macos`; owner `O-008` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#03` | `system diagnostics control-plane` (use); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics … control-plane` (value); cells `server, linux, windows, macos`; owner `O-008` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#04` | `system diagnostics … control-plane` (value); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics … runtime` (value); cells `server, linux, windows, macos`; owner `O-008` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#05` | `system diagnostics … runtime` (value); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics … mcp` (value); cells `server, linux, windows, macos`; owner `O-008` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#06` | `system diagnostics … mcp` (value); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics --json` (flag); cells `server, linux, windows, macos`; owner `O-008` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#07` | `system diagnostics --json` (flag); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics --verbose` (flag); cells `server, linux, windows, macos`; owner `O-008` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#08` | `system diagnostics --verbose` (flag); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics --quiet` (flag); cells `server, linux, windows, macos`; owner `O-008` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#09` | `system diagnostics --quiet` (flag); cells `server, linux, windows, macos`; owner `O-008` | `system diagnostics ?, help and Tab show the form and change nothing` (help); cells `server, linux, windows, macos`; owner `U-013` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |
| `system.diagnostics#10` | `system diagnostics ?, help and Tab show the form and change nothing` (help); cells `server, linux, windows, macos`; owner `U-013` | `system diagnostics with an unknown word or option: exit code 2 and the right form` (refuse); cells `server, linux, windows, macos`; owner `U-013` | A4 diagnostics inventory uses `runtime`; removing MCP-only diagnostics shifts later variants and preserves remaining values/flags. |

The form IDs are stable only within a frozen companion catalog. An inserted/removed form renumbers later variants under that path; the rows above list every old/current ID whose semantic record changed, including its exact cell list.

## Regeneration and verification

```sh
python3 tools/generate_cli_e2e_execution_matrix.py --write
python3 tools/generate_cli_only_e2e_contract.py --write
python3 tools/generate_cli_e2e_execution_matrix.py --check
python3 tools/generate_cli_only_e2e_contract.py --check
nice python3 tests/test-cli-e2e-mission-plan.py
nice python3 tests/test-full-e2e-campaign.py
nice python3 tests/test-cli-only-e2e-document-parity.py
```
