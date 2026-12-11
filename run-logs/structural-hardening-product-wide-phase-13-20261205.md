# Product-wide structural hardening — Phase 13 Agent endpoint propagation

## Candidate and scope

- Started from pushed candidate `7f7031aaee1dae8e43d072b0736521d59d1890f2` in the owner-selected worktree/branch.
- Implementation commit: `a7582ec4` (`fix: publish remote service hostname to agent`).
- Frozen candidate/PR #338, other worktrees, deployments, installed services and shared lab hosts were not touched.

## HSI-2 RED → GREEN

The server-side Remote Service upsert now returns an assigned per-service public hostname as `endpoint_host`; when none is assigned, legacy shared-host behavior remains. The existing Agent synchronize path persists the response endpoint host and uses it in endpoint/connection display, without changing the allocated port or Agent authority over the hostname.

- RED: `tests/test-remote-service-upsert-no-churn.py::test_server_assigned_hostname_is_returned_as_the_agent_endpoint_host` observed `127.0.0.1` instead of `db-access.example.com` after server-side assignment.
- GREEN: `python3 tests/test-remote-service-upsert-no-churn.py` PASS 8/8, including endpoint hostname/port preservation; `python3 tests/test-hsi-service-hostnames.py` PASS 4/4.
- `python3 -m py_compile lib/drlink_mgmt_sync.py` PASS; `python3 tools/structure_lint.py --check` PASS S1–S7=0.

## Exact residual IDs

- `HSI-1`: PARTIAL. Hostname value/storage, strict FQDN validation, active uniqueness and port-compatible TLS passthrough are implemented. Shared-443 SNI routing, actual public operator configuration route, DNS conflict resolution and unknown-SNI fail-closed acceptance remain open.
- `HSI-2`: PARTIAL. Agent sync now receives/persists/displays the service endpoint hostname. Public CLI/API/help for operator assignment, managed request lifecycle, reference audit and explicit restore/rollback value semantics remain open.
- `HSI-0`, `HSI-3`, `HSI-4`: generic collision evidence exists; actual product browser route, app-specific cookie/redirect/websocket acceptance and independent audit/final-head CI remain open.
- Previous residuals remain: `A1–A15` final exact-HEAD review, N-003, complete 244-row behavioral proof; `N-002`; `MHJ-0–5` outstanding acceptance listed in the ledger. `PKG-0–5` remains after HSI.

## Next action

Continue with the canonical public operator configuration path and follow the hostname through Managed Remote Service requests, then design/implement the optional shared-443 SNI passthrough with unknown names denied and loopback browser proof. Revisit independent MHJ/A/N residuals as required. No terminal gate or overall completion is claimed.
