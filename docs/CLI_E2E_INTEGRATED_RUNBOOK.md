# DataRelay Link 2.4 — Integrated CLI Full User E2E 실행 가이드
개정: 2026-12-25 KST. 이전 독립 리뷰 334a4c78, 시간 최적화 제안 b58db48e 기준. 교차 확인한 제품 후보 df0df414 (설치 소스 90aec3db). 이 branch는 테스트 문서/도구 전용이며 설치본 버전이 아니다.

## 1. 목표 및 진입점
**실제 사용자 업무 흐름으로 모든 기능을 끝까지 검증하고, 동일한 real action/effect를 조건이 일치하는 여러 assertion에 연결한다.** 아래 세 결과를 서로 대신하지 않는다.
- CLI_ONLY: 102개 원본 ID/359 criterion (P-019 optional), 원래 native platform/반복/real traffic 기준.
- ALL_CLI: 위 + 135개 public path, 1,007개 form, **1,655개** role/platform form cell, Direct AI 관리 10개. 기존 1,483개 계산에서 wrong-role 118개 명령 형식이 허용 역할에 잘못 배정되어 있던 것을 발견했다. 102 Server-only 형식은 Linux/Windows/macOS의 잘못된 역할에서 각각 거부되어야 하고, 16 Agent-only 형식은 Server에서 거부되어야 한다. 총 +172 net cell, 1,007개 기존 form ID 보존.
- FULL: 116개, 실제 Direct/AI client/MCP 및 조건부 Plugin, 혼합 scenario의 distinct AI proof, exact HEAD 두 번 완주. CLI-only 또는 code/unit test PASS로 대체하지 않는다.

산출물:
1. [51-step integrated matrix](CLI_E2E_INTEGRATED_MISSION_MATRIX.md): 9개 CLI 미션, 14개 Full-only ID/혼합 역할, optional endurance; 모든 원본 ID/criterion/form/DA 매핑.
2. `docs/cli-e2e-integrated-missions.json`: machine-readable 51-step catalog, 보호할 전체 명령/플랫폼 및 proof 후보.
3. `tools/cli_e2e_mission_plan.py`: regenerate/check, 실 RUN ledger remaining, original ID close readiness, atomic reviewed batch recording.
4. [Original scenario contract](FULL_USER_E2E_SCENARIOS.md), [CLI-only](CLI_ONLY_E2E_SCENARIOS.md), [criteria](CLI_ONLY_E2E_CRITERIA.md), [finish-first](CLI_E2E_FINISH_FIRST_RUNBOOK.md): 기존 normative 규칙 그대로 적용.
5. [시간 최적화 분석](CLI_E2E_TIME_OPTIMIZATION_PROPOSAL.md): 81시간은 기존 direct work model, 24–36시간은 파일럿 검증 전 개선 목표일 뿐이며 완료 제한이 아니다. 1,655 corrected cells와 실제 command/evidence overhead를 실측 ETA에 반영한다.

## 2. 시작하기 (controller가 하는 일)
개발 서버에서 실제 latest 2.4 source/catalog/CLI reference와 문서 branch를 대조하고 승인된 후보로 freeze. 생성물 drift 검사. 90aec3db에서 CLI path 자체 변화는 없지만, restore 후 revoke/disable된 AI Identity와 OAuth 승인의 재사용 절차 강화가 있으므로 J3.04, J6.04 및 M.01에서 반드시 검증한다. 새 제품 HEAD에서 public grammar가 바뀌면 generator/catalog/actual help를 재대조 후 새 plan을 freeze. 기존 RUN_ID와 frozen ledger 수정 금지.

~~~sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/cli_e2e_mission_plan.py check
python3 tools/e2e_execution_plan.py estate
# RUN은 private persistent path, 실제 candidate full SHA는 HEAD
umask 077
mkdir -p "$RUN"
python3 tools/cli_e2e_companion.py init --run-root "$RUN" --source-head "$HEAD"
python3 tools/cli_e2e_mission_plan.py remaining --run-root "$RUN"
~~~

생성 도구는 host 접속/자격변경을 하지 않는다. 실제 native test는 existing scoped authorization에서 첫 사용자 action으로 시작한다. 독립 connection probe/새 VM/container/임의 새 host 금지. 이전 승인과 현재 실제 owner-private inventory를 모두 확인하고, 사용 중인 호스트를 기다리거나 다른 compatible authorized lane 사용. 이전 branch의 1,483-cell freeze는 이 개정 catalog와 불일치하므로 신규 run에서만 적용하고 historical PASS를 변환하지 않는다.

## 3. 실행 순서 및 host lane
| 실행 묶음 | 우선 실행 | 병행 가능한 lane / 독점 조건 |
|---|---|---|
| Start J0/J1 | F first actual CLI, enrollment and native Agent identity; Linux apt/rpm, Windows, macOS 각 첫 작업 시작 | OOB 경로 유지. 각 OS의 own fixture와 독립 help/role tests parallel; global enrollment/cert 변경은 기존 lease 규칙 |
| J2 서비스 | native SSH/HTTP/S/TCP/Fixed TCP/LAN + CRUD/Bundle, 실제 receiver/checksum | 네임스페이스 → Linux 3개 초기 mutation lanes. normal/fixed allocator capacity/race/global Bundle은 단독 |
| J3 policies/AI | 실제 inbound/outbound 양방향 허용/차단, dynamic groups, identities/permissions | dev-drproxy 기존 proxy 역할. F global policy switch 독점, assigned protected sources 유지 |
| J4 FQDN/TLS | scoped zone/automatic manual hostname/port migration/cert operations | DNS-01 실제 propagation 대기에는 independent preparatory/read lane 수행, global DNS product state만 scope lock. Cloudflare token은 owner가 CLI로 입력 |
| J5 incidents | 실제 fault/reconnect/race, long-lived sessions, all-host traffic | Server restart는 F exclusive; cross-agent unaffected proof는 own whole-fleet scenario 안에서 실행 |
| J6 lifecycle | nonempty stable upgrade, rollback, native reboot/remove, backup/restore | F에서만 if R unassigned. frp-e2e-linux114는 owner explicitly assigned 후에만 R; F whole-fleet 테스트에 쓰는 Agent와 R 자원 겹치지 않음 |
| J7 load | direct baseline부터 순수 및 mixed cases, 실제 1h soak | 60s warmup, 기본 현재 실행 계획 3×300s 유지, 3개 독립 point sample 한 300s 방식은 승인 profile 대조 결과가 동일 의미일 때만 변경. 독립 기계/자료 준비는 가능, 순수 load 중 무관한 부하 금지 |
| J8 close | 모든 negative/repeat/unknown outcome의 부족분만 | 기존 source/contract/RUN/role/target/repeat/context/traffic proof 연결. 조건이 다르면 새 step 필요 |
| M Full only | 실제 해당 MCP server and genuine external client, consent, AI roles, Plugin 조건부 | F 일반 CLI와 별도. mcp-link는 실제 전용 테스트 소유권 확인 없이는 변경 금지; 운영 host substitution 금지 |

현재 inventory 정적 확인 기준 F=frp-e2e-server, Linux 8, Windows 1, macOS 1, AWS independent external 1. dev-drproxy는 전용 egress/customer proxy 역할, R 없음. DNS zone/token/offsite 필요한 assertion만 대기. Windows/macOS가 느리거나 자면 별도 준비 및 resume; 다른 플랫폼 PASS로 대체 금지. 새로운 30/100 실제 호스트를 가정하지 않는다. 모든 물리 호스트 scale와 논리 connection pressure 분리.

## 4. 실제 행동과 반복
51-step matrix의 "Action"에서 acting persona에게는 **목표만** 제공한다. Persona는 installed `drlink` help/menu/Wizard/REPL에서 public action을 발견하고 실행한다. Controller/auditor만 실제 command form 표와 canonical 세부 기준을 사용한다. 숨은 SQL/DB/API로 user action을 대체하지 않는다. 기계적 반복/부하/receiver/수집은 native public CLI와 실제 프로토콜 사용.
- 실제 시작 조건에서 3회 state change 및 lifecycle cycle, 2 fresh enrollment+1 invalid, restart/reconnect 3 where safe, race 3 rounds, injected failure+recovery 2, read 2 contexts, applicable AI high-risk 2개 equivalent state.
- 예시: J2.04 Remote Service는 첫 wizard create/readback/real traffic → direct edit/disable/enable/recheck → delete/recreate via different starting state/Bundle; invalid duplicate/target-down/foreign Agent must be witnessed separately. 원래 3 lifecycle cycle에 미달하면 진행.
- J3 actual policy allow/deny 테스트는 양방향 각각의 실제 client/receiver에서 결과 확인. J3.03 group 이동 전후 current member/removed/other group and overlapping grant, rename/recreate.
- J6.04 restore: valid backup/invalid archive, withdrawal history, 실제 nonempty config/port/service/trust compare. 기존 AI access 승인 자동 복구 금지; revoke/disable 첫 상태 확인, revoked identity는 rotate, actual OAuth 연결 및 승인, Rule enable, local execution approval 다시 수행. 단순 pending approve가 revoked/disabled/unverified user를 revive하면 FAIL. config disabled identity의 rotate로 묵시 활성화해도 FAIL.
- J7 각 distinct workload와 순수 baseline은 따로; mixed P-024 row는 동일 compatible workload interval이면 다른 row와 시간 중첩 가능하되 each row CLI/effects/traffic/metric 별도. P-013 3600s 지속 필수, 실패/중단 soak를 단축 또는 합산 금지.
- S-024/S-025/P-017 및 cross-proof 표는 앞서 발생한 실제 error/recovery/repeat/metrics를 검토한다. compatible evidence 있으면 재실행 불필요. missing/error/role/platform/time context가 다르면 별도로 실행한다.

## 5. 원래 lease와 새 batch 원장 통합
기존 lease는 유지하고 workflow/receipt를 통합한다. 예: J2.07의 normal/fixed exhaustion 실제 action을 하나의 authorized primary scenario에서 실행하고 manifest/effect를 보관. 관련 S-013/S-020 원본 lease에서 해당 증거가 같은 RUN/candidate/state/host/repeat assertion인지 검토하여 link, nonoverlap criterion만 새 action. 불필요한 재설치·공통 상태 전환 방지. 기존 도구가 요구하는 각 원본 scenario의 cleanup/lease를 생략하거나 동일 global resource를 동시에 재할당하지 않는다. 더 세분화된 cross-scenario mission-sublease/semantic lock은 review 후속 최적화이며 현재 구현되지 않았다.

~~~sh
python3 tools/e2e_scenario_lifecycle.py begin --run-root "$RUN" --scenario-id U-001 --targets 'frp-e2e-server;frp-e2e-ubuntu22' --namespace "$NS"
# 실제 user CLI와 traffic을 실행/관찰하고 redacted receipt를 RUN 아래 저장
python3 tools/cli_e2e_mission_plan.py record-criteria --run-root "$RUN" --batch-file receipts/criteria-batch.json
python3 tools/cli_e2e_mission_plan.py record-forms --run-root "$RUN" --batch-file receipts/forms-batch.json
python3 tools/cli_e2e_mission_plan.py check-close --run-root "$RUN" --scenario-id U-001
# canonical close/suspend rules retained (including cleanup and exact installed HEAD)
~~~

위 batch file은 각각 JSON list이다. 구조 예시 (값은 placeholder, 실제 PASS로 복사 금지):
~~~json
[{"cid":"U-001.01","target":"ACTUAL_NATIVE_ALIAS","installed_head":"ACTUAL_40_HEX_INSTALLED_SOURCE","result":"ACTUAL_OBSERVED_OUTCOME","command":"ACTUAL_TYPED_COMMAND","evidence":"receipts/ACTUAL_REVIEWED_PROOF.txt","reason":"ACTUAL_REASON_IF_NONPASS_OR_EMPTY_FOR_PASS"}]
~~~
~~~json
[{"form_id":"EXACT_FORM_ID_FROM_MATRIX","scenario":"ACTIVE_ORIGINAL_ID","target":"ONE_ACTUAL_ALIAS","installed_head":"ACTUAL_40_HEX_INSTALLED_SOURCE","result":"ACTUAL_OBSERVED_OUTCOME","command":"ACTUAL_TYPED_COMMAND","evidence":"receipts/ACTUAL_REVIEWED_PROOF.txt","reason":""}]
~~~

Batch는 1..256 reviewed rows; 원장 기존 증거 확인 1회, 새 receipt별 해시 cache, commit 전 재검증, atomic write 1회. Invalid row 하나라도 해당 ledger batch 전체 미적용. Criteria와 form은 각각 별도 atomic ledger transaction이다; 둘 중 하나 성공/다른 하나 실패 시 remaining 조회 후 누락만 보완. Exact explicit form ID 및 한 실제 target만 받으며 glob/multi-host PASS 금지. Current lease/target scope, exact candidate, observed failure non-overwrite, receipt identity 및 blocker 문법 기존 guard 유지. 같은 transcript를 공유할 때 actual typed command+observable sub-assertion/role/platform마다 각각 별도 row 필요. 도구가 실제 효과를 자동 판정하지 않는다. 사용자 행동 없이 batch file만 작성하는 것은 PASS 아님.

**기록 성능 로컬 실측(제품 E2E 아님):** 합성 테스트 원장에 48개 명령 form receipt를 기록했을 때 기존 개별 기록 3.453초, 새 atomic batch 0.076초(각 1회, ledger 기록만 약 45배). 같은 실제 installed-host proof의 실행 시간 및 전체 E2E 단축률과는 다르다.

close 전 check-close의 open/unassigned/nonpass 확인. review_close_possible=true는 pending cell이 없음을 뜻하는 advisory; actual PASS/FAIL/BLOCKED label, required persona, cleanup 및 native repeats는 기존 권위 있는 검사로 판단. 실패 또는 증명된 blocker가 있어도 unaffected 작업 마친 후 기록. Late gap after frozen close는 결함으로 보고하고 기존 기록을 변경하지 않는다. 모든 applicable form을 소유 scenario에서 먼저 완료하고 close한다.

## 6. 지속 실행 및 결과
10분 간격 내부 checkpoint: actual elapsed, received evidence, pending cell IDs, active/suspended/owned resources, product fail, external blocker, next action. Long test process persistent job+recorded id/log/timestamps; chat 종료만으로 stop하지 않는다. Unknown mutation은 public readback 후 다음 missing action 결정. Time shortage=IN_PROGRESS, busy=queue, legitimate unavailable dependency=attempted/error/alternative evidence. Failed cleanup 해당 resource quarantine. Product defect 발견 시 현재 exact candidate failure 유지하고 다른 독립 단계 진행. 임시 patch와 candidate 혼합 금지.

마지막:
~~~sh
python3 tools/cli_e2e_mission_plan.py remaining --run-root "$RUN"
python3 tools/cli_only_e2e_inventory.py summary --run-root "$RUN"
python3 tools/cli_e2e_companion.py summary --run-root "$RUN"
~~~
Remaining missing form/criterion/DA, missing native platform, unknown qualification/blocked/FAIL, open lease/suspended/quarantine 각각 집계. 원래 Full User final separate direct/AI results and two same SHA acceptance remain. Do not mark full E2E PASS from integrated CLI view.
Timing: 실제 first diverse missions pilot에서 CLI action, wait, lock, receipt hash/write, retries, human, DNS 시간을 분리해 수집. 현재 81시간 model/48–71h sensitivity/24–36h engineering target는 실측으로 바꾸기 전 승인 또는 마감 조건이 아니다. No main/production/release/3.0 change.
