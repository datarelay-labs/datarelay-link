# DataRelay Link 2.4 — CLI Full User E2E 시간 최적화 제안
Revision: 2026-12-25 KST. Audit basis: 334a4c78fbf0bf2e999487dd792a2fdf383445be (review branch).
이 문서는 **제안**이다. 현행 테스트 계약/배포 게이트, 제품 코드, 진행 중 RUN_ID를 수정하지 않는다.

## 1. 결론
기존 계획 81시간은 실측이 아니라 111개 항목의 추정 시간과 추정 자원 잠금으로 만든 시뮬레이션이다. CLI-only 102개 중 선택하지 않은 P-019를 제외한 101개 + Direct AI 관리 10개이다. 116개 전체 Full User E2E의 소요 시간은 아니다. 14개 MCP/조건부 Plugin 시나리오 및 혼합 역할의 실제 AI 증거를 별도 계산해야 한다.
기준 116개 원본, CLI 102개/359 criterion, 135개 public command, 1,007개 command form/1,483개 platform form cell, DA-01..10 및 2회 동일 SHA Full Real E2E, 기존 필수 반복/negative/real traffic/3600초 soak를 그대로 보존한다.

재현 결과: 기존 simulator 4,876분(81.3h); F exclusive 4,180분(69.7h); 명목 직렬 6,905분(115.1h). R 지정 가정 4,307분(71.8h). 이 수치는 실제 측정되지 않았다.
- F 단독, 현재 3×300초 해석 유지: 중복 준비/증거를 개선하면 62–71h 후보. R을 정식 배정하고 분리하면 55–63h 후보.
- 현행 정식 계약의 60초 warmup + 300초 steady 안에서 최소 3개의 독립 point sample을 취하는 해석이 승인된 성능 profile과 일치한다면, F 단독 55–64h, F+R 48–56h 후보 (기존 simulator 동일 추정/잠금 기반).
- 2차 개선 목표는 **24–36h/CLI pass**이지만, 현재 자료로는 달성 보장이나 강제 마감 시간을 정할 수 없다. 실제 자동 수집·공통 캠페인 pilot을 통해 입증할 때만 새 ETA를 공식화. 새 host/VM/container를 만들어 해결하지 않는다.
- 위 수치는 CLI command-form 수집 시간, 사람 consent, 장비 sleep, DNS 전파, product FAIL 재시험, 별도 MCP full scope 등을 명시적으로 모델링하지 못하고 있다. 출시 2회 Full E2E 전체 시간을 이 숫자의 두 배로 단정하지 않는다.

## 2. 감사 결과 및 81시간의 원인
대조 대상: FULL_USER_E2E_SCENARIOS, CLI_ONLY_E2E_SCENARIOS, CLI_ONLY_E2E_CRITERIA, CLI_E2E_FINISH_FIRST_RUNBOOK, CLI_E2E_EXECUTION_MATRIX, E2E_TEST_METHOD_POLICY, E2E_EXECUTION_PROCEDURE, CLI_ONLY_E2E_BLOCKER_AUDIT, 공개 command catalog/reference, 실행 계획/lease/companion/inventory/generator 코드. 원본 heading/전체 criterion/variant/plan coverage 기계 대조, 반복·proof reuse·부하·플랫폼·복구 핵심 조항 정독. 4,427줄 원본 전체의 사람 역할 수동 실행은 하지 않았다. 실제 test host 접속/설치/시험은 하지 않았다.

| Wave | F exclusive 분 | 총 계획 work-min (병렬 포함) | 병목 |
|---|---:|---:|---|
| W0 | 0 | 218 | 중복 help/role/판정 작업 |
| W1 | 170 | 690 | enrollment/ticket/fleet |
| W2 | 310 | 1075 | Bundle/allocator/반복 lifecycle |
| W3 | 465 | 975 | 정책 전환, AI 관리·승인 |
| W4 | 260 | 260 | DNS/TLS 대기 및 원복 |
| W5 | 685 | 935 | 반복 outage/reconnect/race |
| W6 | 1095 | 1487 | upgrade, backup/restore, purge, rollback |
| W7 | 1195 | 1195 | 45 performance cases × 16m = 720m + 나머지 |
| W8 | 0 | 70 | 단순 대조/증거 집계 |
| 합계 | 4180 | 6905 | F global lock의 점유 비율 85.7% |

### 발견 사항
1. **중복 상태 전환:** canonical §1.4.1은 동일 RUN/contract/source/state의 이미 성립한 proof를 재사용하며 동일 label 때문에 파괴적·enroll·restore·load를 재실행하지 말라고 명시한다. 그런데 PLAN_TEXT는 모든 ID에 독립 core minutes와 일부 dependency를 부여한다. S-001, S-020, S-024/025, P-012/017/018/024 등의 cross-cutting assertion을 별도 scenario 행동처럼 반복할 가능성이 크다.
2. **부하 할당 충돌:** 원본 §12는 60초 warmup, 300초 steady, 3600초 soak 및 1.3.2의 최소 3 point samples를 요구한다. 실행 계획은 모든 케이스를 1+5×3=16분으로 늘렸다. 3개의 독립 sample은 반드시 3개의 독립 300초 run을 뜻하지 않는다. 선택 profile에 3개의 독립 window가 요구되는지 먼저 대조한다. profile이 별도 3 run을 요구하면 유지. 45×10분=450분(7.5h)은 조건부 모델 차이이며, 원래 합격 기준을 줄이는 승인으로 해석하지 않는다.
3. **과도한 전체 Server 잠금:** PLAN_TEXT가 scenario 전체를 X/D로 묶는다. DNS 전파/Agent 로컬 준비/receipt 검증까지 F를 점유할 수 있다. 필요 global mutation은 그대로 독점하되 준비·관측·정리·독립 host 행위만 세분화. state 격리 입증 전 X → S 변경 금지.
4. **실측 모델 불일치:** simulator의 shared platform segment는 같은 scenario를 동시에 배치할 수 있지만 lifecycle.begin은 sessions[sid] 하나만 허용한다. 하나의 scenario lease 안에서 플랫폼 lane을 병행하거나 cell/mission lease 모델을 일치시켜야 한다. simulator가 모르는 1,483 command/platform cell, optional human wait, real fixture availability도 ETA에 포함. P-018=0은 load 중 실행할 CLI 및 backup이 공짜라는 뜻이 아니다.
5. **원장 I/O 및 AI 왕복:** companion.read는 이전 PASS 증거 해시를 매번 다시 읽고 record 후 전체 JSON을 rewrite한다. criterion 원장도 반복 해시를 확인한다. 실제 비용을 아직 측정하지 않았지만 1,483개 form과 359 criteria를 수동 기록하면 누적 I/O/AI 왕복이 커진다. 명령/결과/관측/반복번호의 compact append-only event와 transactional batch index + checkpoint가 필요. 기록 단위는 세밀하게 유지하고 일괄 검증은 실제 receipt 단위로 한다.
6. **검증 허점도 동시에 해결:** companion.record의 glob selector와 복수 target은 transcript 내부 모든 form·platform 실제 결과를 별도로 증명하지 않으면 광범위 PASS 가능성이 있다. batch API는 관측된 이벤트 ID/실제 typed command/target/role/exit/효과를 각각 검증해야 한다. 자동 coverage matcher는 proposal만 만들고 근거 없는 PASS는 금지.
7. **스케줄러가 문서만큼 똑똑하지 않다:** next_work는 scenario 종료를 dependency 기준으로 사용하고, DA의 open cell 및 companion command remainder는 별도 데이터다. 실제 prerequisite cell 완료로 다음 task 시작, block propagation은 실제 FAIL_PRECONDITION에만 적용. 마무리 시 모든 미실행 form/criterion을 반영하여 빈 queue == 전수 검사 완료가 되도록 해야 한다.
8. **과거 PARTIAL의 문제:** 미완료 ledger들이 시간·host 공유·초기 양성 경로만 수행·중복 기록 때문에 완주하지 못했다. 기존 기록은 exact candidate PASS로 재사용하지 않는다. 실측된 fully completed new-run duration이 없으므로 81h 및 아래 추정은 계획치.

## 3. 실행 모델: 시나리오가 아니라 사용자 업무 흐름을 한 번 완주하고 모든 증거 연결
원래 시나리오 ID/criterion은 삭제하지 않는다. 테스트 controller만 미션을 사용한다. Acting persona는 설치된 public CLI / wizard 도움말로 독립 실행하고, 스크립트는 실제 효과 수집·재현 가능한 기계 동작용으로 사용한다. 모든 state-changing minimum은 3 execution/3 lifecycle cycle, enrollment 2 fresh + 1 invalid, restart 3 where safe, race 3, injected fail/recover 2, read idle/load 2, 해당 AI 반복 2를 보존한다.
각 미션 안의 각 step은 같은 작업을 여러 ID에 자동 매핑할 수 있으나, 모든 원래 assertion이 일치할 때만. 요구 phase/target/state/platform/repeat/role/traffic이 다르면 별도 실제 행동으로 채운다.

| 미션 | 기본 실행 책임 (누락/중복 없는 명시 매핑) | 통합 방식 |
|---|---|---|
| J0 발견/문법/감사 | O-001 O-012 S-006 U-013 A-016 O-008 | 시작 시 첫 사용자 탐색/idle, load 시 read 재수행, 모든 실제 CLI event를 135개 path/form matrix에 연결. 다른 미션의 진짜 오류/복구 화면 모아 종료. |
| J1 등록/호스트 초기화 | U-009 O-002 O-003 A-012 S-023 C-001 C-002 | clean native platform 2 fresh + 1 negative. 실제 all-host parallel enrollment와 token race/capacity를 같은 캠페인에 포함; false HEALTHY와 real SSH/pass-through 확인. DNS wait는 별도 의존 작업. |
| J2 publication/objects/Bundle | U-001 U-002 U-004 U-005 U-010 O-004 O-007 O-013 O-014 O-015 A-002 A-003 A-007 A-010 A-013 S-002 S-013 S-014 S-018 S-020 C-003 C-010 | SSH/SCP/SFTP/HTTP/S/TCP/Fixed TCP/LAN을 실제 게시; 3개 lifecycle cycle에 guided/dialog/direct/Bundle/invalid order를 분산. allocator max/max+1/free/reuse 한번의 pool fixture에서 관련 기준 전부 실제 확인; 반복 최소는 별도 유지. |
| J3 inbound/outbound/AI 정책 | U-003 U-006 U-012 A-001 A-004 A-005 S-001 C-005 C-007 DA-01 DA-02 DA-03 DA-04 DA-05 DA-08 DA-10 | 3회 policy lifecycle에 양/음 traffic, expiry, object/group/name/revocation. 동일 실제 allow/deny가 S-001과 U/A criteria를 함께 증명. proxy lane은 dev-drproxy; user의 unrelated service 계속 여부 검증. global mode 변경은 단독. |
| J4 DNS/TLS/FQDN | A-018 S-017 | 한 scoped zone의 자동/수동 naming 및 port move, exact/wildcard 우선순위, DNS-01 발급/갱신/제거, failure and recovery. 실제 DNS/TLS/외부 client proof 유지. U-002.04, U-009, C-004.03, P-024.09와 각 assertion 증거 공유, 권한 없는 DNS 변경 금지. |
| J5 장애/동시 | U-008 O-005 O-006 S-007 S-008 S-011 S-012 S-015 S-022 C-004 C-008 C-009 C-011 C-014 C-015 | long-lived SSH/HTTPS/WSS/file traffic을 유지하면서 Agent/target/Server 장애·reconnect·race/rotated roles 3회. 복구 timing을 P-017에, 동일 churn이면 P-012에 저장. Server outage는 global 독점, unaffected path 확인. |
| J6 설치/유지보수 | S-009 S-021 O-009 O-010 O-011 A-008 A-009 A-011 A-014 A-015 A-017 A-019 A-020 S-010 C-012 C-013 DA-06 DA-07 DA-09 | 실제 nonempty prior stable → upgrade → reboot/readback/traffic → supported rollback → retry. Backup/restore negative/withdraw history 및 first install/purge/direct↔single443 별도 상태 요구 유지. 설치와 Agent update를 미션화하고 P-014 under-load 관측 같이 실행. |
| J7 부하 | P-001..P-024 중 P-011/P-019 제외 (22) | direct baseline→단방향→duplex→CPS/active/latency tiers→mixed/physical 1/2/N→정책 및 impairment→max-stress. P-018/P-022/P-023/P-024 실제 collision row를 compatible load window에서 수집. 3600초 soak는 안정 상태의 별도 continuous window, 승인된 충돌만 포함. |
| J8 교차 기준 | S-024 S-025 | 앞 미션들에서 invalid command, cancel/EOF, stale/retry, repeat index/sequence/context 증거 모으고 missing only 실행. 모든 3회/2회에 미달하지 않은지 판정하며 새로운 전체 캠페인을 반복하지 않는다. |
| M 전체 Full only | U-007 U-011 A-006 C-006 P-011 X-001 X-002 X-003 X-004 X-005 X-007 X-008 X-009 X-010 | 현재 지원 실제 MCP/OAuth/AI client/Plugin 조건부, 별도 역할/증거/실행 scope. DA와 actual MCP effects 구별. 혼합 시나리오의 AI substeps도 별도 유지. |
| Optional | P-019 | explicitly selected 8h/24h only; 3600초 mandatory와 별도. |

정확한 예시:
- A-013/S-013/S-020: normal/fixed pool 각각 실제 max+1 denial, delete-one, reuse, traffic, cleanup, race. 동일 proof를 세 label에 링크. S-020 ticket/concurrency 등 추가 assertions는 J1/J5에서 별도 충족.
- U-003/A-004/S-001.01/C-007/P-024: 같은 scoped ACL rule 상태 전환 및 allow/deny 효과를 적합한 idle/under-load context로 구분 기록. Internet Access는 U-006/U-012/A-005/S-001.02/C-005/P-010; inbound 증거로 outbound 통과 처리 금지.
- C-008/C-009/P-012/P-017: restart trigger, every affected Agent, first real connection, endpoint/health/convergence/time-series를 하나의 event graph에 저장. 단순 Agent status로 recovery PASS 금지.
- O-009/A-019/C-013/O-010/C-012: 같은 installed estate prior-baseline upgrade 과정에서 native update, reboot/autostart, all-host concurrency를 증명할 수 있다. prior baseline, same source/build, end-to-end real traffic, repeat 및 platform별 차이는 여전히 필수.
- A-009/S-010/DA-09/P-014: 정상/암호화 backup, 복원 negative, authority withdrawal, active-load backup/restore 단계의 증거를 공유하되 idle restore proof로 loaded restore 대체 금지.
- P-018, P-022, P-023/024: compatible continuous load를 미리 시작하고 CLI read/Bundle/backup/real policy/traffic actions 이벤트를 각 collision row에 매핑. 조용한 one-way benchmark에 다른 부하를 섞지 않고 순수 metric과 mixed metric 별도.

## 4. 현재 테스트 estate만으로 자원 배치
Read-only inventory 비교: assigned Linux 8 + Windows 1 + macOS 1 + external AWS 1 = 11 Agent, F 1. R 등록 없음; 현재 상태/접속 가능성은 미확인.
- F: 기능/전역 policy/allocator/DNS/TLS/whole-fleet 최종 성능; 실제 benchmark window에는 다른 부하를 겹치지 않는다. R 미승인 시 모든 rollback/install은 F 의도한 maintenance slot.
- Linux 8: 3개 초기 독립 mutation lanes, read/receive/traffic 별도. 모든 OS-specific lifecycle와 all-host synchronization은 8개 전부 포함. 동일 Linux Core 공통 기능 증거는 canonical 허용 범위만 사용.
- Windows macOS: APAC 호스트 sleep/관리 경로 때문에 밀리지 않도록 시작부터 각 플랫폼 고유 작업 lane, 필요 시 local resume. 다른 OS로 대체 불가.
- dev-drproxy: 기존 customer proxy/controlled egress role only. 실제 proxy 인증 옵션과 no direct fallback 필요. management route 유지.
- AWS: 실제 외부 네트워크 수신 검증 및 별도 측정; assigned Agent이며 접속 가능 여부는 첫 실제 시나리오에서 확인. 쓸 수 없을 경우 독립 기준만 block; mcp-link를 일반 기능/공용 부하/복구 서버로 변경 금지.
- R 후보 frp-e2e-linux114는 현재 예약 상태. 별도 owner assignment가 있을 때만 사용. 정상 F와 R의 test identity/Agent/resources/traffic 분리, 전체 fleet 검증과 R 사용이 같은 host를 필요로 하면 예약 일정 직렬화. 다른 제품/3.0 호스트·KVM/Proxmox management는 변경 금지.
- DNS 8 criteria 중 두 개는 offsite proof도 필요(별도 2개를 추가한 것이 아님). zone+token은 최소 scope, actual CLI 입력 및 secret no logs. 배포될 hostname/cert 전체 scope 유지. DNS propagation 대기는 다른 독립 작업 진행.
- M lane은 별도 명시적 전용 test ownership과 actual public TLS/MCP 확인 후에만. mcp-link alias가 운영 주소와 맞물릴 위험을 확인한다(실제 자격 판단 전 변형 금지).

## 5. 실현할 테스트 도구 개선 (제품 수정 아님)
1. 새로운 execution plan schema: scenario→criterion→assertion→mission step→platform/role/topology→repeat→receipt. 모든 ID/criteria/command forms의 양방향 exact mapping. Step마다 prerequisite/expected oracle/lock set/cleanup/estimated cost. 시간 추정은 least-effort labels가 아니라 실제 runnable step의 distinct action.
2. Resource scheduler: shared/read, host/namespace, policy-family, DNS/TLS publish, allocator/enroll, data-plane load, global restart/restore 등 semantic locks. 글로벌 변경만 X/D. 각 mission은 owner-scoped lease와 내부 platform sublease; 참조 관계, 전역 수정, shared runtime, background load가 conflict면 직렬. 전역 영향 없는 준비·artifact fetch·target startup·수집·report 작업은 잠금 밖에서, 실제 상태 변경 직전 및 직후 required lock. 반납 시 state verify; 충돌 발생하면 contaminated evidence invalidated.
3. Structured terminal runner: public CLI TTY/wizard actual prompts, rc/stderr, --json, --yes, Tab/help, cancellation 및 wrong-role. 초보 역할은 매뉴얼 없이 독립 탐색, 기록 수집만 자동화. 반복적인 scripted command/traffic/receiver/clock/metrics collection은 native installed entrypoint로 실행. 새 VM/container/CI substitute 없음.
4. Event writer: append-only event 또는 private transactional store + one deterministic reducer. 한 action을 실제로 기록한 후 해당 event ID를 여러 criterion/form에 참조. Raw receipt 1회 해시와 content-addressed read-only archive, checkpoint/close/final full digest 재검증. batch insert partial crash recovery, exactly-once idempotency; old fail retained. 모든 cell은 actual evidence URI + sub-assertion, role/target/platform, repeat index/time, actual command/exit, real observed effect, pre/post revision, provenance, artifact identity, RUN_ID를 검증. glob-only PASS/target list로 근거 없는 다중 PASS 금지. 결과 116-row + 359 group + form ledger + DA ledger hash-consistent.
5. Performance controller: one persistent workload/telemetry coordinator on designated hosts, actual target byte/checksum verification. Each case separate steady interval and attribution. Reuse compatible proof without repeating window solely by label; pure baseline/one-way/duplex/CPS etc differing metrics remain separate. P-014 loaded restore separate from clean soak. P-013 3600s high-integrity continuous, interruption resets, never silently shorten. Keep all sample counts and approved numeric SLO, p95 550ms AI threshold unchanged. Optional endurance only if selected.
6. Continuous auto-resume: durable job/manifest and evidence current stage, 10-minute checkpoint/ETA not manual command-approve loops. Do not resend unknown mutation. Resume from first missing receipt after current public state verification. Lease conflict waits not PARTIAL; log exact proven environment/tool error with action, affected criteria, actual alternatives. Product FAIL freeze and finish safe unaffected steps.
7. Companion schema integration: scheduler prioritizes actual unmet criterion/platform/form/DA cells, not finished scenario label prerequisite. Auto-run missing variants within owning mission lease; count exact assertions, no help-as-use. Export final coverage gaps by ID, not merely 111 parent statuses or empty scenario queue.
8. Candidate freeze: development Smoke/delta targeted checks until fixes integrated; do not restart full E2E every small patch. Exactly two new independent same candidate Full Real E2E passes still required. Prior traceable proof only same RUN and compatible state. No cross-pass reuse of PASS. Separate failure/partial/NOT_RUN and numeric qualification.

## 6. Model and implementation acceptance
Run PYTHONDONTWRITEBYTECODE=1 python3 tools/analyze_cli_e2e_time_optimization.py (no network/product mutation).
The script preserves all 126 total original+DA IDs (116+10), 111 runnable CLI items, optional P-019, 14 M items; calculates the existing schedule and sensitivity by reducing only hypothetical duplicated core minutes. Retains cell minutes, dependencies and locks in solver. Residual time per ID is inspectable in code, not measured. No speculative X→S discount or dual-use of 3600s mandatory soak in estimate.
| Model | F only (h) | F+R if assigned (h) |
|---|---:|---:|
| current plan, 16m/case | 81.3 | 71.8 |
| 50% proposed duplicate savings, 16m | 71.5 | 63.3 |
| 100% proposed duplicate savings, 16m | 62.0 | 55.1 |
| 50% savings + compatible 6m/case | 64.1 | 56.3 |
| 100% savings + compatible 6m/case | 54.5 | 48.0 |

These are modeled scenarios, not measured promises or QA gates. In the first candidate pass, record elapsed per step, lock wait, actual CLI execution, receipt/AI/harness overhead, DNS/human waits, and independent platform concurrency. Measure first 10 **diverse steps or missions** covering enrollment, object, policy, outage, and one real load phase; not only easy scenarios. Use those timings to derive actual critical path, remaining per role, P50/P90 ETA, and compare to prior model. If overlap/evidence validity cannot be established, automatically restore residual work. Aim to compress 24–36h only after actual evidence demonstrates feasible; never stop merely because ETA passes. Report elapsed and remaining every 10min internally, user only important findings or decisions.

### Proposed implementation order for the Link Claude session
WP1 (pre-run, ~2–4h engineering estimate): contract reconciliation: mechanically validate 116/102/359/135/1007/1483/10, review authoritative performance profiles and all scenarios for exact proof/negative/repeat/role/platform requirements, classify common/unique receipts, identify actual live inventory role counts. Produce machine-readable mission step map including M mixed-role cells. Do not silently shrink any coverage.
WP2 (~4–8h engineering estimate): implement mission/sublease and semantic-lock scheduler, event batch reducer and source/role/repetition/command proof validation, keep compatibility of old frozen run state. New test-only regression: missing/duplicate/form false pass, wrong host/platform/role, wildcard, repeat deficiency, concurrency contamination, parallel sublease, crash/resume, failed cleanup, 3 samples vs full windows, mandatory soak, exact HEAD, full 116 closure. Correct simulation to use actual subleases and actual inventory including external host.
WP3 (~2–4h engineering estimate): native pilot of representative candidate paths in only assigned available host windows once authorized; compare time and proof completeness against old plan, fix harness issues (not product inline), populate estimates from metrics. No full run while candidate or docs are changing.
WP4 final: freeze candidate and contract strategy; execute exhaustive continuous CLI advance and separate required full actual AI/client evidence. No premature PARTIAL, no new test hardware, no main merge, production deployment or release without separate authorization. Final report actual CI, PASS/FAIL/NOT_RUN, elapsed by lane, full open cell counts, remaining real blockers, resume receipt.
Production worktrees/hosts/old ledgers and active tests untouched. No actual E2E result from this proposal.
