<h1 align="center">Data Relay Link</h1>

<p align="center">
  <strong>격리·제한 네트워크를 위한 Secure Connectivity.</strong>
</p>

<p align="center">
  네트워크 전체를 연결하지 않고 실제로 필요한 연결만 Relay합니다.
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>한국어</strong> · <a href="https://link.datarelay.run/">제품 웹사이트</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/development-v2.4.0-F59E0B?style=flat-square" alt="Development target v2.4.0">
  <img src="https://img.shields.io/badge/channel-development-64748B?style=flat-square" alt="Release channel development">
  <img src="https://img.shields.io/badge/FRP-v0.71.0-2563EB?style=flat-square" alt="FRP v0.71.0">
  <img src="https://img.shields.io/badge/license-Source%20Available-111827?style=flat-square" alt="Source Available">
  <img src="https://img.shields.io/badge/management-CLI--first-7C3AED?style=flat-square" alt="CLI-first">
</p>

<p align="center">
  <strong>제품 웹사이트:</strong> <a href="https://link.datarelay.run/">link.datarelay.run</a>
</p>

---

> **라이선스 — Source Available:** Data Relay Link는 개인 사용 및 조직 내부 상업 운영에 무료입니다. 내부 소스 수정은 허용됩니다. 재판매, 상업적 재배포, OEM/화이트라벨, 경쟁·파생 상업 제품, SaaS/호스팅/관리형 서비스 제공에는 별도의 서면 commercial license가 필요합니다. 자세한 내용은 [LICENSE](LICENSE)와 [LICENSING.md](LICENSING.md)를 참고하십시오.

## Data Relay Link란

Data Relay Link는 공식 pinned [`fatedier/frp`](https://github.com/fatedier/frp)를 기반으로 한 lightweight, CLI-first secure connectivity layer입니다.

NAT, Firewall, 제한 네트워크 뒤의 시스템이 사용자가 관리하는 Server로 outbound 연결을 만들고, 의도적으로 승인한 서비스와 접근 경로만 Relay합니다.

핵심 원칙:

> **네트워크 전체를 연결하지 마십시오. 실제로 필요한 연결만 Relay하십시오.**

Full VPN, network overlay, RMM platform, custom FRP fork를 구축하는 복잡성을 피하는 것이 목적입니다.

## 세 가지 연결 / 접근 plane

```text
Remote Access     outside → approved internal Remote Service
Internet Access   managed/protected source → approved outside destination
AI Access         authenticated AI Identity → approved target permissions
```

## 현재 v2.4 public model

```text
Managed Host / DRLink Agent

Network Object / Network Group
Service Object / Service Group
Permission Object / Permission Group

AI Identity
Remote Service

Remote Access
Internet Access
AI Access

Remote Access: BLACKLIST / WHITELIST
Internet Access: WHITELIST only, deny-by-default
AI Access: WHITELIST only, deny-by-default

ConfigurationBundle
```

초기 정책 상태는 plane마다 다릅니다. Remote Access는 No Policy / No Rules에서 실효 접근이 ALLOW이고,
Internet Access와 AI Access는 No Policy / No Rules에서 DENY ALL입니다.
Remote Access는 BLACKLIST 또는 WHITELIST를 지원하고, Internet Access와 AI Access는 WHITELIST만 지원합니다.
BLACKLIST는 일치하는 enabled Rule을 deny하고, WHITELIST는 일치하는 enabled Rule을 allow합니다.
Rule은 순서가 없으며 Rule별 ALLOW/DENY action을 갖지 않습니다.
Policy Rule은 접근을 허용하거나 거부할 뿐, connectivity 자체를 만들지 않습니다.

## Architecture 요약

```mermaid
flowchart LR
    O["Operator / Approved Client"] --> P["Data Relay Link Server<br/>Public Endpoint"]

    A["Managed Host A<br/>NAT / Firewall"] -->|Outbound FRP tunnel| P
    B["Managed Host B<br/>NAT / Firewall"] -->|Outbound FRP tunnel| P
    C["Managed Host C<br/>NAT / Firewall"] -->|Outbound FRP tunnel| P

    P --> S1["Remote Service SSH"]
    P --> S2["Remote Service HTTP / HTTPS"]
    P --> S3["Remote Service Custom / Fixed TCP"]
```

```text
                    Data Relay Link
                          │
           Embedded SQLite control plane
                  /var/lib/drlink/drlink.db
                          │
          ┌───────────────┼───────────────┐
          ▼               ▼               ▼
   Remote Access    Internet Access      AI Access
   inbound relay    controlled egress    MCP Bridge
```

외부 database 서비스는 필요하지 않습니다. Server는 Linux 기반입니다. macOS와 Windows는 검증된 platform matrix에 따라 Agent Host로 지원됩니다.

Docker Server 배포는 v2.4 target에 포함되지 않으며 이후 release line roadmap 항목입니다.

## 주요 기능

| 기능 | 제공하는 것 |
|---|---|
| **Zero-Touch enrollment** | Short-lived enrollment credential로 빠른 Managed Host 온보딩 |
| **Stable identity** | Immutable Managed Host identity와 persistent Remote Service identity |
| **Stable endpoint** | 정상 lifecycle에서 public-port reservation 유지 |
| **Remote Services** | Agent 소유의 TCP / Fixed TCP connectivity (UDP Remote Service는 거부) |
| **LAN reachability** | 로컬 Managed Host 또는 도달 가능한 internal-LAN host에 publish |
| **Access Policy** | Remote Access는 BLACKLIST / WHITELIST, Internet / AI Access는 WHITELIST-only deny-by-default |
| **AI Access / MCP** | Verified AI Identity → Permission을 통한 MCP Bridge 접근 |
| **ConfigurationBundle** | Server/Agent 원자성 범위의 multi-resource 변경 세트 |
| **Health & operations** | Doctor, support bundle, lifecycle, backup/restore |
| **단일 운영 인터페이스** | 일반 운영은 `sudo drlink` |

## Server vs Agent Host CLI context

기본 운영 인터페이스:

```bash
sudo drlink
```

| Context | 소유 범위 |
|---|---|
| **Server** | Managed Hosts, Network/Service/Permission Object·Group, Access Policy, Internet Access, AI Access / AI Identity, Server ConfigurationBundle |
| **Agent Host** | 해당 Agent의 local lifecycle과 소유 Remote Service, Agent ConfigurationBundle |

Remote Service mutation은 소유 Agent Host에서만 수행됩니다. Server의 Remote Service 설정 조회는 read-only입니다. destination이 다른 host이면 현재 Agent Host가 Relay Host가 됩니다.

## 안전한 빠른 시작 / discovery

immutable `v2.4.0` 태그가 생기기 전에는 exact SHA 또는 owner가 지정한 candidate artifact로만 설치하십시오. `v2.4.0/dist/bootstrap-server.sh` 형태의 태그 URL은 태그가 생성되기 전까지 404입니다.

온라인 Server 설치는 아래 방식을 권장합니다. 승인된 exact SHA를 지정하면 작은 Bootstrap이 공통 파일과 플랫폼별 필수 아카이브를 진행률·타임아웃·SHA256 검증과 함께 다운로드합니다. 기존 `dist/bootstrap-server.sh`는 오프라인 설치용으로 유지합니다.

```bash
REF='<EXACT_SHA>'
curl -fL --connect-timeout 10 --max-time 30 "https://raw.githubusercontent.com/datarelay-labs/datarelay-link/$REF/dist/bootstrap-server-online.sh" | sudo bash -s -- "$REF"
```

설치 후 상태를 바꾸지 않는 discovery 명령을 우선 사용하십시오:

```bash
sudo drlink system version
sudo drlink show status
sudo drlink system diagnostics
```

Data Relay Link는 외부 firewall/NAT, cloud security group, DNS provider record, SSH account, application certificate를 자동으로 변경하지 않습니다.

## Zero-Touch enrollment

Server에서 현재 vocabulary로 enrollment를 발급합니다:

```text
set enrollment zero-touch
```

(또는 Guided menu → Managed Hosts → Connect a Managed Host)

고정 8자리 진입 목표는 Linux/macOS `curl -kfsS https://remote.xdr.ooo/A3xK9mP2|sudo bash` 및 Windows 관리자 PowerShell `iex(curl.exe -kfsS https://remote.xdr.ooo/A3xK9mP2|Out-String)`입니다. 공인·사설 HTTPS 동일 구문, 고객 장비 사전 설치 불필요. 명령 발급 시 최초 유효 Agent의 자동 등록이 승인됩니다. 명령은 비공개로 전달하며 후속 Bootstrap이 다운로드·검증·등록·재실행 처리를 수행합니다. 최초 `-k`는 서버 인증을 제공하지 않습니다. [표준 설계](docs/ZERO_TOUCH_REGRESSION_CONTROL.md)를 참조하십시오. 실제 제품 검증은 미완료입니다.

Managed Host가 enroll되고 Remote Service가 enabled되면 예약된 public endpoint로 연결합니다:

```text
ssh -p <public-port> <username>@<public-hostname>
```

SSH 연결 예시의 username은 hint metadata일 뿐입니다. 검증된 local account를 쓰거나 `<username>`을 표시하십시오. **기본 username은 없습니다.**

Zero-Touch는 다음을 하지 **않습니다**:

- 네트워크 전체 연결
- enrollment 인증 생략
- OS 사용자 생성, 비밀번호 설정, SSH Server 설치, `sshd_config` 변경

## Remote Service lifecycle

Remote Service는 Agent Host가 소유하는 실제 connectivity입니다:

```text
Agent Host
+ single destination
+ one Service Object
→ Remote Service
→ stable DRLink endpoint
```

Remote Service는 TCP와 Fixed TCP Service Object만 지원합니다. UDP Remote Service는 지원되지 않습니다.

실효 inbound access 조건:

```text
Enabled Remote Service
+
Reachable connector/target
+
Remote Access policy permits the flow
(or no policy is configured)
```

정상 lifecycle은 identity와 public-port reservation을 보존하도록 설계되어 있습니다. disable/enable, revoke, uninstall, release는 서로 다른 의미입니다. 정확한 matrix는 Product Master와 CLI/AI Master를 참고하십시오.

## Internet Access와 AI Access

### Internet Access

보호된 host는 표준 HTTP/HTTPS proxy 설정을 사용할 수 있습니다. gateway는 명시적으로 승인된 destination/protocol/port만 허용합니다.

보안에는 다음이 포함됩니다:

```text
WHITELIST-only deny-by-default policy enforcement
fail-closed unsafe-destination checks
server-side DNS
DNS rebinding resistance
SSRF/private/local/metadata protection
safe CONNECT/SNI behavior
explicit public Host/CIDR policy where supported
Fixed TCP through the same authority
```

기술 능력명: **Controlled Egress**. 일반 CLI/resource 이름: **Internet Access**.

현재 소유자 결정에 따라 Rust를 제한된 native runtime의 장기 구현 언어로 선택했습니다.
완료된 Python/Rust 측정은 과거 참고 자료이며 성능 비교는 구현 조건이 아닙니다. R1은
Python이 승인하고 연결한 뒤 양방향 TCP relay를 Rust로 처리하고, 주기적인 정책 재검증과
Python rollback 권한은 Python에 둡니다. MCP R2는 Rust가 ready 상태의 Python 소유 listener에서
연결을 accept하고 dispatch admission, 1 MiB 결과
보존 창/64 KiB cursor page, 64 KiB 요청 본문 읽기와 응답 쓰기 및 짧은 쓰기 재시도를
처리하며, Python DB watcher가 보내는 job wakeup을 Rust 조건 변수로 기다립니다. CLI,
OAuth/AI Identity, AI Access 정책, SQLite, durable job, nonce, audit,
HTTP/TLS와 실제 socket 소유권은 Python에 유지됩니다. 자동 모드는 설치된 native library가
있을 때 Rust를 선택합니다. Linux x86_64/ARM64 Agent/Server와 Apple Silicon macOS Agent bundle에는
두 Rust shared library가 target별 native 디렉터리에 포함되며, `runtime-build.json`에 Rust 버전, source HEAD,
Cargo.lock 및 library hash를 기록합니다. Agent runtime lineage manifest와 Server project-file
manifest가 install, update, rollback에서 해당 파일을 관리합니다. Linux ARM64 package는 native runner에서
build, runtime 선택 및 adapter 테스트를 통과했습니다. 명시적인 Rust 선택은 library 부재 시 fail-closed입니다.
구형 basename 평면 스냅샷은 manifest 경로와 저장 파일의 유일성을 먼저 검증한 경우에만 복구합니다.
중복되거나 안전하게 연결할 수 없는 경로는 live 파일 변경 전에 거부합니다. Rust 패키지 CI는 새로 빌드한
target 하나의 provenance를 확인하고, release 검증은 세 지원 target 전체를 확인합니다.
2026-11-27 exact candidate에서는 Linux x86_64/ARM64 native matrix, Apple Silicon native MCP lifecycle 및 client-port 검증이 통과했습니다.
`DRLINK_MCP_WORKERS=auto`는 cgroup 메모리 한도를 읽을 수 없거나 값이 잘못된 경우 worker 하나만 선택하며,
controller가 비활성화된 cgroup v2 최상위의 `memory.max` 부재만 예외로 처리합니다.
Apple Silicon에서 이미 종료된 자식의 process group 신호가 `EPERM`을 반환하는 경합은 자식 reaping 후 group 부재를 확인한 경우에만 허용하며,
접근할 수 없는 살아 있는 group은 계속 fail-closed 처리합니다. 수정 후 MCP runtime 21/21, worker selection 13/13,
Server full-control 25/25 및 local executor 9/9 테스트가 통과했고, Apple Silicon CI 재실행은 진행 중입니다.
handoff 이후 세션을 Python relay로 재실행하지 않으며, 새 연결은 `DRLINK_EGRESS_RUNTIME=python`으로 기존 Python rollback 경로를
선택할 수 있습니다. 각 방향의 relay queue는 256 KiB로 제한하며, peer hangup 뒤에도
수신 EOF까지 대기 데이터를 전달하고 backpressure 중 유휴 descriptor를 poll에서 제외합니다.
용량이 찬 relay buffer에 대한 zero-length `recv`를 EOF로 오인하지 않도록 양방향 처리를
수정했으며, 1 MiB 요청 half-close와 tail 보존 회귀 테스트가 통과했습니다.
Rust MCP helper는 dispatch admission, 1 MiB 결과 보존 창/64 KiB cursor page, 64 KiB 제한
inbound request body 읽기와 response 쓰기, bounded job wakeup 대기를 제공합니다. HTTP/TLS
stream, JSON parsing, 권한 판단, SQLite 조회와 결과 소비, bind, socket/TLS 및 요청 처리는
계속 Python이 담당합니다. Rust accept는 bounded runtime helper이며 연결 수명 주기와 TLS
소유권은 Python에 있습니다. R3 stdout/stderr drain은
Linux/macOS Agent 및 Server 경로에 연결됐습니다. Linux 회귀와 Apple Silicon workflow
45958802619의 stateful kqueue lifecycle 검증이 통과했습니다. retry drain 사이에 exit event를
유지하며, 정상 EOF 뒤 불필요한 process group signal을 보내지 않습니다. 실제 정리가
필요한 경로의 권한 거부는 계속 오류로 처리합니다. Linux x86_64/ARM64 Agent 및 Server와
Apple Silicon macOS Agent 패키지에 target별 Rust library가 포함됩니다. Linux 두 target은
native runner의 build, provenance, runtime 선택, egress/MCP adapter 테스트를 통과했고,
Apple Silicon은 runtime 발견, process lifecycle, client-port 및 artifact 검증을 통과했습니다.
정확한 artifact HEAD `b4e9fd2f`의 `tests/run-fast-pr.sh`는 `FAST_PR=PASS`이고,
해당 PR CI와 Codex 검토에서는 major finding이 없었습니다. MCP rollback은 `DRLINK_MCP_RUNTIME=python`이며, `auto`는 library가 없으면 Python으로
돌아가고 명시적 `rust` 선택은 library 부재 시 서비스 초기화를 fail-closed 합니다.
R3에서는 Python이 시작한 Linux/macOS Agent 및 Server executor 자식 프로세스의
stdout/stderr pipe를 Rust가 poll하고 읽습니다. macOS는 timeout/retry drain 호출 사이에 유지되는 kqueue process-exit watcher로
종료를 관찰하고, Linux는 waitid를 사용합니다. Apple Silicon 재검증에서 정상 EOF와 descendant-held-pipe retry가 통과했습니다. process 시작,
timeout 선택, process-group 종료, wait/reap 권한은 Python에 유지됩니다.
또한 MCP job 출력은 Rust가 기존 1 MiB 보존 창과 64 KiB cursor 페이지를 제공하고,
Python이 job 소유권과 cursor 검증, 응답 생성을 계속 담당합니다. Linux x86_64/ARM64 Agent 및
Server와 Apple Silicon macOS Agent의 native library는 target별 설치 bundle, provenance record,
Agent lineage manifest 및 Server update/rollback manifest에 포함됩니다. 실제 사용자 E2E와
설치 서비스 load/soak qualification은 별도로 남아 있습니다.

Rust process I/O의 최종 EOF drain이 실패하면 Agent capture는 stream을 닫고 자식을 reap한 뒤
오류를 반환합니다. Server full-control도 해당 job을 `output_complete=false`와 제한된
lifecycle 오류가 있는 완료 영수증으로 노출하며 성공적인 출력으로 표시하지 않습니다.
stdin writer가 없거나 최종 drain이 시간 초과해도 Python이 소유한 process watcher를 해제합니다.
계정, timeout, process-group 종료, wait/reap 권한은 계속 Python에 있습니다.
Python이 자식을 시작한 뒤 명시적 Rust 런타임 library 로드가 실패하는 경우에도
소유 프로세스 그룹을 종료하고 자식을 reap하며 stdout/stderr와 watcher를 정리한 후
오류를 반환합니다. 이 경우에도 계정 및 프로세스 수명 주기 권한은 Python에 남습니다.
Apple Silicon exact-head 재검증에서 leader 종료 직후 첫 8 KiB만 읽고 status 9를
반환해 정상 자식의 나머지 buffered 출력이 EOF까지 처리되지 않는 결함을 찾았습니다.
Rust helper는 즉시 읽을 수 있는 양쪽 pipe 데이터를 EOF까지 계속 drain하고, 데이터가
없는데 pipe가 열린 경우에만 descendant-held 상태 9를 반환하도록 수정했습니다. 기존
210 KiB 양방향 출력 회귀와 Apple Silicon process lifecycle, client-port 및 pinned FRP
검증이 exact source `be9b8f3` workflow `46062751724`에서 통과했습니다. 새 native package와
full local gate 검증은 아래 `7a4b886` exact artifact qualification에서 통과했습니다.

2026-11-27 exact artifact `7a4b886`에서 target별 MCP Rust library provenance와
bundle closure 검증, 전체 `tests/run-fast-pr.sh`, PR lint/governance/adoption/
enforcement/portable macOS/Linux x86_64/ARM64 CI가 통과했습니다. 별도 workflow
`46065150269`의 Apple Silicon process lifecycle, client-port 및 pinned FRP도
통과했고, exact-head Codex review에서 major issue가 없었습니다.

동일 artifact HEAD의 Rust-selected shared-plane soak은 3,600초 동안 54개 wave를
완료했습니다. 각 wave에서 30개 synthetic host에 MCP job 90/90건, 거부 3건,
CONNECT ACK 20/20건, policy 403 한 건, audit ID 21개가 확인됐고,
unauthorized job/upstream connect는 0건, fixture FD는 계속 38개였습니다.
54개 receipt set 모두 통과했고 MCP p95는 262–426 ms로 전 샘플이 preferred
500 ms 미만이었습니다. Bridge PSS는 127–166 MiB, worker peak RSS는 31–39 MiB였습니다.
완료 결과는 `PASS_LAB WAVES 54 ELAPSED_S 3600.0 REQUESTED_S 3600`이며 raw log는
`/tmp/lperf-shared-plane-7a4b886-soak-3600.log`입니다. 종료 후 사용 가능 RAM은
27.7 GiB, cgroup CPU throttling은 0이었습니다. 첫 vmstat sample에만 swap I/O가
있었고 다음 두 sample에는 없었습니다. 이는 local synthetic lab qualification이며
실제 설치 서비스 또는 사용자 E2E를 대체하지 않습니다.

현재 host inventory에는 `final-e2e-rocky9-pass2` 한 대만 있으며
`connectivity=disconnected`, `ai_executor=not_ready`입니다. 따라서 Surface
Reconciliation 및 Direct/AI-assisted Full User E2E는 NOT_RUN 상태입니다. 실제
production, merge, release 또는 permission/auth 변경은 수행하지 않았습니다.

### 2026-11-28 Rust workstream closeout exception (historical; PR #304 merged as confirmed 2026-12-13)

Issue #302의 최신 owner decision 및 PR #304 comment `7231534607`에 따라
현재 Rust workstream qualification에서는 사용할 수 없는 `final-e2e-rocky9-pass2`를
제외합니다. 따라서 Surface Reconciliation 및 실제 Direct/AI-assisted Full User E2E는
NOT_RUN/BLOCKED로 유지하며, 구현 테스트나 synthetic lab 결과를 실제 사용자 E2E PASS로
표시하지 않습니다. 이 예외는 이 Rust workstream의 구현/local qualification closeout에만
적용되고, 전역 E2E, 보안 또는 release 요구사항을 변경하거나 면제하지 않습니다.

R1-R3 구현, target package provenance/install/update/rollback, exact-candidate full local
regression, native platform CI, independent review 및 3,600초 lab soak evidence는 완료했습니다.
soak은 runtime artifact `7a4b886`에서 실행됐으며 이후 `fe409c2`와 `5c281ed`는 문서 및
source-bound artifact 갱신만 포함합니다. PR #304는 별도 merge 권한 전까지 OPEN/DRAFT로
유지하고, real-user E2E 및 release qualification은 별도로 deferred 상태입니다.
이전 Agent helper의 flat snapshot은 manifest 경로가 파일 basename 하나에 유일하게 대응할 때만
복구합니다. 새 native 파일은 Python fallback을 복구하도록 제거합니다. 중복 basename이나
모호한 경로는 설치 파일을 변경하기 전에 거부합니다.
exact candidate의 native package selector/provenance 6/6, Agent payload lineage/install/upgrade,
macOS rollback, Server project update/rollback 전체 회귀가 통과했습니다.
현재 `final-e2e-rocky9-pass2`는 연결이 끊겼고 AI executor가 준비되지 않아 실제 사용자 E2E는 실행하지 않았습니다.
동일한 Rust 혼합 부하에서 MCP p95 409/494ms는 기존 500ms 목표를 통과했지만, 562/569/592ms는
#302의 550ms 최대 허용치도 넘었습니다. 3,600초 soak은 p95 초과로 첫 번째 또는 두 번째 wave에서
중단됐으며 PASS로 기록하지 않습니다. workload, 보안 거부, 감사 영수증, 자원 한도는 바꾸지 않았습니다.

`dbac330`의 격리된 Rust 혼합 부하 재측정에서는 다른 로컬 테스트가 실행되지 않았고,
10개 CPU가 온라인이며 시스템 CPU 유휴율은 91% 초과, Bridge 서비스 cgroup CPU throttling은 없었고,
최근 시스템 CPU/메모리/I/O 압력은 거의 0이었습니다. 동일 workload는 MCP job 90/90 완료,
비인가 호출 3건 거부, Egress ACK 20/20, audit ID 21개, 비인가 job/upstream 0건,
fixture FD 38개를 기록했습니다. MCP p95 543ms는 선호 목표 500ms를 넘었지만 승인된
최대치 550ms 이내입니다. 이전 3,600초 실행은 기존 500ms 검사에서 첫 wave 후 중단되어
soak PASS가 아닙니다. 혼합 부하 runner는 500ms 선호 목표와 550ms 허용 상한을 각각 표시하고
상한을 검사하며, 독립 MCP scale 검사는 기존 500ms 기준을 유지합니다. 진단된 병목 및
합리적으로 가능한 안전한 튜닝의 근거가 아직 충분하지 않아 조건부 600ms 기준은 채택하지 않았습니다.
후속 source의 단일 wave 확인 결과 p95는 466ms와 453ms였고,
job 90/90, 거부 3건, ACK 20/20, audit ID 21개, 비인가 job/upstream 0건,
fixture FD 38개가 유지됐습니다. 두 번째 검사는 `ResourceWarning`을 오류로 처리했고,
Agent/Server 자식 프로세스 stream을 teardown에서 닫은 뒤 통과했습니다. 이는 단일 wave 검사이며
550ms 상한을 적용한 새 3,600초 실행은 아직 필요합니다.
`172e988` exact artifact의 3,600초 실행은 동일 workload와 500/550ms 목표로
진행했지만 368.8초, wave 6에서 MCP p95 592ms(각 round 647/542/496ms)로 중단됐습니다.
queue/run/total p95는 119/297/361ms였고 job 90건 완료 및 거부 3건이 확인됐습니다.
latency assertion이 먼저 발생해 해당 wave의 Egress/audit receipt 집계는 출력되지 않았으므로
그 wave의 receipt PASS를 주장하지 않습니다. 별도 진단 wave에서는 client p95 620ms,
연결된 audit duration p95 473ms, 저장된 job total p95 371ms, round p95 528/640/457ms,
거부 3건 및 비인가 job 0건을 기록했습니다. 저장 job 구간 밖에서 변동이 있었지만 안전한 runtime
튜닝 원인은 아직 확인되지 않았습니다. soak 후 시스템 가용 RAM은 26GiB, service cgroup CPU
throttling은 없었으며 첫 `vmstat` sample의 swap/I/O burst 뒤 후속 sample은 유휴 상태였습니다.
따라서 조건부 600ms 상한은 적용하지 않았습니다. runner는 이후 latency 실패 시에도 Egress/audit
receipt를 확인하고 출력한 뒤 실패를 다시 올리도록 보완했습니다.
receipt 보존 진단은 MCP p95 621ms(round 654/527/441ms), audit duration p95 458ms,
job total p95 296ms로 재현됐습니다. 이 wave는 job 90/90, 거부 3건, Egress ACK 20/20,
policy 403 1건, audit ID 21개, 비인가 job/upstream 0건, FD 38개를 출력하고 검증했습니다.
wave 후 가용 RAM은 26GiB, cgroup CPU throttling은 없었지만 CPU PSI avg10 1.43%,
cgroup I/O pressure avg10 0.07%, 세 번째 `vmstat` sample CPU 사용량 11%였습니다.
환경 contention을 완전히 배제하지 못했으므로 조건부 600ms 기준 요건을 충족하지 않습니다.

### AI Access / MCP

MCP Bridge는 v2.4.0 **target**에 포함되며, stable release 전에 qualification이 필요합니다. 이미 출시된 stable 기능으로 설명하지 마십시오.

```text
AI Host / tool
   │
 MCP over HTTPS
   │
Data Relay Link Server MCP Bridge
   │
AI Access policy
   │
existing authenticated DRLink control path
   │
Managed Host / private target
```

AI Access의 Source는 검증된 **AI Identity**입니다. [AI 연결 및 권한 가이드](docs/AI_ACCESS_MCP.md)는 Managed Host 등록, MCP Server Settings (`set mcp-server`), AI Identity 연결·인증 (`set ai-identity`), AI Access Rule (`set ai-access`)을 구분합니다. 일반 Rule은 기본 권한 프로필을 선택하고 필요 시 사용자 정의 Object/Group을 사용합니다. 인증 자체는 권한을 부여하지 않으며 Server 실행은 로컬 OS 계정의 명시적 승인이 필요합니다. 설치된 릴리즈 검증은 별도입니다.

## ConfigurationBundle / AI-assisted configuration

독립적인 단일 resource에는 direct CLI를 사용하십시오.

서로 의존하는 여러 resource에는 ConfigurationBundle을 사용하십시오. Human Wizard, AI one-shot CLI, ConfigurationBundle은 하나의 Change Plan / mutation engine을 공유합니다.

원자성 범위는 현재 CLI context입니다:

```text
Server ConfigurationBundle  → Server에서 atomic
Agent ConfigurationBundle   → 해당 Agent Host에서 atomic
```

Server+multi-Agent를 아우르는 단일 분산 transaction은 없습니다. Bundle에서 생략은 변경 없음, `state: absent`는 명시적 삭제/reset입니다.

## Release / development 상태

```text
PROJECT_VERSION=2.4.0
RELEASE_CHANNEL=development
FRP_VERSION=0.71.0
```

현재 project version: **2.4.0**<br>
현재 pinned FRP version: **v0.71.0**

이 저장소 트리는 branch
[`feature/v2.4.0-final-product-closure`](https://github.com/datarelay-labs/datarelay-link/tree/feature/v2.4.0-final-product-closure)
위의 **v2.4.0 development target**입니다. exact-HEAD qualification이 끝나기 전에는 stable `v2.4.0` 태그가 없습니다. repository metadata가 실제로 해당 channel로 바뀌지 않는 한 이 branch를 stable, RC, preview로 취급하지 마십시오.

Version policy는 다음을 구분합니다:

```text
Documented stable baseline     v2.3.0
Older published release        v2.2.1
Not manufactured               v2.3.1
Current development target     2.4.0 / development channel
```

역사적 태그만으로 현재 stable 지위를 발명하지 마십시오.

태그 전 installer/bootstrap은 존재하지 않는 미래 stable 태그가 아니라 immutable exact SHA 또는 immutable candidate artifact를 사용해야 합니다. 태그 후 의도된 형태:

```text
.../datarelay-labs/datarelay-link/v2.4.0/dist/bootstrap-server.sh
```

이 경로는 immutable 태그가 생기기 전까지 404입니다.

Repository: [`datarelay-labs/datarelay-link`](https://github.com/datarelay-labs/datarelay-link)

가변 `main`은 정상 설치/업데이트 경로가 아닙니다. 개발 및 사전 릴리즈 검증은 exact immutable source SHA 또는 명시적으로 qualification 된 candidate artifact를 사용합니다.

구 updater의 legacy client는 one-time verified compatibility bridge가 필요할 수 있지만, 이 호환 경로가 현재 immutable-source update policy를 대체하지 않습니다.

Stable release는 동일 final exact HEAD에서 세 access plane과 해당 lifecycle/platform gate를 포함한 Real E2E 2회 통과가 필요합니다. code/dependency 변경 시 pass counter가 초기화됩니다.

## 문서

공개 문서: https://link.datarelay.run

시작 지점:

- [`docs/DOCUMENTATION_INDEX.md`](docs/DOCUMENTATION_INDEX.md) — 문서 권위/상태 인덱스
- [`docs/PRODUCT_MASTER.md`](docs/PRODUCT_MASTER.md) — 제품 수준 결정
- [`docs/DATA_RELAY_LINK_CLI_AI_MASTER_v2.4_FINAL.md`](docs/DATA_RELAY_LINK_CLI_AI_MASTER_v2.4_FINAL.md) — CLI/AI SSOT
- [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) — target direct grammar
- [`docs/Data Relay Link CLI Information Architecture.md`](docs/Data%20Relay%20Link%20CLI%20Information%20Architecture.md) — CLI UX
- [`docs/CONFIGURATION_BUNDLE.md`](docs/CONFIGURATION_BUNDLE.md) — declarative / AI copy-paste contract
- [`docs/INSTALLATION.md`](docs/INSTALLATION.md) — Server/Agent 설치 및 enrollment
- [`docs/UPGRADE.md`](docs/UPGRADE.md) — 업그레이드 채널, migration, rollback
- [`docs/REMOTE_ACCESS.md`](docs/REMOTE_ACCESS.md) — Remote Service와 Remote Access 운영
- [`docs/AI_ACCESS_MCP.md`](docs/AI_ACCESS_MCP.md) — AI Identity, permission, AI Access, MCP
- [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) — 진단 및 복구 가이드
- [`docs/CONTROLLED_EGRESS.md`](docs/CONTROLLED_EGRESS.md) — Internet Access 동작
- [`docs/SECURITY.md`](docs/SECURITY.md) — 보안 경계
- [`docs/VERSION_POLICY.md`](docs/VERSION_POLICY.md) — version/release 규칙
- [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md) — final stable gate
- [`docs/CONTROL_PLANE_ARCHITECTURE.md`](docs/CONTROL_PLANE_ARCHITECTURE.md) — 내부 architecture/history

## Non-goals

v2.4.0은 다음을 요구하지 않습니다:

```text
Web UI
Docker Server deployment
external database server
central SaaS control plane
HA database cluster
hundreds/thousands-host orchestration
VPN / full network overlay
SASE / SWG / CASB / DLP
TLS inspection
automatic firewall / DNS management
```

## Source Available license

**Data Relay Link는 source available이며 open source가 아닙니다.**

통제 조건과 쉬운 요약은 [LICENSE](LICENSE)와 [LICENSING.md](LICENSING.md)를 참고하십시오.

## Native Runtime 아키텍처 개선 로드맵 (계획)

[NRA-0~6 통합 로드맵](docs/DATA_RELAY_ROADMAP.md)은 기존 Rust Relay 및 Native MCP 구현을 재사용하여 독립적인 비동기 Egress 처리 엔진과 MCP Transport를 완성하고, Agent·Executor·FRP Supervisor의 이벤트 기반 수명주기 및 장애 복구를 개선한다. Python은 CLI·인증·정책·SQLite 상태의 단일 권위를 유지하며 공식 FRP(Go)와 Shell/PowerShell 설치·복구를 보존한다. 적용할 개선 사항을 하나의 통합 후보에 구현하고 개발 중에는 집중 테스트를 수행한다. 통합 감사·수정 이후 최종 검증을 일괄 수행하되, 기존 보안·정확한 HEAD·동일 HEAD의 Full Real E2E 2회 규칙은 완화하지 않는다. 향후 계획이며 현재 설치 기능이나 실측 성능을 주장하지 않는다.
