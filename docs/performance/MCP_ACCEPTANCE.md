# MCP response times: acceptance contract for Link 2.4

Owner decision of 2026-12-25 for [#302](https://github.com/datarelay-labs/datarelay-link/issues/302). The numbers
live in one file, [`tests/mcp-performance-acceptance.json`](../../tests/mcp-performance-acceptance.json); the
measurement and the document check read them from there.

| Load | Limit |
|---|---|
| One light AI command | p95 1 s |
| 100 connected Agents, 30 AI commands at the same moment, HTTP and Fixed TCP Egress beside them: normal operation | p95 2 s |
| The same load, initial phase | p95 3 s |
| Long-term objective, not a condition of 2.4 | p95 550 ms |

The earlier limit of 550 ms (500 ms preferred) was **not reached** by 2.4. Those results stay recorded as failures
against the limit of their time: [2026-11-23](LPERF_20261123.md), [2026-12-24](CONCURRENT_AI_CALLS_20261224.md). A run
counts for this contract only when it was made after the decision.

## What is measured, fixed before the runs

- **Initial phase:** every call *sent* within 10 seconds of the first call of the mixed load, on services that have
  just started. Every later call belongs to normal operation. That includes the calls right after an overload: there
  is no second allowance.
- **Nothing is left out.** The percentiles are over all calls of a phase. A call that failed or got no answer keeps
  the time that it took, is counted, and fails the phase. While an overload lasts, a refusal that names a retry time
  is a correct answer; any other failure is not.
- **The command's own time is not MCP overhead.** Long commands, asynchronous jobs and large files have no common
  limit. They are measured apart: time of the command, time added to it, and transfer time.
- **Security stays in force** in every run: TLS and signed requests of the Agents, authentication and AI Access of
  every call, the Internet Access policy, audit rows. Each wave carries a call that must be denied, and the load
  carries an Egress connection that must be denied.
- **At least three runs** with 100 Agents, on a host without other load, from one committed source. Each result
  records the source, the host, its load before and after, and the queue, processor, memory and descriptor figures.
- **The host is measured beside the product.** Ten times a second the run writes a small file of its own on the disk of
  the database. A write that takes more than 500 ms shows that the storage of the host stood still, not the product.
  These figures explain a result; they never change a verdict, and a failed run stays failed. No other test, upgrade or
  backup may run on hosts that share the storage: on 2026-12-25 upgrades of a test Server beside three runs stopped the
  disk for up to 2.3 seconds at a time and made each of the three fail.

## How to run it

```text
python3 tests/run-mcp-acceptance.py --address <an IPv4 address of this host> --output result.json
python3 tests/run-mcp-acceptance.py --address ... --output result-30.json --agents 30
python3 tests/run-mcp-acceptance.py --address ... --output soak.json --soak 3600
```

Phases of a run: initial, normal, sustained (30 callers without a pause), 30 calls to one host, overload (200
callers), recovery, one command at a time, commands that run for two seconds, files of 1 MiB. The soak replaces the
phases by one hour of the mixed load with a wave every five seconds. A run fails when a service ends or writes an
internal error; the soak, whose load is even, also fails when a service keeps growing in memory or descriptors.

The run uses the packaged MCP server, the control and management services and both Egress gateways of the source tree
on a Control DB of its own. It does not use or change what is installed on the host. The limits also apply to scenario
P-011 of the [Full User E2E](../FULL_USER_E2E_SCENARIOS.md) on installed hosts, where the network between them adds its
own time.

## Requests of one AI Identity

The MCP server takes 600 requests a minute of one AI Identity, from all its addresses together, and answers the next
ones with HTTP 429. Requests without a valid access token are counted for each address instead; see
[AI Access and MCP](../AI_ACCESS_MCP.md). Until December 28, 2026, every request counted for its address, 120 a minute.
The measurement uses ten AI Identities. At its end it checks that the 600 requests of one AI Identity are served, that
its next ones are refused, and that another AI Identity at the same addresses is served meanwhile.
