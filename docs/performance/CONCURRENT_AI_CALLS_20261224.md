# 30 AI calls at the same time, 100 Agents (2026-12-24)

Target at that time: p95 of 550 ms or less, approved for #302. **Not reached.** This page says what was measured, what
was changed and what is left, and its verdict stays. On 2026-12-25 the owner made 550 ms the long-term objective and set
the release condition of 2.4 in [MCP_ACCEPTANCE.md](MCP_ACCEPTANCE.md); measurements against it are recorded there.

## The workload

`tests/run-nra-mcp-performance.py`, mixed gate: 100 Agents that wait for work over signed TLS, 30 calls at the same
moment through the MCP Bridge, and Fixed TCP and HTTP Egress traffic beside them. The run that met the target in
November had 30 hosts, no signed TLS and no other traffic, so the two results cannot be compared directly.

The measurements ran on a shared virtual host whose processor speed changes by up to a factor of two from one minute to
the next. Old and new code were therefore run in turns, and only those pairs are compared.

| | before | after |
|---|---|---|
| p95, first runs | 3.2 to 4.0 s | |
| median of the waves after the first, slow periods of the host | | 1.45 to 1.58 s |
| the same, fast periods | | 0.69 to 1.3 s, best 692 ms |
| first wave (Egress starts at the same time) | | 1.2 to 2.7 s |
| processor time of one wave, management service | 4.6 s | 0.6 to 1.3 s |
| processor time of one wave, control service | 1.7 to 2.6 s | 0.5 to 1.0 s |
| runs in which an Egress session was reset | 3 of 3 | 0 of 3 |

## What was changed

- An Agent that waits costs one look at the database a second for all Agents together, not one for each.
- Jobs of one kind take turns instead of competing for the interpreter; a call that already waits long goes first, and
  one that hangs does not stop the others.
- Management connections resume their TLS session. Used nonces go to a journal instead of a rewrite of the whole file.
- A policy decision reads the known object values once, and an Egress decision scans the policy once.

## What is left

About 35 ms of processor time a call in the management service and 30 ms in the control service, spread evenly over
the Python code: there is no single place left that would bring the target within reach. Two settings would lower the
cost of the Remote Access and Egress path, and both trade a check for speed: how often the policy file is scanned for
damage (`FRP_ACCESS_INTEGRITY_RECHECK_SECONDS`, now at every decision) and reuse of the database connection
(`FRP_ACCESS_CONNECTION_REUSE`, off). They stay as they are until the owner decides. Reaching the target under this
workload otherwise needs the claim and admission path in native code.

## Added on 2026-12-25

The gate on an otherwise idle host (10 processors, 2.0 GHz, load below 1), three runs: first wave p95 1142 to 1198 ms,
later waves 742 to 859 ms. **Not reached.** From the entry in the queue to the answer a job took 173 to 242 ms (p95); the
rest is the wait for the one turn in the control service.

What was tried in an experiment tree and not adopted, in turns with the unchanged code. The host was slower in these
runs, so only the lines of one table compare. One run of each (two later waves, the slower one):

| Calls at a time | Later waves, p95 |
|---|---|
| one in each service, as it is | 898 ms |
| two in the control service | 927 ms |
| two in the management service | 1037 ms |
| three in the control and two in the management service | 1068 ms |

Three runs of each (median of six later waves):

| Processes of each of the two services | Later waves, p95 |
|---|---|
| one, as it is | 1012 ms |
| three | 880 ms |
| six | 898 ms |

More threads make it slower and more processes gain little. The first reading was that the one writer of the database is
the limit then. Timing every write transaction does not support that: a call has three in the control service, each
about 1 ms long after a wait of about 2 ms, while the same service spends about 20 ms of processor time on the call. The
processor time of the Python services is the limit, as stated under "What is left", and the objective needs less of it.
