# UR-08 Windows supervisor PoC (experimental, not installed)

Goal: evaluate owned native process handles and bounded launch probes as an
alternative to PID/WMI lifecycle supervision. No product integration, service
registration, privileges, installer changes, remote execution interface,
state migration, authorization changes, or FRP replacement. The existing
PowerShell CLI, management lock, Server authority and durable journal remain
the authorities. This experiment launches only its own fixture executable,
not an installed FRP binary. No existing process is killed by PID.

Contract:
- Probe the candidate before a nonrestrictive replacement. If denied, preserve
  the current owned child. For a restrictive binding transition, stop the stale
  child even if a replacement cannot start.
- Pending recovery or pause prohibits launch. A child handle is evidence of
  process ownership, not proof of relay traffic or management health.
- A launch error is distinct from an early exit and a bounded timeout; native
  access-denied/app-control codes are classified without retrying via another
  account or changing Windows protection.
- The experiment may stop only children it created. Drop cleans up its child.
  The fixture has no grandchildren or external effects.

Acceptance: deterministic policy cases plus native child spawn, early exit,
timeout cleanup, duplicate start, stop/ownership and restrictive transition
tests. Build locked/offline on development Linux; Windows hosted CI tests
the same process-handle fixture. These are process-level evidence only.
Actual Windows service/SYSTEM integration, reboot/crash persistence, FRP
traffic, WMI/Scheduled Task baseline comparison, resource/latency benchmark,
and migration/rollback qualification on the native installed cohort remain
required before any product adoption. Keep PowerShell as the product runtime.

Run: cargo test --locked --offline --manifest-path experiments/ur08-windows-supervisor-poc/Cargo.toml


Hosted Windows CI also compares the actual PowerShell launch-probe function
against the Rust fixture with 30 samples and both execution orders. The
reported p50/p95 measure only fixture launch/exit latency. They do not
measure WMI detachment, a SYSTEM worker, or sustained service resources.
No performance threshold or adoption decision is inferred from this smoke.
