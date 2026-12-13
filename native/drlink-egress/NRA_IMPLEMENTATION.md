# NRA native Egress implementation boundary (in progress)

This is the isolated NRA implementation batch, not the Public Preview candidate.
Base: #347 at 96460eb5; rebase/reconcile after the owner-selected Preview
source is finalized. No installed runtime, service or authorization change.

The async Rust relay is the shared transport core for the future native Egress
process. Use Tokio 1.35.1 (already pinned in the Native MCP server) with Rust
1.75. Preserve the existing C ABI and legacy runtime as a rollback path.
The async core owns connected TCP sockets, bounded lazy per-direction buffers,
half-close, idle timeout, byte receipts and cancellation. Admission is bounded
by a shared semaphore, not an unbounded task/connection queue. Authority loss,
denial, revalidation timeout or a one-shot revocation signal closes both
sockets. No policy code or DNS/connection establishment moves in this step.

Local IPC design: Linux Server-only private Unix-domain control socket,
kernel-verified expected broker UID and versioned bounded frames. Transfer only
already connected TCP descriptors; validate both peer addresses and bind the
upstream to the exact policy-validated address/port, with immutable session
identity and revision. Never accept a path, hostname or destination dial request
from an unauthenticated IPC client. Python remains sole policy, DNS/SSRF,
authorization, audit and durable state authority. The broker must perform fresh
initial and periodic authorization tied to the connected peer and revision,
with fail-closed bounded deadlines, no automatic replay/fallback after handoff.
The core does not itself establish that a policy decision was valid. Public
listeners and HTTP/CONNECT parsing must retain protocol-specific semantics,
including TLS/SNI, upload bounds, source/profile admission and audit receipts;
do not activate this core in installed services until the full broker and
native frontend are integrated and qualified.

NRA-0 through NRA-5 are one development batch. Focused regressions during
implementation; one integrated candidate for NRA-6. No per-component release or
full E2E reruns. Native asset provenance must be regenerated for every
supported target at the integrated packaging checkpoint, not marked PASS from
the prebuilt library while Rust sources differ.

