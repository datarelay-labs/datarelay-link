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


## Implemented handoff seam

Linux private SOCK_SEQPACKET record v1 (75 bytes, network byte order): magic
DRNE, version u8, session ID 16 nonzero bytes, policy revision u64, client
peer and upstream peer (each 23 bytes: family 4/6, 16 address bytes with
zero padding for IPv4, port u16, scope u32). No hostnames or paths. Two
SCM_RIGHTS descriptors in client/upstream order, kernel peer UID on both
ends, close-on-exec on received rights, connected TCP family/protocol and
exact peer comparison, duplicate socket-cookie rejection. No blocking receive
or unbounded ancillary buffers. Python consumes the two socket references
even on failure; it must not retry/fallback after handoff. The receiver
owns all received descriptors before validation and closes them on rejection.
IPv6 flowinfo must be zero; scope is carried explicitly. Socketpair tests
exercise the same-UID local seam and do not qualify the future service UID,
filesystem socket permissions or listener lifecycle.

The handoff is not itself an authorization or evidence of a live session.
The eventual one-session control channel must remain open through a terminal
receipt, reject replay, revalidate exact peer and revision, and revoke on
authority loss. Test example ipc_probe is never an installed service.

