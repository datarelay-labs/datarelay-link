# Data Relay Link native egress runtime

The first-batch development candidate `c1414072` packages this Rust library
and Linux asynchronous Egress Worker. The native worker owns bounded public
TCP accept, private descriptor handoff and connected-socket relay; the shared
library also provides bounded HTTP framing/exact body/spool I/O and the
existing FFI relay compatibility path. Python remains the sole policy,
DNS/SSRF validation, canonical protocol authorization, revalidation and audit
authority. Legacy Egress is still the installed default/explicit rollback.

The [expanded NRA roadmap](../../docs/DATA_RELAY_ROADMAP.md) requires NRA-1A
native asynchronous validated-IP dial/Happy Eyeballs, bounded ClientHello
framing and setup lifecycle integration; preserve exact peer, SNI, limits,
TLS passthrough and fail-closed semantics. Existing Grant Relay TLS stays
unchanged unless the conditional design meets its current boundary.
Implement with the additional Management/Agent, File/Process Worker and
FRP Access transport work before integrated qualification/tuning. See
[NRA implementation ledger](NRA_IMPLEMENTATION.md). Packaged source is not
installed activation or full-path performance qualification.

Build with the repository's pinned Rust 1.75 toolchain:

```sh
cargo build --release --locked --manifest-path native/drlink-egress/Cargo.toml
```

The resulting library name is `libdrlink_egress.so` on Linux. The locked `libc`
dependency is pinned exactly; the crate source is retained at
`native/drlink-egress/src/lib.rs` for reproducible builds and provenance.
