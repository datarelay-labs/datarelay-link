# Upstream FRP (Relay Engine)

This tree preserves the exact fatedier/frp revision qualified for Data Relay Link v2.4.0.

FRP is licensed under the Apache License 2.0 by its upstream authors.
Data Relay Link does not fork FRP and does not claim this source as
DataRelay Labs proprietary code.

## Known vulnerabilities, checked December 28, 2026

The Go vulnerability database (vuln.go.dev) was compared with the module versions and the functions in the four
qualified archives. FRP 0.71.0, the version pinned before, was built with Go 1.25.12. About 30 entries applied to it, some of
them in the TLS, X.509 and HTTP code that a Server runs before a client is authenticated. FRP 0.72.1 is built with
Go 1.26.11 and closes them. Five entries, fixed in Go 1.26.12, remain in the binaries. Data Relay Link does not reach
that code: `frps` relays TCP only, with no HTTP virtual host, dashboard, SSH gateway or form parsing, and `frpc` uses no
HTTPS proxy through `net/http`.

| Entry | Needs | Reached by Data Relay Link |
|---|---|---|
| GO-2026-7037, GO-2026-7039 | form or multipart parsing, or `httputil.ReverseProxy` | no |
| GO-2026-7049 | an `https://` proxy for a `net/http` client | no |
| GO-2026-7051 | a hostname from an attacker for a `net/http` client | no, the only client calls the local access plugin |
| GO-2026-7052 | `httputil.ReverseProxy` in front of a hostile backend | no |

Take the next FRP release that is built with Go 1.26.12 or later when it is out. Check these entries again before a
change turns on an HTTP virtual host, the dashboard or the SSH gateway of `frps`.

## Changes

Do not modify files under `v0.72.1/` except qualification metadata.
