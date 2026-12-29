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

Checked again on December 29, 2026 with the source and the running program: the `frps` configuration of Data Relay Link
refuses an `http` proxy, because no virtual host port is set, and closes an HTTP request that is not the FRP WebSocket
handshake. A customer proxy is used through its `http://` address and CONNECT, not through a `net/http` client.

Take the next FRP release that is built with Go 1.26.12 or later when it is out. Check these entries again before a
change turns on an HTTP virtual host, the dashboard or the SSH gateway of `frps`.

## The archive for Windows Agents

A Windows Agent runs `frpc.exe` only. `frp_0.72.1_windows_amd64_client.zip` holds that program and the license, byte for byte as
in the official archive, and leaves out the server program and the samples. `scripts/build-frp-windows-client-archive.py` makes
it, and `QUALIFICATION.json` names the official archive and the digest of `frpc.exe`.

The complete official archive cannot be installed on a Windows host with current antivirus definitions: on December 28, 2026
Microsoft Defender (1.467.201.0) reported `Trojan:Win32/Kepavll!rfn` for the archives of 0.71.1 and 0.72.1 and for the
`frps.exe` of 0.71.0, and nothing for any `frpc.exe`. Data Relay Link never changes Defender settings. If a host reports the
Agent's `frpc.exe`, compare its SHA256 with `QUALIFICATION.json`, report a false positive to Microsoft, and leave the exception
to the administrator of that host.

## Changes

Do not modify files under `v0.72.1/` except qualification metadata.
