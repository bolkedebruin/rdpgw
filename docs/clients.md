# Clients

This page shows which RDP clients work with which rdpgw authentication mode and transport.
Use it to select an authentication mode for your clients. To configure a mode, see [the documentation home](index.md#choose-an-authentication-mode).

The page applies to rdpgw 3.1.3. Each cell gives its evidence:

- **code**: the rdpgw code decides the result. We name the file.
- **#N**: a user or the maintainer reported the result in GitHub issue N.
- **docs**: earlier rdpgw documentation states it. Nobody reported a test.
- **unverified**: no test and no report. Test it before you depend on it.

## How rdpgw authenticates a client

rdpgw authenticates the client on the gateway path `/remoteDesktopGateway/` in one of two ways: with the token in the RDP file (`openid`, `header`), or with HTTP authentication (`kerberos`, `ntlm`, `local`).

| `Server.Authentication` | What the client must do | Offer in `WWW-Authenticate` |
|---|---|---|
| `openid` only | Open an RDP file from `/connect`. The file contains a token (`gatewayaccesstoken`) that is valid for 5 minutes. | None. The gateway path has no HTTP authentication. |
| `header` only | Open an RDP file from `/connect`, the same as `openid`. | None. |
| `kerberos` | Get a Kerberos ticket for `HTTP/<gateway name>`, directly from a KDC or through the rdpgw KDC proxy at `/KdcProxy`. | `Negotiate` |
| `ntlm` | Send an NTLM user name and password that are in `rdpgw-auth.yaml`. | `NTLM` and `Negotiate`. A client that sends `Sec-WebSocket-Protocol: binary` gets only `NTLM`. |
| `local` (or `basic`) | Send a user name and password that PAM on the gateway host accepts. | `Basic realm="restricted", charset="UTF-8"` |

Source: `cmd/rdpgw/main.go` and `cmd/rdpgw/web/mux.go`.

Combinations:

- If you combine `openid` with `kerberos`, `ntlm` or `local`, each client needs the token from the RDP file and also the other authentication. `openid` requires `Caps.TokenAuth`, so a client without a token fails with `2 caps are required by the server, but the client does not support them`. In practice, do not combine these modes (`cmd/rdpgw/protocol/process.go`, `cmd/rdpgw/main.go`).
- If you combine `header` with another mode and keep `Caps.TokenAuth` set to `true`, the same rules apply. With `Caps.TokenAuth` set to `false`, the client needs only the other mode, and the RDP file from `/connect` has no token.
- Do not enable `openid` and `header` together: the gateway endpoint then refuses all clients.
- rdpgw does not start with `ntlm` and `kerberos` together.
- With `openid`, [`Caps.TokenAuth`](configuration.md#capstokenauth) must be `true`. rdpgw does not start otherwise.
- With `header`, keep `Caps.TokenAuth` set to `true` (the default). The token is then the authentication on the gateway path. rdpgw does not start with only `header` and `Caps.TokenAuth` set to `false`.
- With only `kerberos`, `ntlm` or `local`, set `Caps.TokenAuth` to `false`. Otherwise the client fails with `2 caps are required by the server, but the client does not support them` ([#59](https://github.com/bolkedebruin/rdpgw/issues/59)).

## Compatibility matrix

| Client | OpenID Connect (RDP file) | Header (RDP file) | Kerberos | NTLM | Basic (`local`) | Transport |
|---|---|---|---|---|---|---|
| Remote Desktop Connection (mstsc), Windows | Works: #91, #126 | unverified | Works: #57, docs | Works: #170, #145. Needs rdpgw 3.1.0 or later on Windows with the November 2026 updates. | Does not work: #57, #75 | WebSocket: #20 |
| Programs that embed the mstsc control (RDCMan, mRemoteNG, Royal TS for Windows) | unverified | unverified | unverified | unverified | Does not work: #205 (RDCMan) | unverified |
| Windows App, macOS (earlier: Microsoft Remote Desktop) | Works: docs. Needs the RDP file: #59 | unverified | docs | Works with rdpgw 3.1.0 or later: #145, code | Works: one report, #205 | WebSocket with `Sec-WebSocket-Protocol: binary`: code |
| Windows App, iOS and iPadOS | Works: #126 | unverified | unverified | Works with rdpgw 3.1.0 or later: #145, code | Works: #135, #145 | WebSocket with `Sec-WebSocket-Protocol: binary`: code |
| Windows App, Android | unverified | unverified | unverified | Works with rdpgw 3.1.0 or later: #145, code | unverified | WebSocket with `Sec-WebSocket-Protocol: binary`: code |
| Windows App, Windows | Not supported by Microsoft for Remote Desktop Services. Use mstsc. | Same | Same | Same | Same | Same |
| FreeRDP, Remmina, KRDC | Fails with Remmina: #30. FreeRDP: unverified | unverified | unverified | Works: #175 (Remmina) | Does not work: #205, #41 | WebSocket: #41 |
| Thincast | unverified | unverified | unverified | Sends NTLM: #57 | Sends NTLM, not Basic: #57 | unverified |

Notes on the matrix:

- "Works" means that at least one report shows a working connection. It does not mean that all versions of the client work.
- The NTLM fix in rdpgw 3.1.0 (commit `cf74aff`) changed the challenge of rdpgw-auth. Earlier versions fail with the Windows App, and with mstsc on Windows with the November 2026 updates (KB5135557). See [UPGRADING.md](https://github.com/bolkedebruin/rdpgw/blob/master/UPGRADING.md).
- Microsoft states that the Windows App on Windows does not connect to Remote Desktop Services. See [What is Windows App?](https://learn.microsoft.com/en-us/windows-app/overview). We have no report of the Windows App on Windows with rdpgw.
- Header authentication gives the client the same RDP file and token as OpenID Connect (`cmd/rdpgw/web/web.go`, `HandleDownload`). Thus header authentication probably works with each client that works with OpenID Connect. Nobody reported a test.

## Transports

rdpgw supports two transports on `/remoteDesktopGateway/` (`cmd/rdpgw/protocol/gateway.go`):

- **WebSocket.** The client sends `RDG_OUT_DATA` with the WebSocket upgrade headers. All current clients in the matrix use it.
- **Legacy HTTP.** The client sends two long requests, `RDG_OUT_DATA` and `RDG_IN_DATA`. rdpgw uses it when the request has no upgrade headers. Microsoft Remote Desktop for Mac 10.7.2 and 10.7.3 used only this transport ([#26](https://github.com/bolkedebruin/rdpgw/issues/26)).
  In 3.1.3, clients that use the legacy HTTP transport cannot connect when `openid` or `header` is the only authentication method. Use a client that uses WebSocket.

rdpgw does not support the UDP transport of RD Gateway ([#53](https://github.com/bolkedebruin/rdpgw/issues/53)) or RPC over HTTP.
A reverse proxy that removes the upgrade headers moves all clients to the legacy transport. See [reverse proxy](reverse-proxy.md#http11-and-the-websocket-upgrade).

## Client notes

### mstsc

- mstsc does not support Basic authentication for the gateway ([#57](https://github.com/bolkedebruin/rdpgw/issues/57)). Use OpenID Connect, Kerberos or NTLM.
- mstsc does not connect to a gateway with a certificate that it does not trust. See [troubleshooting](troubleshooting.md#http-tls-handshake-error-from-address-remote-error-tls-unknown-certificate).
- Use host names for the RDP hosts, not IP addresses. Earlier documentation reports that mstsc fails with IP addresses (docs).
- mstsc accepts fewer TLS cipher suites than other clients. If a proxy decrypts TLS, earlier documentation gives this working nginx `ssl_ciphers` value (docs): `ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256`.
- mstsc sends the RDP host with the port, also for port 3389. Write the hosts in [`Server.Hosts`](configuration.md#serverhosts) with the port, for example `rdphost.example.com:3389` (docs).
- When you type the gateway in mstsc, save the gateway credentials, or type the user name as `.\<user name>`. Otherwise mstsc can ask for the credentials again and again (docs).
- Some users report that mstsc stops at "Configuring remote session" after `Connection established` in the rdpgw log ([#91](https://github.com/bolkedebruin/rdpgw/issues/91), [#126](https://github.com/bolkedebruin/rdpgw/issues/126)). In #91, `Security.EnableUserToken: false` solved it. In #126 it did not. The cause is not known.

### Windows App on macOS, iOS, iPadOS and Android

- These clients connect with `Sec-WebSocket-Protocol: binary`. rdpgw uses this header to identify them and offers them only `NTLM`, not `Negotiate` (`cmd/rdpgw/web/mux.go`).
- To use OpenID Connect, open the RDP file from `/connect` in the Windows App. A gateway that you type in the app has no token ([#59](https://github.com/bolkedebruin/rdpgw/issues/59)).

### FreeRDP and clients that use it

- Remmina and KRDC use FreeRDP. Royal TSX on macOS also uses FreeRDP, according to [#205](https://github.com/bolkedebruin/rdpgw/issues/205).
- FreeRDP does not send Basic authentication to an RD Gateway ([#205](https://github.com/bolkedebruin/rdpgw/issues/205)). Use NTLM.
- With Remmina and NTLM, a shared folder stopped the connection in [#175](https://github.com/bolkedebruin/rdpgw/issues/175). The issue is open.

## Client names

Microsoft renamed its Remote Desktop clients. Earlier rdpgw documentation and issues use the earlier names.
Source: [Remote Desktop clients for Remote Desktop Services](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-clients) and [What is Windows App?](https://learn.microsoft.com/en-us/windows-app/overview).

| Earlier name | Current name |
|---|---|
| Microsoft Remote Desktop for Mac | Windows App for macOS |
| Microsoft Remote Desktop (RD Client) for iOS and iPadOS | Windows App for iOS and iPadOS |
| Microsoft Remote Desktop for Android | Windows App for Android |
| Remote Desktop client for Windows (MSRDC) and the Remote Desktop app from the Microsoft Store | Windows App for Windows. It does not connect to Remote Desktop Services. |
| Remote Desktop Connection (mstsc) | No change. It is part of Windows. |

## Report a test

If you test a client that this page marks "unverified", open an issue.
Give the client name and version, the operating system, the rdpgw version and the authentication mode.
Tell if the connection worked. See [Collect this before you open an issue](troubleshooting.md#collect-this-before-you-open-an-issue).
