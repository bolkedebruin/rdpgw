# Changelog

All user-visible changes to rdpgw are in this file.
The release notes on GitHub have more detail.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Read [UPGRADING.md](UPGRADING.md) before you upgrade to a new major or minor release.

## [Unreleased]

### Changed

- When the gateway cannot connect to the RDP host, it answers the client with `E_PROXY_TS_CONNECTFAILED` instead of `E_PROXY_INTERNALERROR`, so the client can report that the remote computer cannot be reached.
- The tunnel response lists only the capabilities that both the client and the gateway support. Before, it always listed the idle timeout, also when the client did not offer it.
- A client has 30 seconds to complete the handshake and open a channel. Before, the gateway waited without a limit for a client that sent nothing.
- With the legacy HTTP transport, the gateway closes the `RDG_OUT_DATA` connection when the tunnel ends, or after 30 seconds when no `RDG_IN_DATA` request comes. It refuses an `RDG_IN_DATA` request that comes before its `RDG_OUT_DATA` request with status 400.

### Fixed

- The gateway reads the PAA cookie from a tunnel request that also carries a reauthentication context. Before, it read the cookie only when no other optional field was present.
- The gateway ends the tunnel when a data packet from the client holds less data than its length field says. Before, it added zero bytes up to that length and sent them to the RDP host.
- The built-in web page that is shown when the templates directory is missing lists the hosts again. It requested `/api/hosts`, which the gateway does not serve. It now also shows host names as text and uses the system colours.

## [3.2.1] - 2026-12-24

### Changed

- The gateway reads WebSocket messages of at most 1 MiB. It closes the connection with status 1009 (message too big) for a larger message.

### Fixed

- The gateway ends a tunnel when the client sends a message that it cannot parse. Before, it skipped the message and went on reading.
- The web page shows the name and the description of a host as text. Before, it put them into the page as HTML, so a host name with markup was run by the browser.

## [3.2.0] - 2026-12-20

### Changed

- The documentation is now a site with tutorials, how-to guides, reference and explanation pages.
  The configuration reference (`docs/configuration.md`) is generated from the code.
- The NTLM documentation says that Microsoft deprecated NTLM. rdpgw keeps NTLM for clients that cannot use Kerberos.
- rdpgw keeps `use redirection server name` when it is set in the RDP template. It is not written by default.
  The setting is now a known URL override key, so a request that uses it returns `400 Bad Request` unless
  `Client.RdpOverridableKeys` allows it. Before, rdpgw ignored the URL parameter.
- An NTLM handshake belongs to the client connection on which it started.
  rdpgw tells rdpgw-auth when that connection closes.
  rdpgw-auth drops a handshake when the AUTHENTICATE message does not arrive in 5 seconds (before: 1 minute).
  This applies to the two NTLM backends and needs no configuration.
- rdpgw-auth writes the name of an unknown NTLM user in quotation marks and cuts it after 256 characters:
  `NTLM: unknown username specified: "alice"`. Before, a name with a line break made a second log line.
- `google.golang.org/grpc` v1.83.2 and a newer `go-ntlm`. (#239, #244, #245)

### Added

- `Security.ClientIpPrefixV4` and `Security.ClientIpPrefixV6` make `Security.VerifyClientIp` compare only the first bits of the client address.
  Use them for clients behind carrier-grade NAT. The default is an exact comparison, as before. (#223)
- rdpgw-auth can verify NTLM sign-ins with Active Directory through Samba winbind (`Ntlm.Backend: winbind`).
  rdpgw-auth gives the handshake to `ntlm_auth` and keeps no passwords.
  New settings: `Ntlm.Backend` (default `file`, the behavior before this change), `Ntlm.Winbind.NtlmAuthPath`,
  `Ntlm.Winbind.RequireMembershipOf` (required with the winbind backend), `Ntlm.Winbind.AllowedDomains`,
  `Ntlm.Winbind.Timeout` and `Ntlm.Winbind.MaxHelpers`.
  The backend refuses anonymous sign-ins, machine accounts and NTLMv1.
  See [docs/ntlm-winbind.md](docs/ntlm-winbind.md).
- The documentation shows how to run the winbind backend in containers.
  See [docs/ntlm-winbind.md](docs/ntlm-winbind.md#run-rdpgw-auth-and-winbindd-in-containers).

### Fixed

- With `Server.HostSelection: unsigned`, a `host` query parameter with the user name filled in now matches a `Server.Hosts` entry that contains `{{ preferred_username }}`. (#222)
- Settings written in the `Client.Defaults` RDP template are kept in the generated file even when they equal rdpgw's built-in default. (#131)
- `Server.HostSelection: signed` works. Before, the gateway refused every connection in this mode.
  The entry in `Server.Hosts` and the host in the signed token must contain the port, for example `rdphost.example.com:3389`.
  rdpgw does not start with `signed` when `Caps.TokenAuth` is false. (#208)

## [3.1.5] - 2026-12-14

### Fixed

- Clients that use the legacy HTTP transport can connect when `openid` or `header` is the only authentication method.
  With `Caps.TokenAuth`, the two requests of a session match when they have no user name and the same client IP address. (#236)

### Changed

- `coreos/go-oidc` v3.22.0, `google.golang.org/grpc` v1.83.1 and `go-jose/v4` v4.1.8. go-jose v3 is no longer a dependency. (#237)

## [3.1.4] - 2026-12-14

### Security

- With `Server.SessionStore: file`, a request without a session does not make a session file.
  rdpgw keeps the files in `rdpgw-sessions` in the temporary directory and removes files older than the session lifetime.
  See GHSA-c6wr-8gpj-866f. (#235)

### Fixed

- An environment variable for a text option can contain spaces again, for example `RDPGW_CLIENT__USERNAME_TEMPLATE="{{ username }}"`.
  Only list options split a value at spaces. (#234)
- rdpgw does not start with `openid` and `header` together. Before, the gateway endpoint refused all clients with this combination. (#234)

## [3.1.3] - 2026-12-14

### Security

- rdpgw does not start when `header` is the only gateway method in `Server.Authentication` and `Caps.TokenAuth` is false.
  See GHSA-2f6p-q4c6-g9r2. (#233)
- `HostSelection: any` applies the destination policy to each address that rdpgw connects to, after name resolution.
  The policy also refuses the shared address space `100.64.0.0/10`, and addresses in the NAT64 prefix `64:ff9b::/96` that contain a non-public IPv4 address.
  See GHSA-cffx-4qf7-56jj. (#233)

### Changed

- rdpgw accepts the session cookie for 120 seconds, the same as its lifetime.
  The cookie has the `Secure`, `HttpOnly` and `SameSite=Lax` attributes. (#233)
- rdpgw starts a new session when it cannot read the session cookie. (#233)
- With `Server.TrustedProxies`, the client address is the last address in `X-Forwarded-For` that is not a trusted proxy.
  rdpgw reads all `X-Forwarded-For` headers of a request. (#233)
- Configuration names are not case sensitive.
  rdpgw does not start when a value has the wrong type, or when one source sets a key under two spellings, for example `Tls` and `tls`. (#233)
- rdpgw refuses two more key values from published examples. (#233)

## [3.1.2] - 2026-12-14

### Security

- `HostSelection: any` checks the destination again when the client opens the connection, also with `Caps.TokenAuth: false`.
  Before, rdpgw checked private, loopback and link-local destinations and `Server.AllowedDestinationPorts` only when it made the RDP file.
  See GHSA-3f3j-6jg7-3c43. (#231)
  If you connect to private hosts on purpose with `Caps.TokenAuth: false`, read [UPGRADING.md](UPGRADING.md).

## [3.1.1] - 2026-12-13

### Security

- A malformed NTLM message could stop rdpgw-auth before it checked credentials. go-ntlm now refuses such messages, and rdpgw-auth recovers from a panic in a request. See GHSA-q54q-gfx3-7fm6. (#228)

### Fixed

- Dual-stack clients: a client that got its token over IPv4 and connected over IPv6 (or the opposite) was refused when `Security.VerifyClientIp` was on.
  Set `Server.GatewayAddressIPv4` and `Server.GatewayAddressIPv6` to keep each client on one address family. (#180, #215)

### Added

- The container image is also published to `ghcr.io/bolkedebruin/rdpgw`. (#225)

## [3.1.0] - 2026-12-13

### Changed

- The Windows App (iOS, Android, macOS) is offered NTLM. It usually selects NTLM over Basic, so its users must be in `rdpgw-auth.yaml`. (#224)
- `github.com/m7913d/go-ntlm` is replaced by the `rdpgw` branch of `github.com/bolkedebruin/go-ntlm`.

### Fixed

- NTLM with the Windows App, and with Windows clients that have KB5135557. (#145, #224)
- NTLM passwords with characters above U+00FF. (#224)
- Requests are routed on the exact `Authorization` scheme. After a failed sign-in, the gateway offers the same methods as in its first `401`. (#224)
- KDC proxy: a panic with one KDC, stalled TCP replies, and a wrong length prefix on UDP replies. (#216)

### Security

- The KDC proxy forwards requests only for the default realm and the realms in `krb5.conf`. (#216)

## [3.0.0] - 2026-11-06

This is a security-hardening release. A 2.x configuration can need changes before 3.0 starts. Read [UPGRADING.md](UPGRADING.md).

### Changed

- rdpgw does not start when a session key or token key is a placeholder value from the README or the dev compose files. (#191)
- Header authentication requires `Header.TrustedProxies`. Requests from outside those CIDRs get `401`. (#184)
- `X-Forwarded-For` is used only when the request comes from a `Server.TrustedProxies` CIDR. The default list is empty. (#189)
- `Server.HostSelection: any` refuses private destinations and ports other than those in `Server.AllowedDestinationPorts` (default `[3389]`). (#188)
- The rdpgw-auth socket has mode `0660` and accepts only its own UID by default. (#190)
- RDP files downloaded before the upgrade stop working, because the gateway access token has a new format. (#187)
- OpenID Connect sign-ins without a user name claim are refused. Before, they continued with an empty user name. (#197)
- The container image runs as UID 1001 and does not contain a TLS key. The entrypoint makes a self-signed certificate at first start when none is mounted. (#191)
- Building from source requires Go 1.26. The container images build with Go 1.27. (#212)
- Pushes to master publish the `latest` image tag. The `master` tag is no longer updated.

### Added

- A web interface to select a server and download its RDP file, with templates you can change.
- `OpenId.UsernameClaim` selects the ID token claim for the user name. (#197)
- `Client.RdpOverridableKeys` lets `/connect` accept selected RDP settings from the URL. (#182)
- `Server.BindAddress` sets the address to listen on. (#196)
- `Server.TrustedProxies`, `Server.AllowedDestinationPorts` and `Server.AllowPrivateDestinations`.
- `rdpgw-auth --allow-uid` and `--allow-gid` (repeatable).
- `RDG_OUT` falls back to the legacy transport when the WebSocket upgrade fails. (#172)

### Fixed

- `rdpgw --help` exits without a panic, and an invalid flag exits with code 1.
- The web interface sends the user to sign in again when the session expired.

### Security

- Only the session that opened a cached tunnel can use it again. (#185)
- Control characters are removed from strings written to RDP files. (#183)
- rdpgw closes the connection to the RDP host when the channel ends. (#214)
- Malformed packets, concurrent connection tracking and short `Authorization` headers no longer crash the gateway. (#186)
- The gateway access token is smaller, does not contain the IdP access token, and has its own audience. (#187)

[Unreleased]: https://github.com/bolkedebruin/rdpgw/compare/v3.2.1...HEAD
[3.2.1]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.2.1
[3.2.0]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.2.0
[3.1.5]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.1.5
[3.1.4]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.1.4
[3.1.3]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.1.3
[3.1.2]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.1.2
[3.1.1]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.1.1
[3.1.0]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.1.0
[3.0.0]: https://github.com/bolkedebruin/rdpgw/releases/tag/v3.0.0
