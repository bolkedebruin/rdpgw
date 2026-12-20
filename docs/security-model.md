# Security model

This page explains what rdpgw protects, what it trusts, and what it does not protect against.
It also gives a hardening list. The page describes rdpgw 3.1.
For the components and the request flow, read [the architecture](architecture.md).
To report a security problem, follow [SECURITY.md](https://github.com/bolkedebruin/rdpgw/blob/master/SECURITY.md).

## Assumptions

rdpgw gives its protection only when these statements are true:

- You trust the host that runs rdpgw. Only the operator can read the configuration file, the keys, the keytab and the logs.
- Clients reach rdpgw over TLS. rdpgw terminates TLS itself, or a reverse proxy terminates TLS and forwards to rdpgw on a network that attackers cannot reach.
- The identity provider (IdP), the KDC, PAM and the reverse proxy work correctly. rdpgw accepts their decisions.
- Each RDP host does its own authentication of the user, for example with Network Level Authentication (NLA).
  rdpgw controls who can open a tunnel. It does not replace the sign-in to the RDP host.
- The operator selects the RDP hosts that users can reach, with `Server.Hosts` and `Server.HostSelection`, or with a firewall.

## Components and trust boundaries

A trust boundary is a place where data goes from a less trusted part to a more trusted part.
rdpgw checks the data at each of these places.

| Component | Talks to rdpgw over | What rdpgw trusts from it |
|---|---|---|
| Client (browser and RDP client) | HTTPS, port `Server.Port` | Nothing. Every request must prove the identity of the user. |
| Reverse proxy (optional) | HTTP or HTTPS | The `X-Forwarded-For` header, only from addresses in `Server.TrustedProxies`. The user name header, only from addresses in `Header.TrustedProxies`. |
| rdpgw-auth | gRPC over a unix socket, `Server.AuthSocket` | The result of the password check for `local` and `ntlm`. |
| Identity provider (IdP) | HTTPS, OpenID Connect | The ID token, after rdpgw checks its signature, issuer and audience. |
| KDC | Kerberos, through the `/KdcProxy` endpoint | rdpgw forwards Kerberos messages. The client and the KDC check them. |
| RDP host | TCP to the host and port of the channel | Nothing. rdpgw relays bytes and does not read the RDP session. |

The RDP session between the client and the RDP host has its own TLS layer.
rdpgw does not decrypt it, and it does not see the password that the user types for the RDP host.

## What rdpgw protects against

### Users who are not authenticated

Each authentication mode makes sure that only authenticated users open a tunnel.
You set the mode in [`Server.Authentication`](configuration.md#serverauthentication).

| Mode | How the user proves the identity | What rdpgw checks |
|---|---|---|
| `openid` | The user signs in to the IdP in a browser and downloads an RDP file from `/connect`. | The ID token at `/callback`, then the PAA token on the gateway endpoint. rdpgw does not start if `Caps.TokenAuth` is false. |
| `header` | A reverse proxy authenticates the user and sends the user name in a header. | The header, only if the request comes from an address in `Header.TrustedProxies`. rdpgw does not start if that list is empty. |
| `kerberos` | The client sends a Kerberos ticket (SPNEGO, `Negotiate`). | The ticket, with the keytab in `Kerberos.Keytab`. |
| `local` | The client sends the user name and the password (HTTP Basic). | rdpgw-auth asks PAM to authenticate the user and to check the account. rdpgw does not start with `local` and `Server.Tls: disable`. |
| `ntlm` | The client does the NTLM handshake. | rdpgw-auth checks the NTLM response against the password in its configuration file. With the [winbind backend](ntlm-winbind.md), a domain controller checks it. |

When `openid` or `header` is the only mode, the gateway endpoint does not ask for HTTP authentication.
The PAA token is then the only proof of identity on that endpoint.
rdpgw does not start with `openid` and `header` together.
When you enable `openid` together with `kerberos`, `local` or `ntlm`, the gateway endpoint asks for both: HTTP authentication and the PAA token.
The client must use an RDP file from `/connect`, because only that file holds the PAA token.
A client without such a file cannot connect, also with a valid HTTP login.

rdpgw does not start with `kerberos` and `ntlm` together. Both use the `Negotiate` scheme.

### Multi-factor authentication

rdpgw does not do multi-factor authentication (MFA) itself.
With `openid`, the IdP controls the sign-in, so you can require MFA in the IdP.
With `header`, the reverse proxy controls the sign-in in the same way.
The `local`, `ntlm` and `kerberos` modes check only the credentials that the RDP client sends.

### Stolen or changed RDP files

With `Caps.TokenAuth` enabled, the RDP file from `/connect` contains a PAA token.
PAA means Pluggable Authentication and Authorization. The token is a JSON Web Token (JWT) with these properties:

- rdpgw signs it with HMAC-SHA256 (HS256) and the key in [`Security.PAATokenSigningKey`](configuration.md#securitypaatokensigningkey).
    rdpgw uses the [go-jose](https://github.com/go-jose/go-jose) library to make and check the token.
- It expires 5 minutes after rdpgw makes it. You cannot change this time.
- It contains the user name, the RDP host and the IP address of the client that downloaded the file.
- rdpgw accepts only the issuer `rdpgw` and the audience `rdpgw-paa`.

When the client opens the tunnel, rdpgw checks the signature, the expiry, the issuer and the audience.
When the client opens the channel, rdpgw checks two more things:

1. The client asks for the same host and port as the token. A changed `full address` in the RDP file fails.
2. The client IP address is the same as the address in the token, if [`Security.VerifyClientIp`](configuration.md#securityverifyclientip) is true. This is the default.
    A copy of the RDP file does not work from a different address.

rdpgw signs the token but does not encrypt it. A person who can read the RDP file can read the user name, the host and the client address.
The key `Security.PAATokenEncryptionKey` has no effect on the token.

Proxies and NAT can change the client address between the download and the connection.
If valid clients then fail, you can set `Security.VerifyClientIp` to false.
A copy of the RDP file then works from every address for 5 minutes. Keep the check on if you can.
If a reverse proxy is in front of rdpgw, set [`Server.TrustedProxies`](configuration.md#servertrustedproxies) instead, so that rdpgw gets the client address from `X-Forwarded-For`.

If the client address changes inside one network, for example behind carrier-grade NAT, you can set [`Security.ClientIpPrefixV4`](configuration.md#securityclientipprefixv4) and [`Security.ClientIpPrefixV6`](configuration.md#securityclientipprefixv6).
The check then compares only the first bits of the two addresses.

**Security:** all clients in the prefix can use the RDP file until the token expires, 5 minutes after the download. Behind CGNAT, the carrier shares the prefix with other subscribers. Use the longest prefix that works: /24 for IPv4, /64 for IPv6.

rdpgw logs each session that it accepts only because of the prefix.

With `Security.VerifyClientIp`, a dual-stack client must use the same address family for the download and for the gateway.
[`Server.GatewayAddressIPv4`](configuration.md#servergatewayaddressipv4) and [`Server.GatewayAddressIPv6`](configuration.md#servergatewayaddressipv6) help with this.

### Connections to hosts that the operator did not allow

[`Server.HostSelection`](configuration.md#serverhostselection) sets which RDP hosts a user can reach.
rdpgw checks the host when it makes the RDP file at `/connect`, and again when the client opens the channel.

| Value | At `/connect` | When the channel opens |
|---|---|---|
| `roundrobin` (default) | rdpgw selects a random host from `Server.Hosts`. | The host must be in `Server.Hosts`. |
| `unsigned` | The `host` query parameter must be in `Server.Hosts`. | The host must be in `Server.Hosts`. |
| `signed` | The `host` query parameter must be a JWT signed with `Security.QueryTokenSigningKey`, and its host must be in `Server.Hosts`. | The host must be the host in the PAA token, with the same port. rdpgw does not start with `signed` when `Caps.TokenAuth` is false. |
| `any` | The host must pass the destination policy. | The host must pass the destination policy. rdpgw also applies the policy to each address that it connects to. |

In `Server.Hosts`, the text `{{ preferred_username }}` changes to the user name. Use this for one host for each user.

With `any`, the user selects the host. The destination policy limits the choice:

- The port must be in [`Server.AllowedDestinationPorts`](configuration.md#serveralloweddestinationports). The default is 3389 only.
- The address must be public, unless [`Server.AllowPrivateDestinations`](configuration.md#serverallowprivatedestinations) is true.
  rdpgw refuses loopback, private (RFC 1918 and IPv6 unique local), shared (`100.64.0.0/10`), link-local, unspecified and multicast addresses.
  It also refuses NAT64 addresses (`64:ff9b::/96`) that contain one of these IPv4 addresses.
- For a host name, every address that the name resolves to must pass.
- rdpgw applies the policy again to each address that it connects to, after name resolution.
- A host without a port means port 3389.

### A second client that attaches to a tunnel

The legacy HTTP transport uses two HTTP connections for one tunnel, with the same `Rdg-Connection-Id` header.
rdpgw attaches the second connection only if it has the same user name and client IP address as the first.
With `Caps.TokenAuth`, two connections without a user name also match if they have the same client IP address. The PAA token in the tunnel then authenticates the client.
In 3.0.0 to 3.1.4, clients that use the legacy HTTP transport cannot connect when `openid` or `header` is the only authentication method. Upgrade to 3.1.5 or later.

### Untrusted callers of rdpgw-auth

rdpgw-auth checks passwords for any process that can connect to its socket. rdpgw-auth limits this access:

- The socket file has mode 0660.
- On Linux, rdpgw-auth reads the user ID and the group ID of the process at the other end of the socket.
  It accepts its own user ID, the user IDs that you give with `--allow-uid`, and the primary group IDs that you give with `--allow-gid`. It closes all other connections.
  rdpgw-auth does not use the supplementary groups of the process.
- On other operating systems, rdpgw-auth does not do this check.

### Use of the KDC proxy to reach other hosts

The `/KdcProxy` endpoint has no authentication, because clients use it to get their first Kerberos ticket.
rdpgw forwards a request only for the default realm and the realms in the `[realms]` section of the krb5.conf file.
It refuses other realms with HTTP 403. The request size limit is 128 KiB, and each KDC exchange has a 5 second timeout.

### Device redirection

The `Caps.Enable*` settings, `Caps.RedirectAll` and `Caps.DisableRedirect` tell the client which devices it can redirect.
The device redirection settings default to false. Examples are the clipboard, drives, printers, ports and Plug and Play devices.
rdpgw sends these flags to the client. The client applies them.
rdpgw cannot see the RDP session, so it cannot block a modified client.
To enforce a redirection policy, set the same policy on the RDP host as well.

`Caps.IdleTimeout` works in the same way. rdpgw sends the value in minutes to the client, and the client disconnects.

## What rdpgw does not protect against

- **A compromised rdpgw host.** An attacker with access to the host can read the keys and make valid tokens.
- **A compromised IdP, KDC, PAM back end or reverse proxy.** rdpgw accepts their decisions.
- **A copied RDP file.** The RDP file holds a token that is valid for 5 minutes. Treat the file as a credential: do not share it, and keep `Security.VerifyClientIp` set to `true`.
- **Password guessing.** Limit failed sign-in attempts in the IdP, in PAM (for example `pam_faillock`) or in the reverse proxy.
- **Weaknesses of NTLM.** Microsoft deprecated NTLM. With the user file, rdpgw-auth must keep the NTLM passwords as plain text, because the NTLM check needs them.
  With the winbind backend, rdpgw-auth keeps no passwords, but it does not protect against NTLM relay.
  See [NTLM authentication](ntlm-authentication.md) and [NTLM with Active Directory (winbind)](ntlm-winbind.md#security-notes).
- **Attacks on the RDP host.** After the channel opens, rdpgw relays all bytes. Keep the RDP hosts updated and require NLA.
- **Lateral movement with `any` and `Server.AllowPrivateDestinations: true`.** Every authenticated user can then reach every internal host on an allowed port.
  Use a firewall to limit the hosts that rdpgw can reach.
- **Denial of service.** Limit connections and request rates in the reverse proxy or the firewall in front of rdpgw.

### Endpoints without authentication

These endpoints answer every client. They do not give access to an RDP host.

| Endpoint | What it returns |
|---|---|
| `/metrics` | Prometheus metrics: the number of tunnels and connections, plus Go runtime and process metrics. |
| `/tokeninfo` | The claims of a user token (`sub`, `iss`, `exp`), if the token in the `access_token` query parameter is valid. The caller must have the token. |
| `/KdcProxy` | Kerberos replies from the KDC. Only with `kerberos`. |
| `/callback` | The end of the OpenID Connect sign-in. Only with `openid`. |
| `/static/*`, `/assets/*` | Files for the web interface. Only with `openid` or `header`. |

## Keys

These keys must be exactly 32 characters: `Server.SessionKey`, `Server.SessionEncryptionKey`, `Security.PAATokenSigningKey`, `Security.PAATokenEncryptionKey` and `Security.UserTokenEncryptionKey`.
If one of these keys is empty or has a different length, rdpgw makes a random key at start and writes a log message.
For `Security.UserTokenEncryptionKey`, rdpgw does this only if `Security.EnableUserToken` is true.
`Security.QueryTokenSigningKey` and `Security.UserTokenSigningKey` accept all lengths. rdpgw does not make random values for them. Use at least 32 random characters.
A random key changes at each restart and is different on each instance. RDP files and sessions from another instance then fail.

rdpgw does not start if a key is one of the placeholder values from earlier example files.

| Key | Used for | Necessary when |
|---|---|---|
| [`Security.PAATokenSigningKey`](configuration.md#securitypaatokensigningkey) | Signs and checks the PAA token. | `Caps.TokenAuth` is true. |
| [`Server.SessionKey`](configuration.md#serversessionkey) | Signs the session cookie. | Always. |
| [`Server.SessionEncryptionKey`](configuration.md#serversessionencryptionkey) | Encrypts the session cookie. | Always. |
| [`Security.UserTokenEncryptionKey`](configuration.md#securityusertokenencryptionkey) | Encrypts the user token (JWE, A128CBC-HS256). | `Security.EnableUserToken` is true. |
| [`Security.UserTokenSigningKey`](configuration.md#securityusertokensigningkey) | Optional. Signs the user token before encryption. The token gets longer. | Optional. rdpgw does not make a random value. |
| [`Security.QueryTokenSigningKey`](configuration.md#securityquerytokensigningkey) | Checks the `host` query token for `signed`. | `Server.HostSelection` is `signed`. rdpgw does not start without it. |
| [`Security.PAATokenEncryptionKey`](configuration.md#securitypaatokenencryptionkey) | Nothing at this time. | Never. |

The user token, from `Security.EnableUserToken`, is a JSON Web Encryption (JWE) token. It also expires after 5 minutes.
rdpgw puts it in the user name field of the RDP file, if `Client.UsernameTemplate` contains `{{ token }}`.
A program on the RDP host can send it to `/tokeninfo` to get the user name.

The session cookie is `RDPGWSESSION`. rdpgw uses [Gorilla sessions](https://github.com/gorilla/sessions) to sign and encrypt it. It holds the identity of the browser session, for example the user name and the sign-in state.
The cookie has the `Secure`, `HttpOnly` and `SameSite=Lax` attributes.
rdpgw accepts the cookie for 120 seconds after it sets the cookie. The browser also deletes the cookie after 120 seconds.
If the cookie is older than 120 seconds or rdpgw cannot read it, rdpgw starts a new session.
With [`Server.SessionStore: file`](configuration.md#serversessionstore), the cookie holds only a session ID.
The data is then in files in the directory `rdpgw-sessions` in the temporary directory of the system, with mode 0600. rdpgw deletes the files that are older than the session lifetime.

## Hardening

### Must do

Do these first. The list starts with the most important item.

1. Set each key that you use to a unique random value of exactly 32 characters. Use the same keys on all instances.
2. Make sure that rdpgw can connect only to the RDP hosts. Use a firewall on the rdpgw host or on the network.
3. Use `Server.HostSelection: roundrobin` or `unsigned` with a list of hosts. Use `any` only if you must.
    With `any`, keep `Server.AllowPrivateDestinations` false if possible, and keep `Server.AllowedDestinationPorts` at 3389.
4. Keep `Caps.TokenAuth` and `Security.VerifyClientIp` true for `openid` and `header`.
5. Do not let clients reach an rdpgw listener with `Server.Tls: disable`. Put a TLS reverse proxy in front of it.
6. Set `Server.TrustedProxies` and `Header.TrustedProxies` to the addresses of your reverse proxies only.
    Configure the proxy to replace the `X-Forwarded-For` header and the user name header that come from the client.
7. Block `/metrics` from the internet at the reverse proxy or the firewall. Also block `/tokeninfo` if you do not use the user token.

### Checklist

- Run rdpgw and rdpgw-auth as a user that is not root.
- Give the configuration file, the keytab and `rdpgw-auth.yaml` mode 0600. Make the rdpgw user the owner.
- Put the rdpgw-auth socket in a directory that only the rdpgw user and the rdpgw-auth user can write. Do not use `/tmp` on a shared host.
- Start rdpgw-auth with `--allow-uid` or `--allow-gid` for the rdpgw user, if rdpgw runs as a different user.
- Do not set the `SSLKEYLOGFILE` environment variable in production. rdpgw then writes the TLS session keys to that file.
- Keep all `Caps.Enable*` settings false unless users need the device. Set the same policy on the RDP hosts.
- Set `Caps.IdleTimeout` to disconnect idle clients.
- Sign the RDP files with `Client.SigningCert` and `Client.SigningKey`. Clients then show the publisher.
- Keep `Client.RdpOverridableKeys` empty unless users need to change RDP settings in the URL.
- Use `kerberos` or `openid` instead of `ntlm` where your clients support it.
- For `ntlm` behind a reverse proxy, use one upstream connection for each client connection. See [the reverse proxy guide](reverse-proxy.md) and [issue #230](https://github.com/bolkedebruin/rdpgw/issues/230).
- List only the realms that you need in the krb5.conf file that the KDC proxy uses.
- Require NLA on all RDP hosts.
- Make sure that the reverse proxy does not write the `access_token` query parameter of `/tokeninfo` to its logs.
- Install new rdpgw releases. Read [SECURITY.md](https://github.com/bolkedebruin/rdpgw/blob/master/SECURITY.md) for the supported versions.

## Related pages

- [Architecture](architecture.md)
- [Configuration reference](configuration.md)
- [Reverse proxy](reverse-proxy.md)
- [Troubleshooting](troubleshooting.md)
