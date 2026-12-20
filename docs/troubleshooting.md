# Troubleshooting

This page lists problems by the text that you see.
The text can be a log line of rdpgw or rdpgw-auth, an HTTP error in the browser, or a message from the client.
Search this page for the text. Each entry gives the cause, the fix and a test that the fix worked.

In the headings, `<...>` marks a part of the text that changes, for example an IP address.

If your problem is not on this page, [collect the data for an issue](#collect-this-before-you-open-an-issue).

## Read the logs

rdpgw and rdpgw-auth write their log to standard error. There is no log level and no debug mode.

- For a container, run `podman logs <container>` (or `docker logs <container>`).
- For a systemd service, run `journalctl -u <service>`.

rdpgw writes a line that starts with `Identity SessionId:` for each HTTP request. This line is normal.
`Authenticated: false` on this line is also normal. The line comes before the authentication step.

A good connection writes these lines in this order:

```text
Client handshakeRequest from 203.0.113.7
Tunnel create
Tunnel auth
Channel create
Verifying rdphost.example.com:3389 host connection
Establishing connection to RDP server: rdphost.example.com:3389
Connection established
```

Find the last line that your connection writes. The problem is in the next step.

## rdpgw does not start

The configuration reference lists [all errors that stop rdpgw at start](configuration.md#errors-that-stop-rdpgw-at-start). This section gives the most frequent errors.

### `Cannot get oidc provider: <error>`

Cause: `Server.Authentication` contains `openid`, and rdpgw cannot read the discovery document of the identity provider (IdP) at start.
`openid` is the default value of [`Server.Authentication`](configuration.md#serverauthentication). Thus a configuration without `Server.Authentication` also gives this error.
Issues: [#84](https://github.com/bolkedebruin/rdpgw/issues/84), [#97](https://github.com/bolkedebruin/rdpgw/issues/97), [#119](https://github.com/bolkedebruin/rdpgw/issues/119).

Fix:

1. If you do not use OpenID Connect, set `Server.Authentication` to your mode, for example `ntlm` or `kerberos`.
2. If you use OpenID Connect, read `<error>`.
3. Make sure that rdpgw can resolve and connect to the host in [`OpenId.ProviderUrl`](configuration.md#openidproviderurl). In a container, `localhost` is the container, not the host computer.
4. Make sure that `OpenId.ProviderUrl` is the issuer URL. It must be the same as the `issuer` value in `<ProviderUrl>/.well-known/openid-configuration`, with the same trailing slash.
5. For environment variables, write `RDPGW_OPEN_ID__PROVIDER_URL`.

Verify: rdpgw writes `enabling openid extended authentication` and does not stop.

### `refusing to start: <key> is set to a known placeholder value ("<value>"); replace it with a unique secret before starting`

Cause: a key in the configuration has a value from an old example. Everybody can read these values.

Fix:

1. Make a new value for each key: `openssl rand -hex 16`. The command writes 32 characters.
2. Put the new values in the configuration.

Verify: rdpgw starts. See [Secrets](configuration.md#secrets).

### `kerberos is configured but no keytab was specified`

Cause: `Server.Authentication` contains `kerberos`, but [`Kerberos.Keytab`](configuration.md#kerberoskeytab) is empty.
rdpgw does not read the configuration file if it writes `Config file <file> not found, using defaults and environment`.
Issues: [#73](https://github.com/bolkedebruin/rdpgw/issues/73), [#120](https://github.com/bolkedebruin/rdpgw/issues/120).

Fix:

1. Set `Keytab` in the `Kerberos` section to the path of the keytab file.
2. Make sure that rdpgw reads the configuration file. Give the path with `-c <file>` (`--conf`).
3. For environment variables, set `RDPGW_KERBEROS__KEYTAB`.

Verify: rdpgw writes `enabling kerberos authentication` and does not stop.

### `Cannot load keytab: <error>`

Cause: rdpgw cannot read or parse the file in `Kerberos.Keytab`.

Fix:

1. Make sure that the path exists in the container or on the host where rdpgw runs.
2. Make sure that the user of rdpgw can read the file. The container image runs as UID 1001.
3. Make sure that the file is a keytab. Run `klist -k <file>`.

Verify: rdpgw writes `enabling kerberos authentication` and does not stop.

### `Cannot load krb5 config <path> due to <error>`

Cause: `Server.Authentication` contains `kerberos`, and rdpgw cannot read `krb5.conf` for the KDC proxy. Without [`Kerberos.Krb5Conf`](configuration.md#kerberoskrb5conf), rdpgw reads `/etc/krb5.conf`.

Fix:

1. Set `Kerberos.Krb5Conf` to the path of your `krb5.conf`.
2. Make sure that the user of rdpgw can read the file.

Verify: rdpgw does not stop after `enabling kerberos authentication`.

### ``header authentication is enabled but `header.trustedproxies` is empty; refusing to start in an exploitable configuration``

Cause: `Server.Authentication` contains `header`, and [`Header.TrustedProxies`](configuration.md#headertrustedproxies) is empty.
Without this list, any computer that can connect to rdpgw can send a user name header.

Fix:

1. Set `Header.TrustedProxies` to the address or the network of the proxy that authenticates the users.

Verify: rdpgw writes `enabling header authentication with user header: <header> (trusted proxies: [<networks>])`.

### `basicauth=local and tls=disable are mutually exclusive`

Cause: `Server.Authentication` contains `local` (or `basic`), and `Server.Tls` is `disable`. rdpgw does not accept Basic authentication without TLS.
Issue: [#135](https://github.com/bolkedebruin/rdpgw/issues/135).

Fix:

1. Set `Server.Tls` to `auto`, and set `Server.CertFile` and `Server.KeyFile`.
2. If a reverse proxy is in front of rdpgw, use TLS re-encryption or TLS passthrough. See [reverse proxy](reverse-proxy.md#decide-how-the-proxy-handles-tls).

Verify: rdpgw writes `enabling basic authentication` and does not stop.

### `Not enough hosts to connect to specified`

Cause: [`Server.Hosts`](configuration.md#serverhosts) is empty. rdpgw needs at least one entry, also for `Server.HostSelection: any`.
Issue: [#179](https://github.com/bolkedebruin/rdpgw/issues/179).

Fix:

1. Add at least one RDP host to `Server.Hosts`, for example `rdphost.example.com:3389`.

Verify: rdpgw writes `Starting remote desktop gateway server` and does not stop.

### `trustedproxies: invalid CIDR "<value>": <error>`

Cause: an entry in [`Server.TrustedProxies`](configuration.md#servertrustedproxies) is not in CIDR notation.

Fix:

1. Write each entry as a network with a prefix length, for example `10.0.0.2/32` or `2001:db8::/64`.

Verify: rdpgw does not stop.

### `ListenAndServe: listen tcp :443: bind: permission denied`

Cause: rdpgw cannot open port 443. The container image runs as UID 1001. With podman, a process that is not root cannot open a port below 1024 in the container.

Fix:

1. Set [`Server.Port`](configuration.md#serverport) to a port above 1023, for example `9443`.
2. Map the public port to that port, for example `podman run -p 443:9443 ...`.
3. Make sure that [`Server.GatewayAddress`](configuration.md#servergatewayaddress) contains the public name and port that the clients use, not port 9443.

Verify: rdpgw does not stop after `Starting remote desktop gateway server`.

### `ListenAndServe: <error>`

Cause: rdpgw cannot open its listener. Usually `<error>` says `address already in use` or `permission denied`.

Fix:

1. If the address is in use, stop the other program, or set a different [`Server.Port`](configuration.md#serverport).
2. If the error is `permission denied`, use a port above 1023, or give the process the permission to use a low port.

Verify: rdpgw does not stop after `Starting remote desktop gateway server`.

## rdpgw starts, but writes a warning

### ``No valid `server.sessionkey` specified (empty or not 32 characters). Setting to random``

rdpgw writes the same line for `server.sessionencryptionkey`, `security.paatokensigningkey` and `security.paatokenencryptionkey`. It writes the line for `security.usertokenencryptionkey` only when `Security.EnableUserToken` is `true`.

Cause: the key is empty, or it does not have exactly 32 characters. rdpgw then uses a new random key at each start.
RDP files and browser sessions from before a restart then fail. With more than one instance, each instance has a different key.
Older versions stopped with `crypto/aes: invalid key size 33` for a key of 33 characters ([#10](https://github.com/bolkedebruin/rdpgw/issues/10), [#15](https://github.com/bolkedebruin/rdpgw/issues/15)).

Fix:

1. Make a key of 32 characters: `openssl rand -hex 16`.
2. Set the key in the configuration. Use the same value on all instances.

Verify: rdpgw does not write this line at start.

### `Cannot load certfile or keyfile (<error>) falling back to acme`

Cause: rdpgw cannot read [`Server.CertFile`](configuration.md#servercertfile) or [`Server.KeyFile`](configuration.md#serverkeyfile).
rdpgw does not use ACME (Let's Encrypt) after this error, although the line says so. It starts without a certificate.
Each TLS connection then fails with `tls: certificate private key (<nil>) does not implement crypto.Signer`.

Fix:

1. Read `<error>`. It gives the path and the reason.
2. Make sure that both files exist and that the user of rdpgw can read them. The container image runs as UID 1001.
3. Make sure that `Server.KeyFile` contains the private key for the certificate in `Server.CertFile`.

Verify: rdpgw does not write this line. `curl -v https://<gateway>/` shows the certificate.

### `Using acme / letsencrypt for tls configuration. Enabling http (port 80) for verification`

Cause: `Server.Tls` is not `disable`, and `Server.CertFile` or `Server.KeyFile` is empty. rdpgw gets a certificate from Let's Encrypt.
This works only when Let's Encrypt can connect to port 80 of rdpgw at the name in `Server.GatewayAddress`.

Fix:

1. If a reverse proxy holds the certificate, set `Server.Tls` to `disable`. See [reverse proxy](reverse-proxy.md).
2. If you have a certificate, set `Server.CertFile` and `Server.KeyFile`.
3. If you want Let's Encrypt, open port 80 to rdpgw from the internet.

Verify: the browser shows a trusted certificate for the gateway name.

## Browser: sign in and RDP file download

### `404 page not found`

Cause: you opened `/connect` or `/` in a browser, and the configuration has no `openid` or `header` mode.
With `local`, `ntlm` and `kerberos`, rdpgw does not serve `/connect` or a web page.
Issue: [#63](https://github.com/bolkedebruin/rdpgw/issues/63).

Fix:

1. Configure the gateway in the client. See [clients](clients.md).

Verify: the client connects. The rdpgw log shows `Connection established`.

### `securecookie: the value is too long`

Cause: with [`Server.SessionStore`](configuration.md#serversessionstore) set to `cookie`, rdpgw stores the session in a browser cookie.
Some identity providers, for example Microsoft Entra ID, give tokens that are too large for a cookie.
Issue: [#15](https://github.com/bolkedebruin/rdpgw/issues/15).

Fix:

1. Set `Server.SessionStore` to `file`.
2. If you run more than one instance, keep each browser on one instance (sticky sessions).

Verify: the sign-in ends with the download of an RDP file.

### `upstream sent too big header while reading response header from upstream`

Cause: nginx writes this line when the response headers from rdpgw are larger than `proxy_buffer_size`. The `/callback` response sets a large session cookie.
Issue: [#76](https://github.com/bolkedebruin/rdpgw/issues/76).

Fix:

1. Add `proxy_buffer_size 64k;` and `proxy_buffers 8 64k;` to the nginx `location`. See [reverse proxy](reverse-proxy.md#nginx).
2. As an alternative, set `Server.SessionStore` to `file`.

Verify: the browser gets the RDP file after the sign-in. nginx does not write the line again.

### `unknown state`

rdpgw writes `OIDC HandleCallback: unknown state '<state>'` to its log.

Cause: at `/callback`, rdpgw cannot find the sign-in that it started at `/connect`. The browser did not send the session cookie back. Possible causes:

- `Server.GatewayAddress` has a different host name than the name that the browser used for `/connect`. The cookie is for one host name.
- The sign-in at the IdP took more than 120 seconds. The session cookie is valid for 120 seconds.
- The callback reached a different rdpgw instance, and the instances do not have the same `Server.SessionKey` and `Server.SessionEncryptionKey`, or they use `Server.SessionStore: file` without sticky sessions.

Fix:

1. Open `/connect` at the host name in [`Server.GatewayAddress`](configuration.md#servergatewayaddress).
2. Set the same session keys on all instances.
3. Sign in again within 120 seconds.

Verify: the browser gets the RDP file after the sign-in.

### `no oidc claim for username found (tried <claims>)`

Cause: the ID token from the IdP has none of the claims that rdpgw tries for the user name.
Without [`OpenId.UsernameClaim`](configuration.md#openidusernameclaim), rdpgw tries `preferred_username`, `unique_name`, `upn` and `username`.

Fix:

1. Find the claim with the user name in the ID token from your IdP.
2. Set `OpenId.UsernameClaim` to the name of that claim.

Verify: the browser gets the RDP file. The RDP file contains the user name.

### `destination not allowed: <reason>`

Cause: `Server.HostSelection` is `any`, and the host in the `host` query parameter is not permitted.
By default, `any` permits only port 3389 and only public IP addresses.
rdpgw writes ``rejecting `any` destination "<host>": <reason>`` to its log.

Fix:

1. Read `<reason>`. It says `is in a private range`, `is loopback`, `port <n> not in allow-list` or a similar text.
2. To permit private addresses, set [`Server.AllowPrivateDestinations`](configuration.md#serverallowprivatedestinations) to `true`.
3. To permit other ports, add them to [`Server.AllowedDestinationPorts`](configuration.md#serveralloweddestinationports).

Verify: `/connect?host=<host>` gives an RDP file.

### `invalid host specified in query parameter`

Cause: `Server.HostSelection` is `unsigned`, and the `host` query parameter is not in `Server.Hosts`. rdpgw writes `Invalid host <host> specified in client request` to its log.

Fix:

1. Use a value from `Server.Hosts` in the `host` parameter, with the same port.
2. Or add the host to `Server.Hosts`.

Verify: `/connect?host=<host>` gives an RDP file.

## Client cannot connect: authentication

### `<client caps> has no matching capability configured (<server caps>). Did you configure caps?`

rdpgw writes the two values in hexadecimal, for example `2 has no matching capability configured (0). Did you configure caps?`.

Cause: the client asked for an extended authentication that rdpgw does not offer. `2` is a token from an RDP file. Usually the client opened an RDP file from `/connect`, and [`Caps.TokenAuth`](configuration.md#capstokenauth) is `false`.

Fix:

1. With OpenID Connect or header authentication, set `Caps.TokenAuth` to `true`.
2. With only `local`, `ntlm` or `kerberos`, do not use an RDP file with a `gatewayaccesstoken` line. Configure the gateway in the client.

Verify: the rdpgw log shows `Tunnel create` after `Client handshakeRequest from <ip>`.

### `2 caps are required by the server, but the client does not support them`

Cause: [`Caps.TokenAuth`](configuration.md#capstokenauth) is `true` (the default), and the client did not send a token.
The client gets a token only from an RDP file from `/connect`. A gateway that you type in the client has no token.
Issue: [#59](https://github.com/bolkedebruin/rdpgw/issues/59).

Fix:

1. With OpenID Connect or header authentication, open the RDP file from `/connect`. Do not type the gateway in the client.
2. With `local`, `ntlm` or `kerberos` only, set `Caps.TokenAuth` to `false`.

Verify: the rdpgw log shows `Tunnel create` after the handshake.

### `401 Unauthorized` on each `RDG_OUT_DATA` request

The client asks for the gateway password again and again, or stops without a message.
Your proxy log shows `RDG_OUT_DATA /remoteDesktopGateway/` with status `401` many times.

Cause: the client and rdpgw do not agree on an authentication method, or the authentication fails. Known causes:

- mstsc does not support Basic authentication. With only `local`, mstsc cannot sign in ([#57](https://github.com/bolkedebruin/rdpgw/issues/57), [#75](https://github.com/bolkedebruin/rdpgw/issues/75)).
- The Windows App on macOS, iOS and Android does not do NTLM with rdpgw before version 3.1.0 ([#145](https://github.com/bolkedebruin/rdpgw/issues/145)).
- `Server.Authentication` contains `openid` and another mode. Then rdpgw requires the other mode on `/remoteDesktopGateway/` too, also for a client that has a token.
- NTLM goes through a reverse proxy that does not keep one upstream connection for each client. See [the NTLM entry below](#new-ntlm-auth-sequence-should-start-with-negotioate-request).
- In some cases mstsc does not send the gateway credentials. Users report two workarounds: save the credentials, or type the user name as `.\<user name>`.

Fix:

1. Find your client and mode in [clients](clients.md). Use a mode that the client supports.
2. Upgrade rdpgw and rdpgw-auth to 3.1.0 or later for NTLM with the Windows App.
3. Do not combine `openid` with another mode unless the clients also support the other mode.
4. For mstsc with NTLM, save the gateway credentials in the client.

Verify: the rdpgw log shows `NTLM: User <name> authenticated`, `User <name> authenticated` or `Client handshakeRequest from <ip>`.

### `New NTLM auth sequence should start with negotioate request`

rdpgw-auth writes this text as `[<session>] NTLM failed: New NTLM auth sequence should start with negotioate request`. The code spells the word `negotioate` this way. rdpgw writes `Error talking to authentication provider: rpc error: code = Unknown desc = New NTLM auth sequence should start with negotioate request`, and the client gets `500`.

Cause: the NTLM AUTHENTICATE message arrived on a different TCP connection than the NEGOTIATE message.
rdpgw keys the NTLM handshake on the TCP connection. A reverse proxy that opens a new upstream connection for each request, or that shares upstream connections between clients, breaks this.
Issue: [#230](https://github.com/bolkedebruin/rdpgw/issues/230).

Fix:

1. Use TLS passthrough (for example nginx `stream`) or HAProxy in front of rdpgw. Do not use nginx `http`, Caddy or Traefik for NTLM.
2. Follow [NTLM behind a proxy](reverse-proxy.md#ntlm-behind-a-proxy).

Verify: rdpgw-auth writes `[<session>] User: <name> authenticated using NTLM`.

### `Failed to process NTLM authenticate message: Could not authenticate`

Cause: rdpgw-auth found the user, but the response does not match the password. Possible causes:

- The password is wrong.
- A reverse proxy sent the AUTHENTICATE message of one client on the connection of another client. Two clients that sign in at the same time then fail ([#230](https://github.com/bolkedebruin/rdpgw/issues/230)).

Fix:

1. Make sure that the user types the password from `rdpgw-auth.yaml`.
2. If the failure occurs only under load, follow [NTLM behind a proxy](reverse-proxy.md#ntlm-behind-a-proxy).

Verify: rdpgw-auth writes `[<session>] User: <name> authenticated using NTLM`.

### `NTLM: unknown username specified: "<name>"`

Cause: the user name is not in the `Users` list of `rdpgw-auth.yaml`.
rdpgw-auth writes the name in quotation marks and cuts it after 256 characters.
If `<name>` is not readable text, the client sent the name in OEM encoding. rdpgw-auth reads only Unicode names. `curl --ntlm` does this, for example.

Fix:

1. Add the user to `Users` in `rdpgw-auth.yaml`. See [NTLM authentication](ntlm-authentication.md).
2. Restart rdpgw-auth.
3. Type the user name in the client exactly as in `rdpgw-auth.yaml`.

Verify: rdpgw-auth writes `[<session>] User: <name> authenticated using NTLM`.

### `The remote server does not support the required NTLM features`

The Windows App on Android, iOS or macOS shows this message, or writes it to its own log.

Cause: rdpgw-auth before version 3.1.0 sent an NTLM challenge that the Windows App does not accept.
Issue: [#145](https://github.com/bolkedebruin/rdpgw/issues/145).

Fix:

1. Upgrade rdpgw and rdpgw-auth to 3.1.0 or later. Read [UPGRADING.md](https://github.com/bolkedebruin/rdpgw/blob/master/UPGRADING.md) first.

Verify: rdpgw-auth writes `[<session>] User: <name> authenticated using NTLM` for the Windows App.

### `Error talking to authentication provider: <error>`

rdpgw writes this line for `local` and `ntlm` when it cannot use the socket of rdpgw-auth. The client gets `500`.
gRPC writes `<error>`. If rdpgw-auth does not run, `<error>` starts with `rpc error: code = Unavailable`.
In rare cases rdpgw writes `Cannot reach authentication provider: <error>` instead.

Cause: rdpgw cannot use the socket of rdpgw-auth. Possible causes:

- rdpgw-auth does not run.
- [`Server.AuthSocket`](configuration.md#serverauthsocket) and the `--socket` flag of rdpgw-auth have different paths.
- rdpgw runs as a different user than rdpgw-auth. rdpgw-auth then writes `rejecting connection from uid=<uid> gid=<gid> pid=<pid>`.

Fix:

1. Start rdpgw-auth. Make sure that it writes `Starting auth server on <socket>`.
2. Use the same socket path in `Server.AuthSocket` and in `--socket`.
3. If rdpgw runs as a different user, start rdpgw-auth with `--allow-uid <uid of rdpgw>`.

Verify: the next sign-in does not give `500`, and rdpgw-auth writes a line for the user.

### `User <name> is not authenticated for this service`

Cause: rdpgw-auth sent the user name and the password to PAM, and PAM refused them.
rdpgw-auth writes the reason: `Authentication for user: <name> failed due to: <reason>` or `Account authorization for user: <name> failed due to <reason>`.

Fix:

1. Read the rdpgw-auth line for the reason.
2. Test the PAM service `rdpgw` (or the name in `--name`) with the same user. See [PAM authentication](pam-authentication.md).

Verify: rdpgw writes `User <name> authenticated`.

### `<address> - SPNEGO validation error: defective token detected: PAC Info Buffers does not contain a KerbValidationInfo`

Cause: the Kerberos ticket has a PAC without the information that rdpgw expects. The issue reports this with an MIT Kerberos KDC.
Issue: [#217](https://github.com/bolkedebruin/rdpgw/issues/217). The issue is open. There is no configuration setting for this.

Fix:

1. Follow issue #217 for a fix.

Verify: rdpgw does not write the line, and the client connects.

### `kdc proxy: refusing request for realm "<realm>": realm not served by this proxy`

Cause: the client asked the KDC proxy for a realm that is not in `krb5.conf`. rdpgw forwards only the `default_realm` and the realms in the `[realms]` section. The client gets `403`.

Fix:

1. Add the realm to `[realms]` in the `krb5.conf` that rdpgw reads, with its KDCs.
2. Restart rdpgw.

Verify: rdpgw does not write the line. The client gets a ticket and connects.

### `cannot forward to kdc due to <error>`

Cause: rdpgw found the realm but got no answer from its KDCs. The client gets `503`.

Fix:

1. Make sure that rdpgw can connect to the KDCs on port 88 over TCP or UDP.
2. Make sure that the KDC names in `krb5.conf` resolve from rdpgw.

Verify: rdpgw does not write the line. The client gets a ticket.

### `header auth: rejecting request from untrusted remote <address>`

Cause: a request with header authentication came from an address that is not in [`Header.TrustedProxies`](configuration.md#headertrustedproxies). The browser gets `Untrusted upstream`.

Fix:

1. Find the address of your proxy as rdpgw sees it. It is `<address>` in the log line.
2. Add the address or its network to `Header.TrustedProxies`.

Verify: the browser gets the RDP file.

## Client cannot connect: token, IP address and host

### `Invalid PAA cookie received from client <ip>`

Cause: rdpgw refused the token in the RDP file. The line before it gives the reason, for example `token validation failed due to <error>`. Possible causes:

- The RDP file is older than 5 minutes. The token is valid for 5 minutes ([#114](https://github.com/bolkedebruin/rdpgw/issues/114)).
- rdpgw restarted, or a different instance made the file, and [`Security.PAATokenSigningKey`](configuration.md#securitypaatokensigningkey) is not set to the same 32-character value.

Fix:

1. Download a new RDP file and open it at once.
2. Set `Security.PAATokenSigningKey` to the same 32-character value on all instances.

Verify: the rdpgw log shows `Tunnel auth` after `Tunnel create`.

### `Current client ip address <a> does not match token client ip <b>`

Cause: [`Security.VerifyClientIp`](configuration.md#securityverifyclientip) is `true` (the default). The token contains address `<b>`, which downloaded the RDP file. The tunnel came from address `<a>`. Possible causes:

- A reverse proxy is in front of rdpgw, and [`Server.TrustedProxies`](configuration.md#servertrustedproxies) does not contain it. One of the two addresses is then the proxy.
- `/connect` and `/remoteDesktopGateway/` go through different proxies or networks.
- The client changed its address, for example from IPv6 to IPv4. See the next entry.

Fix:

1. Behind a proxy, follow [Client IP address](reverse-proxy.md#client-ip-address).
2. Send `/connect` and `/remoteDesktopGateway/` through the same path.
3. If the client address changes for a reason that you cannot control, set `Security.VerifyClientIp` to `false`. The token is then not bound to an address.

Verify: the rdpgw log shows `Establishing connection to RDP server: <host>` after `Channel create`.

### `The rdp file was downloaded over one ip family and the gateway was reached over the other.`

rdpgw writes this line after `Current client ip address <a> does not match token client ip <b>`, when one address is IPv4 and the other is IPv6.

Cause: the client has IPv4 and IPv6. It downloaded the RDP file over one family and opened the tunnel over the other family.
Issue: [#180](https://github.com/bolkedebruin/rdpgw/issues/180).

Fix:

1. Make a DNS name with only A records and a DNS name with only AAAA records for the gateway.
2. Set [`Server.GatewayAddressIPv4`](configuration.md#servergatewayaddressipv4) and [`Server.GatewayAddressIPv6`](configuration.md#servergatewayaddressipv6) to these names.
3. Make sure that `Caps.TokenAuth` and `Security.VerifyClientIp` are `true`. Without them, rdpgw ignores the two keys.
4. Behind a reverse proxy, make sure that no proxy changes the address family.

Verify: the RDP file contains `gatewayhostname:s:<name>` with the name for the family of your download. The tunnel opens.

### `Client specified host <a> does not match token host <b>`

Cause: the client asked for RDP host `<a>`, but the token in the RDP file is for host `<b>`. Somebody changed the RDP file, or the client added a different port.

Fix:

1. Do not change `full address` in the RDP file.
2. Write the RDP hosts in `Server.Hosts` with the port, for example `rdphost.example.com:3389`.

Verify: the rdpgw log shows `Establishing connection to RDP server: <host>`.

### `Not allowed to connect to <host> by policy handler`

Cause: the host that the client asked for does not agree with [`Server.HostSelection`](configuration.md#serverhostselection), or with the token in the RDP file.

- `roundrobin` and `unsigned`: `<host>` is not in `Server.Hosts`. The text must be the same, with the port. mstsc sends the port also for 3389.
- `any`: `<host>` is a private address, a loopback address, or a port that is not permitted. See [`destination not allowed`](#destination-not-allowed-reason).
- `signed`: rdpgw 3.1.5 and earlier refuse every tunnel in this mode. Use a later version.
    In later versions, `<host>` must be the same as the host in the signed token, with the port.
- With `Caps.TokenAuth`, read the line before this line. If it is [`Client specified host <a> does not match token host <b>`](#client-specified-host-a-does-not-match-token-host-b) or [`Current client ip address <a> does not match token client ip <b>`](#current-client-ip-address-a-does-not-match-token-client-ip-b), follow that entry.

Fix:

1. Compare `<host>` with `Server.Hosts`. Add `<host>` exactly as in the log line, with the port.
2. For `any`, set `Server.AllowPrivateDestinations` or `Server.AllowedDestinationPorts` if you trust the users.

Verify: the rdpgw log shows `Establishing connection to RDP server: <host>`.

### `Error connecting to <host>, <error>`

Cause: rdpgw cannot open a TCP connection to the RDP host within 15 seconds.

Fix:

1. From the computer or container of rdpgw, connect to the host and port. For example: `nc -vz <host> 3389`.
2. Make sure that the host name resolves from rdpgw. In a container, use a name that the container can resolve.
3. Make sure that the firewall of the RDP host permits connections from rdpgw.

Verify: the rdpgw log shows `Connection established`.

### `rejecting reuse of Rdg-Connection-Id "<id>" from a different identity`

Cause: the client uses the legacy transport. Its second request came from a different user or a different client IP address than its first request. The client gets `401` with `Tunnel is owned by a different session`.
In 3.0.0 to 3.1.4, clients that use the legacy HTTP transport cannot connect when `openid` or `header` is the only authentication method. Upgrade to 3.1.5 or later.

Fix:

1. Behind a proxy, set `Server.TrustedProxies`. See [Client IP address](reverse-proxy.md#client-ip-address).
2. Make sure that the proxy sends the WebSocket upgrade headers. Then the client does not use the legacy transport.

Verify: the rdpgw log does not show the line.

## Reverse proxy and transport

### `cannot upgrade connection to websocket: websocket: unsupported version: 13 not found in 'Sec-Websocket-Version' header`

Cause: the request had `Connection: Upgrade` and `Upgrade: websocket`, but not the other WebSocket headers. Usually a proxy writes a fixed `Upgrade: websocket` on all requests.
Issue: [#30](https://github.com/bolkedebruin/rdpgw/issues/30).

Fix:

1. Configure the proxy to send the `Upgrade` and `Connection` headers of the client, not fixed values. See [reverse proxy](reverse-proxy.md#nginx).

Verify: the rdpgw log does not show the line when a client connects.

### `Opening RDGOUT for client <ip>` for a client that supports WebSocket

Cause: rdpgw writes this line for the legacy transport. If a client that uses WebSocket gets the legacy transport, a proxy removed the `Upgrade` or the `Connection` header.

Fix:

1. Configure the proxy to send both headers. See [HTTP/1.1 and the WebSocket upgrade](reverse-proxy.md#http11-and-the-websocket-upgrade).

Verify: the rdpgw log shows `Client handshakeRequest from <ip>` without `Opening RDGOUT` before it.

### The session stops after about 60 seconds without activity

Cause: the reverse proxy closes the connection after its idle timeout. nginx closes an upgraded connection after 60 seconds by default.

Fix:

1. Set the proxy timeouts for the gateway to the longest session that you permit. See [Timeouts and buffering](reverse-proxy.md#timeouts-and-buffering).

Verify: an idle session stays open for longer than the old timeout.

## TLS and certificates

### `http: TLS handshake error from <address>: remote error: tls: unknown certificate`

Cause: the client does not trust the certificate of the gateway. mstsc does not connect to a gateway with a certificate that it does not trust.
Issue: [#26](https://github.com/bolkedebruin/rdpgw/issues/26).

Fix:

1. Use a certificate from a public certificate authority, or from a certificate authority that the client computers trust.
2. Make sure that the certificate contains the name in `Server.GatewayAddress`.
3. Install the full certificate chain on rdpgw or on the proxy.

Verify: open `https://<gateway>/` in a browser on the client computer. The browser shows no certificate warning.

### `http: TLS handshake error from <address>: tls: certificate private key (<nil>) does not implement crypto.Signer`

Cause: rdpgw could not load its certificate at start. See [`Cannot load certfile or keyfile`](#cannot-load-certfile-or-keyfile-error-falling-back-to-acme).

Fix:

1. Find the line `Cannot load certfile or keyfile (<error>) falling back to acme` at the start of the log.
2. Follow that entry.

Verify: the TLS handshake succeeds. `curl -v https://<gateway>/` shows the certificate.

## Collect this before you open an issue

Open an issue only if this page does not solve the problem.
To report a security problem, follow [SECURITY.md](https://github.com/bolkedebruin/rdpgw/blob/master/SECURITY.md). Do not open a public issue.

Put this data in the issue:

1. The version of rdpgw and rdpgw-auth: the image tag, the release, or the Git commit.
2. How you run rdpgw: a container (podman or docker, with the compose file), a binary, or Kubernetes.
3. The rdpgw configuration file and the `RDPGW_` environment variables. Remove all secrets first:
    - `Server.SessionKey`, `Server.SessionEncryptionKey`
    - All keys in the `Security` section
    - `OpenId.ClientSecret`
    - The passwords in `rdpgw-auth.yaml`
4. The rdpgw log from the start of rdpgw to the failure. Include the start lines, because they show the authentication modes and the warnings.
5. The rdpgw-auth log, for `local` and `ntlm`.
6. The client: the name, the version and the operating system. For example, "mstsc on Windows 11 24H2" or "Windows App 11.0 on macOS 15".
7. How the client gets the gateway: an RDP file from `/connect`, or a gateway that you typed in the client.
8. The reverse proxy, if there is one: the product, the version and its configuration for rdpgw.
9. The authentication mode and, for OpenID Connect, the identity provider.

Replace host names and IP addresses if you must, but replace each one with the same value everywhere.
