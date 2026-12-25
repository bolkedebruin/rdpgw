# Upgrading

Read the sections for each release between your version and the new version.
Each section starts with an "Applies to" line. If the line does not match your deployment, you can skip the section.
[CHANGELOG.md](CHANGELOG.md) lists all changes.

## Upgrading from 3.2.1 to the next release

### The web page has a new design

Applies to: deployments with their own copy of `index.html`, `app.js` or `style.css` (a `templates` directory that you changed or mounted).

The class names of the style sheet and the id of the host list changed (`serversGrid` is now `hostList`).
A copy of one file does not work with the new version of the other two files.
Start from the new files and apply your changes again. `docs/web-design-system.md` describes the tokens and the components.
The unused `theme`, `ui.progress_animation_duration_ms` and `ui.show_user_avatar` values of `config-example.json` are gone.

## Upgrading from 3.2.0 to 3.2.1

### WebSocket messages are limited to 1 MiB

The gateway closes a WebSocket connection with status 1009 (message too big) when a client sends a message larger than 1 MiB.
One protocol packet is at most 64 KiB, so clients are not expected to reach the limit.

The gateway also ends a tunnel when the client sends a message that it cannot parse. Before, it skipped the message.

## Upgrading from 3.1.5 to 3.2.0

### RDP files contain all settings of the template

Applies to: deployments with `Client.Defaults`.

rdpgw writes each known setting of the RDP template to the RDP file.
Before, rdpgw left out a setting when its value was the same as the default of rdpgw, and the client used its own default.
Make sure that the template contains only the settings that you want, with the correct values.

### `HostSelection: signed` requires `Caps.TokenAuth`

Applies to: deployments with `Server.HostSelection: signed`.

The gateway now accepts connections in this mode. Before, it refused all of them.
rdpgw does not start with `signed` when `Caps.TokenAuth` is false.
Write each host in `Server.Hosts` and in the signed token with the port, for example `rdphost.example.com:3389`.

### The URL parameter `use redirection server name` needs permission

Applies to: deployments where the `/connect` URL contains this RDP setting.

rdpgw now knows this setting. A request that uses it returns `400 Bad Request`, unless `Client.RdpOverridableKeys` contains it.
Before, rdpgw ignored the parameter.

### The log line for an unknown NTLM user is different

Applies to: deployments where a program reads the log of rdpgw-auth, for example fail2ban.

rdpgw-auth writes the user name in quotation marks: `NTLM: unknown username specified: "alice"`.
Change the filter of the program.

## Upgrading from 3.1.3 to 3.1.4

### Environment values with spaces

Applies to: deployments that set options with environment variables.

3.1.3 does not start when an environment variable for a text option contains a space, for example `RDPGW_CLIENT__USERNAME_TEMPLATE="{{ username }}"`.
From 3.1.4, only list options split a value at spaces, for example `RDPGW_SERVER__AUTHENTICATION="local ntlm"`.
Text options keep the value with its spaces.
Before 3.1.3, rdpgw ignored such a value. Thus, make sure that the value is correct before you upgrade from an earlier version.

### `openid` and `header` together stop rdpgw at start

Applies to: deployments with `openid` and `header` in `Server.Authentication`.

With these two methods together, the gateway endpoint refuses all clients.
From 3.1.4, rdpgw does not start with this combination. Keep one of the two methods.

### The file session store uses its own directory

Applies to: deployments with `Server.SessionStore: file`.

rdpgw keeps the session files in the directory `rdpgw-sessions` in the temporary directory of the system.
rdpgw removes session files that are older than the session lifetime.
After the upgrade, rdpgw does not use the sessions in the old location. Users sign in again.
A request without a session cookie does not make a session.

## Upgrading from 3.1.2 to 3.1.3

### Configuration errors stop the gateway at start

Applies to: all deployments.

rdpgw does not start when one of these is true:

- A value has the wrong type, for example `TokenAuth: maybe`.
- The configuration file or the environment sets one option two times with a different case or spelling.
  For example, `Server.Tls` and `server.tls`, or `RDPGW_SERVER__SESSION_KEY` and `RDPGW_SERVER__SESSIONKEY`.
  Keep one of them.
- An environment variable for a text option contains a space.
  rdpgw reads a value with a space as a list.
- `header` is the only authentication method for the gateway and `Caps.TokenAuth` is false.
  Set `Caps.TokenAuth: true`, or also enable `ntlm`, `local` or `kerberos`.
- A key is `prettypleasereplacemeinproductio` or `your-32-character-encryption-key`.
  These values are in published examples.

Option names are not case sensitive.
A value in the configuration file always overrides the default, also when its spelling is different from the spelling in the documentation.

### The session cookie is valid for two minutes

Applies to: deployments that use the web pages, for example with OpenID Connect or header authentication.

rdpgw accepts the session cookie for 120 seconds after it last writes the cookie.
The browser also deletes the cookie after 120 seconds.
The cookie has the `Secure`, `HttpOnly` and `SameSite=Lax` attributes.
Thus, serve the web pages over HTTPS or from `localhost`.
If the cookie has expired or rdpgw cannot read it, rdpgw starts a new session.

### The client address comes from the end of `X-Forwarded-For`

Applies to: deployments with `Server.TrustedProxies`.

The client address is the last address in `X-Forwarded-For` that is not a trusted proxy.
rdpgw reads all `X-Forwarded-For` headers of the request.
Add each proxy between the client and rdpgw to `Server.TrustedProxies`.
If you do not, rdpgw uses the address of the nearest proxy that is not in the list as the client address.

### `HostSelection: any` checks the address that rdpgw connects to

Applies to: deployments with `Server.HostSelection: any`.

rdpgw applies the destination policy to each address that it connects to, after name resolution.
The policy also refuses the shared address space `100.64.0.0/10`, and addresses in the NAT64 prefix `64:ff9b::/96` that contain a non-public IPv4 address.
To allow them, set `Server.AllowPrivateDestinations: true`.

## Upgrading from 3.1.1 to 3.1.2

### `HostSelection: any` checks the destination when the connection opens

Applies to: deployments with `Server.HostSelection: any`.

Before 3.1.2, rdpgw checked the destination policy of `any` mode only when it made the RDP file.
From 3.1.2, rdpgw also checks it when the client opens the connection, also with `Caps.TokenAuth: false`.
The policy refuses loopback, private, link-local, unspecified and multicast destinations, and ports that are not in `Server.AllowedDestinationPorts`.

If you use `Caps.TokenAuth: false` and connect to private hosts on purpose, set `Server.AllowPrivateDestinations: true`.
Add each port other than 3389 to `Server.AllowedDestinationPorts`.
See [`hostselection: any` now refuses non-routable destinations](#hostselection-any-now-refuses-non-routable-destinations-and-non-rdp-ports-by-default) for an example.

## Upgrading from 3.0 to 3.1

### The Windows App is now offered NTLM

Applies to: deployments with `ntlm` authentication.

The Windows App (iOS, Android, macOS) was not offered NTLM, because its
NTLM handshake failed against rdpgw-auth. When `local` was also enabled,
it fell back to Basic authentication. NTLM now works for these clients,
so they are offered it and will usually pick NTLM over Basic.

If you enable both `ntlm` and `local`, add the users who connect with
the Windows App to `rdpgw-auth.yaml`. NTLM checks passwords against
that file and not against PAM.

### rdpgw-auth sends server names in the NTLM challenge

Applies to: deployments with `ntlm` authentication. No action is necessary.

Windows with the November 2026 updates (KB5135557) rejects an NTLM
challenge without NetBIOS computer and domain names when signing is
negotiated. rdpgw-auth sent these names empty and now sends its host name
and `WORKGROUP`. No configuration is needed, and the names are not used to
check passwords, so existing users keep working.

## Upgrading from 2.X to 3.0

### Building from source requires Go 1.26

Applies to: you build rdpgw from source.

`go.mod` now requires Go 1.26 or later. The container images build with
Go 1.27. `go.sum` is committed, so builds check every module against it.

### Header authentication requires `Header.TrustedProxies`

Applies to: deployments with `header` authentication.

Header authentication previously trusted any request that carried the
configured user header. Any client that reached rdpgw directly could
sign in as any user by setting that header.

When header authentication is enabled, rdpgw now refuses to start if
`Header.TrustedProxies` is empty, and requests from outside those CIDRs
get `401`. List the proxy that sets the header:

```yaml
Header:
  UserHeader: X-Forwarded-User
  TrustedProxies:
    - 10.0.0.0/8        # the proxy's egress subnet
```

Configure the proxy to remove any copy of the user header that the
client sends. See [docs/header-authentication.md](docs/header-authentication.md).

### Existing RDP files stop working

Applies to: deployments where users download RDP files (`Caps.TokenAuth: true`).

The gateway access token in downloaded RDP files has a new format.
Files downloaded before the upgrade are rejected. Download a new one.

### OpenID Connect sign-ins without a user name claim are rejected

Applies to: deployments with `openid` authentication.

When the ID token had none of `preferred_username`, `unique_name`,
`upn` or `username`, the sign-in could continue with an empty user name.
It now fails with `403`. If your provider only sends `email` (Google),
set `OpenId.UsernameClaim: email`. See
[docs/openid-authentication.md](docs/openid-authentication.md).

### The `master` Docker image tag is no longer updated

Applies to: you run the `master` image tag.

Pushes to master publish `latest`. Releases publish their version tag.

### Container image no longer bakes a TLS cert and runs as UID 1001

Applies to: you run the rdpgw container image.

Two changes to `dev/docker/Dockerfile` and the dev image's entrypoint:

- The build step that ran `openssl genrsa` / `openssl x509` and shipped
  the resulting key/cert in the image is gone. The runtime image now
  contains `openssl` and the entrypoint mints an ephemeral self-signed
  cert at first start when no cert is mounted at the configured path.
  Each container instance gets its own key.
- The entrypoint runs as UID 1001 throughout. These parts are removed:
  the previous `USER 0` block, the dead `createusers.txt` loop in
  `run.sh`, and the `chmod u+s` on `rdpgw-auth`. That `chmod` set the
  bit on a file owned by 1001, so it had no effect.

If you mount your own cert (recommended for any non-dev deployment),
make sure `RDPGW_SERVER__CERT_FILE` and `RDPGW_SERVER__KEY_FILE` point
to the mounted paths. Otherwise the entrypoint generates a fresh
self-signed pair at the configured locations on first start.

If your deployment needs `rdpgw-auth` with elevated privileges in the
same image, run it from a separate container or use Linux capabilities. See [docs/pam-authentication.md](docs/pam-authentication.md)
for the privilege-separation model.

### Refuse to start when known placeholder secrets are configured

Applies to: all deployments. Check your keys.

These literal values appearing in `Server.SessionKey`,
`Server.SessionEncryptionKey`, `Security.PAATokenSigningKey`,
`Security.PAATokenEncryptionKey`, `Security.UserTokenSigningKey`,
`Security.UserTokenEncryptionKey`, or `Security.QueryTokenSigningKey`
will now cause rdpgw to refuse to start:

```text
thisisasessionkeyreplacethisjetzt
thisisasessionkeyreplacethisjetz
thisisasessionkeyreplacethisnunu!
thisisasessionkeyreplacethisnunu
thisisasessionencryptionkey12345
```

These are the published example values from `README.md` and the dev
compose files. Replace them with unique 32-character strings.

### `rdpgw-auth` only accepts connections from its own UID by default

Applies to: deployments with `local` or `ntlm` authentication, where rdpgw and rdpgw-auth run as different users.

rdpgw-auth previously created its socket world-writable
(`Umask(0)`) and accepted any local UID that could `connect(2)` to it.
Two changes:

- The socket is now created with mode `0660` (no access for `other`).
- rdpgw-auth reads `SO_PEERCRED` on every accepted connection and
  rejects callers whose UID is not on the allow-list. The default
  allow-list is the UID that rdpgw-auth runs as.

If `rdpgw` and `rdpgw-auth` run as the same user, no action is
required. Otherwise, list the gateway's UID (or a shared GID):

```sh
./rdpgw-auth -s /tmp/rdpgw-auth.sock --allow-uid 1001
./rdpgw-auth -s /tmp/rdpgw-auth.sock --allow-gid 1100
```

`--allow-uid` and `--allow-gid` are repeatable.

### `X-Forwarded-For` is no longer trusted by default

Applies to: deployments behind a reverse proxy or load balancer.

Previously rdpgw read the first `X-Forwarded-For` entry into the
request identity unconditionally. rdpgw later compares the resulting
client IP attribute with the value in the gateway access
cookie. Thus any caller reaching rdpgw directly could set
`X-Forwarded-For` to any value and steer that binding.

After upgrading, `X-Forwarded-For` is honored only when the request
arrives from a `Server.TrustedProxies` CIDR. Otherwise the client IP
comes from `r.RemoteAddr`. The default `Server.TrustedProxies` is
empty, so by default `X-Forwarded-For` is ignored entirely.

If your deployment fronts rdpgw with a reverse proxy or load balancer
on a known subnet, list it:

```yaml
Server:
  TrustedProxies:
    - 10.0.0.0/8        # the proxy's egress subnet
```

If no proxy fronts rdpgw, leave `TrustedProxies` empty -- the
request's `RemoteAddr` is the right source for client identity in
that case.

### `hostselection: any` now refuses non-routable destinations and non-RDP ports by default

Applies to: deployments with `Server.HostSelection: any`.

Previously, when `server.hostselection: any` was set, rdpgw forwarded
to whatever `?host=` value the request carried with no check on the
target. The gateway would happily relay TCP traffic to loopback,
RFC1918, link-local, or arbitrary high-numbered ports on public hosts.

After upgrading, `any` mode rejects any destination that resolves to a
loopback / RFC1918 / link-local / IPv6 ULA / unspecified / multicast
address, and any port that is not in `AllowedDestinationPorts`. The
default port allow-list is `[3389]`.

In 3.0.0 to 3.1.1 the check runs only when the RDP file is made.
From 3.1.2 it runs again when the client opens the connection, also
with `Caps.TokenAuth: false`.

If your deployment legitimately reaches private destinations or extra
ports through `any` mode, opt back in:

```yaml
Server:
  HostSelection: any
  AllowedDestinationPorts:
    - 3389
    - 5985        # add what you actually need
  AllowPrivateDestinations: true
```

The other host-selection modes (`roundrobin`, `signed`, `unsigned`)
already use the operator-curated `Server.Hosts` allow-list and are
unaffected by this change.

## Upgrading from 1.X to 2.0

In 2.0 the options for client side RDP settings were removed in favor of a template file.
The template file is an RDP file that rdpgw uses as a template for the connection.
rdpgw parses the template file and replaces a few settings, so that the client can connect to the server with the correct domain.

The format of the template file is as follows:

```text
# <setting>:<type i or s>:<value>
domain:s:testdomain
connection type:i:2
```

The file name is set in `Client.Defaults`.
