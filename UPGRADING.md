# Upgrading

## Upgrading from 3.1.3 to 3.1.4

### Environment values with spaces

3.1.3 did not start when an environment variable for a text option had a
space, for example `RDPGW_CLIENT__USERNAME_TEMPLATE="{{ username }}"`.
Only list options, such as `RDPGW_SERVER__AUTHENTICATION="local ntlm"`,
now split a value at spaces. Text options keep the value as it is. Before
3.1.3 rdpgw ignored such a value, so check that the value is what you
want.

### `openid` and `header` together are refused

With `openid` and `header` both in `Server.Authentication`, the gateway
endpoint refused every client. rdpgw now does not start with this
combination. Keep one of the two.

### The file session store uses its own directory

With `Server.SessionStore: file`, rdpgw keeps the session files in
`rdpgw-sessions` in the temporary directory, and removes files older than
the session lifetime. Existing sessions in the old location are not used.
A request without a session cookie no longer creates a session.

## Upgrading from 3.1.2 to 3.1.3

### Configuration errors stop the gateway at start

The gateway refuses to start when:

- A value has the wrong type, for example `TokenAuth: maybe`. Before, the
  error was logged nowhere and the gateway started.
- The configuration file, or the environment, sets one option twice with
  a different case or spelling, for example `Server.Tls` and `server.tls`,
  or `RDPGW_SERVER__SESSION_KEY` and `RDPGW_SERVER__SESSIONKEY`. Keep one.
- `header` is the only authentication method for the gateway and
  `Caps.TokenAuth` is false. Enable `Caps.TokenAuth`, or also enable
  `ntlm`, `local` or `kerberos`.
- A key is set to `prettypleasereplacemeinproductio` or
  `your-32-character-encryption-key`, which are in published examples.

Option names are not case sensitive. A file value now always overrides
the default, also when its spelling differs from the spelling in the
documentation.

### The session cookie is valid for two minutes

The gateway accepts the session cookie for 120 seconds after it is set,
the same time after which the browser drops it. The cookie is now sent
with the `Secure`, `HttpOnly` and `SameSite=Lax` attributes, so the pages
that set it must be served over HTTPS or from `localhost`. An expired or
unreadable cookie starts a new session instead of an error.

### The client address is read from the end of `X-Forwarded-For`

With `Server.TrustedProxies` set, the client address is the last address
in `X-Forwarded-For` that is not a trusted proxy. All `X-Forwarded-For`
headers of the request are read. Add every proxy between the client and
the gateway to `Server.TrustedProxies`, or the address of the closest
untrusted proxy is used as the client address.

### `hostselection: any` checks the address it connects to

The destination policy is also applied to the address the gateway
connects to, after name resolution. The shared address space
`100.64.0.0/10` and NAT64 addresses of private IPv4 ranges are not
public. Set `Server.AllowPrivateDestinations` to allow them.

## Upgrading from 3.0 to 3.1

### The Windows App is now offered NTLM

The Windows App (iOS, Android, macOS) was not offered NTLM, because its
NTLM handshake failed against rdpgw-auth. When `local` was also enabled,
it fell back to Basic authentication. NTLM now works for these clients,
so they are offered it and will usually pick NTLM over Basic.

If you enable both `ntlm` and `local`, make sure the users who connect
with the Windows App are listed in `rdpgw-auth.yaml`, because NTLM
checks passwords against that file and not against PAM.

### rdpgw-auth sends server names in the NTLM challenge

Windows with the November 2026 updates (KB5135557) rejects an NTLM
challenge without NetBIOS computer and domain names when signing is
negotiated. rdpgw-auth sent these names empty and now sends its host name
and `WORKGROUP`. No configuration is needed, and the names are not used to
check passwords, so existing users keep working.

## Upgrading from 2.X to 3.0

### Building from source requires Go 1.26

`go.mod` now requires Go 1.26 or later. The container images build with
Go 1.27. `go.sum` is committed, so builds verify every module against it.

### Header authentication requires `Header.TrustedProxies`

Header authentication previously trusted any request that carried the
configured user header. Any client that reached rdpgw directly could
log in as any user by setting that header.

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

The gateway access token in downloaded RDP files has a new format.
Files downloaded before the upgrade are rejected; download a new one.

### OIDC logins without a username claim are rejected

When the ID token had none of `preferred_username`, `unique_name`,
`upn` or `username`, the login could continue with an empty username.
It now fails with `403`. If your provider only sends `email` (Google),
set `OpenId.UsernameClaim: email`. See
[docs/openid-authentication.md](docs/openid-authentication.md).

### The `master` Docker image tag is no longer updated

Pushes to master publish `latest`; releases publish their version tag.

### Container image no longer bakes a TLS cert and runs as UID 1001

Two changes to `dev/docker/Dockerfile` and the dev image's entrypoint:

* The build step that ran `openssl genrsa` / `openssl x509` and shipped
  the resulting key/cert in the image is gone. The runtime image now
  contains `openssl` and the entrypoint mints an ephemeral self-signed
  cert at first start when no cert is mounted at the configured path.
  Each container instance gets its own key.
* The entrypoint runs as UID 1001 throughout. The previous `USER 0`
  block, the dead `createusers.txt` loop in `run.sh`, and the
  `chmod u+s` on `rdpgw-auth` (which set the bit on a file owned by
  1001 and was therefore a no-op anyway) have been removed.

If you mount your own cert (recommended for any non-dev deployment),
make sure `RDPGW_SERVER__CERT_FILE` and `RDPGW_SERVER__KEY_FILE` point
to the mounted paths. Otherwise the entrypoint generates a fresh
self-signed pair at the configured locations on first start.

If your deployment relies on `rdpgw-auth` running with elevated
privileges from the same image, run it from a separate container or
use Linux capabilities -- see
[docs/pam-authentication.md](docs/pam-authentication.md) for the
privilege-separation model.

### Refuse to start when known placeholder secrets are configured

These literal values appearing in `Server.SessionKey`,
`Server.SessionEncryptionKey`, `Security.PAATokenSigningKey`,
`Security.PAATokenEncryptionKey`, `Security.UserTokenSigningKey`,
`Security.UserTokenEncryptionKey`, or `Security.QueryTokenSigningKey`
will now cause rdpgw to refuse to start:

```
thisisasessionkeyreplacethisjetzt
thisisasessionkeyreplacethisjetz
thisisasessionkeyreplacethisnunu!
thisisasessionkeyreplacethisnunu
thisisasessionencryptionkey12345
```

These are the published example values from `README.md` and the dev
compose files. Replace them with unique 32-character strings.

### `rdpgw-auth` only accepts connections from the daemon's own UID by default

The auth daemon previously created its socket world-writable
(`Umask(0)`) and accepted any local UID that could `connect(2)` to it.
Two changes:

* The socket is now created with mode `0660` (no access for `other`).
* The daemon reads `SO_PEERCRED` on every accepted connection and
  rejects callers whose UID is not on the allow-list. The default
  allow-list is the daemon's own UID.

If `rdpgw` and `rdpgw-auth` run as the same user, no action is
required. Otherwise, list the gateway's UID (or a shared GID):

```
./rdpgw-auth -s /tmp/rdpgw-auth.sock --allow-uid 1001
./rdpgw-auth -s /tmp/rdpgw-auth.sock --allow-gid 1100
```

`--allow-uid` and `--allow-gid` are repeatable.

### `X-Forwarded-For` is no longer trusted by default

Previously rdpgw read the first `X-Forwarded-For` entry into the
request identity unconditionally. The resulting client IP attribute is
later compared against the value embedded in the gateway access
cookie, so any caller reaching rdpgw directly could set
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

Previously, when `server.hostselection: any` was set, rdpgw forwarded
to whatever `?host=` value the request carried with no check on the
target. The gateway would happily relay TCP traffic to loopback,
RFC1918, link-local, or arbitrary high-numbered ports on public hosts.

After upgrading, `any` mode rejects any destination that resolves to a
loopback / RFC1918 / link-local / IPv6 ULA / unspecified / multicast
address, and any port that is not in `AllowedDestinationPorts`. The
default port allow-list is `[3389]`.

The check runs when the RDP file is made and again when the client opens
the connection, also with `Caps.TokenAuth: false`.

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

# Upgrading from 1.X to 2.0

In 2.0 the options for configuring client side RDP settings have been removed in favor of template file.
The template file is a RDP file that is used as a template for the connection. The template file is parsed 
and a few settings are replaced to ensure the client can connect to the server and the correct domain is used.

The format of the template file is as follows:

```
# <setting>:<type i or s>:<value>
domain:s:testdomain
connection type:i:2
```

The filename is set under `client > defaults`.
