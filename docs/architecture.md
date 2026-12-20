# Architecture

This page explains the parts of an rdpgw deployment and how a connection goes through them.
For the security properties of each step, read [the security model](security-model.md).

## Components

| Component | Function |
|---|---|
| rdpgw | The gateway. It implements the RD Gateway protocol (MS-TSGU) over HTTPS, serves the web interface and makes RDP files. |
| rdpgw-auth | A helper program for the `local` (PAM) and `ntlm` modes. rdpgw sends it the credentials over a unix socket. |
| Identity provider (IdP) | An OpenID Connect provider, for example Keycloak or Microsoft Entra ID. Only for `openid`. |
| KDC | The Kerberos key distribution center, for example an Active Directory domain controller. Only for `kerberos`. |
| RDP host | The Windows or xrdp machine that the user connects to. |
| Reverse proxy | Optional. It terminates TLS or authenticates users before rdpgw. Necessary for `header`. |
| Client | The RDP client (mstsc, Windows App, FreeRDP, Remmina). For `openid` and `header`, also a browser. |

rdpgw is one program. It keeps the state of open tunnels in memory.
It does not need a database. It reads one YAML configuration file and `RDPGW_*` environment variables.
See [the configuration reference](configuration.md).

![OpenID Connect flow](images/flow-openid.svg)

## Endpoints

rdpgw serves all endpoints on one listener, at [`Server.BindAddress`](configuration.md#serverbindaddress) and [`Server.Port`](configuration.md#serverport).
The listener uses HTTPS. With [`Server.Tls: disable`](configuration.md#servertls), it uses HTTP.
HTTP/2 is off. The gateway transports use HTTP/1.1.

| Path | Enabled with | Function |
|---|---|---|
| `/remoteDesktopGateway/` | Always | The RD Gateway protocol. The RDP client connects here. |
| `/connect` | `openid`, `header` | Makes an RDP file for the signed-in user and sends it as a download. |
| `/` | `openid`, `header` | The web interface. The user selects a host here. |
| `/api/v1/hosts`, `/api/v1/user` | `openid`, `header` | JSON data for the web interface: the hosts and the signed-in user. |
| `/static/style.css`, `/static/app.js`, `/assets/*.svg` | `openid`, `header` | Files for the web interface. |
| `/callback` | `openid` | The redirect URI for the IdP. It completes the sign-in. |
| `/KdcProxy` | `kerberos` | The KDC proxy (MS-KKDCP). Clients outside the network get Kerberos tickets here. `POST` only. |
| `/tokeninfo` | Always | Checks a user token from [`Security.EnableUserToken`](configuration.md#securityenableusertoken). Send `GET /tokeninfo?access_token=<token>`. A valid token gives HTTP 200 and its claims as JSON. Other tokens give HTTP 403. A program on the RDP host, for example [pam-jwt](https://github.com/bolkedebruin/pam-jwt), can use it to sign in the user. Block it at the reverse proxy if you do not use the user token. |
| `/metrics` | Always | Prometheus metrics. |

With [`Server.Tls: auto`](configuration.md#servertls) and no certificate files, rdpgw gets a certificate from Let's Encrypt (ACME).
It then also listens on port 80 for the ACME HTTP-01 challenge.

## Connection with OpenID Connect

`openid` is the default mode. A connection has two parts:
the browser gets an RDP file, and then the RDP client uses the file to connect through the gateway.

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant C as RDP client
    participant G as rdpgw
    participant I as IdP
    participant H as RDP host
    B->>G: GET /connect
    G-->>B: Redirect to the IdP
    B->>I: Sign in
    I-->>B: Redirect to /callback with a code
    B->>G: GET /callback
    G->>I: Exchange the code for an ID token
    G-->>B: Session cookie, redirect to /connect
    B->>G: GET /connect
    G-->>B: RDP file with a PAA token
    B->>C: Open the RDP file
    C->>G: Handshake, tunnel create with the PAA token
    G-->>C: Tunnel created
    C->>G: Tunnel authorize
    G-->>C: Redirection flags and idle timeout
    C->>G: Channel create (host and port)
    G->>G: Check the host
    G->>H: TCP connection
    C->>H: RDP session through the tunnel
```

### Get the RDP file

1. The browser opens `/connect`. The user does not have a session, so rdpgw sends the browser to the IdP.
    rdpgw keeps a random `state` value in the session cookie.
2. The user signs in to the IdP. The IdP sends the browser to `/callback` with a code.
3. rdpgw checks the `state` value. It exchanges the code for an ID token and checks the token.
4. rdpgw gets the user name from the claim in [`OpenId.UsernameClaim`](configuration.md#openidusernameclaim).
    If that setting is empty, rdpgw uses the first claim that it finds: `preferred_username`, `unique_name`, `upn` or `username`.
5. rdpgw stores the identity in the session and sends the browser back to `/connect`.
6. rdpgw selects the RDP host with [`Server.HostSelection`](configuration.md#serverhostselection).
7. rdpgw makes a PAA token for the user, the host and the client IP address. The token is valid for 5 minutes.
8. rdpgw makes the RDP file from the template in [`Client.Defaults`](configuration.md#clientdefaults).
    It sets `full address`, `gatewayhostname` and `gatewayaccesstoken`, and the user name if `Client.NoUsername` is false.
    It signs the file if you set `Client.SigningCert` and `Client.SigningKey`.

The client must open the RDP file in the 5 minutes that the token is valid.

### Open the tunnel

The RDP client reads `gatewayhostname` and connects to `/remoteDesktopGateway/`.
It uses one of two transports:

- **WebSocket.** The client sends `RDG_OUT_DATA` with an `Upgrade: websocket` header. One connection carries both directions.
- **Legacy HTTP.** The client opens two long HTTP requests, `RDG_OUT_DATA` and `RDG_IN_DATA`, with the same `Rdg-Connection-Id` header.
  Both requests must reach the same rdpgw instance.
  In 3.0.0 to 3.1.4, clients that use the legacy HTTP transport cannot connect when `openid` or `header` is the only authentication method. Upgrade to 3.1.5 or later.

Then the client and rdpgw exchange RD Gateway messages in this sequence:

1. **Handshake.** The client and rdpgw agree on the authentication capabilities.
    rdpgw offers PAA token authentication if [`Caps.TokenAuth`](configuration.md#capstokenauth) is true.
    It offers smart card authentication if [`Caps.SmartCardAuth`](configuration.md#capssmartcardauth) is true.
    If rdpgw offers PAA token authentication and the client does not support it, rdpgw refuses the client.
2. **Tunnel create.** The client sends the PAA token. rdpgw checks the signature, the expiry, the issuer and the audience.
3. **Tunnel authorize.** rdpgw sends the device redirection flags and the idle timeout from the `Caps` settings.
4. **Channel create.** The client sends the RDP host and port. rdpgw checks them:
    - With `Caps.TokenAuth`, the host and port must be the same as in the PAA token.
    - With `Caps.TokenAuth` and [`Security.VerifyClientIp`](configuration.md#securityverifyclientip), the client IP address must be the same as in the PAA token.
    - The host must pass the check of `Server.HostSelection`.
5. rdpgw opens a TCP connection to the RDP host. The connection timeout is 15 seconds.
6. **Data.** rdpgw relays the bytes in both directions until one side closes the channel.

rdpgw compares the host as `host:port`. Write each entry in `Server.Hosts` as `host:port`, for example `rdp1.example.com:3389`.

## Connection with the other modes

In the other modes, the client authenticates on `/remoteDesktopGateway/` with an HTTP `Authorization` header.
rdpgw answers a request without that header with HTTP 401 and a `WWW-Authenticate` header for each enabled mode of `kerberos`, `local` and `ntlm`.

| Mode | Authentication on `/remoteDesktopGateway/` |
|---|---|
| `kerberos` | SPNEGO (`Negotiate`) with the keytab. The client can get its tickets through `/KdcProxy`. |
| `local` | HTTP Basic. rdpgw sends the user name and the password to rdpgw-auth, and rdpgw-auth asks PAM. |
| `ntlm` | NTLM or `Negotiate` with NTLM. rdpgw sends each NTLM message to rdpgw-auth. rdpgw-auth keeps the handshake state for each client connection. |
| `header` | No HTTP authentication, if `header` is the only mode. The browser gets the RDP file from `/connect` after the reverse proxy authenticates the user. The PAA token then identifies the user. |

For `kerberos`, `local` and `ntlm`, the client does not download an RDP file from rdpgw, so there is no PAA token.
Set `Caps.TokenAuth` to false for these modes.
Without the token, the channel check uses only `Server.HostSelection`. With `roundrobin` and `unsigned`, the host must be in `Server.Hosts`.
With `any`, the host must pass the destination policy. rdpgw does not start with `signed` when `Caps.TokenAuth` is false, because the PAA token contains the host.

You can enable more than one mode in [`Server.Authentication`](configuration.md#serverauthentication).
rdpgw does not start with `openid` and `header` together.
The how-to page for each mode gives the full setup:
[OpenID Connect](openid-authentication.md), [Kerberos](kerberos-authentication.md), [NTLM](ntlm-authentication.md),
[PAM](pam-authentication.md) and [header](header-authentication.md).

rdpgw-auth must run on the same host as rdpgw, or in a container that shares the socket file.
rdpgw connects to it at [`Server.AuthSocket`](configuration.md#serverauthsocket). The default is `/tmp/rdpgw-auth.sock`.

![PAM flow](images/flow-pam.svg)

## Session store

The browser session holds the identity of the user between `/callback` and `/connect`.
[`Server.SessionStore`](configuration.md#serversessionstore) selects where rdpgw keeps it:

- `cookie` (default): the browser keeps all session data in an encrypted cookie.
  Some IdPs send large tokens, and the cookie can then become too large. Use `file` in that case.
- `file`: the cookie holds only a session ID. rdpgw writes the data to a file in the directory `rdpgw-sessions` in the temporary directory of the system.
  rdpgw deletes the files that are older than the session lifetime.
  [`Server.MaxSessionLength`](configuration.md#servermaxsessionlength) sets the maximum size of the data. The default is 8192 bytes.

With `file`, each instance has its own session files. Send the browser to the same instance for the whole sign-in.

rdpgw accepts the session cookie for 120 seconds after it sets the cookie. The browser also deletes the cookie after 120 seconds.
Thus, the user must download the RDP file in 2 minutes after the sign-in. After that time, rdpgw sends the browser to the IdP again.
The cookie has the `Secure`, `HttpOnly` and `SameSite=Lax` attributes. Thus, serve the web pages over HTTPS or from `localhost`.

## More than one instance

You can run more than one rdpgw instance behind a load balancer. Make sure of these items:

- All instances use the same keys. Otherwise an instance cannot check a token from another instance. See [the security model](security-model.md#keys).
- The legacy HTTP transport needs both requests of one tunnel on the same instance. Use sticky sessions, or make sure that clients use WebSocket.
  In 3.0.0 to 3.1.4, clients that use the legacy HTTP transport cannot connect when `openid` or `header` is the only authentication method. Upgrade to 3.1.5 or later.
- `ntlm` needs all messages of one handshake on the same rdpgw-auth instance and the same upstream connection.
  See [the reverse proxy guide](reverse-proxy.md).

## Metrics

`/metrics` gives Prometheus metrics. rdpgw adds these gauges to the standard Go and process metrics:

| Metric | Meaning |
|---|---|
| `rdpgw_connection_cache` | The number of tunnels in the cache of the legacy HTTP transport. |
| `rdpgw_websocket_connections` | The number of open WebSocket connections. |
| `rdpgw_legacy_connections` | The number of open legacy HTTP connections. |

`/metrics` has no authentication. See [the security model](security-model.md#hardening).

## Related pages

- [Security model](security-model.md)
- [Configuration reference](configuration.md)
- [Reverse proxy](reverse-proxy.md)
- [Clients](clients.md)
