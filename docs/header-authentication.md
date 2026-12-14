# Configure header authentication

With header authentication, a reverse proxy in front of rdpgw signs in the user.
The proxy sends the user name to rdpgw in an HTTP header.
rdpgw then gives the user an RDP file with a short-lived gateway token, as with [OpenID Connect](openid-authentication.md).

Use this mode when you already have an authenticating proxy, for example oauth2-proxy, Authelia, Authentik or Microsoft Entra application proxy.
The proxy does the sign-in and the multi-factor authentication. rdpgw trusts the header.

The client must read the gateway token from the RDP file.
The Windows Remote Desktop client (mstsc) and the Windows App can do this.
For other clients, see the [clients reference](clients.md).

## Prerequisites

- A reverse proxy that authenticates users and sends the user name in a request header.
- A network in which clients can reach rdpgw only through the proxy.
- The IP addresses or subnets from which the proxy connects to rdpgw.
- A DNS name and a TLS certificate for the proxy. mstsc needs a certificate that it trusts.

## Authentication flow

1. The user opens `https://gateway.example.com/connect` in a web browser. The request goes to the proxy.
2. The proxy signs in the user.
3. The proxy sends the request to rdpgw, with the user name in the user header.
4. rdpgw makes sure that the request comes from an address in `Header.TrustedProxies`. Then it reads the user name from the header.
5. rdpgw sends an RDP file to the browser. The file contains a gateway token that is valid for 5 minutes.
6. The client opens the RDP file and connects to `https://gateway.example.com/remoteDesktopGateway/`.
    The proxy sends this request to rdpgw without its sign-in.
7. rdpgw verifies the token and connects the client to the RDP host.

The proxy must not ask for a sign-in on `/remoteDesktopGateway/`. RDP clients cannot do the sign-in of the proxy.
The gateway token protects this path.

## Configure rdpgw

1. Copy [examples/rdpgw-header.yaml](https://github.com/bolkedebruin/rdpgw/blob/master/examples/rdpgw-header.yaml) to `rdpgw.yaml`.
    The minimum configuration is:

    ```yaml
    Server:
      Authentication:
        - header
      GatewayAddress: gateway.example.com
      Tls: disable
      Port: 8080
      Hosts:
        - rdp-host.example.com:3389
      TrustedProxies:
        - 10.0.0.0/24
      SessionKey: REPLACE-ME-openssl-rand-hex-16
      SessionEncryptionKey: REPLACE-ME-openssl-rand-hex-16
    Header:
      UserHeader: X-Forwarded-User
      TrustedProxies:
        - 10.0.0.0/24
    Security:
      PAATokenSigningKey: REPLACE-ME-openssl-rand-hex-16
    ```

2. Set [`Header.UserHeader`](configuration.md#headeruserheader) to the header that holds the user name. rdpgw does not start without it.
3. Optional: set [`Header.EmailHeader`](configuration.md#headeremailheader), [`Header.DisplayNameHeader`](configuration.md#headerdisplaynameheader) and [`Header.UserIdHeader`](configuration.md#headeruseridheader).
4. Set [`Header.TrustedProxies`](configuration.md#headertrustedproxies) to the addresses of the proxy, in CIDR notation.
    rdpgw does not start when this list is empty.
    rdpgw compares the list with the address of the TCP connection. It does not use `X-Forwarded-For` for this comparison.
5. Set [`Server.TrustedProxies`](configuration.md#servertrustedproxies) to the same addresses.
    Then rdpgw reads the client IP address from `X-Forwarded-For`, and [`Security.VerifyClientIp`](configuration.md#securityverifyclientip) can work.
6. Set [`Server.GatewayAddress`](configuration.md#servergatewayaddress) to the public DNS name of the proxy. rdpgw writes this name into the RDP file.
7. If the proxy terminates TLS, set [`Server.Tls`](configuration.md#servertls) to `disable` and set [`Server.Port`](configuration.md#serverport).
8. Set each key to a different random value of exactly 32 characters. To make a value, run `openssl rand -hex 16`.
    - [`Server.SessionKey`](configuration.md#serversessionkey)
    - [`Server.SessionEncryptionKey`](configuration.md#serversessionencryptionkey)
    - [`Security.PAATokenSigningKey`](configuration.md#securitypaatokensigningkey)
9. Keep [`Caps.TokenAuth`](configuration.md#capstokenauth) at its default value `true`.
    The gateway token is the only protection of `/remoteDesktopGateway/` in this mode.
    Do not enable `openid` and `header` together: the gateway endpoint then refuses all clients.
10. Start rdpgw.

## Configure the proxy

The proxy must do these tasks:

- Sign in the user on `/`, `/connect` and `/api/`.
- Set the user header on these paths. Remove each copy of the user header that the client sends.
- Send `/remoteDesktopGateway/` to rdpgw without a sign-in.
    Pass the WebSocket upgrade, and keep long-lived connections open.
- Send `X-Forwarded-For`.

For the general proxy settings (WebSocket, timeouts, TLS, NTLM), see [reverse proxy](reverse-proxy.md).

### Header names of common proxies

| Proxy | User name header | Notes |
|---|---|---|
| oauth2-proxy (`--set-xauthrequest`) | `X-Auth-Request-User` | Also `X-Auth-Request-Email` and `X-Auth-Request-Preferred-Username`. |
| Authelia | `Remote-User` | Also `Remote-Email` and `Remote-Name`. |
| Authentik | `X-authentik-username` | Also `X-authentik-email` and `X-authentik-name`. |
| Google Cloud IAP | `X-Goog-Authenticated-User-Email` | The value has the prefix `accounts.google.com:`. rdpgw uses the value as it is. |
| Microsoft Entra application proxy | You select the names | See [Microsoft Entra application proxy](ms-app-proxy-deployment.md). |

The header names can change between versions. Use the names in the documentation of your proxy version.

### Example: nginx with oauth2-proxy

This example uses nginx `auth_request` with oauth2-proxy at `127.0.0.1:4180`.
Start oauth2-proxy with `--set-xauthrequest`, so that it sends `X-Auth-Request-User` to nginx.
rdpgw listens on `127.0.0.1:8080` with `Tls: disable`.
For this example, set `Header.UserHeader` to `X-Forwarded-User`, and set both `TrustedProxies` lists to `127.0.0.1/32`.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name gateway.example.com;

    ssl_certificate     /etc/nginx/tls/gateway.crt;
    ssl_certificate_key /etc/nginx/tls/gateway.key;

    # oauth2-proxy sign-in pages
    location /oauth2/ {
        proxy_pass       http://127.0.0.1:4180;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }

    location = /oauth2/auth {
        internal;
        proxy_pass       http://127.0.0.1:4180;
        proxy_set_header Host $host;
        proxy_set_header Content-Length "";
        proxy_pass_request_body off;
    }

    # RDP gateway protocol: no sign-in, the gateway token protects it
    location /remoteDesktopGateway/ {
        proxy_pass              http://127.0.0.1:8080;
        proxy_http_version      1.1;
        proxy_set_header        Upgrade $http_upgrade;
        proxy_set_header        Connection $connection_upgrade;
        proxy_set_header        Host $host;
        proxy_set_header        X-Forwarded-For $remote_addr;
        proxy_set_header        X-Forwarded-User "";
        proxy_buffering         off;
        proxy_request_buffering off;
        proxy_read_timeout      1d;
        proxy_send_timeout      1d;
    }

    # Web page, RDP file download and API: sign-in required
    location / {
        auth_request     /oauth2/auth;
        error_page 401 = /oauth2/sign_in;
        auth_request_set $user $upstream_http_x_auth_request_user;

        proxy_pass       http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-User $user;
    }
}
```

`proxy_set_header X-Forwarded-User` replaces the header that the client sends.
An empty value removes the header.
From 3.1.3, rdpgw takes the last address that is not a trusted proxy. Thus a proxy that adds to `X-Forwarded-For` also works.
Versions before 3.1.3 need a proxy that replaces the header. See [`Server.TrustedProxies`](configuration.md#servertrustedproxies).

## Verify

1. Start rdpgw. Make sure that the log contains this line:

    ```text
    enabling header authentication with user header: X-Forwarded-User (trusted proxies: [127.0.0.1/32])
    ```

2. From a host that is not in `Header.TrustedProxies`, send a request directly to rdpgw:

    ```bash
    curl -i -H "X-Forwarded-User: alice" http://rdpgw-internal.example.com:8080/connect
    ```

    rdpgw must answer `401 Unauthorized` with the text `Untrusted upstream`.
    If rdpgw sends an RDP file, clients can go around the proxy. Change the network or `Header.TrustedProxies`.
3. Open `https://gateway.example.com/` in a web browser.
    The proxy asks you to sign in. After the sign-in, the browser shows the rdpgw web page with the host list.
    If the page shows no hosts, start rdpgw in the directory that contains the `templates` directory.
4. Select a host and open the RDP file within 5 minutes.
    The rdpgw log shows these lines:

    ```text
    Establishing connection to RDP server: rdp-host.example.com:3389
    Connection established
    ```

## Troubleshoot

For more entries and for the data to collect, see [troubleshooting](troubleshooting.md).

### ``header authentication is enabled but `header.trustedproxies` is empty``

Set `Header.TrustedProxies`.

### `header authentication is configured but no user header was specified`

Set `Header.UserHeader`.

### `Untrusted upstream`

rdpgw received the request from an address that is not in `Header.TrustedProxies`.
The rdpgw log shows `header auth: rejecting request from untrusted remote` and the address.
Add the address of the proxy to `Header.TrustedProxies`.

### `No authenticated user from proxy`

The request came from a trusted proxy, but without the user header.
Make sure that the proxy sends the header, and that `Header.UserHeader` has the same name.

### The RDP client cannot connect, and the proxy log shows a redirect to a sign-in page

The proxy asks for a sign-in on `/remoteDesktopGateway/`. Remove the sign-in from this path.

### `Current client ip address ... does not match token client ip ...`

rdpgw does not see the real client IP address.
Set `Server.TrustedProxies`, and make sure that the proxy sends `X-Forwarded-For`.
If the proxy cannot send it, set `Security.VerifyClientIp: false`. Then the token is valid from every address for 5 minutes.

## Security notes

- rdpgw trusts the user header from every address in `Header.TrustedProxies`.
    Make sure that only the proxy can connect to rdpgw from these addresses. Use a firewall or a private network.
- The proxy must remove the user header from client requests. If it does not, a client can send a user name of its choice through the proxy.
- The proxy decides who can sign in. rdpgw accepts every user name that the proxy sends.
- Keep `Caps.TokenAuth: true`. The gateway token is the only protection of `/remoteDesktopGateway/`.
- With `Tls: disable`, the connection between the proxy and rdpgw is not encrypted. Use it only on a trusted network.

For the full trust model, see the [security model](security-model.md).

## Related pages

- [Microsoft Entra application proxy](ms-app-proxy-deployment.md)
- [Reverse proxy](reverse-proxy.md)
- [RDP file templates](rdp-file-templates.md)
- [OpenID Connect authentication](openid-authentication.md), if rdpgw must sign in the users itself
