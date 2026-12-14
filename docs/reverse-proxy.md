# Run rdpgw behind a reverse proxy

Use this guide when a reverse proxy or a load balancer receives the client connections and sends them to rdpgw.
For example, the proxy shares port 443 with other web sites, or the proxy holds the TLS certificate.

The RD Gateway protocol is not ordinary HTTP.
It uses the request methods `RDG_OUT_DATA` and `RDG_IN_DATA`, it keeps connections open for the full RDP session, and NTLM depends on the TCP connection.
Most proxy problems come from these three facts.

This guide applies to rdpgw 3.1.3 and later.

## Prerequisites

- A working rdpgw configuration for one authentication mode. See [the documentation home](index.md#choose-an-authentication-mode).
- A DNS name for the gateway, for example `gw.example.com`, that points to the proxy.
- A TLS certificate for that name that your clients trust. The Windows Remote Desktop client (mstsc) does not connect to a gateway with a certificate that it does not trust.
- The IP address or the network (CIDR) from which the proxy connects to rdpgw.

## Decide how the proxy handles TLS

Select one of these three modes.

| Mode | The proxy | rdpgw `Server.Tls` | Use it when |
|---|---|---|---|
| TLS termination | Decrypts, and sends plain HTTP to rdpgw | `disable` | You use OpenID Connect, Kerberos or header authentication. This is the usual setup. |
| TLS re-encryption | Decrypts, and sends HTTPS to rdpgw | `auto`, with `Server.CertFile` and `Server.KeyFile` | You use `local` (PAM) authentication. rdpgw does not start with `local` and `Tls: disable`. |
| TLS passthrough (TCP, SNI) | Does not decrypt. It sends the TCP stream to rdpgw. | `auto`, with `Server.CertFile` and `Server.KeyFile` | You use NTLM and your HTTP proxy does not keep one upstream connection for each client connection. See [NTLM behind a proxy](#ntlm-behind-a-proxy). |

With TLS passthrough, rdpgw does not get the client IP address. The proxy cannot add an `X-Forwarded-For` header to an encrypted stream.

### TLS on rdpgw

For TLS re-encryption and TLS passthrough, rdpgw needs its own certificate. Put the TLS keys in the `Server` section:

```yaml
Server:
  Tls: auto
  CertFile: /etc/rdpgw/tls/gw.example.com.crt
  KeyFile: /etc/rdpgw/tls/gw.example.com.key
```

- If `Server.CertFile` or `Server.KeyFile` is empty, rdpgw gets a certificate from Let's Encrypt (ACME). It then listens on port 80 for the ACME test and stores the certificates in `/tmp/rdpgw`. ACME does not work for a gateway address that is an IP address.
- If rdpgw cannot load the certificate files, it writes `Cannot load certfile or keyfile (<error>) falling back to acme`. It does not use ACME after this error. All TLS connections then fail. See [troubleshooting](troubleshooting.md#cannot-load-certfile-or-keyfile-error-falling-back-to-acme).
- The container image runs as UID 1001. With podman, it cannot open port 80 or 443 in the container. Use `Server.Port: 9443` and map the port, for example `-p 443:9443`. ACME cannot work in this setup, because it needs port 80 in the container.

## What the proxy must send to rdpgw

### Paths

Send all paths of the gateway host name to rdpgw. Do not change the path.

| Path | Methods | Used by | Exists when |
|---|---|---|---|
| `/remoteDesktopGateway/` | `RDG_OUT_DATA`, `RDG_IN_DATA` | RDP client (the gateway tunnel) | Always |
| `/connect` | `GET` | Browser: download of the RDP file | `openid` or `header` |
| `/callback` | `GET` | Browser: return from the identity provider (IdP) | `openid` |
| `/`, `/api/v1/hosts`, `/api/v1/user`, `/static/...`, `/assets/...` | `GET` | Browser: web interface | `openid` or `header` |
| `/KdcProxy` | `POST` | RDP client: Kerberos KDC proxy | `kerberos` |
| `/tokeninfo` | `GET` | Your own integrations | Always |
| `/metrics` | `GET` | Prometheus | Always |

rdpgw serves `/metrics` and `/tokeninfo` on the same listener as the gateway.
Block a path at the proxy if you do not use it. Allow `/metrics` only from your monitoring hosts.

With header authentication, the proxy authenticates `/connect` and the web interface paths.
Do not require proxy authentication on `/remoteDesktopGateway/`. RDP clients cannot sign in to your proxy.
See [header authentication](header-authentication.md).

### HTTP/1.1 and the WebSocket upgrade

rdpgw disables HTTP/2 on its listener (`cmd/rdpgw/main.go`, `TLSNextProto`).
The two gateway transports need HTTP/1.1:

- **WebSocket transport.** The client sends `RDG_OUT_DATA` with `Connection: Upgrade` and `Upgrade: websocket`. rdpgw answers `101 Switching Protocols`. One connection then carries the full session.
- **Legacy HTTP transport.** The client opens two long requests, `RDG_OUT_DATA` for data from the gateway and `RDG_IN_DATA` for data to the gateway. The header `Rdg-Connection-Id` pairs them. rdpgw takes control of the raw connection for each request.

Configure the proxy as follows:

1. Use HTTP/1.1 for the connection from the proxy to rdpgw.
2. Send the client `Upgrade` and `Connection` headers to rdpgw. Do not write a fixed `Upgrade: websocket` value on all requests.
3. Use HTTP/1.1 on the listener for RDP clients. The example configurations below offer only `http/1.1` in TLS ALPN.

If the proxy removes the `Upgrade` or `Connection` header, rdpgw does not show an error.
It uses the legacy transport and writes `Opening RDGOUT for client <ip>` to its log.
If the proxy adds `Upgrade: websocket` to a request without the other WebSocket headers, rdpgw writes `cannot upgrade connection to websocket: ...` to its log.
See [troubleshooting](troubleshooting.md#cannot-upgrade-connection-to-websocket-websocket-unsupported-version-13-not-found-in-sec-websocket-version-header).

We tested the examples in this guide with the WebSocket transport only.
This guide does not verify the legacy transport through a proxy.
If a client uses the legacy transport, both requests of one session must reach the same rdpgw instance.
They must come from the same client IP address, and with the same user if the requests have one.
In 3.0.0 to 3.1.4, clients that use the legacy HTTP transport cannot connect when `openid` or `header` is the only authentication method. Upgrade to 3.1.5 or later.

### Timeouts and buffering

An RDP session keeps its gateway connection open for hours.

1. Set the proxy idle timeouts for upgraded connections to the longest session that you permit, for example 1 hour or more.
2. Disable response buffering and request buffering for the gateway path.
3. If you use OpenID Connect with `Server.SessionStore: cookie`, increase the proxy buffer for response headers. The `/callback` response sets a large session cookie.

In our test, nginx with its default `proxy_read_timeout` (60 seconds) closed an idle upgraded connection after 61 seconds.
HAProxy closed it after `timeout client` and `timeout server` when `timeout tunnel` was not set.

### Client IP address

rdpgw compares client IP addresses in two places:

- With `Caps.TokenAuth` and `Security.VerifyClientIp` (both on by default), the token in the RDP file contains the IP address that downloaded the file. The gateway tunnel must come from the same IP address. See [`Security.VerifyClientIp`](configuration.md#securityverifyclientip).
- The legacy transport pairs its two requests only when they come from the same IP address.
  If the requests have a user name, it must also be the same.

Behind a proxy, the TCP peer of rdpgw is the proxy.
rdpgw uses the `X-Forwarded-For` header only when the TCP peer is in [`Server.TrustedProxies`](configuration.md#servertrustedproxies).
Without `Server.TrustedProxies`, rdpgw ignores `X-Forwarded-For` and uses the proxy address for all clients.

Do these steps:

1. Set `Server.TrustedProxies` to the address or the network of the proxy. Do not add client networks.
2. Configure the proxy to replace `X-Forwarded-For` with the IP address of the client.
   From 3.1.3, rdpgw takes the last address that is not a trusted proxy, so a proxy that appends to the header also works. Versions before 3.1.3 need a proxy that replaces the header.
3. Send `/connect` and `/remoteDesktopGateway/` through the same proxy, so that rdpgw sees the same client address on both.

`Header.TrustedProxies` is a different setting. It controls which peers can send the user name header for header authentication. See [`Header.TrustedProxies`](configuration.md#headertrustedproxies).

#### Dual-stack clients

A client can download the RDP file over IPv6 and open the tunnel over IPv4.
rdpgw then refuses the tunnel. To keep each client on one address family, set [`Server.GatewayAddressIPv4`](configuration.md#servergatewayaddressipv4) and [`Server.GatewayAddressIPv6`](configuration.md#servergatewayaddressipv6).
Point each name at the proxy: one name with only A records, one name with only AAAA records.
The proxy must listen on IPv4 and on IPv6, so that `X-Forwarded-For` contains the address that the client used.

### NTLM behind a proxy

NTLM authenticates a connection, not a request.
The client sends NEGOTIATE and AUTHENTICATE on the same TCP connection.
rdpgw gives the handshake to rdpgw-auth with the address and port of its TCP peer as the key (`cmd/rdpgw/web/ntlm.go`).
Behind an HTTP proxy, that peer is the upstream connection of the proxy.
NTLM works only when the proxy keeps one upstream connection for each client connection.
See [issue #230](https://github.com/bolkedebruin/rdpgw/issues/230).

We tested each proxy with one client, and with two clients that sign in at the same time:

| Proxy setup | One client | Two clients at the same time |
|---|---|---|
| nginx `http` proxy, `Connection: close` to rdpgw (the [nginx example](#nginx)) | Fails | Fails |
| nginx `http` proxy, upstream `keepalive` | Works | Fails: the first client gets `401` |
| nginx `stream` with `ssl_preread` (TLS passthrough) | Works | Works |
| HAProxy `mode http`, default `http-reuse` | Works | Works |
| Caddy `reverse_proxy` | Fails | Fails |
| Traefik HTTP router | Fails | Fails |

HAProxy marks a server connection as private when it sees NTLM authentication, and does not share it. See the [HAProxy `http-reuse` documentation](https://docs.haproxy.org/3.0/configuration.html#4.2-http-reuse).
Since nginx 1.29.7, upstream keepalive is on by default, so nginx shares upstream connections between clients unless the request has `Connection: close`.
The nginx `ntlm` upstream directive has the same purpose, but it is only in the commercial nginx Plus. We did not test it.

Kerberos and Basic authentication send the credentials in one request, so they do not depend on the connection.
We did not test Kerberos or Basic authentication through these proxies.

### More than one rdpgw instance

If the proxy balances the load over more than one rdpgw instance:

1. Set the same values on all instances for `Server.SessionKey`, `Server.SessionEncryptionKey`, `Security.PAATokenSigningKey` and, if used, the user token keys. Each key must have exactly 32 characters. If a key is not valid, each instance makes a different random key and the RDP files of one instance fail on the other instances.
2. Use `Server.SessionStore: cookie`, or keep each browser on one instance (sticky sessions) for `Server.SessionStore: file`.
3. For NTLM, keep each client connection on one instance.
4. For the legacy transport, keep both requests of a session on one instance.

## Configure rdpgw

This example is for TLS termination at the proxy.
The proxy connects from `10.0.0.2`. rdpgw listens on `10.0.0.5`, port `8080`.

```yaml
Server:
  Tls: disable
  BindAddress: 10.0.0.5
  Port: 8080
  GatewayAddress: https://gw.example.com
  TrustedProxies:
    - 10.0.0.2/32
```

`Server.GatewayAddress` is the public name of the proxy, not the address of rdpgw.
rdpgw writes it into the RDP file and uses it for the OpenID Connect callback URL.

When you start rdpgw with `Tls: disable`, it writes this line to its log. This line is normal:

```text
TLS disabled - rdp gw connections require tls, make sure to have a terminator
```

## Configure the proxy

Each example below sends `gw.example.com` to rdpgw at `10.0.0.5:8080`.
Replace the names, the addresses and the certificate paths.
The tests used nginx 1.30.9, HAProxy 3.4.9, Caddy 2.11.9 and Traefik 3.3.7 in containers, with rdpgw 3.1.2.

### nginx

Do not use this configuration for NTLM. Use [nginx stream (TLS passthrough)](#nginx-stream-tls-passthrough-for-ntlm) instead.

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

upstream rdpgw {
    server 10.0.0.5:8080;
}

server {
    listen 443 ssl;
    server_name gw.example.com;

    ssl_certificate     /etc/nginx/certs/gw.example.com.crt;
    ssl_certificate_key /etc/nginx/certs/gw.example.com.key;

    location / {
        proxy_pass http://rdpgw;
        proxy_http_version 1.1;

        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;

        proxy_buffering off;
        proxy_request_buffering off;
        proxy_buffer_size 64k;
        proxy_buffers 8 64k;
        proxy_read_timeout 1h;
        proxy_send_timeout 1h;
    }
}
```

- `X-Forwarded-For $remote_addr` replaces the client value. Do not use `$proxy_add_x_forwarded_for`.
- Do not add `http2` to the `listen` line or `http2 on`.
- If you set only `proxy_buffer_size 64k`, nginx does not start: `"proxy_busy_buffers_size" must be less than the size of all "proxy_buffers" minus one buffer`. Set `proxy_buffers` too.

### nginx stream (TLS passthrough) for NTLM

nginx does not decrypt the connection. rdpgw must have its own certificate (`Server.Tls: auto` with `Server.CertFile` and `Server.KeyFile`).
In this example, rdpgw listens with TLS on `10.0.0.5`, port `9443`:

```yaml
Server:
  Tls: auto
  CertFile: /etc/rdpgw/tls/gw.example.com.crt
  KeyFile: /etc/rdpgw/tls/gw.example.com.key
  BindAddress: 10.0.0.5
  Port: 9443
  GatewayAddress: https://gw.example.com
```

The `stream` block is at the top level of `nginx.conf`, next to the `http` block.
To share port 443 with web sites, the `map` sends other names to an nginx `http` server on a different port.

```nginx
stream {
    map $ssl_preread_server_name $backend {
        gw.example.com  rdpgw;
        default         websites;
    }

    upstream rdpgw {
        server 10.0.0.5:9443;
    }

    upstream websites {
        server 127.0.0.1:8443;
    }

    server {
        listen 443;
        ssl_preread on;
        proxy_pass $backend;
        proxy_timeout 1h;
    }
}
```

In this mode, rdpgw sees the address of nginx as the client address.
Do not set `Server.TrustedProxies` for this proxy.
The [issue #118](https://github.com/bolkedebruin/rdpgw/issues/118) thread has a similar configuration from a user.

### HAProxy

HAProxy works with all authentication modes, including NTLM.
For `local`, rdpgw needs TLS (`Server.Tls: auto`, see [TLS on rdpgw](#tls-on-rdpgw)). Then use TLS re-encryption in the backend, for example `server gw1 10.0.0.5:9443 ssl verify required ca-file /etc/haproxy/ca.pem`.

```haproxy
defaults
    mode http
    timeout connect 5s
    timeout client  1h
    timeout server  1h
    timeout tunnel  1h

frontend rdpgw_https
    bind :443 ssl crt /etc/haproxy/certs/gw.example.com.pem alpn http/1.1
    http-request set-header X-Forwarded-For %[src]
    http-request set-header X-Forwarded-Proto https
    default_backend rdpgw

backend rdpgw
    server gw1 10.0.0.5:8080
```

- `http-request set-header X-Forwarded-For %[src]` replaces the client value. Do not use `option forwardfor`.
- `timeout tunnel` applies after the WebSocket upgrade.
- The `.pem` file contains the certificate chain and the private key.

### Caddy

Do not use Caddy for NTLM.

```caddy
{
    servers {
        protocols h1
    }
}

gw.example.com {
    tls /etc/caddy/certs/gw.example.com.crt /etc/caddy/certs/gw.example.com.key
    reverse_proxy 10.0.0.5:8080 {
        flush_interval -1
        stream_close_delay 8h
        transport http {
            versions 1.1
        }
    }
}
```

- Caddy replaces `X-Forwarded-For` from clients that are not in its `trusted_proxies` option. In our test, rdpgw got the real client address when the client sent a false `X-Forwarded-For`.
- Caddy closes WebSocket connections when it reloads its configuration. `stream_close_delay` keeps open sessions for the given time after a reload.
- `protocols h1` disables HTTP/2 and HTTP/3 for all sites of this Caddy server. If other sites need HTTP/2, use a separate Caddy server block for the gateway port.
- Remove the `tls` line if Caddy gets the certificate automatically.

### Traefik

Do not use Traefik for NTLM.
This is the dynamic (file provider) configuration. The static configuration defines the entry point `websecure` on port 443.

```yaml
http:
  routers:
    rdpgw:
      rule: "Host(`gw.example.com`)"
      entryPoints:
        - websecure
      service: rdpgw
      tls: {}
  services:
    rdpgw:
      loadBalancer:
        servers:
          - url: "http://10.0.0.5:8080"
tls:
  options:
    default:
      alpnProtocols:
        - http/1.1
  certificates:
    - certFile: /etc/traefik/certs/gw.example.com.crt
      keyFile: /etc/traefik/certs/gw.example.com.key
```

- Traefik ignores `X-Forwarded-For` from clients that are not in `forwardedHeaders.trustedIPs` of the entry point. In our test, rdpgw got the real client address when the client sent a false `X-Forwarded-For`.
- In our test, Traefik kept an idle upgraded connection open for 100 seconds with its default timeouts. We did not test longer.
- The `tls.options.default` block applies to all routers on the entry point. To limit it to the gateway, make a named TLS option and refer to it in the router.

## Verify

1. Send a WebSocket upgrade request through the proxy. Replace the host name.

    ```sh
    curl -sk -i --http1.1 -X RDG_OUT_DATA \
      -H "Connection: Upgrade" -H "Upgrade: websocket" \
      -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
      -H "Rdg-Connection-Id: {$(uuidgen)}" \
      --max-time 3 https://gw.example.com/remoteDesktopGateway/
    ```

2. Compare the first line of the response with the line for your authentication mode:
    - `openid` only, or `header` only: `HTTP/1.1 101 Switching Protocols`.
    - `ntlm`, `kerberos` or `local`, alone or together with `openid` or `header`: `HTTP/1.1 401 Unauthorized`, with one `WWW-Authenticate` line for each offered method.

3. Send a request without the upgrade headers. This uses the legacy transport and writes the client address to the rdpgw log.

    ```sh
    curl -sk -o /dev/null --http1.1 -X RDG_OUT_DATA \
      -H "Rdg-Connection-Id: {$(uuidgen)}" \
      --max-time 3 https://gw.example.com/remoteDesktopGateway/
    ```

4. Read the rdpgw log. For `openid` or `header` only, make sure that this line shows the public IP address of your test computer, not the address of the proxy:

    ```text
    Opening RDGOUT for client 203.0.113.7
    ```

5. Connect with an RDP client. Make sure that the rdpgw log does not show `Opening RDGOUT` for that connection. If it does, the proxy removed the upgrade headers.

## Troubleshoot

See [troubleshooting](troubleshooting.md). These entries are about proxies:

- [`New NTLM auth sequence should start with negotioate request`](troubleshooting.md#new-ntlm-auth-sequence-should-start-with-negotioate-request)
- [`Current client ip address <a> does not match token client ip <b>`](troubleshooting.md#current-client-ip-address-a-does-not-match-token-client-ip-b)
- [`upstream sent too big header while reading response header from upstream`](troubleshooting.md#upstream-sent-too-big-header-while-reading-response-header-from-upstream)
- [`Opening RDGOUT for client <ip>`](troubleshooting.md#opening-rdgout-for-client-ip-for-a-client-that-supports-websocket)

## Related

- [Configuration reference](configuration.md): `Server.Tls`, `Server.TrustedProxies`, `Security.VerifyClientIp`.
- [Clients](clients.md): which client uses which transport and authentication mode.
- [Architecture](architecture.md) and [security model](security-model.md): the components and the trust assumptions.
- [Header authentication](header-authentication.md) and [Microsoft Entra application proxy](ms-app-proxy-deployment.md).
