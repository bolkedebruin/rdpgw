# Deploy rdpgw behind Microsoft Entra application proxy

Microsoft Entra application proxy (formerly Azure AD Application Proxy) publishes an internal web application on the internet.
It signs in the users with Microsoft Entra ID and applies Conditional Access before the request reaches the application.

This guide uses application proxy with rdpgw [header authentication](header-authentication.md):

- One application proxy app signs in the user and sends the user name to rdpgw in a header. rdpgw sends an RDP file.
- A second application proxy app sends the RDP traffic to rdpgw without a sign-in. The gateway token in the RDP file protects it.

Use this setup when you want Conditional Access and Entra ID multi-factor authentication for the RDP file download, without a public IP address for rdpgw.
The client must read the gateway token from the RDP file, for example the Windows Remote Desktop client (mstsc) or the Windows App.

## Prerequisites

- A Microsoft Entra ID P1 or P2 license. Application proxy and Conditional Access need it.
- At least two application proxy connectors in one connector group. All connectors must be version 1.5.612.0 or later, for WebSocket.
- Network access from the connectors to rdpgw.
- A network or firewall rule that lets only the connectors reach rdpgw.
- Two external URLs. This guide uses:
    - `https://rdpgw-web.example.com/` for the sign-in and the RDP file download.
    - `https://gateway.example.com/remoteDesktopGateway/` for the RDP traffic.

## Authentication flow

1. The user opens `https://rdpgw-web.example.com/` in a web browser.
2. Application proxy signs in the user with Entra ID and applies Conditional Access.
3. A connector sends the request to rdpgw. The request contains the user header and `X-Forwarded-For`.
4. rdpgw makes sure that the request comes from a connector address in `Header.TrustedProxies`. Then it reads the user name from the header.
5. rdpgw sends an RDP file. The file contains a gateway token that is valid for 5 minutes, and the gateway name `gateway.example.com`.
6. The client connects to `https://gateway.example.com/remoteDesktopGateway/`. Application proxy sends the request to rdpgw without a sign-in (passthrough).
7. rdpgw verifies the token and connects the client to the RDP host.

## Publish the web application

1. In the Microsoft Entra admin center, add an on-premises application with application proxy.
2. Use these values:

    | Setting | Value |
    |---|---|
    | Internal URL | `http://rdpgw.internal.example.com:8080/` |
    | External URL | `https://rdpgw-web.example.com/` |
    | Pre Authentication | Microsoft Entra ID |
    | Connector group | The group that can reach rdpgw |

3. Set the single sign-on method to header-based.
4. Add a header for the user name, for example `X-RDPGW-User`, with the attribute `user.userprincipalname`.
    You select the header names. Use the same name in `Header.UserHeader`.
5. Assign the users or groups that can download RDP files.
6. Create a Conditional Access policy for this application, for example to require multi-factor authentication.

## Publish the gateway application

1. Add a second on-premises application with application proxy.
2. Use these values:

    | Setting | Value |
    |---|---|
    | Internal URL | `http://rdpgw.internal.example.com:8080/remoteDesktopGateway/` |
    | External URL | `https://gateway.example.com/remoteDesktopGateway/` |
    | Pre Authentication | Passthrough |
    | Connector group | The same group |

3. Do not set single sign-on for this application.

Application proxy has no setting to turn off pre-authentication for one path of an application.
For this reason, the gateway path is a separate application.
Conditional Access does not apply to a passthrough application. The gateway token protects this path.

## Configure rdpgw

1. Make a configuration from [examples/rdpgw-header.yaml](https://github.com/bolkedebruin/rdpgw/blob/master/examples/rdpgw-header.yaml):

    ```yaml
    Server:
      Authentication:
        - header
      GatewayAddress: gateway.example.com
      Tls: disable
      Port: 8080
      Hosts:
        - rdp-host.internal.example.com:3389
      TrustedProxies:
        - 10.1.2.0/28
      SessionKey: REPLACE-ME-openssl-rand-hex-16
      SessionEncryptionKey: REPLACE-ME-openssl-rand-hex-16
    Header:
      UserHeader: X-RDPGW-User
      TrustedProxies:
        - 10.1.2.0/28
    Security:
      PAATokenSigningKey: REPLACE-ME-openssl-rand-hex-16
    Client:
      SplitUserDomain: true
    ```

2. Set [`Header.TrustedProxies`](configuration.md#headertrustedproxies) and [`Server.TrustedProxies`](configuration.md#servertrustedproxies) to the addresses of the connectors.
    Each connector connects from its own IP address.
3. Set [`Header.UserHeader`](configuration.md#headeruserheader) to the header name from [Publish the web application](#publish-the-web-application).
4. Set [`Server.GatewayAddress`](configuration.md#servergatewayaddress) to the host name of the gateway application, `gateway.example.com`.
5. Set each key to a different random value of exactly 32 characters. To make a value, run `openssl rand -hex 16`.
6. Optional: with [`Client.SplitUserDomain`](configuration.md#clientsplituserdomain), rdpgw writes `alice` as the user and `example.com` as the domain in the RDP file.
    Without it, rdpgw writes `alice@example.com` as the user.
7. Start rdpgw. To run it in a container, mount the configuration at `/opt/rdpgw/rdpgw.yaml`:

    ```bash
    podman run -d --name rdpgw -p 8080:8080 \
      -v "$PWD/rdpgw.yaml:/opt/rdpgw/rdpgw.yaml:ro" \
      docker.io/bolkedebruin/rdpgw:latest
    ```

The connectors send `X-Forwarded-For` with the public IP address of the client.
With `Server.TrustedProxies`, rdpgw uses this address for [`Security.VerifyClientIp`](configuration.md#securityverifyclientip).

## Verify

1. From a host that is not a connector, send a request directly to rdpgw:

    ```bash
    curl -i -H "X-RDPGW-User: alice@example.com" http://rdpgw.internal.example.com:8080/connect
    ```

    rdpgw must answer `401 Unauthorized` with the text `Untrusted upstream`.
2. Open `https://rdpgw-web.example.com/` in a web browser.
    Entra ID asks you to sign in. After the sign-in, the browser shows the rdpgw web page with the host list.
3. Select a host and open the RDP file within 5 minutes.
    The client connects without a second sign-in at the gateway. The rdpgw log shows these lines:

    ```text
    Establishing connection to RDP server: rdp-host.internal.example.com:3389
    Connection established
    ```

4. In the Entra ID sign-in logs, make sure that Conditional Access applied to the web application.

## Troubleshoot

For more entries and for the data to collect, see [troubleshooting](troubleshooting.md).

### `Untrusted upstream`

The request came from an address that is not in `Header.TrustedProxies`.
The rdpgw log shows `header auth: rejecting request from untrusted remote` and the address.
Add the connector address to `Header.TrustedProxies`.

### `No authenticated user from proxy`

The connector did not send the user header.

1. Make sure that the web application uses Microsoft Entra ID pre-authentication. Header-based single sign-on needs it.
2. Make sure that the header name in application proxy and in `Header.UserHeader` is the same.

### The RDP client asks for gateway credentials

The client reached a sign-in page instead of rdpgw.
Make sure that the gateway application uses passthrough pre-authentication, and that `Server.GatewayAddress` is its host name.

### `Current client ip address ... does not match token client ip ...`

Make sure that `Server.TrustedProxies` contains all connector addresses.
If the error continues, set `Security.VerifyClientIp: false`. Then the token is valid from every address for 5 minutes.

### The connection stops after some minutes

Test long sessions through application proxy. Application proxy has a backend timeout of 85 seconds (Default) or 180 seconds (Long).
Set the backend timeout of the gateway application to Long.

## Security notes

- rdpgw trusts the user header from every connector address. Let only the connectors reach rdpgw.
- Microsoft recommends that you restrict a header-based application to traffic from the connectors.
    Microsoft does not document if a connector removes a header with the same name that the client sends.
    Use a header name that only application proxy sets, and test that a header from the client does not reach rdpgw.
- Conditional Access applies only to the web application. The gateway application is passthrough.
    The gateway token (5 minutes, bound to the client IP address with `Security.VerifyClientIp`) protects the RDP traffic.
- With `Tls: disable`, the traffic between the connectors and rdpgw is not encrypted. Use a trusted network, or give rdpgw a certificate and use `https` in the internal URLs.

For the full trust model, see the [security model](security-model.md).

## Related pages

- [Header authentication](header-authentication.md)
- [Reverse proxy](reverse-proxy.md)
- Microsoft: [Header-based single sign-on with application proxy](https://learn.microsoft.com/en-us/entra/identity/app-proxy/application-proxy-configure-single-sign-on-with-headers)
- Microsoft: [Add an on-premises application for remote access through application proxy](https://learn.microsoft.com/en-us/entra/identity/app-proxy/application-proxy-add-on-premises-application)
- Microsoft: [High availability and load balancing of connectors](https://learn.microsoft.com/en-us/entra/identity/app-proxy/application-proxy-high-availability-load-balancing), the source for `X-Forwarded-For` and connector IP addresses
