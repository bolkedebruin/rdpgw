# Configure OpenID Connect authentication

With OpenID Connect, users sign in to your identity provider (IdP) in a web browser.
After the sign-in, rdpgw gives the user an RDP file that contains a short-lived gateway token.
The client uses this token to connect through the gateway.

Use this mode when your users already have accounts at an IdP, for example Keycloak, Microsoft Entra ID, Authentik or Google.
Multi-factor authentication comes from the IdP. rdpgw does not do it.
OpenID Connect is the default value of `Server.Authentication`.
Do not enable `openid` and `header` together: the gateway endpoint then refuses all clients.

The client must read the gateway token from the RDP file.
The Windows Remote Desktop client (mstsc) and the Windows App can do this.
For other clients, see the [clients reference](clients.md).

## Prerequisites

- An IdP that supports OpenID Connect discovery (`/.well-known/openid-configuration`).
- A confidential client at the IdP, with a client ID and a client secret.
- A DNS name for the gateway, and a TLS certificate for that name. mstsc needs a certificate that it trusts.
- Network access from rdpgw to the IdP. rdpgw reads the IdP configuration when it starts.

## Authentication flow

![OpenID Connect authentication flow](images/flow-openid.svg)

1. The user opens `https://gateway.example.com/connect` in a web browser.
2. rdpgw redirects the browser to the IdP.
3. The user signs in at the IdP.
4. The IdP redirects the browser to `https://gateway.example.com/callback`.
    rdpgw gets the ID token from the IdP, reads the user name from it, and redirects the browser to `/connect` again.
5. rdpgw sends an RDP file to the browser. The file contains a gateway token that is valid for 5 minutes.
6. The client opens the RDP file and connects to the gateway with the token.
    rdpgw verifies the token and connects the client to the RDP host.

## Configure the identity provider

1. Create a client for rdpgw. Use the authorization code flow and a client secret.
2. Add this redirect URI: `https://<Server.GatewayAddress>/callback`.
    If `Server.GatewayAddress` has a port, include the port in the URI.
3. Allow the scopes `openid`, `profile` and `email`. rdpgw asks for these three scopes.
4. Make sure that the ID token contains a claim with the user name.
    See [Select the user name claim](#select-the-user-name-claim).
5. Limit the users who can sign in to this client.
    rdpgw accepts every user that the IdP authenticates for this client.

The IdP sections below give the values for some common IdPs.

## Configure rdpgw

1. Copy [examples/rdpgw-openid.yaml](https://github.com/bolkedebruin/rdpgw/blob/master/examples/rdpgw-openid.yaml) to `rdpgw.yaml`.
    The minimum configuration is:

    ```yaml
    Server:
      Authentication:
        - openid
      GatewayAddress: gateway.example.com
      CertFile: /etc/rdpgw/gateway.crt
      KeyFile: /etc/rdpgw/gateway.key
      Hosts:
        - rdp-host.example.com:3389
      SessionKey: REPLACE-ME-openssl-rand-hex-16
      SessionEncryptionKey: REPLACE-ME-openssl-rand-hex-16
    OpenId:
      ProviderUrl: https://idp.example.com/realms/example
      ClientId: rdpgw
      ClientSecret: REPLACE-ME-client-secret-from-your-idp
    Security:
      PAATokenSigningKey: REPLACE-ME-openssl-rand-hex-16
    ```

2. Set [`OpenId.ProviderUrl`](configuration.md#openidproviderurl) to the issuer URL of the IdP.
    The value must be the same as the `issuer` value in the discovery document of the IdP.
3. Set [`OpenId.ClientId`](configuration.md#openidclientid) and [`OpenId.ClientSecret`](configuration.md#openidclientsecret) to the values from the IdP.
4. Set [`Server.GatewayAddress`](configuration.md#servergatewayaddress) to the public DNS name of the gateway.
5. Set each key to a different random value of exactly 32 characters. To make a value, run `openssl rand -hex 16`.
    - [`Server.SessionKey`](configuration.md#serversessionkey)
    - [`Server.SessionEncryptionKey`](configuration.md#serversessionencryptionkey)
    - [`Security.PAATokenSigningKey`](configuration.md#securitypaatokensigningkey)

    If a key is not exactly 32 characters, rdpgw uses a random key.
    A random key changes at each restart, and it is different on each instance.
6. Put the RDP hosts in [`Server.Hosts`](configuration.md#serverhosts). Include the port.
    To select how rdpgw chooses a host, set [`Server.HostSelection`](configuration.md#serverhostselection).
7. Keep [`Caps.TokenAuth`](configuration.md#capstokenauth) at its default value `true`.
    rdpgw does not start with `openid` and `TokenAuth: false`.
8. Start rdpgw.

To change the RDP file that rdpgw sends, see [RDP file templates](rdp-file-templates.md).

### Select the user name claim

rdpgw reads the user name from the ID token.
By default, it uses the first of these claims that is in the token:
`preferred_username`, `unique_name`, `upn`, `username`.

To use a different claim, set [`OpenId.UsernameClaim`](configuration.md#openidusernameclaim):

```yaml
OpenId:
  UsernameClaim: email
```

If you set `UsernameClaim`, rdpgw uses only that claim.
rdpgw accepts the `email` claim only when the IdP also sends `email_verified: true`.
Many IdPs let users change their email address.

rdpgw uses the user name in two places:

- It replaces `{{ preferred_username }}` in `Server.Hosts` with the user name.
- It writes the user name into the RDP file.
    To change the format, use [`Client.SplitUserDomain`](configuration.md#clientsplituserdomain) or [`Client.UsernameTemplate`](configuration.md#clientusernametemplate).

### Keycloak

```yaml
OpenId:
  ProviderUrl: https://keycloak.example.com/realms/your-realm
  ClientId: rdpgw
  ClientSecret: your-keycloak-secret
```

Keycloak 16 and earlier use the path `/auth/realms/your-realm`.

### Microsoft Entra ID

```yaml
Server:
  SessionStore: file
OpenId:
  ProviderUrl: https://login.microsoftonline.com/<tenant-id>/v2.0
  ClientId: <application-client-id>
  ClientSecret: <client-secret-value>
```

The Entra ID access token that rdpgw keeps in the session can be too large for the session cookie.
`SessionStore: file` keeps the session on the gateway and puts only a reference in the cookie.
With more than one rdpgw instance, the file store needs sticky sessions at the load balancer.
See [`Server.SessionStore`](configuration.md#serversessionstore).

To limit sign-in to some users, set "Assignment required" on the enterprise application in Entra ID.

### Google

```yaml
OpenId:
  ProviderUrl: https://accounts.google.com
  ClientId: your-google-client-id.apps.googleusercontent.com
  ClientSecret: your-google-secret
  UsernameClaim: email
```

Google does not send `preferred_username`. It sends `email` and `email_verified`.

With an external OAuth consent screen, every Google account can sign in.
To limit sign-in to your organization, use an internal app (Google Workspace).

## Verify

1. Start rdpgw. Make sure that the log contains this line:

    ```text
    enabling openid extended authentication
    ```

2. Open `https://gateway.example.com/` in a web browser.
    The browser goes to the IdP. After the sign-in, the browser shows the rdpgw web page with the host list.
    If the page shows no hosts, start rdpgw in the directory that contains the `templates` directory.
3. Select a host. The browser downloads an RDP file.
4. Open the RDP file within 5 minutes.
    The client connects to the RDP host. The rdpgw log shows these lines:

    ```text
    Establishing connection to RDP server: rdp-host.example.com:3389
    Connection established
    ```

## Troubleshoot

For more entries and for the data to collect, see [troubleshooting](troubleshooting.md).

### `Cannot get oidc provider`

rdpgw stops at start. It cannot read the discovery document of the IdP.

1. Make sure that rdpgw can reach `OpenId.ProviderUrl`.
2. Make sure that `OpenId.ProviderUrl` is the same as the `issuer` in the discovery document.
3. If you do not want OpenID Connect, set `Server.Authentication`. Its default value is `openid`.

### `openid is configured but tokenauth disabled`

Set `Caps.TokenAuth: true`, or remove `Caps.TokenAuth` from the configuration.

### The IdP shows a redirect URI error

Add `https://<Server.GatewayAddress>/callback` to the redirect URIs of the client at the IdP.

### `unknown state`

The browser came back from the IdP without the rdpgw session cookie.

- Complete the sign-in within 2 minutes.
- With more than one rdpgw instance, use the same `Server.SessionKey` and `Server.SessionEncryptionKey` on all instances.
- With `SessionStore: file` and more than one instance, use sticky sessions.

### `no oidc claim for username found`

The ID token does not contain a user name claim.
Add the claim at the IdP, or set `OpenId.UsernameClaim`.
See [Select the user name claim](#select-the-user-name-claim).

### `oidc email claim is not verified`

The IdP did not send `email_verified: true`. Verify the email address at the IdP, or use a different claim.

### `securecookie: the value is too long`

Set `Server.SessionStore: file`.

### `Invalid PAA cookie received from client`

The gateway token in the RDP file is not valid.

1. Open the RDP file within 5 minutes after the download. Download a new file if necessary.
2. Make sure that `Security.PAATokenSigningKey` is exactly 32 characters.
3. With more than one rdpgw instance, use the same `Security.PAATokenSigningKey` on all instances.

### `Current client ip address ... does not match token client ip ...`

The client downloaded the RDP file from one IP address and connected from a different IP address.
Behind a reverse proxy, set `Server.TrustedProxies`. See [reverse proxy](reverse-proxy.md).
For dual-stack networks, see [`Server.GatewayAddressIPv4`](configuration.md#servergatewayaddressipv4).

## Security notes

- rdpgw trusts the IdP. Every user that the IdP authenticates for the rdpgw client can get an RDP file.
    Limit the users at the IdP.
- The RDP file contains a bearer token. The token is valid for 5 minutes.
    With [`Security.VerifyClientIp`](configuration.md#securityverifyclientip) (default `true`), the token is valid only from the IP address that downloaded the file.
- Anyone with `Security.PAATokenSigningKey` can make gateway tokens. Keep the configuration file secret.
- Keep `OpenId.ClientSecret` secret. Rotate it at the IdP and in rdpgw at the same time.

For the full trust model, see the [security model](security-model.md).

## Related pages

- [Configuration reference](configuration.md)
- [RDP file templates](rdp-file-templates.md)
- [Reverse proxy](reverse-proxy.md)
- [Header authentication](header-authentication.md), if a proxy in front of rdpgw signs in the users
