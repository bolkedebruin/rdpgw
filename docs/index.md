# rdpgw documentation

rdpgw is an implementation of the Microsoft Remote Desktop Gateway (RD Gateway) protocol in Go.
Clients connect to rdpgw over HTTPS. The gateway then relays the RDP traffic to an RDP host on the internal network.
rdpgw-auth is a helper program that checks passwords for the `local` (PAM) and `ntlm` authentication modes.

The source code, the issue tracker and the releases are on [GitHub](https://github.com/bolkedebruin/rdpgw).

## Start here

If you are new to rdpgw, do the [getting started tutorial](getting-started.md).
The tutorial starts rdpgw in a container and connects a client to an RDP host.

## Choose an authentication mode

Set the mode in `Server.Authentication`. See [the configuration reference](configuration.md#serverauthentication).
Use this list to select a mode. Each how-to guide gives the full procedure and the limits of the mode.

- Your users sign in to an OpenID Connect identity provider (IdP), for example Keycloak or Microsoft Entra ID.
  Use [OpenID Connect](openid-authentication.md).
  The user signs in with a browser and downloads an RDP file. Multi-factor authentication comes from the IdP.
- Your users and clients are in an Active Directory domain.
  Use [Kerberos](kerberos-authentication.md). rdpgw needs a keytab and works as a KDC proxy for the clients.
- Your clients cannot use Kerberos, for example the Windows App on macOS, iOS or Android, or Windows outside a domain.
  Use [NTLM](ntlm-authentication.md). Microsoft deprecated NTLM. Use it only when Kerberos and OpenID Connect are not possible.
  If the users have accounts in Active Directory, use [NTLM with Active Directory (winbind)](ntlm-winbind.md).
- Your users have accounts on the gateway host, and your clients support Basic authentication.
  Use [PAM (`local`)](pam-authentication.md). The Windows Remote Desktop client (mstsc) does not support Basic authentication.
- A reverse proxy in front of rdpgw authenticates the users and sends the user name in an HTTP header.
  Use [header authentication](header-authentication.md).
  For Microsoft Entra application proxy, see [the application proxy guide](ms-app-proxy-deployment.md).

You can enable more than one mode. rdpgw does not start if you enable `kerberos` and `ntlm` together.
The [clients reference](clients.md) shows which client supports which mode.

## Documentation map

The documentation has four parts.
Each part has one purpose. Pages link to each other and do not repeat facts.

| Part | Use it to | Pages |
|---|---|---|
| Tutorial | Learn rdpgw step by step | [Getting started](getting-started.md) |
| How-to guides | Do one task | [OpenID Connect](openid-authentication.md), [Kerberos](kerberos-authentication.md), [NTLM](ntlm-authentication.md), [NTLM with Active Directory (winbind)](ntlm-winbind.md), [PAM](pam-authentication.md), [header authentication](header-authentication.md), [Microsoft Entra application proxy](ms-app-proxy-deployment.md), [reverse proxy](reverse-proxy.md), [RDP file templates](rdp-file-templates.md) |
| Reference | Find an exact value | [Configuration](configuration.md), [clients](clients.md), [troubleshooting](troubleshooting.md) |
| Explanation | Understand the design | [Architecture](architecture.md), [security model](security-model.md) |

## Upgrades and releases

- Read [UPGRADING.md](https://github.com/bolkedebruin/rdpgw/blob/master/UPGRADING.md) before you upgrade to a new major or minor release.
- [CHANGELOG.md](https://github.com/bolkedebruin/rdpgw/blob/master/CHANGELOG.md) lists the changes in each release.
- To report a security problem, follow [SECURITY.md](https://github.com/bolkedebruin/rdpgw/blob/master/SECURITY.md). Do not open a public issue.

## Help and contributions

- Before you open an issue, read [troubleshooting](troubleshooting.md).
- To change the code or the documentation, read [CONTRIBUTING.md](https://github.com/bolkedebruin/rdpgw/blob/master/CONTRIBUTING.md) and the [documentation style guide](STYLE.md).
