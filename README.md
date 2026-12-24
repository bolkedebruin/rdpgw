# rdpgw: Remote Desktop Gateway in Go

![Go](https://github.com/bolkedebruin/rdpgw/workflows/Go/badge.svg)
[![Docker Pulls](https://badgen.net/docker/pulls/bolkedebruin/rdpgw?icon=docker&label=pulls)](https://hub.docker.com/r/bolkedebruin/rdpgw/)
[![Docker Image Size](https://badgen.net/docker/size/bolkedebruin/rdpgw?icon=docker&label=image%20size)](https://hub.docker.com/r/bolkedebruin/rdpgw/)

rdpgw is an open source implementation of the
[Remote Desktop Gateway protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsgu/0007d661-a86d-4e8f-89f7-7f77f8824188)
(MS-TSGU). RDP clients, such as the Microsoft clients, connect to rdpgw over HTTPS. rdpgw checks
the user and the destination, and then relays the RDP traffic to an RDP host on the internal network.
The RDP hosts can be Windows computers, or Linux desktops with [xrdp](https://www.xrdp.org), for
example in containers on Kubernetes. The aim of rdpgw is to be an open source replacement for the
Microsoft RD Gateway, with access policies.

## Features

- **Authentication modes.** Set one or more modes in `Server.Authentication`:
    - OpenID Connect (the default). Users sign in to your identity provider (IdP) in a browser and
      download an RDP file with a short-lived token. Multi-factor authentication comes from the IdP.
    - Kerberos, with a built-in KDC proxy. Clients do not need a direct connection to the KDC.
    - NTLM, with users in a file or in Active Directory (through Samba winbind). Microsoft has deprecated NTLM, and rdpgw supports it for
      compatibility only. Prefer Kerberos or OpenID Connect where your clients support them.
    - Local (PAM) over HTTP Basic, for clients that support Basic authentication.
    - Header authentication, for a reverse proxy that signs in the users, for example Microsoft Entra
      application proxy or Google IAP.
- **Privilege separation.** rdpgw does not need root. The helper program rdpgw-auth checks PAM and
  NTLM passwords, and rdpgw connects to it over a Unix socket.
- **Destination control.** rdpgw sends users only to the RDP hosts in `Server.Hosts`, or with
  `Server.HostSelection: any`, to the ports that you allow. rdpgw refuses private addresses unless you
  allow them.
- **RDP file control.** rdpgw makes the RDP file from your template, can sign it, and can let users
  change the settings that you allow.
- **Device redirection control.** Turn clipboard, drive, printer, port and plug-and-play redirection
  on or off at the gateway.
- **TLS.** Use your own certificate, get one from Let's Encrypt, or put rdpgw behind a TLS proxy.
- **Clients.** `mstsc` and the Windows App on Windows, the Windows App on macOS, iOS and Android, and
  FreeRDP-based clients such as Remmina. Not all clients support all authentication modes. See
  [Clients](docs/clients.md).
- **Metrics.** Prometheus metrics at `/metrics`.
- **Container image** for `linux/amd64` and `linux/arm64` on Docker Hub
  ([`bolkedebruin/rdpgw`](https://hub.docker.com/r/bolkedebruin/rdpgw/)) and on the GitHub
  Container Registry (`ghcr.io/bolkedebruin/rdpgw`).

## Quick start

To learn rdpgw step by step, do the [getting started tutorial](docs/getting-started.md). It takes
about 15 minutes and ends with a working connection.

If you know which authentication mode you want:

1. Copy the example for your mode from [`examples/`](examples/README.md) to `/etc/rdpgw/rdpgw.yaml`.
2. Change the host names, the file paths and the values that start with `REPLACE-ME`.
3. If the example does not set `Server.Port`, set `Server.Port: 9443` in `rdpgw.yaml`. For header
   authentication, publish the port that the example sets, not 9443.
4. Start the container. Change `v3.2.1` to the most recent
    [release](https://github.com/bolkedebruin/rdpgw/releases):

    ```sh
    podman run -d --name rdpgw -p 443:9443 \
      -v /etc/rdpgw:/etc/rdpgw:ro,Z \
      ghcr.io/bolkedebruin/rdpgw:v3.2.1 -c /etc/rdpgw/rdpgw.yaml
    ```

    The `Z` option lets the container read the files on a host with SELinux.

The container runs as UID 1001. This user must be able to read the files in `/etc/rdpgw`.
The NTLM and local modes also need rdpgw-auth. See the guide for your mode.

## Documentation

Start at the [documentation home](docs/index.md).

| Type | Pages |
|---|---|
| Tutorial | [Getting started](docs/getting-started.md) |
| How-to guides | [OpenID Connect](docs/openid-authentication.md), [Kerberos](docs/kerberos-authentication.md), [NTLM](docs/ntlm-authentication.md), [NTLM with Active Directory (winbind)](docs/ntlm-winbind.md), [PAM (local)](docs/pam-authentication.md), [Header authentication](docs/header-authentication.md), [Microsoft Entra application proxy](docs/ms-app-proxy-deployment.md), [Reverse proxy](docs/reverse-proxy.md), [RDP file templates](docs/rdp-file-templates.md) |
| Reference | [Configuration](docs/configuration.md), [Clients](docs/clients.md), [Troubleshooting](docs/troubleshooting.md), [Example configurations](examples/README.md) |
| Explanation | [Architecture](docs/architecture.md), [Security model](docs/security-model.md) |
| Releases | [Upgrading](UPGRADING.md), [Changelog](CHANGELOG.md) |

## Build from source

You need `make`, Go (the version in [`go.mod`](go.mod)), and the PAM development files
(`libpam0g-dev` on Debian and Ubuntu).

1. Build the programs:

    ```sh
    make build
    ```

    `make build` writes `rdpgw` and `rdpgw-auth` to `bin/`.

2. Install the programs:

    ```sh
    sudo install bin/rdpgw bin/rdpgw-auth /usr/local/bin/
    ```

    `make install` installs only `rdpgw`.

## Security

To report a security problem, follow [SECURITY.md](SECURITY.md). Do not open a public issue.
To learn how rdpgw protects connections and which settings are safe, read the
[security model](docs/security-model.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). For documentation changes, also read the
[documentation style guide](docs/STYLE.md).

## License

The license of rdpgw is the [Apache License 2.0](LICENSE).

## Acknowledgements

This product includes software developed by the Thomson Reuters Global Resources.
([go-ntlm](https://github.com/m7913d/go-ntlm), BSD-4 License)
