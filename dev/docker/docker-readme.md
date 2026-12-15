# rdpgw

rdpgw is an open source Remote Desktop Gateway. RDP clients, such as `mstsc`, the Windows App and
FreeRDP, connect to rdpgw over HTTPS. rdpgw then connects them to the RDP hosts behind it.

- Source code and documentation: <https://github.com/bolkedebruin/rdpgw>
- Tutorial: [Getting started](https://github.com/bolkedebruin/rdpgw/blob/master/docs/getting-started.md)
- All configuration keys: [Configuration reference](https://github.com/bolkedebruin/rdpgw/blob/master/docs/configuration.md)

## Image tags

| Tag | Content |
|---|---|
| `v3.1.5` (and other `v*` tags) | A release. Use a release tag in production. |
| `latest` | The most recent commit on the `master` branch. This is not a release. |

The same images are on Docker Hub (`bolkedebruin/rdpgw`) and on the GitHub Container Registry
(`ghcr.io/bolkedebruin/rdpgw`). Each tag is for `linux/amd64` and `linux/arm64`.

## Image contents

| Item | Value |
|---|---|
| User | UID 1001 (`rdpgw`), not root |
| Working directory | `/opt/rdpgw` |
| Programs | `/opt/rdpgw/rdpgw` and `/opt/rdpgw/rdpgw-auth` |
| Default configuration path | `/opt/rdpgw/rdpgw.yaml`. The image does not contain this file. Without `-c`, rdpgw uses the defaults and the environment variables. |
| Web page templates | `/opt/rdpgw/templates` |
| Entry point | `/run.sh` |

The entry point does these steps:

1. If the certificate file and the key file do not exist, it makes a self-signed certificate. The
    paths are `RDPGW_SERVER__CERT_FILE` and `RDPGW_SERVER__KEY_FILE`, or `/opt/rdpgw/server.pem` and
    `/opt/rdpgw/key.pem` if these variables are not set. Clients do not trust this certificate. Use it
    for tests only.
2. If `RDPGW_SERVER__AUTHENTICATION` is `local`, it starts rdpgw-auth.
3. It starts rdpgw with the arguments of the container command.

rdpgw uses the certificate only if `Server.CertFile` and `Server.KeyFile` are set to its paths. With a
configuration file and no `RDPGW_SERVER__CERT_FILE`, the entry point makes `/opt/rdpgw/server.pem`
if it does not exist, and rdpgw does not use it.

## Ports

rdpgw listens on `Server.Port`. The default is 443. The image runs as UID 1001. Podman, rootful and
rootless, does not let UID 1001 open a port below 1024 in the container. Set `Server.Port` to a port
above 1023, for example 9443, and publish it as 443 (`-p 443:9443`).

If `Server.Tls` is `auto` (the default) and no certificate is set, rdpgw gets a certificate from
Let's Encrypt. Let's Encrypt must then reach rdpgw on port 80 in the container. rdpgw always uses port
80 for this, so the container engine must let UID 1001 open port 80.

## Configure with a file

1. Write `rdpgw.yaml`. There is a minimal file for each authentication mode in the
    [examples directory](https://github.com/bolkedebruin/rdpgw/tree/master/examples).
2. Put `rdpgw.yaml`, the certificate and the key in one directory, for example `/etc/rdpgw`.
    UID 1001 must be able to read the files.
3. Start the container. Use `docker` or `podman`:

    ```sh
    docker run -d --name rdpgw \
      -p 443:9443 \
      -v /etc/rdpgw:/etc/rdpgw:ro,Z \
      bolkedebruin/rdpgw:v3.1.5 \
      -c /etc/rdpgw/rdpgw.yaml
    ```

    In this example, `rdpgw.yaml` sets `Server.Port: 9443`.
    The `Z` option lets the container read the files on a host with SELinux.

## Configure with environment variables

rdpgw reads environment variables that start with `RDPGW_`. A variable sets the same key as the
configuration file. Environment variables override the file.

For example, `RDPGW_SERVER__CERT_FILE` sets `Server.CertFile`. For the naming rules and the list
format, see
[Environment variables](https://github.com/bolkedebruin/rdpgw/blob/master/docs/configuration.md#environment-variables)
in the configuration reference.

This example starts rdpgw with OpenID Connect and no configuration file:

```sh
docker run -d --name rdpgw \
  -p 443:9443 \
  -v /etc/rdpgw:/etc/rdpgw:ro,Z \
  -e RDPGW_SERVER__PORT=9443 \
  -e RDPGW_SERVER__GATEWAY_ADDRESS=gateway.example.com \
  -e RDPGW_SERVER__CERT_FILE=/etc/rdpgw/gateway.crt \
  -e RDPGW_SERVER__KEY_FILE=/etc/rdpgw/gateway.key \
  -e RDPGW_SERVER__HOSTS=rdp-host.example.com:3389 \
  -e RDPGW_SERVER__SESSION_KEY=REPLACE-ME-openssl-rand-hex-16 \
  -e RDPGW_SERVER__SESSION_ENCRYPTION_KEY=REPLACE-ME-openssl-rand-hex-16 \
  -e RDPGW_SECURITY__PAA_TOKEN_SIGNING_KEY=REPLACE-ME-openssl-rand-hex-16 \
  -e RDPGW_OPEN_ID__PROVIDER_URL=https://idp.example.com/realms/example \
  -e RDPGW_OPEN_ID__CLIENT_ID=rdpgw \
  -e RDPGW_OPEN_ID__CLIENT_SECRET=REPLACE-ME-client-secret-from-your-idp \
  bolkedebruin/rdpgw:v3.1.5
```

Replace each `REPLACE-ME-openssl-rand-hex-16` with a different key from `openssl rand -hex 16`.

## Keys and state

With the default session store (`cookie`), rdpgw keeps no session state in the container. Each key
must have exactly 32 characters.
If a key is not set, or does not have 32 characters, rdpgw makes a random key at start. Then:

- Sessions and tokens stop working when rdpgw restarts.
- Two or more containers behind a load balancer do not accept the sessions and tokens of the other
  containers.

To prevent this, set the same keys on all containers. rdpgw does not start if a key has a value from
an old example in the documentation.

With `Server.SessionStore: file`, rdpgw keeps sessions in the container. Then the load balancer must
send all requests of a client to the same container.
