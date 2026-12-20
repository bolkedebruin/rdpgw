# Getting started

This tutorial installs rdpgw in a container and connects a client to an RDP host through it.
It takes about 15 minutes.

You use NTLM authentication in this tutorial. NTLM needs no external service: the user names and
passwords are in one file. Also, the Windows client (`mstsc`) and the Windows App support NTLM
without extra settings. The other authentication modes need an identity provider (IdP), a Kerberos
KDC, a PAM setup or an authenticating proxy.

> **Note:** Microsoft deprecated NTLM. Use NTLM to learn how rdpgw works.
> For production, use [OpenID Connect](openid-authentication.md) or
> [Kerberos](kerberos-authentication.md). Step 11 tells you how to change.

## What you get

At the end of this tutorial:

- rdpgw runs in a container and accepts connections on TCP port 443.
- rdpgw-auth runs in the same container and verifies user names and passwords.
- A client connects through the gateway to one RDP host.

## Prerequisites

- A Linux host with podman or docker. The examples use `podman`. With docker, type `docker` in place
  of `podman`.
- A DNS name for the gateway that points to the Linux host. This tutorial uses `gateway.example.com`.
- TCP port 443 on the Linux host must be open for the clients.
- An RDP host that the Linux host can reach on TCP port 3389. For example, a Windows PC with Remote
  Desktop on, or a Linux host with xrdp. This tutorial uses `rdp-host.example.com`.
- A user account on the RDP host.
- A client: `mstsc` on Windows, or the Windows App on macOS.
- `openssl` on the Linux host.

## Step 1: Make a directory

1. Make a directory for the configuration:

   ```sh
   mkdir ~/rdpgw
   cd ~/rdpgw
   ```

## Step 2: Get a TLS certificate

The client connects to the gateway over HTTPS. The client refuses a certificate that it does not
trust, or a certificate that does not match the gateway name.

Do one of these two procedures.

### Use a certificate from a certificate authority

1. Copy the certificate (PEM format, with the intermediate certificates) to `~/rdpgw/gateway.crt`.
2. Copy the private key (PEM format, not encrypted) to `~/rdpgw/gateway.key`.

### Make a self-signed certificate

1. Make the certificate and the key:

   ```sh
   openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
     -keyout gateway.key -out gateway.crt \
     -subj "/CN=gateway.example.com" \
     -addext "subjectAltName=DNS:gateway.example.com"
   ```

2. Copy `gateway.crt` to each client computer.
3. Add the certificate to the trusted root certificates of each client computer:
   - On Windows, open a Command Prompt as administrator and type
     `certutil -addstore Root gateway.crt`.
   - On macOS, type
     `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain gateway.crt`.

## Step 3: Write the rdpgw configuration

1. Make the file `~/rdpgw/rdpgw.yaml` with this content:

   ```yaml
   Server:
     Authentication:
       - ntlm
     GatewayAddress: gateway.example.com
     Port: 9443
     CertFile: /etc/rdpgw/gateway.crt
     KeyFile: /etc/rdpgw/gateway.key
     Hosts:
       - rdp-host.example.com:3389
   Caps:
     TokenAuth: false
   ```

2. Change `gateway.example.com` to the DNS name of your gateway.
3. Change `rdp-host.example.com` to the name of your RDP host. Keep `:3389`.

The keys in this file:

- `Server.Authentication`: rdpgw uses NTLM to verify the user.
- `Server.Port`: rdpgw listens on port 9443 in the container. Step 6 connects port 443 of the
  Linux host to this port.
- `Server.CertFile` and `Server.KeyFile`: the certificate and the key in the container.
- `Server.Hosts`: the RDP hosts that users can connect to. The host name and the port that the client
  sends must be the same as one entry in this list. The comparison is case sensitive.
- `Caps.TokenAuth`: NTLM clients do not send a gateway token, so this must be `false`.

For all keys, see the [configuration reference](configuration.md).

## Step 4: Write the user file

rdpgw-auth reads the NTLM users from this file.

1. Make the file `~/rdpgw/rdpgw-auth.yaml` with this content:

   ```yaml
   Users:
     - Username: alice
       Password: REPLACE-ME-password-for-alice
   ```

2. Change `alice` to a user name.
3. Change `REPLACE-ME-password-for-alice` to a password.

> **Warning:** rdpgw-auth keeps the passwords in plain text. Do not use a password that you use for
> a different service.

The user name and the password in this file are for the gateway only. The RDP host asks for its own
user name and password.

## Step 5: Set the file permissions

rdpgw runs as UID 1001 in the container. UID 1001 must be able to read the key and the user file.
Other users must not be able to read them.

1. Set the permissions:

   ```sh
   chmod 600 gateway.key rdpgw-auth.yaml
   chmod 644 gateway.crt rdpgw.yaml
   ```

2. Set the owner. With rootless podman, type:

   ```sh
   podman unshare chown 1001:1001 gateway.key rdpgw-auth.yaml
   ```

   With docker, or with podman as root, type:

   ```sh
   sudo chown 1001:1001 gateway.key rdpgw-auth.yaml
   ```

## Step 6: Start the container

The entry point of the image starts rdpgw-auth only for `local` authentication. This command starts
rdpgw-auth first, and then rdpgw.

1. Find the most recent release tag on the
   [releases page](https://github.com/bolkedebruin/rdpgw/releases), for example `v3.2.0`.
2. Start the container. Change `v3.2.0` to the release tag:

   ```sh
   podman run -d --name rdpgw \
     -p 443:9443 \
     -v "$PWD":/etc/rdpgw:ro,Z \
     --entrypoint /bin/sh \
     ghcr.io/bolkedebruin/rdpgw:v3.2.0 \
     -c '/opt/rdpgw/rdpgw-auth -c /etc/rdpgw/rdpgw-auth.yaml & exec /opt/rdpgw/rdpgw -c /etc/rdpgw/rdpgw.yaml'
   ```

The same image is also on Docker Hub as `bolkedebruin/rdpgw`.

> **Note:** Rootless podman cannot use ports below 1024 by default. If podman shows an error for
> port 443, do one of these:
>
> - Start the container as root.
> - Let users open port 443 with `sudo sysctl net.ipv4.ip_unprivileged_port_start=443`.
>
> The failed command leaves a stopped container with the name `rdpgw`. Remove it with
> `podman rm rdpgw` before you do step 6 again.

## Step 7: Verify that rdpgw started

1. Show the log:

   ```sh
   podman logs rdpgw
   ```

2. Make sure that the log has these lines:

   ```text
   enabling NTLM authentication
   Starting auth server on /tmp/rdpgw-auth.sock
   ```

   Lines that contain `No valid` are normal. rdpgw makes random keys at start. One gateway with
   NTLM authentication does not need fixed keys.

3. Send a request to the gateway:

   ```sh
   curl -i https://gateway.example.com/remoteDesktopGateway/
   ```

   If you use a self-signed certificate, add `--cacert gateway.crt` to the command.

4. Make sure that the response has these lines:

   ```text
   HTTP/1.1 401 Unauthorized
   Www-Authenticate: NTLM
   Www-Authenticate: Negotiate
   ```

   This response tells you that the gateway works and asks the client to sign in.

If the log or the response is different, see [Troubleshooting](troubleshooting.md).

## Step 8: Connect with mstsc on Windows

1. Start Remote Desktop Connection (`mstsc`).
2. Click **Show Options**.
3. On the **General** tab, in **Computer**, type the name of your RDP host, for example
   `rdp-host.example.com`.
4. On the **Advanced** tab, click **Settings**.
5. Click **Use these RD Gateway server settings**.
6. In **Server name**, type the gateway name, for example `gateway.example.com`.
7. In **Logon method**, select **Ask for password (NTLM)**.
8. Clear **Bypass RD Gateway server for local addresses**.
9. Click **OK**, and then click **Connect**.
10. When the client asks for the gateway credentials, type `.\alice` as the user name and type the
    password from Step 4. The `.\` is necessary: without a domain, `mstsc` asks for the gateway
    credentials again and again.
11. When the RDP host asks for its credentials, type the user name and the password of your account
    on the RDP host.

## Step 9: Connect with the Windows App on macOS

Do this step only if you use the Windows App and not `mstsc`.

1. Start the Windows App.
2. Click **+**, and then click **Add PC**.
3. In **PC name**, type the name of your RDP host, for example `rdp-host.example.com`.
4. In **Gateway**, select **Add Gateway**.
5. In **Gateway name**, type the gateway name, for example `gateway.example.com`.
6. In **User account**, add the user name `alice` and the password from Step 4.
7. Click **Add**, and then click **Add** again to save the PC.
8. Double-click the PC.
9. When the RDP host asks for its credentials, type the user name and the password of your account
   on the RDP host.

## Step 10: Verify the connection

1. Show the log:

   ```sh
   podman logs rdpgw
   ```

2. Make sure that the log has lines like these, with your user name and your host name:

   ```text
   User: alice authenticated using NTLM
   Establishing connection to RDP server: rdp-host.example.com:3389
   ```

If the log has `Not allowed to connect to <host> by policy handler`, the client asked for a host that
is not in `Server.Hosts`. Add the host and the port from the message to `Server.Hosts`, then
restart the container with `podman restart rdpgw`.

You now have a working gateway.

## Step 11: Next steps

- Change to an authentication mode for production:
    - [OpenID Connect](openid-authentication.md): users sign in with your IdP in a browser and download
      an RDP file. This mode supports multi-factor authentication through the IdP.
    - [Kerberos](kerberos-authentication.md): domain users sign in with their Windows credentials.
    - [Header authentication](header-authentication.md): an authenticating reverse proxy signs in the
      users.
    - There is a minimal configuration for each mode in the [`examples` directory](https://github.com/bolkedebruin/rdpgw/tree/master/examples).
- Put rdpgw behind a reverse proxy or a load balancer: see [Reverse proxy](reverse-proxy.md).
- Find which client supports which authentication mode: see [Clients](clients.md).
- Learn how rdpgw protects the connection: see [Security model](security-model.md).
- Find all configuration keys: see the [configuration reference](configuration.md).

## Remove the tutorial setup

1. Stop and remove the container:

   ```sh
   podman rm -f rdpgw
   ```

2. Remove the directory:

   ```sh
   rm -rf ~/rdpgw
   ```

   UID 1001 owns two files in the directory. Without `-f`, `rm` asks about each of these files.
