# Configure NTLM authentication

With NTLM, the client signs in to the gateway with a user name and a password.
rdpgw sends the NTLM messages to the helper program rdpgw-auth.
rdpgw-auth verifies the password with a user file. The client does not download an RDP file from rdpgw.

rdpgw-auth can also verify the password with Microsoft Active Directory, and then it keeps no passwords.
For that backend, see [NTLM with Active Directory (winbind)](ntlm-winbind.md). This page is for the user file.

Use this mode only for clients that cannot use Kerberos or OpenID Connect.
Examples are the Windows App on macOS, iOS and Android, and Windows clients outside a domain.
The Windows Remote Desktop client (mstsc) and the Windows App support NTLM.
For other clients, see the [clients reference](clients.md).

You cannot enable `ntlm` and `kerberos` together. Both use the `Negotiate` scheme, so rdpgw does not start with both.

## NTLM is deprecated

Microsoft deprecated all versions of NTLM, including NTLMv2, in June 2024.
Windows 11 24H2 and Windows Server 2025 do not contain NTLMv1.
Microsoft plans to disable NTLM by default in a later Windows release.

NTLMv2 still works today. rdpgw keeps NTLMv2 for clients that cannot use Kerberos,
such as the Windows App on macOS, iOS and Android, and Windows clients outside a domain.
rdpgw maintains NTLM only for compatibility and does not plan new NTLM features.
Where your clients can use them, use [Kerberos](kerberos-authentication.md) with the KDC proxy,
or [OpenID Connect](openid-authentication.md).

## Limits of this mode

- With the user file, rdpgw-auth keeps the passwords in plain text. The NTLMv2 protocol needs the password on the server side.
- With the user file, rdpgw-auth has its own user list. It does not use PAM.
    To use the accounts of Active Directory, see [NTLM with Active Directory (winbind)](ntlm-winbind.md).
- NTLM needs the NTLM requests of a client on one connection from the proxy to rdpgw.
    NTLM does not work behind nginx (`http` mode), Caddy or Traefik.
    It works with HAProxy `mode http` and with TCP or TLS passthrough.
    See [reverse proxy](reverse-proxy.md) before you put a proxy in front of rdpgw.

## Prerequisites

- A DNS name for the gateway, and a TLS certificate for that name. mstsc needs a certificate that it trusts.
- The `rdpgw-auth` program. It is in the container image at `/opt/rdpgw/rdpgw-auth`.
- A list of user names and passwords for the gateway.

## Authentication flow

1. The client sends a request to the gateway without credentials.
2. rdpgw answers with `401 Unauthorized`. The answer offers `WWW-Authenticate: NTLM` and `WWW-Authenticate: Negotiate`.
    To the Windows App (WebSocket subprotocol `binary`), rdpgw offers only `NTLM`.
3. The client sends an NTLM NEGOTIATE message.
    rdpgw sends it to rdpgw-auth. The session key is the address and port of the TCP connection to rdpgw.
    Behind a proxy, this is the address and port of the proxy connection.
4. rdpgw-auth makes a CHALLENGE message. rdpgw sends it to the client in a `401` answer.
5. The client sends an NTLM AUTHENTICATE message on the same connection.
    rdpgw-auth verifies the NTLMv2 response with the password of the user in its user file.
6. If the password is correct, rdpgw connects the client to the RDP host.

A handshake belongs to the client connection on which it started.
rdpgw-auth deletes the state of a handshake after each AUTHENTICATE message, also after a failed sign-in.
It also deletes the state when the client connection closes, and when the AUTHENTICATE message does not arrive in 5 seconds.
A client that tries again starts a new handshake.

## Configure rdpgw-auth

1. Copy [examples/rdpgw-auth-ntlm.yaml](https://github.com/bolkedebruin/rdpgw/blob/master/examples/rdpgw-auth-ntlm.yaml) to `rdpgw-auth.yaml`. Add your users:

    ```yaml
    Users:
      - Username: alice
        Password: REPLACE-ME-password-for-alice
      - Username: bob
        Password: REPLACE-ME-password-for-bob
    ```

    User names are case-sensitive. rdpgw-auth ignores the domain that the user types.
    Write the key as `Users`, with a capital U. rdpgw-auth ignores the key `users`.
    A user with an empty password cannot sign in.
2. Let only the user that runs rdpgw-auth read the file:

    ```bash
    chmod 600 rdpgw-auth.yaml
    ```

3. Start rdpgw-auth:

    ```bash
    rdpgw-auth -c /etc/rdpgw/rdpgw-auth.yaml -s /tmp/rdpgw-auth.sock
    ```

    Without `-c`, rdpgw-auth reads `rdpgw-auth.yaml` in the current directory.
    Without `-s`, it uses `/tmp/rdpgw-auth.sock`.
4. If rdpgw runs as a different user than rdpgw-auth, allow that user to use the socket.
    Add `--allow-uid <uid>` or `--allow-gid <gid>`. See [Allow rdpgw to use the socket](pam-authentication.md#allow-rdpgw-to-use-the-socket).

To add, change or delete a user, edit the file and restart rdpgw-auth.

During the handshake, rdpgw-auth identifies itself with its host name and the workgroup `WORKGROUP`.
Current Windows clients reject a handshake without these names.
rdpgw-auth does not use these names to verify passwords.

## Configure rdpgw

1. Copy [examples/rdpgw-ntlm.yaml](https://github.com/bolkedebruin/rdpgw/blob/master/examples/rdpgw-ntlm.yaml) to `rdpgw.yaml`.
    The minimum configuration is:

    ```yaml
    Server:
      Authentication:
        - ntlm
      GatewayAddress: gateway.example.com
      CertFile: /etc/rdpgw/gateway.crt
      KeyFile: /etc/rdpgw/gateway.key
      Hosts:
        - rdp-host.example.com:3389
      AuthSocket: /tmp/rdpgw-auth.sock
    Caps:
      TokenAuth: false
    ```

2. Set [`Server.AuthSocket`](configuration.md#serverauthsocket) to the socket path of rdpgw-auth (`-s`).
3. Set [`Caps.TokenAuth`](configuration.md#capstokenauth) to `false`. Its default value is `true`.
4. Put the RDP hosts in [`Server.Hosts`](configuration.md#serverhosts).
    Use the host name and the port, for example `rdp-host.example.com:3389`.
    The client sends the host name and the port, and rdpgw compares the full value.
5. Start rdpgw.

### Run rdpgw and rdpgw-auth in containers

The container image starts rdpgw-auth only for `local` authentication.
For NTLM, run rdpgw-auth in a second container from the same image.
Share `/tmp` between the two containers, because the default socket path is `/tmp/rdpgw-auth.sock`.
Both containers run as UID 1001, so rdpgw-auth accepts the connections from rdpgw.

```yaml
services:
  rdpgw-auth:
    image: bolkedebruin/rdpgw:latest
    entrypoint: ["/opt/rdpgw/rdpgw-auth", "-c", "/etc/rdpgw/rdpgw-auth.yaml"]
    volumes:
      - ./rdpgw-auth.yaml:/etc/rdpgw/rdpgw-auth.yaml:ro
      - auth-socket:/tmp
  rdpgw:
    image: bolkedebruin/rdpgw:latest
    ports:
      - "443:443"
    volumes:
      - ./rdpgw.yaml:/opt/rdpgw/rdpgw.yaml:ro
      - ./gateway.crt:/etc/rdpgw/gateway.crt:ro
      - ./gateway.key:/etc/rdpgw/gateway.key:ro
      - auth-socket:/tmp
    depends_on:
      - rdpgw-auth
volumes:
  auth-socket:
```

- rdpgw reads `rdpgw.yaml` from its working directory `/opt/rdpgw`.
- UID 1001 must be able to read the mounted files.
- Mount a directory for the socket, not the socket file. rdpgw-auth deletes the socket file and makes a new one when it starts.

## Configure the client

rdpgw does not make RDP files in this mode. Configure the gateway in the client, or give the users an RDP file.

1. Set the gateway server name to `gateway.example.com`. Use the DNS name, not an IP address.
2. Set the RDP host name to a value from `Server.Hosts`, for example `rdp-host.example.com`.
3. Sign in with a user name and a password from `rdpgw-auth.yaml`.
    mstsc connects only if you save the gateway credentials, or if you type a domain, for example `.\alice`.

## Verify

1. Start rdpgw-auth. Make sure that its log contains this line:

    ```text
    Starting auth server on /tmp/rdpgw-auth.sock
    ```

2. Start rdpgw. Make sure that its log contains this line:

    ```text
    enabling NTLM authentication
    ```

3. Connect with a client. The rdpgw-auth log shows these lines:

    ```text
    [192.0.2.10:51234] Sending NTLM challenge
    [192.0.2.10:51234] User: alice authenticated using NTLM
    ```

4. The rdpgw log shows these lines:

    ```text
    NTLM: User alice authenticated
    Establishing connection to RDP server: rdp-host.example.com:3389
    Connection established
    ```

## Troubleshoot

For more entries and for the data to collect, see [troubleshooting](troubleshooting.md).
rdpgw and rdpgw-auth have no debug or verbose option. They always write their log to standard error.

### `Cannot reach authentication provider` or `Error talking to authentication provider`

rdpgw cannot use the socket of rdpgw-auth.

1. Make sure that rdpgw-auth runs.
2. Make sure that `Server.AuthSocket` and the `-s` option of rdpgw-auth have the same path.
3. Look in the rdpgw-auth log for `rejecting connection from uid=`.
    If you find it, add the UID or GID of rdpgw with `--allow-uid` or `--allow-gid`.

### `NTLM: unknown username specified`

The user name is not in `rdpgw-auth.yaml`. User names are case-sensitive.

### `Failed to process NTLM authenticate message`

The password is not correct, or the client did not send an NTLMv2 response.

### `New NTLM auth sequence should start with negotioate request`

rdpgw-auth received an AUTHENTICATE message for a session without a NEGOTIATE message.
The usual cause is a reverse proxy that sends the messages of one client on different connections to rdpgw.
Use a proxy that keeps one connection to rdpgw for each client connection. See [reverse proxy](reverse-proxy.md).

The text `negotioate` is the exact text in the log.

### `the remote server does not support the required NTLM features`

The Windows App shows this message. Upgrade rdpgw and rdpgw-auth to 3.1.0 or later.
Earlier versions offered connectionless (datagram) NTLM, and rejected the empty LM response of the Windows App.

### Sign-in fails after Windows updates

Clients that negotiate signing reject a handshake without server names since the November 2026 Windows updates.
Upgrade rdpgw and rdpgw-auth to 3.1.0 or later. Earlier versions sent empty server names.

## Security notes

- rdpgw-auth keeps the passwords in plain text. Anyone who can read `rdpgw-auth.yaml` has all passwords.
    Do not use these passwords for other systems.
- Every user in `rdpgw-auth.yaml` can connect to every host in `Server.Hosts`.
- rdpgw-auth accepts socket connections only from its own UID and from the UIDs and GIDs that you allow.
    Allow only the user that runs rdpgw.
- NTLM does not protect against a man-in-the-middle by itself. The TLS connection to the gateway does.
    Use a certificate that the clients verify.

For the full trust model, see the [security model](security-model.md).

## Related pages

- [NTLM with Active Directory (winbind)](ntlm-winbind.md), which verifies the passwords with a domain controller
- [Kerberos authentication](kerberos-authentication.md), the preferred mode for domain clients
- [PAM authentication](pam-authentication.md), which uses the same rdpgw-auth program
- [Reverse proxy](reverse-proxy.md)
- [Clients reference](clients.md)
