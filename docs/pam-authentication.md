# Configure PAM (local) authentication

With PAM authentication, the client signs in to the gateway with HTTP Basic authentication (a user name and a password).
rdpgw sends the user name and the password to the helper program rdpgw-auth.
rdpgw-auth verifies them with PAM (Pluggable Authentication Modules).
PAM can use local accounts, LDAP, SSSD, Winbind or other modules.

The value in `Server.Authentication` is `local`. The value `basic` has the same effect.

Use this mode when your users have accounts that PAM on the gateway host can verify, and your clients support Basic authentication.
Most clients do not:

- The Windows Remote Desktop client (mstsc) does not support Basic authentication.
    Clients that use the mstsc component, for example RDCMan and mRemoteNG, also do not.
- Clients that use FreeRDP, for example Remmina and KRDC, do not send Basic credentials to a gateway.
- The Windows App on macOS supports Basic authentication.

See [issue #205](https://github.com/bolkedebruin/rdpgw/issues/205) and the [clients reference](clients.md).
For mstsc, use [OpenID Connect](openid-authentication.md) or [Kerberos](kerberos-authentication.md).

## Prerequisites

- A DNS name for the gateway, and a TLS certificate for that name.
    rdpgw does not start with `local` and `Server.Tls: disable`, because the client sends the password.
- The `rdpgw-auth` program on the gateway host.
- The PAM modules for your account source, for example `pam_unix`, `pam_sss` or `pam_winbind`.
- The privileges that the PAM modules need. `pam_unix` can verify the password of another user only when it runs as root.

## Components

![PAM components: client, rdpgw, rdpgw-auth, PAM, passwd or LDAP](images/flow.svg)

rdpgw does not need privileges. It sends the credentials over a Unix socket to rdpgw-auth.
rdpgw-auth runs with the privileges that the PAM modules need.

## Authentication flow

![PAM authentication flow](images/flow-pam.svg)

1. The client sends a request to the gateway. rdpgw answers with `401 Unauthorized` and `WWW-Authenticate: Basic`.
2. The client sends the request again with the user name and the password (Authentication).
3. rdpgw sends the user name and the password to rdpgw-auth over the socket.
4. rdpgw-auth runs the PAM `auth` and `account` steps of the PAM service `rdpgw`.
5. If PAM accepts the user, rdpgw connects the client to the RDP host (connect).

## Configure PAM

Create the file `/etc/pam.d/rdpgw`. The file name is the PAM service name. To use a different name, start rdpgw-auth with `-n <name>`.

Local accounts (`/etc/shadow`). rdpgw-auth must run as root:

```text
auth    required pam_unix.so
account required pam_unix.so
```

SSSD (LDAP, Active Directory or FreeIPA):

```text
auth    required pam_sss.so
account required pam_sss.so
```

Active Directory through Winbind:

```text
auth    required pam_winbind.so
account required pam_winbind.so
```

To add a one-time password, put a module such as `pam_oath` before the password module.
The client sends one password field only. Read the module documentation to find how it handles one field.

Configure the module itself (for example `sssd.conf` or `smb.conf`) as its documentation tells you.

## Configure rdpgw-auth

1. Start rdpgw-auth:

    ```bash
    rdpgw-auth -n rdpgw -s /run/rdpgw/rdpgw-auth.sock --allow-gid 990
    ```

    - `-n`: the PAM service name. The default is `rdpgw`.
    - `-s`: the socket path. The default is `/tmp/rdpgw-auth.sock`.
    - `--allow-gid`, `--allow-uid`: see [Allow rdpgw to use the socket](#allow-rdpgw-to-use-the-socket).

2. To start rdpgw-auth with systemd, create `/etc/systemd/system/rdpgw-auth.service`:

    ```ini
    [Unit]
    Description=rdpgw-auth
    After=network.target

    [Service]
    # root is necessary only for pam_unix with local accounts.
    User=root
    Group=rdpgw
    RuntimeDirectory=rdpgw
    RuntimeDirectoryMode=0750
    ExecStart=/usr/local/bin/rdpgw-auth -n rdpgw -s /run/rdpgw/rdpgw-auth.sock --allow-gid 990
    Restart=always

    [Install]
    WantedBy=multi-user.target
    ```

    Replace `990` with the GID of the group `rdpgw`. To find it, run `getent group rdpgw`.
3. Start the service:

    ```bash
    sudo systemctl daemon-reload
    sudo systemctl enable --now rdpgw-auth
    ```

### Allow rdpgw to use the socket

rdpgw-auth accepts a connection on the socket only from these processes:

- A process with the same UID as rdpgw-auth.
- A process with a UID that you give with `--allow-uid`.
- A process with a primary GID that you give with `--allow-gid`.

rdpgw-auth makes the socket with mode `0660`. The rdpgw process must also have file access to the socket.
For this, give rdpgw-auth and rdpgw the same group, and allow that group with `--allow-gid`.

You can give `--allow-uid` and `--allow-gid` more than one time.

## Configure rdpgw

1. Copy [examples/rdpgw-local.yaml](https://github.com/bolkedebruin/rdpgw/blob/master/examples/rdpgw-local.yaml) to `rdpgw.yaml`.
    Set `AuthSocket` to the socket path of rdpgw-auth. The minimum configuration is:

    ```yaml
    Server:
      Authentication:
        - local
      GatewayAddress: gateway.example.com
      CertFile: /etc/rdpgw/gateway.crt
      KeyFile: /etc/rdpgw/gateway.key
      Hosts:
        - rdp-host.example.com:3389
      AuthSocket: /run/rdpgw/rdpgw-auth.sock
    Caps:
      TokenAuth: false
    ```

2. Set [`Server.AuthSocket`](configuration.md#serverauthsocket) to the socket path of rdpgw-auth (`-s`).
3. Optional: set [`Server.BasicAuthTimeout`](configuration.md#serverbasicauthtimeout).
    It is the time in seconds that rdpgw waits for rdpgw-auth. The default is 5.
4. Set [`Caps.TokenAuth`](configuration.md#capstokenauth) to `false`. Its default value is `true`.
5. Put the RDP hosts in [`Server.Hosts`](configuration.md#serverhosts).
    Use the host name and the port, for example `rdp-host.example.com:3389`.
    The client sends the host name and the port, and rdpgw compares the full value.
6. Run rdpgw with `rdpgw` as its primary group, for example with `Group=rdpgw` in its systemd unit. Then start it.

### Run rdpgw in a container

The container image runs rdpgw and rdpgw-auth as UID 1001.
The image has no accounts for your users, and `pam_unix` cannot read `/etc/shadow` as UID 1001.
Thus rdpgw-auth in the image cannot verify the passwords of your users.

Run rdpgw-auth on the host, and give the socket directory to the container:

1. Start rdpgw-auth on the host, as in [Configure rdpgw-auth](#configure-rdpgw-auth).
2. Mount the socket directory into the container, for example `-v /run/rdpgw:/run/rdpgw`.
    Mount the directory, not the socket file. rdpgw-auth deletes the socket file and makes a new one when it starts.
3. Run the container with the group of the socket, for example `--user 1001:990`.
4. Set `Server.AuthSocket` to `/run/rdpgw/rdpgw-auth.sock`.
5. Do not set the environment variable `RDPGW_SERVER__AUTHENTICATION=local`.
    With this variable, the image starts its own rdpgw-auth.
    Set `Authentication: local` in `rdpgw.yaml` instead.

With rootless podman, rdpgw-auth sees the UID and GID that podman maps on the host.
If rdpgw-auth logs `rejecting connection from uid=`, the log line shows the values that it sees.

## Verify

1. Make sure that PAM accepts a user. Run this command as the user that runs rdpgw-auth:

    ```bash
    pamtester rdpgw alice authenticate acct_mgmt
    ```

2. Start rdpgw-auth. Make sure that its log contains this line:

    ```text
    Starting auth server on /run/rdpgw/rdpgw-auth.sock
    ```

3. Start rdpgw. Make sure that its log contains this line:

    ```text
    enabling basic authentication
    ```

4. Connect with a client. The rdpgw-auth log shows `User: alice authenticated`.
    The rdpgw log shows these lines:

    ```text
    User alice authenticated
    Establishing connection to RDP server: rdp-host.example.com:3389
    Connection established
    ```

## Troubleshoot

For more entries and for the data to collect, see [troubleshooting](troubleshooting.md).
rdpgw and rdpgw-auth have no debug or verbose option. They always write their log to standard error.

### `basicauth=local and tls=disable are mutually exclusive`

rdpgw does not send passwords over a connection without TLS.
Set `Server.Tls` to `auto`, and give rdpgw a certificate.

### `Cannot reach authentication provider` or `Error talking to authentication provider`

rdpgw cannot use the socket of rdpgw-auth.

1. Make sure that rdpgw-auth runs.
2. Make sure that `Server.AuthSocket` and the `-s` option of rdpgw-auth have the same path.
3. Look in the rdpgw-auth log for `rejecting connection from uid=`.
    If you find it, add the UID or GID of rdpgw with `--allow-uid` or `--allow-gid`.
4. Make sure that rdpgw has file access to the socket and its directory.

### `Authentication for user: ... failed due to: ...`

PAM refused the password. Test the PAM configuration with `pamtester`.
If you use `pam_unix`, make sure that rdpgw-auth runs as root.

### `Account authorization for user: ... failed due to ...`

The password is correct, but the PAM `account` step refused the user.
For example, the account is locked or expired.

### The client asks for the password again and again

PAM refused the password, or the client does not support Basic authentication.

1. Look in the rdpgw-auth log for `Authentication for user:` or `Account authorization for user:`.
2. If the log has no entry for the user, see the client list at the top of this page.

## Security notes

- rdpgw-auth answers the question "is this password correct?" for every account that PAM knows.
    Allow only the rdpgw user or group on the socket.
- Every user that PAM accepts can connect to every host in `Server.Hosts`.
    To limit the users, use the PAM `account` step, for example `pam_succeed_if` or `pam_access`.
- To lock accounts after failed sign-in attempts, use a PAM module, for example `pam_faillock`.
- Run rdpgw-auth as root only when a PAM module needs it.

For the full trust model, see the [security model](security-model.md).

## Related pages

- [NTLM authentication](ntlm-authentication.md), which uses the same rdpgw-auth program
- [Clients reference](clients.md)
- [Configuration reference](configuration.md)
