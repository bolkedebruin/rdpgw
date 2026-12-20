# Configure NTLM authentication with Active Directory (winbind)

This guide configures rdpgw-auth to verify NTLM sign-ins with Microsoft Active Directory.
rdpgw-auth has two NTLM backends. You select one with [`Ntlm.Backend`](configuration.md#ntlmbackend):

- `file` (the default): rdpgw-auth verifies the password with its user file. See [NTLM authentication](ntlm-authentication.md).
- `winbind`: rdpgw-auth gives the NTLM handshake to the Samba program `ntlm_auth`, and a domain controller verifies the password.
    rdpgw-auth keeps no passwords.

Use the winbind backend when your users have accounts in Active Directory and your clients cannot use [Kerberos](kerberos-authentication.md).
The clients do not need to be members of the domain.
Microsoft deprecated NTLM. Read [NTLM is deprecated](ntlm-authentication.md#ntlm-is-deprecated) first.

The configuration of rdpgw and of the clients is the same for the two backends.
Do the steps in [Configure rdpgw](ntlm-authentication.md#configure-rdpgw) and [Configure the client](ntlm-authentication.md#configure-the-client).
The limits for a [reverse proxy](reverse-proxy.md#ntlm-behind-a-proxy) are also the same.

## Limits of this mode

- The computer that runs rdpgw-auth must be a member of the domain and must run `winbindd`.
    NTLM does not send the password to the gateway, so rdpgw-auth cannot verify a sign-in with an LDAP bind.
- The default container image of rdpgw does not contain Samba.
    To use containers, see [Run rdpgw-auth and winbindd in containers](#run-rdpgw-auth-and-winbindd-in-containers).
- rdpgw-auth does not check the channel binding of a sign-in, so it does not protect against NTLM relay.
    See [Security notes](#security-notes).
- rdpgw-auth refuses NTLMv1, anonymous sign-ins and machine accounts (names that end in `$`).
    The settings of Samba and of the domain do not change this.
- rdpgw-auth accepts only NTLM messages. For Kerberos, see [Kerberos authentication](kerberos-authentication.md).
- Each failed sign-in counts for the account lockout policy of the domain.

## Prerequisites

- A Linux computer for rdpgw-auth that can connect to a domain controller.
- An account that can join a computer to the domain.
- A fully qualified host name for that computer, for example `gw.example.com`.
- A group in Active Directory for the users who can use the gateway, for example `RDP Users`.
- The prerequisites of [NTLM authentication](ntlm-authentication.md#prerequisites) for rdpgw.

## Authentication flow

The flow between the client and rdpgw is the same as in [NTLM authentication](ntlm-authentication.md#authentication-flow).
Only the work of rdpgw-auth is different:

1. For each handshake, rdpgw-auth starts one `ntlm_auth` process with `--helper-protocol=squid-2.5-ntlmssp`.
2. rdpgw-auth sends the NEGOTIATE message of the client to `ntlm_auth`. `ntlm_auth` makes the CHALLENGE message.
3. rdpgw-auth sends the AUTHENTICATE message of the client to `ntlm_auth`.
4. `ntlm_auth` asks `winbindd`. `winbindd` sends the response to a domain controller, and the domain controller verifies it.
5. `ntlm_auth` reports the result and the user name. rdpgw-auth stops the process.

rdpgw and rdpgw-auth do not get the password or the password hash of the user.

## Join the computer to the domain

The commands are for Debian and Ubuntu. Replace `EXAMPLE` and `example.com` with your domain.

1. Install winbind and the Samba tools:

    ```bash
    sudo apt install winbind samba-common-bin krb5-user
    ```

2. Make sure that `hostname -f` prints the fully qualified host name:

    ```bash
    hostname -f
    ```

    Samba puts this name in the CHALLENGE message. Current Windows clients reject a CHALLENGE message with empty server names.
3. Write `/etc/samba/smb.conf` for a domain member. This is a minimum example:

    ```ini
    [global]
        security = ads
        realm = EXAMPLE.COM
        workgroup = EXAMPLE
        winbind use default domain = yes
        idmap config * : backend = tdb
        idmap config * : range = 3000-7999
        idmap config EXAMPLE : backend = rid
        idmap config EXAMPLE : range = 10000-999999
    ```

    Do not set `winbind separator`. rdpgw-auth reads only the default separator `\`.
4. Join the domain and start winbind:

    ```bash
    sudo net ads join -U Administrator
    sudo systemctl enable --now winbind
    ```

5. Make sure that the trust with the domain is correct:

    ```bash
    wbinfo -t
    ```

6. Add the user that runs rdpgw-auth to the group `winbindd_priv`. In this example, the user is `rdpgw`:

    ```bash
    sudo usermod -aG winbindd_priv rdpgw
    ```

    `ntlm_auth` needs access to `/var/lib/samba/winbindd_privileged`. On Debian and Ubuntu, this directory belongs to that group.
7. Make sure that `ntlm_auth` accepts a member of your group. The command asks for the password:

    ```bash
    ntlm_auth --username=alice --require-membership-of='EXAMPLE\RDP Users'
    ```

    The answer starts with `NT_STATUS_OK`.

## Configure rdpgw-auth

1. Write `rdpgw-auth.yaml`:

    ```yaml
    Ntlm:
      Backend: winbind
      Winbind:
        RequireMembershipOf: "EXAMPLE\\RDP Users"
    ```

    Write the key as `Ntlm`, with a capital N. rdpgw-auth ignores the key `ntlm` and then uses the `file` backend.
2. Set [`Ntlm.Winbind.RequireMembershipOf`](configuration.md#ntlmwinbindrequiremembershipof) to your group.
    Write `DOMAIN\Group` or the SID of the group. In YAML, write the backslash two times in double quotation marks.
    To find the SID, run `wbinfo -n 'EXAMPLE\RDP Users'`.
3. If `winbind use default domain` is `no`, or if users of a trusted domain must sign in, set
    [`Ntlm.Winbind.AllowedDomains`](configuration.md#ntlmwinbindalloweddomains). See [User names](#user-names).
4. If `ntlm_auth` is not at `/usr/bin/ntlm_auth`, set [`Ntlm.Winbind.NtlmAuthPath`](configuration.md#ntlmwinbindntlmauthpath).
5. If systemd starts rdpgw-auth, add these lines to the unit:

    ```ini
    [Unit]
    After=network.target winbind.service
    Wants=winbind.service

    [Service]
    SupplementaryGroups=winbindd_priv
    ```

6. Start rdpgw-auth. For the options, see [Configure rdpgw-auth](ntlm-authentication.md#configure-rdpgw-auth).

For all keys and their defaults, see the [`Ntlm` section of the configuration reference](configuration.md#ntlmbackend).
rdpgw-auth ignores the `Users` list with the winbind backend.

### The check of the group at startup

`ntlm_auth` starts with a group that does not exist, and then refuses each sign-in.
Thus rdpgw-auth checks `Ntlm.Winbind.RequireMembershipOf` when it starts:

- rdpgw-auth does not start when the value is empty, or when it is not a SID (`S-1-...`) or `DOMAIN\Group`.
    It refuses `RDP Users`, `EXAMPLE/RDP Users` and `group@example.com`.
- `ntlm_auth` reads each value that starts with `S-` as a SID. If the name of the domain starts with `S-`, write the SID of the group.
- rdpgw-auth asks winbind for the group with the `wbinfo` program in the directory of `ntlm_auth`.
    rdpgw-auth does not start when winbind answers that the group does not exist.
- rdpgw-auth logs a warning and starts when it cannot ask winbind.
    Examples are a computer without `wbinfo`, a `winbindd` that does not run, and a domain controller that does not answer.
    The first sign-in then shows if the value is correct.
- rdpgw-auth logs a warning and starts when the value is a user. Then only that user can sign in.

rdpgw-auth does the check one time. If you delete the group or change its name, sign-ins fail until you correct the value.

## Run rdpgw-auth and winbindd in containers

The container image of rdpgw does not contain Samba. Make an image that adds Samba to it, and start two containers from your image:

- One container runs `winbindd` as root. It keeps the connection to the domain.
- One container runs rdpgw-auth as UID 1001. rdpgw-auth starts `ntlm_auth`, and `ntlm_auth` connects to `winbindd` through two shared volumes.

rdpgw runs in a third container, from the image of rdpgw. The computer that runs the containers does not need Samba.

1. Write a `Dockerfile`:

    ```dockerfile
    FROM bolkedebruin/rdpgw:latest
    USER 0
    RUN apk add --no-cache samba-winbind-clients samba-winbind samba-common-tools && \
        addgroup -g 1002 winbindd_priv && \
        addgroup rdpgw winbindd_priv
    USER 1001
    ```

    - Use a tag of rdpgw that contains the winbind backend: `latest`, or a release after `v3.1.5`.
    - `samba-winbind-clients` contains `ntlm_auth` and `wbinfo`. rdpgw-auth needs only this package.
    - `samba-winbind` contains `winbindd`, and `samba-common-tools` contains `net` for the domain join.
    - The directory of the privileged pipe belongs to the group `winbindd_priv`.
        Set the GID of this group with `-g`. The example uses 1002. Without `-g`, the number changes with the versions of Alpine Linux and Samba.

2. Build the image. Use `docker` or `podman`:

    ```sh
    docker build -t rdpgw-winbind .
    ```

3. Write `smb.conf` as in step 3 of [Join the computer to the domain](#join-the-computer-to-the-domain).
4. Write `rdpgw-auth.yaml` as in [Configure rdpgw-auth](#configure-rdpgw-auth), and `rdpgw.yaml` as in [Configure rdpgw](ntlm-authentication.md#configure-rdpgw).
    In `rdpgw.yaml`, set `Server.Port: 9443`. rdpgw runs as UID 1001, and Podman does not let this user open a port below 1024 in the container.
    The compose file connects port 443 of the computer to port 9443.
5. Write `compose.yaml`. Replace `gw.example.com` with the host name of the gateway in the domain.
    Replace `192.0.2.10` with the address of a DNS server of the domain:

    ```yaml
    services:
      winbindd:
        image: rdpgw-winbind
        user: "0"
        entrypoint:
          - /bin/sh
          - -c
          - |
            mkdir -p /run/samba/winbindd /var/lib/samba/winbindd_privileged
            chown root:winbindd_priv /var/lib/samba/winbindd_privileged
            chmod 0750 /var/lib/samba/winbindd_privileged
            exec winbindd --foreground --no-process-group --debug-stdout
        hostname: gw.example.com
        dns: 192.0.2.10
        restart: unless-stopped
        volumes:
          - ./smb.conf:/etc/samba/smb.conf:ro
          - samba-state:/var/lib/samba
          - winbindd-pipe:/run/samba/winbindd
          - winbindd-privileged:/var/lib/samba/winbindd_privileged
        healthcheck:
          test: ["CMD", "wbinfo", "-p"]
          interval: 10s
      rdpgw-auth:
        image: rdpgw-winbind
        entrypoint: ["/opt/rdpgw/rdpgw-auth", "-c", "/etc/rdpgw/rdpgw-auth.yaml"]
        hostname: gw.example.com
        restart: unless-stopped
        volumes:
          - ./smb.conf:/etc/samba/smb.conf:ro
          - ./rdpgw-auth.yaml:/etc/rdpgw/rdpgw-auth.yaml:ro
          - winbindd-pipe:/run/samba/winbindd
          - winbindd-privileged:/var/lib/samba/winbindd_privileged
          - auth-socket:/tmp
        depends_on:
          winbindd:
            condition: service_healthy
      rdpgw:
        image: bolkedebruin/rdpgw:latest
        ports:
          - "443:9443"
        volumes:
          - ./rdpgw.yaml:/opt/rdpgw/rdpgw.yaml:ro
          - ./gateway.crt:/etc/rdpgw/gateway.crt:ro
          - ./gateway.key:/etc/rdpgw/gateway.key:ro
          - auth-socket:/tmp
        depends_on:
          - rdpgw-auth
    volumes:
      samba-state:
      winbindd-pipe:
      winbindd-privileged:
      auth-socket:
    ```

6. Join the domain. The command asks for the password of the account:

    ```sh
    docker compose run --rm --entrypoint net winbindd ads join --no-dns-updates -U Administrator
    ```

    Do this step one time. The volume `samba-state` keeps the machine account.
7. Start the containers:

    ```sh
    docker compose up -d
    ```

8. Make sure that the rdpgw-auth container can use the trust with the domain:

    ```sh
    docker compose exec rdpgw-auth wbinfo -t
    ```

The `winbindd` container starts as root, because `winbindd` needs root. Its entry point does these steps:

1. It makes the directories of the two pipes, `/run/samba/winbindd` and `/var/lib/samba/winbindd_privileged`.
2. It gives the directory of the privileged pipe to `root` and the group `winbindd_priv`, with mode `0750`.
    `winbindd` requires this owner and mode. The group gives `ntlm_auth` in the rdpgw-auth container access.
3. It starts `winbindd` in the foreground. When `winbindd` stops, the container stops, and the container engine starts it again.

Obey these rules:

- Use the same version of Samba in the two containers. The easy way is to start the two containers from the same image.
    `ntlm_auth` and `winbindd` speak an internal protocol that changes between releases of Samba.
    `ntlm_auth` does not connect to a `winbindd` with a different version of this protocol.
- The group `winbindd_priv` must have the same GID in the two containers. If the GIDs are different, all sign-ins fail,
    and rdpgw-auth writes [`ntlm_auth reported a broken helper state`](#ntlm_auth-reported-a-broken-helper-state).
- Give the two containers the same `smb.conf` and the same host name.
    `ntlm_auth` in the rdpgw-auth container makes the CHALLENGE message from them. Without `smb.conf`, all sign-ins fail.
- Mount the volumes `winbindd-pipe` and `winbindd-privileged` at the same paths in the two containers.
- Mount the volume `winbindd-privileged` only in these two containers.
    A program that can open the pipe in this volume can ask `winbindd` to verify NTLM responses.
- Keep the volume `samba-state` secret, and do not delete it. It contains the password of the machine account.
    If you delete it, do step 6 again.
- UID 1001 must be able to read `smb.conf` and `rdpgw-auth.yaml`.

While `winbindd` starts again, sign-ins fail, and rdpgw-auth writes `rejected by winbind: NT_STATUS_INVALID_PARAMETER`.
You do not need to start rdpgw-auth again.

On Alpine Linux, `ntlm_auth --username` prints a line that ends in `(0x0)` for a correct sign-in, without the text `NT_STATUS_OK`.

## Verify

1. Start rdpgw-auth. Make sure that its log contains these lines:

    ```text
    NTLM: using winbind backend (/usr/bin/ntlm_auth)
    winbind: RequireMembershipOf "EXAMPLE\\RDP Users" resolves to "S-1-5-21-1111111111-2222222222-3333333333-1103 SID_DOM_GROUP (2)"
    Starting auth server on /tmp/rdpgw-auth.sock
    ```

2. Start rdpgw and connect with a client. Sign in as a member of the group, for example `EXAMPLE\alice` or `alice@example.com`.
3. Make sure that the rdpgw-auth log contains these lines:

    ```text
    [192.0.2.10:51234] Sending NTLM challenge
    [192.0.2.10:51234] User: alice authenticated using NTLM
    ```

4. Make sure that the rdpgw-auth log does not contain `the CHALLENGE of ntlm_auth has no`.

## User names

`ntlm_auth` reports the user name that winbind uses. rdpgw-auth sends this name to rdpgw.
rdpgw uses it to select the RDP host and in its log.

- With `winbind use default domain = yes`, winbind reports the users of its own domain without a domain, for example `alice`.
    rdpgw-auth always accepts these names.
- winbind reports the users of other domains as `DOMAIN\user`, for example `OTHER\alice`.
    With `winbind use default domain = no`, it reports all users in this form.
    rdpgw-auth accepts such a user only if `Ntlm.Winbind.AllowedDomains` contains the domain. rdpgw then gets `alice`.

With `winbind use default domain = no` and an empty `Ntlm.Winbind.AllowedDomains`, no user can sign in.

Add a domain to `Ntlm.Winbind.AllowedDomains` only if its user names are different from the names in the other domains that you accept.
`OTHER\alice` and the `alice` of your own domain are the same user for rdpgw.

winbind can change the case of a name. Samba 4.22 reports all user names in lower case, so `Alice` signs in as `alice`.
Remember this when you compare user names, for example in [`Server.Hosts`](configuration.md#serverhosts) with `{{ preferred_username }}`.

## Limits on handshakes

Each handshake in progress uses one `ntlm_auth` process. rdpgw-auth stops the process when one of these events occurs:

- The handshake is complete, or it fails.
- The client connection to rdpgw closes. rdpgw tells rdpgw-auth when this occurs.
- The AUTHENTICATE message does not arrive in 5 seconds. Clients send it immediately after the CHALLENGE message.
- The client sends a new NEGOTIATE message on the same connection.

[`Ntlm.Winbind.MaxHelpers`](configuration.md#ntlmwinbindmaxhelpers) is the maximum number of handshakes in progress for all clients together.
Above this number, a new handshake fails immediately and the client gets `500`.
A person who can connect to rdpgw can keep that number of handshakes open, and then no other user can sign in.
Limit the number of connections for each client address at a firewall or a reverse proxy in front of rdpgw.

[`Ntlm.Winbind.Timeout`](configuration.md#ntlmwinbindtimeout) is the time that rdpgw-auth waits for each answer of `ntlm_auth`.
rdpgw waits for rdpgw-auth for the time in [`Server.BasicAuthTimeout`](configuration.md#serverbasicauthtimeout).
Keep `Ntlm.Winbind.Timeout` below `Server.BasicAuthTimeout`. Then the rdpgw-auth log shows the cause of a slow sign-in.
The defaults are 4 seconds and 5 seconds. If the domain controller is slow, increase the two values.

If a reverse proxy keeps its connections to rdpgw open, rdpgw does not see that a client closed its connection.
Then only the limit of 5 seconds stops a handshake that the client did not complete.

## Troubleshoot

For more entries and for the data to collect, see [troubleshooting](troubleshooting.md).
rdpgw-auth writes the user and the domain that the client sent, not the name that winbind reports.
rdpgw-auth writes each line that `ntlm_auth` writes to standard error with the prefix `ntlm_auth:`.

### `rejected by winbind: NT_STATUS_LOGON_FAILURE`

Cause: the password is not correct, the account does not exist, or the user is not a member of the group in `Ntlm.Winbind.RequireMembershipOf`.
Samba reports the three causes with the same status.

Fix:

1. Run `ntlm_auth --username=<user> --require-membership-of='<group>'` on the computer of rdpgw-auth.
2. If the command fails with the correct password, add the user to the group in Active Directory.

Verify: rdpgw-auth writes `[<session>] User: <name> authenticated using NTLM`.

### `rejected by winbind: NT_STATUS_INVALID_PARAMETER`

Cause: `ntlm_auth` cannot find the group in `Ntlm.Winbind.RequireMembershipOf`. All sign-ins fail.
`winbindd` does not run, a person deleted the group or changed its name after rdpgw-auth started, or `smb.conf` sets `winbind separator`.

Fix:

1. Make sure that `winbindd` runs.
2. Run `wbinfo -n 'DOMAIN\Group'` or `wbinfo -s <SID>` with the value of `Ntlm.Winbind.RequireMembershipOf`.
3. If the command fails, correct the value and start rdpgw-auth again.
4. Delete `winbind separator` from `smb.conf`.

Verify: rdpgw-auth writes `[<session>] User: <name> authenticated using NTLM`.

### `rejected by winbind:` with an account status

The domain controller refused the account. The status gives the cause:

| Status | Cause |
|---|---|
| `NT_STATUS_ACCOUNT_DISABLED` | The account is disabled in Active Directory. |
| `NT_STATUS_ACCOUNT_EXPIRED` | The account expired in Active Directory. |
| `NT_STATUS_ACCOUNT_LOCKED_OUT` | The lockout policy of the domain locked the account. |
| `NT_STATUS_PASSWORD_EXPIRED`, `NT_STATUS_PASSWORD_MUST_CHANGE` | The user must change the password, for example on a computer of the domain. |

Fix: correct the account in Active Directory.

### `rejected: anonymous logon`

Cause: the client sent no user name or no NT response. rdpgw-auth did not send the sign-in to the domain controller.

Fix: type a user name and a password in the client.

### `rejected: NTLMv1 response`

Cause: the client answered with NTLMv1. rdpgw-auth did not send the sign-in to the domain controller.

Fix: let the client use NTLMv2. On Windows, set the policy "Network security: LAN Manager authentication level" to level 3 or higher. Level 3 is the default.

### `rejected: machine account` or `reported by winbind is a machine account`

Cause: the sign-in was for an account with a name that ends in `$`. rdpgw-auth refuses these accounts.
With the first text, rdpgw-auth did not send the sign-in to the domain controller.
With the second text, the domain controller accepted the sign-in and rdpgw-auth then refused it.

Fix: sign in with a user account.

### `which is not in AllowedDomains`

Cause: winbind reported the user as `DOMAIN\user`, and `Ntlm.Winbind.AllowedDomains` does not contain that domain.

Fix: read [User names](#user-names). Then add the domain to `Ntlm.Winbind.AllowedDomains`, or set `winbind use default domain = yes`.

### `is not a valid account name`

Cause: winbind reported a name in a form that rdpgw-auth does not accept.
The usual cause is `DOMAIN+user`, because `smb.conf` sets `winbind separator`.

Fix: delete `winbind separator` from `smb.conf` and start winbind again.

### `too many concurrent NTLM handshakes`

Cause: the number of handshakes in progress is `Ntlm.Winbind.MaxHelpers`. The client gets `500`.

Fix:

1. Limit the number of connections for each client address in front of rdpgw.
2. If the users of the gateway cause the load, increase `Ntlm.Winbind.MaxHelpers`.

See [Limits on handshakes](#limits-on-handshakes).

### `ntlm_auth reported a broken helper state`

Cause: `ntlm_auth` cannot use winbind. The client gets `500`. The text frequently ends with `NT_STATUS_UNSUCCESSFUL`.

Fix:

1. Make sure that `winbindd` runs.
2. Run `wbinfo -t`. If it fails, join the domain again.
3. Make sure that the user of rdpgw-auth is a member of the group `winbindd_priv`. Start rdpgw-auth again after you add the user.

Verify: rdpgw-auth writes `[<session>] User: <name> authenticated using NTLM`.

### `ntlm_auth did not answer within`

Cause: `ntlm_auth` did not answer in the time of `Ntlm.Winbind.Timeout`. The domain controller is slow, or winbind cannot connect to it.

Fix:

1. Run `wbinfo -P` to make sure that winbind can connect to a domain controller.
2. If the domain controller is slow, increase `Ntlm.Winbind.Timeout` and `Server.BasicAuthTimeout`.

### `Ntlm.Winbind.RequireMembershipOf must be set` or `is neither a SID (S-1-...) nor DOMAIN\Group`

rdpgw-auth does not start. The line starts with `Invalid configuration:`.

Fix: write the group as `DOMAIN\Group` (`"EXAMPLE\\RDP Users"` in YAML) or write its SID.
See [The check of the group at startup](#the-check-of-the-group-at-startup).

### `winbind does not know RequireMembershipOf`

rdpgw-auth does not start. winbind answered that the group or the SID does not exist.

Fix: run `wbinfo -n 'DOMAIN\Group'` or `wbinfo -s <SID>` and correct the value.
A frequent cause is too many backslashes in the YAML value.

### `warning: cannot check RequireMembershipOf`

rdpgw-auth starts, but it did not check the group.
`wbinfo` is not in the directory of `ntlm_auth`, `winbindd` does not run, or the domain controller did not answer.

Fix: make sure that `winbindd` runs before rdpgw-auth starts. See the systemd lines in [Configure rdpgw-auth](#configure-rdpgw-auth).

### `warning: RequireMembershipOf ... is a user, not a group`

rdpgw-auth starts. Only that user can sign in.

Fix: set `Ntlm.Winbind.RequireMembershipOf` to a group.

### `warning: the CHALLENGE of ntlm_auth has no MsvAvDnsDomainName`

Cause: the computer has no fully qualified host name, so the DNS names in the CHALLENGE message are empty.
Windows clients can refuse the handshake. The text can also name `MsvAvDnsComputerName`.
rdpgw-auth writes this warning one time.

Fix: set the host name so that `hostname -f` prints the fully qualified name. Then start winbind and rdpgw-auth again.

### `Ntlm.Winbind.NtlmAuthPath ... is not usable`, `is not a regular file` or `is not executable`

rdpgw-auth does not start. `ntlm_auth` is not at the path, or the path is not a file that rdpgw-auth can execute.

Fix: install Samba, or set `Ntlm.Winbind.NtlmAuthPath` to the path of `ntlm_auth`.

## Security notes

- **NTLM relay.** rdpgw-auth does not do Extended Protection for Authentication (EPA).
    It does not check the channel binding or the target name in the NTLM response, so a sign-in is not bound to its TLS connection.
    An attacker can make the computer of a user start an NTLM sign-in to the attacker's server.
    The attacker can then relay that sign-in to the gateway.
    The attacker then has a gateway session as that user, without the password.
    With this session, the attacker can connect to the RDP hosts of that user, but is not signed in to them.
- To decrease the effect of a relayed sign-in:
    - Put only the users who need the gateway in the group of `Ntlm.Winbind.RequireMembershipOf`. Keep administrator accounts out of it.
    - Require Network Level Authentication on the RDP hosts.
    - Put only the necessary RDP hosts in `Server.Hosts`.
    - Limit who can connect to the gateway, for example with a VPN or a list of permitted IP addresses.
    - On the computers of the users, restrict outgoing NTLM to the servers that need it.
        The policy is "Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers".
- Members of the Active Directory group Protected Users cannot sign in with NTLM. They cannot use this backend.
- If NTLM relay is not acceptable, use [Kerberos](kerberos-authentication.md) or [OpenID Connect](openid-authentication.md).
- **Account lockout and password guesses.** A domain controller checks each sign-in that rdpgw-auth sends.
    Each failed sign-in counts for the lockout policy of the domain, also for users who are not in the group.
    The domain controller checks the password before winbind checks the group.
    A person who can connect to the gateway can thus try passwords for each domain account, or lock accounts.
    Limit the rate of sign-ins in front of the gateway, and monitor the rdpgw-auth log for `rejected by winbind`.
- rdpgw-auth refuses a machine account by the name that winbind reports after the sign-in.
    It also refuses a client user name that ends in `$` before it asks the domain controller.
    But a client can write the name in other forms.
    Thus a sign-in for a machine account can get to the domain controller before rdpgw-auth refuses it.
- A reverse proxy must not send the requests of different clients on one connection to rdpgw. NTLM authenticates a connection.
    See [NTLM behind a proxy](reverse-proxy.md#ntlm-behind-a-proxy).

For the full trust model, see the [security model](security-model.md).

## Related pages

- [NTLM authentication](ntlm-authentication.md), for the file backend, rdpgw and the clients
- [Kerberos authentication](kerberos-authentication.md), the preferred mode for domain clients
- [Reverse proxy](reverse-proxy.md)
- [Configuration reference](configuration.md#ntlmbackend)
- [Security model](security-model.md)
