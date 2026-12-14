# Configure Kerberos authentication

With Kerberos, the client signs in to the gateway with a Kerberos ticket (SPNEGO, the `Negotiate` HTTP scheme).
rdpgw verifies the ticket with a keytab. The client does not download an RDP file from rdpgw.
rdpgw is also a KDC proxy (MS-KKDCP). Clients that cannot reach a KDC can get their tickets through the gateway.

Use this mode when your users and the gateway are in an Active Directory domain or another Kerberos realm.
The Windows Remote Desktop client (mstsc) supports Kerberos and the KDC proxy.
For other clients, see the [clients reference](clients.md).

You cannot enable `kerberos` and `ntlm` together. Both use the `Negotiate` scheme, so rdpgw does not start with both.
You can enable `kerberos` together with `local`.
Do not enable `kerberos` together with `openid`: `openid` needs `Caps.TokenAuth: true`, and Kerberos clients do not send a gateway token.

## Prerequisites

- A Kerberos realm, for example Active Directory.
- A DNS name for the gateway, for example `gateway.example.com`. Forward and reverse DNS lookups must work.
- A TLS certificate for that name. mstsc needs a certificate that it trusts.
- The same time on the clients, the gateway and the KDCs. Kerberos refuses tickets when the clocks differ by more than 5 minutes (default).
- An account in the realm that can create a service principal and a keytab.

## Authentication flow

![Kerberos authentication flow](images/flow-kerberos.svg)

1. The client sends a request to the gateway.
2. rdpgw answers with `401 Unauthorized` and `WWW-Authenticate: Negotiate`.
3. If the client cannot reach a KDC, it sends its Kerberos requests to `https://gateway.example.com/KdcProxy`.
    rdpgw forwards each request to a KDC of the realm.
4. The KDC proxy sends the replies of the KDC back to the client.
    The client gets a ticket-granting ticket (TGT) and a service ticket for `HTTP/gateway.example.com`.
5. The client connects again with the service ticket.
    rdpgw verifies the ticket with the keytab and connects the client to the RDP host.

A client that can reach a KDC directly does not use steps 3 and 4.

## Create the service principal and the keytab

The service principal name has the form `HTTP/<gateway DNS name>`, for example `HTTP/gateway.example.com`.
The DNS name must be the same name that clients use to connect.

### Active Directory

1. Create a user account for the gateway, for example `svc-rdpgw`. Do not use the account of a person.
2. On a domain controller, create the keytab with `ktpass`:

    ```powershell
    ktpass -princ HTTP/gateway.example.com@EXAMPLE.COM -mapuser EXAMPLE\svc-rdpgw -crypto AES256-SHA1 -ptype KRB5_NT_PRINCIPAL -pass * -out rdpgw.keytab
    ```

    `ktpass` also adds the service principal name to the account.
3. In the account properties, enable "This account supports Kerberos AES 256 bit encryption".
4. Copy `rdpgw.keytab` to the gateway host in a secure way.

### MIT Kerberos

1. Create the principal and write its key to a keytab:

    ```bash
    kadmin -q "addprinc -randkey HTTP/gateway.example.com@EXAMPLE.COM"
    kadmin -q "ktadd -k rdpgw.keytab HTTP/gateway.example.com@EXAMPLE.COM"
    ```

2. Read the known problem with MIT Kerberos tickets in [Troubleshoot](#spnego-validation-error-defective-token-detected-pac-info-buffers-does-not-contain-a-kerbvalidationinfo).

### Protect the keytab

Only the user that runs rdpgw must be able to read the keytab.
Anyone with the keytab can act as the gateway service.

```bash
sudo install -o rdpgw -g rdpgw -m 600 rdpgw.keytab /etc/rdpgw/rdpgw.keytab
```

The container image runs rdpgw as UID 1001. For a container, use `-o 1001` instead of `-o rdpgw`.

## Configure krb5.conf for the KDC proxy

The KDC proxy reads `krb5.conf` to find the KDCs.
It forwards requests only for the `default_realm` and for the realms in the `[realms]` section.
For all other realms it answers `403`.
List each realm that clients need tickets for, for example trusted domains.

```ini
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_kdc = true

[realms]
    EXAMPLE.COM = {
        kdc = dc1.example.com:88
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

With `dns_lookup_kdc = true`, rdpgw finds the KDCs in DNS for a served realm that has no `kdc` entry.
An example is the `default_realm` without an entry in `[realms]`.
When a realm has a `kdc` entry, rdpgw does not use DNS for that realm.
It does not use DNS to add realms.

## Configure rdpgw

1. Copy [examples/rdpgw-kerberos.yaml](https://github.com/bolkedebruin/rdpgw/blob/master/examples/rdpgw-kerberos.yaml) to `rdpgw.yaml`.
    The minimum configuration is:

    ```yaml
    Server:
      Authentication:
        - kerberos
      GatewayAddress: gateway.example.com
      CertFile: /etc/rdpgw/gateway.crt
      KeyFile: /etc/rdpgw/gateway.key
      Hosts:
        - rdp-host.example.com:3389
    Kerberos:
      Keytab: /etc/rdpgw/rdpgw.keytab
      Krb5Conf: /etc/krb5.conf
    Caps:
      TokenAuth: false
    ```

2. Set [`Kerberos.Keytab`](configuration.md#kerberoskeytab) to the path of the keytab. rdpgw does not start without it.
3. Set [`Kerberos.Krb5Conf`](configuration.md#kerberoskrb5conf) to the path of `krb5.conf`. The default path is `/etc/krb5.conf`.
    rdpgw does not start when it cannot read this file.
4. Set [`Caps.TokenAuth`](configuration.md#capstokenauth) to `false`. Its default value is `true`.
5. Put the RDP hosts in [`Server.Hosts`](configuration.md#serverhosts).
    Use the host name and the port, for example `rdp-host.example.com:3389`.
    The client sends the host name and the port, and rdpgw compares the full value.
6. Start rdpgw.

## Configure the client

rdpgw does not make RDP files in this mode. Configure the gateway in the client, or give the users an RDP file.

1. Set the gateway server name to `gateway.example.com`. Use the DNS name, not an IP address.
2. Set the RDP host name to a value from `Server.Hosts`, for example `rdp-host.example.com`.
3. If the client cannot reach a KDC, set the KDC proxy. Use one of these methods:
    - Add this line to the RDP file:

        ```text
        kdcproxyname:s:gateway.example.com
        ```

    - On Windows, set the group policy "Specify KDC proxy servers for Kerberos clients".
        The path is Computer Configuration > Administrative Templates > System > Kerberos.
        Add the realm with the value `<https gateway.example.com:443:KdcProxy />`.

A client on Linux needs a valid ticket before it connects. To get one, run `kinit user@EXAMPLE.COM`. To show it, run `klist`.

## Verify

1. Start rdpgw. Make sure that the log contains this line:

    ```text
    enabling kerberos authentication
    ```

2. On the gateway host, make sure that the keytab contains the service principal:

    ```bash
    klist -k -t /etc/rdpgw/rdpgw.keytab
    ```

3. Connect with a client. The rdpgw log shows a line like this one:

    ```text
    192.0.2.10:51234 alice@EXAMPLE.COM - SPNEGO authentication succeeded
    ```

4. Then the log shows these lines:

    ```text
    Establishing connection to RDP server: rdp-host.example.com:3389
    Connection established
    ```

## Troubleshoot

For more entries and for the data to collect, see [troubleshooting](troubleshooting.md).
Kerberos errors often do not show the cause. Verify DNS, the clocks and the service principal name first.

### `kerberos is configured but no keytab was specified`

Set `Kerberos.Keytab`.

### `Cannot load keytab`

rdpgw cannot read the keytab file.
Make sure that the path is correct and that the user that runs rdpgw can read the file.

### `Cannot load krb5 config`

rdpgw cannot read `krb5.conf`. Set `Kerberos.Krb5Conf` to the correct path.

### `ntlm and kerberos authentication are not stackable`

Remove `ntlm` or `kerberos` from `Server.Authentication`.

### `SPNEGO validation error`

rdpgw cannot verify the ticket of the client.

1. Make sure that the service principal has the form `HTTP/<name>`, where `<name>` is the name that the client connects to.
2. Make sure that the keytab has the current key of the principal. If the account password changed, make a new keytab.
3. Make sure that the client, the gateway and the KDC use the same time.

### `SPNEGO validation error: defective token detected: PAC Info Buffers does not contain a KerbValidationInfo`

The ticket contains a PAC without the Windows logon information. Tickets from an MIT Kerberos KDC can cause this error.
rdpgw has no setting to change this behavior. See [issue #217](https://github.com/bolkedebruin/rdpgw/issues/217).

### `kdc proxy: refusing request for realm`

The client asked for a realm that is not in `krb5.conf`.
Add the realm to the `[realms]` section and restart rdpgw.

### `2 caps are required by the server, but the client does not support them`

`Caps.TokenAuth` is `true`. Set it to `false`.

### `Not allowed to connect to ... by policy handler`

The host that the client asked for is not in `Server.Hosts`.
Add the host with its port, for example `rdp-host.example.com:3389`.

## Security notes

- rdpgw trusts every user that has a valid service ticket for its principal.
    It does not use group membership. Every user in the realm can connect to every host in `Server.Hosts`.
- The keytab is a secret. Anyone with it can act as the gateway service and read the service tickets.
- The KDC proxy endpoint `/KdcProxy` does not need authentication. It forwards requests only for the realms in `krb5.conf`.
- Use AES encryption types. Do not allow RC4 or DES for the service account.

For the full trust model, see the [security model](security-model.md).

## Related pages

- [Configuration reference](configuration.md)
- [Clients reference](clients.md)
- [NTLM authentication](ntlm-authentication.md), for clients that cannot use Kerberos
- [Reverse proxy](reverse-proxy.md)
