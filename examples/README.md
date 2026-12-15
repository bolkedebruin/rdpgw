# Example configurations

Each file is a minimal, complete configuration for one authentication mode. It has only the keys
that a typical installation must set. rdpgw uses the default value for all other keys. For all keys,
see the [configuration reference](../docs/configuration.md).

| File | Authentication mode | Guide |
|---|---|---|
| [`rdpgw-openid.yaml`](rdpgw-openid.yaml) | OpenID Connect (the default mode) | [OpenID Connect](../docs/openid-authentication.md) |
| [`rdpgw-kerberos.yaml`](rdpgw-kerberos.yaml) | Kerberos with the KDC proxy | [Kerberos](../docs/kerberos-authentication.md) |
| [`rdpgw-ntlm.yaml`](rdpgw-ntlm.yaml) and [`rdpgw-auth-ntlm.yaml`](rdpgw-auth-ntlm.yaml) | NTLM (deprecated by Microsoft) | [NTLM](../docs/ntlm-authentication.md) |
| [`rdpgw-local.yaml`](rdpgw-local.yaml) | Local (PAM) over HTTP Basic | [PAM](../docs/pam-authentication.md) |
| [`rdpgw-header.yaml`](rdpgw-header.yaml) | Header authentication behind a proxy | [Header authentication](../docs/header-authentication.md) |

`rdpgw-auth-ntlm.yaml` is for rdpgw-auth. All other files are for rdpgw.

## How to use an example

1. Copy the example to `rdpgw.yaml`.
2. Change the host names, the file paths and the RDP hosts to your values.
3. Replace each value that starts with `REPLACE-ME`.
4. For each value `REPLACE-ME-openssl-rand-hex-16`, make a new key with this command:

    ```sh
    openssl rand -hex 16
    ```

    Use a different key for each line. Each key must have exactly 32 characters.
5. Start rdpgw with `rdpgw -c rdpgw.yaml`.

If you keep a `REPLACE-ME-openssl-rand-hex-16` value, rdpgw replaces it with a random key at start
and writes a `No valid ...` line to the log. One rdpgw instance works with random keys. Two or more
instances behind a load balancer must have the same keys.

## Tests

The test `cmd/rdpgw/config/examples_test.go` loads each example with the rdpgw configuration loader.
The test fails when an example has an unknown key or a session or token key with a real value.
Run it with `go test ./cmd/rdpgw/config/`.
