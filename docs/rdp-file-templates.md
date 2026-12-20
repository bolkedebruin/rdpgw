# Customize RDP files and the web page

rdpgw makes an RDP file for each user who signs in at `/connect`.
This page tells you how to set the RDP settings in that file, and how to change the web page that lists the hosts.

The RDP file and the web page exist only with [OpenID Connect](openid-authentication.md) and [header](header-authentication.md) authentication.
With `kerberos`, `ntlm` and `local`, rdpgw does not make RDP files.

## Prerequisites

- A working rdpgw with `openid` or `header` authentication.
- Write access to the rdpgw configuration and to its working directory.

## Set default RDP settings with a template file

1. Create an RDP file with the settings that you want, for example `/etc/rdpgw/default.rdp`:

    ```text
    # Settings for all users
    screen mode id:i:2
    use multimon:i:1
    redirectclipboard:i:1
    redirectprinters:i:0
    drivestoredirect:s:
    audiomode:i:0
    ```

2. Set [`Client.Defaults`](configuration.md#clientdefaults) to the path of the file:

    ```yaml
    Client:
      Defaults: /etc/rdpgw/default.rdp
    ```

3. Restart rdpgw. Download an RDP file at `/connect`, and open it in a text editor to see the result.

rdpgw reads the template file again for each download. After the first restart, changes to the file apply to the next download.

### Rules for the template file

- Each line has the format `name:type:value`. The type is `i` (integer), `s` (string) or `b` (binary).
- rdpgw ignores empty lines and lines that start with `#`.
- If a line has a different format, or a value does not fit the type of the setting, the download fails with `unable to load RDP template`.
    The rdpgw log shows `Cannot load RDP template file` and the line number.
- rdpgw knows a fixed list of settings. It ignores other settings in the template, for example `kdcproxyname`.
    For the list, see the `RdpSettings` type in [cmd/rdpgw/rdp/rdp.go](https://github.com/bolkedebruin/rdpgw/blob/master/cmd/rdpgw/rdp/rdp.go).
- rdpgw writes every setting that the template contains, also when its value is the same as the default in `RdpSettings`.
    For example, rdpgw writes `screen mode id:i:2` when the template has it.
    rdpgw does not write a setting that is not in the template and whose value is the default, and the client uses its own default.
- Without a template, the RDP file contains only the settings that rdpgw always sets.

### GNOME Remote Desktop remote login

GNOME Remote Desktop can redirect the RDP connection after sign-in at the GDM login screen.
Some clients need `use redirection server name:i:1` in the RDP file to follow this redirection.
This setting is known to rdpgw and is kept when you put it in the template:

```text
use redirection server name:i:1
```

rdpgw does not write this setting by default. You can also let users enable it with a URL parameter.
Add `use redirection server name` to [`Client.RdpOverridableKeys`](configuration.md#clientrdpoverridablekeys),
then use `/connect?useredirectionservername=1`.

The redirected connection still goes through rdpgw. With token authentication, the token is bound to
the exact destination host and port. A redirect to a different host or port is refused, including
when the redirect names the same machine differently, for example by IP address instead of host name.

### Settings that rdpgw always sets

rdpgw writes these settings into each file. It replaces the values from the template.

| Setting | Value |
|---|---|
| `full address` | The host that rdpgw selected. See [`Server.HostSelection`](configuration.md#serverhostselection). |
| `gatewayhostname` | [`Server.GatewayAddress`](configuration.md#servergatewayaddress), or the address for the IP family of the client. |
| `gatewayaccesstoken` | The gateway token. It is valid for 5 minutes. |
| `gatewaycredentialssource` | `5` (token) |
| `gatewayprofileusagemethod` | `1` |
| `gatewayusagemethod` | `1` |
| `username` | The user name. Not set with [`Client.NoUsername`](configuration.md#clientnousername). |
| `domain` | Set only with [`Client.SplitUserDomain`](configuration.md#clientsplituserdomain) and a user name that contains `@`. |

The redirection settings in the RDP file are requests from the client.
The gateway also controls clipboard, drive, printer, port and device redirection with the `Caps` keys,
for example [`Caps.EnableClipboard`](configuration.md#capsenableclipboard). All `Caps.Enable*` keys are `false` by default.

## Let users change settings in the download URL

You can let users change some settings with URL parameters, for example `https://gateway.example.com/connect?usemultimon=1`.

1. Put the settings in [`Client.RdpOverridableKeys`](configuration.md#clientrdpoverridablekeys):

    ```yaml
    Client:
      RdpOverridableKeys:
        - use multimon
        - audiomode
    ```

    rdpgw ignores spaces and upper case in the names. `use multimon` and `usemultimon` are the same setting.
2. Restart rdpgw.
3. Add the settings to the download URL, for example `/connect?usemultimon=1&audiomode=2`.

For integer settings, use a number. For on/off settings, use `0`, `1`, `true` or `false`.
The URL cannot change `full address` and the gateway settings.
The URL can change `username` and `domain` only if they are in the list and rdpgw does not set them. See [Settings that rdpgw always sets](#settings-that-rdpgw-always-sets).

If a URL parameter is a known setting that is not in the list, rdpgw answers `400 Bad Request` with the text `rdp option "<name>" is not allowed to be overridden`.
rdpgw ignores URL parameters that are not RDP settings, for example `host`.

## Set the user name in the RDP file

By default, `username` in the RDP file is the user name from the sign-in.

- To split `alice@example.com` into the user `alice` and the domain `example.com`, set [`Client.SplitUserDomain: true`](configuration.md#clientsplituserdomain).
- To change the format, set [`Client.UsernameTemplate`](configuration.md#clientusernametemplate).
    The template must contain `{{ username }}`, for example `EXAMPLE\{{ username }}`.
    If it does not, the download fails with `invalid server configuration`.
- To add a user token to the user name, put `{{ token }}` in the template and set [`Security.EnableUserToken: true`](configuration.md#securityenableusertoken).
    Also set [`Security.UserTokenEncryptionKey`](configuration.md#securityusertokenencryptionkey) to exactly 32 characters.
    Without `EnableUserToken`, rdpgw does not replace `{{ token }}`. The RDP file then contains the text `{{ token }}`.
- To leave out the user name, set [`Client.NoUsername: true`](configuration.md#clientnousername).

## Sign the RDP files

When the client trusts the certificate, mstsc shows the publisher of a signed RDP file instead of a warning about an unknown publisher.

1. Get a certificate and its private key in PEM format.
2. Set [`Client.SigningCert`](configuration.md#clientsigningcert) and [`Client.SigningKey`](configuration.md#clientsigningkey) to the paths of the files.
    Set the two keys together. If you set only one, rdpgw does not sign the files and does not write a log message.
3. Restart rdpgw. If rdpgw cannot read the files, it does not start and logs `Could not set up RDP signer`.

## Change the web page

The web page at `/` lists the hosts and downloads the RDP file. rdpgw reads its files from these directories:

| Directory | Files |
|---|---|
| `templates` in the working directory of rdpgw | `index.html`, `style.css`, `app.js` |
| `assets` in the working directory of rdpgw | `connect.svg`, `icon.svg` |

In the container image, the directories are `/opt/rdpgw/templates` and `/opt/rdpgw/assets`.
There is no configuration key for these paths.

To change the web page:

1. Copy the `templates` directory from the image or from [cmd/rdpgw/templates](https://github.com/bolkedebruin/rdpgw/tree/master/cmd/rdpgw/templates).
2. Edit the files.
3. Put the directory in the working directory of rdpgw.
    For a container, mount it at `/opt/rdpgw/templates`, for example `-v "$PWD/templates:/opt/rdpgw/templates:ro"`.
4. Restart rdpgw. rdpgw reads `index.html` only when it starts.
    It reads `style.css` and `app.js` for each request. Browsers keep them in their cache for 1 hour.

### Variables in index.html

`index.html` is a Go `html/template` file. It can use these variables:

| Variable | Value |
|---|---|
| `{{.Title}}` | `RDP Gateway` |
| `{{.Logo}}` | `RDP Gateway` |
| `{{.PageTitle}}` | `Select a Server to Connect` |
| `{{.SelectServerMessage}}` | `Select a server to connect` |
| `{{.PreparingMessage}}` | `Preparing your connection...` |

rdpgw has no setting for these values. To show a different text, write the text directly in `index.html`.
The file `config-example.json` in the templates directory is only an example. rdpgw does not read it.

If rdpgw cannot read `index.html`, it logs `Warning: Failed to load HTML template` and uses a minimal page that is part of the program.

### Search

With more than 5 hosts, the page shows a search box above the list.
It matches every word you type against the name, the description and the address of a host, and ignores case.
Press Enter to connect when one host is left, Escape to clear the search, and `/` to jump to the search box.
With 5 hosts or fewer, the box is hidden.

### Endpoints that the web page uses

| Path | Sign-in | Purpose |
|---|---|---|
| `/` | Yes | The web page |
| `/api/v1/hosts` | Yes | The host list, as JSON |
| `/api/v1/user` | Yes | The signed-in user, as JSON |
| `/connect?host=<host>` | Yes | The RDP file download |
| `/static/style.css`, `/static/app.js` | No | Style sheet and script |
| `/assets/connect.svg`, `/assets/icon.svg` | No | Images |

With `Server.HostSelection: roundrobin`, `/api/v1/hosts` gives one entry, and rdpgw selects the host at download.
With the other modes, it gives the hosts in `Server.Hosts`.

## Related pages

- [OpenID Connect authentication](openid-authentication.md)
- [Header authentication](header-authentication.md)
- [Configuration reference](configuration.md)
- [Clients reference](clients.md)
