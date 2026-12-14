# Security policy

This page tells you how to report a security problem in rdpgw or rdpgw-auth, and what happens after you report it.
For the design and the hardening advice, read the [security model](docs/security-model.md).

## Supported versions

The project fixes security problems in the latest minor release of version 3.
Older releases do not get fixes. Upgrade to the latest release before you report a problem.

| Version | Security fixes |
|---|---|
| Latest 3.x minor release (now 3.1) | Yes |
| Older 3.x minor releases | No. Upgrade to the latest 3.x release. |
| 2.x and older | No |

The [releases page](https://github.com/bolkedebruin/rdpgw/releases) shows the latest release.
Tags that are not on the releases page, for example `v9.0.1`, are not releases.

## Report a vulnerability

Do not report a security problem in a public issue, discussion or pull request.

Report it privately with GitHub private vulnerability reporting:

1. Go to <https://github.com/bolkedebruin/rdpgw/security/advisories/new>.
2. Write the report. Use the list in [What to include](#what-to-include).
3. Submit the report. Only you and the maintainer can see it.

If you cannot use GitHub, open a public issue that asks for a private contact.
Do not put details of the problem in that issue.

## What to include

- The rdpgw version or the commit. Use the release tag or the image tag.
- The authentication mode (`Server.Authentication`) and the other settings that are necessary for the problem. Remove all secrets.
- The client and its version, if the problem needs a specific client.
- The steps to cause the problem. A short script or a list of HTTP requests is best.
- The effect: what an attacker can do, and what access the attacker needs before the attack.
- Your name or handle for the credit in the advisory, if you want credit.

## What happens after you report

One volunteer maintainer reads the reports. There is no fixed response time.
The usual sequence is:

1. The maintainer replies to the report and asks questions, if necessary.
2. The maintainer confirms the problem or tells you why it is not a security problem.
3. The maintainer makes the fix in private and asks you to test it, if you agree.
4. The project releases a new version with the fix.
5. The maintainer publishes a GitHub security advisory and asks for a CVE identifier, if the problem needs one.
    The advisory gives credit to you, if you agree.

## Coordinated disclosure

Do not publish details of the problem before the fixed release and the advisory are public.
If you plan to publish, tell the maintainer the date in the report.
If you do not get a reply in 90 days, you can publish. Tell the maintainer before you do.

## Not security problems

These reports are not security problems. Report them as normal issues, or do not report them.

- A problem that needs a configuration that the documentation tells you not to use.
  Examples: a listener with `Server.Tls: disable` that clients can reach directly, a placeholder or shared key,
  or `Header.TrustedProxies` that includes untrusted addresses.
- An attack that needs access to the rdpgw host, its configuration files or its keys.
- An attack that needs control of the identity provider (IdP), the KDC, the RDP host or the reverse proxy.
- A denial of service that needs a large volume of traffic, or the credentials of a valid user.
- A known weakness of a protocol, for example NTLM. Microsoft deprecated NTLM.
- A problem in an RDP client or in an RDP host.
- A scanner result without a demonstrated effect.
