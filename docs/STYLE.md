# Documentation style guide

This guide is for people who write or change the rdpgw documentation.
Read it before you open a pull request that changes a page.

## Rules

1. The code is the source of truth. Check each default, key name, port, flag and log message in the code before you write it.
2. Change the documentation in the same pull request as the code.
3. Put each fact on one page only. Other pages link to that page.
4. Give examples that are complete and that a reader can copy. Use one minimal configuration for each authentication mode.
5. For each setting that has an effect on security, write the trust assumption. Write when the default is not safe.

## Page types

The site uses the four [Diátaxis](https://diataxis.fr/) types. Do not mix two types on one page. Link to the other page.

| Type | Purpose | Examples |
|---|---|---|
| Tutorial | Teach a new user, step by step, to a working result | [getting-started.md](getting-started.md) |
| How-to guide | Do one task | [openid-authentication.md](openid-authentication.md), [reverse-proxy.md](reverse-proxy.md) |
| Reference | Give exact values | [configuration.md](configuration.md), [clients.md](clients.md), [troubleshooting.md](troubleshooting.md) |
| Explanation | Tell why the design is as it is | [architecture.md](architecture.md), [security-model.md](security-model.md) |

### How-to guide template

```markdown
# <Task as a verb phrase, for example "Configure Kerberos authentication">

<One or two sentences: what this guide does and when to use it.>

## Prerequisites

## Configure

1. <One action in each step.>

## Verify

## Troubleshoot

## Related pages
```

### Troubleshooting entry template

Use the exact error text or log text as the heading. Users search for that text.

```markdown
### `<exact log or error text>`

Cause: <what makes rdpgw write this text>.

Fix:

1. <Step>.

Verify: <how the user sees that the fix worked>.
```

### Configuration reference

The generator `tools/configdoc` makes the configuration reference (`docs/configuration.md`) from the comments on the configuration structs.
Do not edit it by hand. Change the Go comment and run the generator (see [Run the checks](#run-the-checks)).
Link to one key with the anchor of the full key in lower case without dots.
For example, `Server.HostSelection` is `configuration.md#serverhostselection`.

## Language: Simplified Technical English

The documentation uses ASD-STE100 Simplified Technical English (STE) in two modes:

- **Strict mode** for procedures, steps, warnings, troubleshooting entries and error text.
- **STE-flavored mode** for explanations, overviews and README text.

Strict mode:

- Write one instruction in each sentence. Use the imperative: "Set `Caps.TokenAuth` to `false`."
- Write a maximum of 20 words in an instruction and 25 words in a description.
- Use the active voice and simple tenses.
- Do not use semicolons.
- Do not use phrasal verbs. Write `start`, not `spin up`. Write `remove`, not `take off`.
- Use one word for one meaning. Do not change words for variety.

STE-flavored mode keeps the sentence length, the active voice and the "no semicolons" rule.
It permits more variety in words.
In both modes, do not use marketing adjectives, for example `seamless` or `robust`.

## Terms

Use these terms, and use them the same way each time.

| Use | Meaning | Do not use |
|---|---|---|
| rdpgw | The gateway program | the daemon, the server |
| rdpgw-auth | The authentication helper program | the auth daemon, the auth server |
| gateway | rdpgw in its role as RD Gateway | |
| RDP host, destination host | The Windows or xrdp computer behind the gateway | target, backend |
| client | The RDP client: mstsc, Windows App, FreeRDP, Remmina | |
| identity provider (IdP) | The OpenID Connect provider | OIDC server, SSO server |
| sign in (verb) | What the user does to authenticate | log in, login (as a verb) |
| user name | The name that the user types | username (in prose) |
| container | A container that runs rdpgw | docker container |

Write configuration keys in code format with the full path: `Server.HostSelection`, `Caps.TokenAuth`.
Write commands with `podman`, or write "docker or podman".

## Markdown

- Use `#` headings. Use one `#` heading on each page.
- Put a blank line before and after each heading, list and code block.
- Indent a nested list by 4 spaces. MkDocs does not nest a list that has a 2-space indent.
- Give each code block a language when it has one: `yaml`, `sh`, `text`.
- Link to other pages in `docs/` with a relative link, for example `[clients](clients.md)`.
- Link to files outside `docs/` (README.md, UPGRADING.md, SECURITY.md, examples) with the full GitHub URL. The site build cannot follow a relative link to a file outside `docs/`.

## Run the checks

The workflow `.github/workflows/docs.yml` runs these checks on each pull request that changes the documentation, `cmd/`, `tools/`, `examples/` or the configuration of the checks.
You can run them on your computer with podman or docker.

1. Lint the Markdown:

    ```sh
    podman run --rm -v "$PWD":/w:ro -w /w docker.io/davidanson/markdownlint-cli2:v0.24.2
    ```

2. Check the links in local files:

    ```sh
    podman run --rm -v "$PWD":/w:ro -w /w docker.io/lycheeverse/lychee:latest \
      --config lychee.toml --offline --no-progress './**/*.md'
    ```

3. Build the site. The build stops on a broken link or a page that is not in `mkdocs.yml`:

    ```sh
    podman run --rm -v "$PWD":/w -w /w docker.io/library/python:3.13-slim \
      sh -c 'pip install -q -r docs/requirements.txt && mkdocs build --strict -d /tmp/site'
    ```

    To see the site while you write, run `pip install -r docs/requirements.txt` and then `mkdocs serve`.

4. Make the generated pages again and look for changes:

    ```sh
    go generate ./...
    git diff --exit-code
    ```

5. Run the STE linter. This check is advisory. It does not stop a merge.

    ```sh
    curl -fsSLO https://raw.githubusercontent.com/danyuchn/asd-ste100-skill/c5026c9e262e62bf8c500a46a195a92b2469765f/scripts/ste-lint.py
    echo "2a599c6b42e1d4daa85aaf189a4c51d375a6dc18b9c3d94558db80d9c11ee673  ste-lint.py" | shasum -a 256 -c -
    python3 -I ste-lint.py docs/*.md README.md SECURITY.md
    ```

    The linter does not always see code blocks correctly. Use your judgment.
    A quoted log message or a product name can stay as it is.
