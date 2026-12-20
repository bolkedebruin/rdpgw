# Contributing to rdpgw

Thank you for your help. This page tells you how to build and test rdpgw, how to change the documentation, and how to write a commit.

## Report a security problem

Do not open a public issue for a security problem. Follow [SECURITY.md](SECURITY.md).

## Build

You need Go 1.26 or later (see `go.mod`) and the PAM development headers.
rdpgw-auth uses PAM through cgo.

1. Install the PAM headers. On Debian and Ubuntu:

    ```sh
    sudo apt-get install -y libpam0g-dev
    ```

2. Build rdpgw and rdpgw-auth:

    ```sh
    make build
    ```

    The binaries are in `bin/`.

To build the container image, use `dev/docker/Dockerfile`.

## Test

Run all tests on Linux:

```sh
make test
```

On macOS, `make test` fails in `cmd/auth`. See [macOS](#macos).

The CI workflow `.github/workflows/go.yml` also runs `go mod tidy -diff`.
Run it before you push when you change dependencies.

### macOS

rdpgw-auth does not build on macOS. The macOS PAM headers do not have all the constants that the PAM library uses.
Build and test rdpgw only, and test rdpgw-auth in a Linux container (see below).

On macOS, three tests in `cmd/rdpgw/web` fail with `bind: invalid argument`.
The cause is the temporary directory path: it is too long for a Unix socket.
Set a short `TMPDIR`:

```sh
go build -o bin/rdpgw ./cmd/rdpgw
TMPDIR=/tmp go test ./cmd/rdpgw/...
```

### Test in a Linux container

To run all tests with Linux PAM, run them in a container:

```sh
podman run --rm -v "$PWD":/src:ro -w /src docker.io/library/golang:1.27 \
  sh -c 'apt-get update && apt-get install -y libpam0g-dev && go test ./...'
```

### Test the winbind backend

`make test` does not run the tests with the build tag `integration`.
These tests run the winbind backend of rdpgw-auth with the `ntlm_auth` program of Samba in a container. They do not need a domain controller.

```sh
make test-integration
```

The command uses `docker`. To use podman, run `make test-integration DOCKER=podman`.
The command builds an image from `cmd/auth/ntlm/testdata/integration` and runs the tests two times:
with the host name `gw.example.test` and with the short host name `gw`.
The tests do not cover the user names that winbind reports for the users of a domain.

The tests with the build tag `e2e` run the winbind backend on a member of a Samba Active Directory domain:

```sh
make test-e2e
```

- The command needs `docker` with the compose plugin. It builds two images from `cmd/auth/ntlm/testdata/e2e`:
    a domain controller with test accounts, and a domain member that runs the tests.
- To use Podman, run `make test-e2e DOCKER=podman` as root. Podman needs a compose provider, for example `podman-compose`.
    The domain controller does not start in a rootless container, because Samba gives files to user IDs that a rootless container does not have.
- It runs the tests two times, with `winbind use default domain` set to `yes` and to `no`, and then removes the containers.
- The tests cover what needs a domain: the user names that winbind reports, `Ntlm.Winbind.AllowedDomains`,
    the group of `Ntlm.Winbind.RequireMembershipOf`, and accounts that cannot sign in.
- The two images use Samba from Debian. The container image of rdpgw uses Alpine Linux.

CI does not run `make test-integration`. Run it when you change the winbind backend or the version of go-ntlm.

CI runs `make test-e2e` with the workflow `.github/workflows/winbind-e2e.yml`:

- on a pull request that changes `cmd/auth/ntlm`, `go.mod`, `go.sum`, `Makefile` or the workflow;
- one time each week, to find changes in the Samba packages and the base images;
- when a maintainer starts it by hand.

## Test with the development stacks

The directory `dev/docker` has compose files that start rdpgw with an RDP host (xrdp) and, for OpenID Connect, with Keycloak as the identity provider (IdP).

| File | Contents |
|---|---|
| `docker-compose.yml` | rdpgw, Keycloak and xrdp, OpenID Connect authentication |
| `docker-compose-arm64.yml` | The same stack for arm64 |
| `docker-compose-local.yml` | rdpgw and xrdp, `local` (PAM) authentication |

- `dev/docker/Dockerfile` clones rdpgw from GitHub at `RDPGW_REF` (default `master`). It does not build your local checkout.
  To test a commit that is on GitHub, set the build argument `RDPGW_REF` to that commit.
- The `local` (PAM) stack does not work at this time. The rdpgw image has no `admin` user.

To start the OpenID Connect stack:

1. Add this line to `/etc/hosts`. The redirect from rdpgw to Keycloak uses the host name `keycloak`.

    ```text
    127.0.0.1 keycloak
    ```

2. Start the stack:

    ```sh
    cd dev/docker
    podman compose -f docker-compose.yml up --build
    ```

3. Open `https://localhost:9443/connect` in a browser. Sign in as `admin` with the password `admin`.
4. Open the RDP file that the browser downloads with a client.

The stack uses a self-signed certificate. Your browser shows a certificate warning.
Windows clients do not accept the self-signed certificate. To test with a Windows client, use a certificate that Windows trusts.

## Change the documentation

- Change the documentation in the same pull request as the code. If a key, a default, a flag or a log message changes, change the page that tells about it.
- Read the [documentation style guide](docs/STYLE.md). It gives the page types, the terms and the commands that check the pages.
- `go generate` makes the configuration reference (`docs/configuration.md`). Do not edit that file. Change the comment on the configuration struct, then run `go generate ./...` and commit the result.
- If a change has an effect on users who upgrade, add a section to [UPGRADING.md](UPGRADING.md) and an entry under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).

## Commit messages

- Write the subject in the imperative, for example "Check the destination policy when the connection opens". Do not end it with a period. Do not use a prefix such as `fix:`.
- In the body, tell why the change is necessary. The diff shows what changed.
- Write one logical change in each commit.

## Pull requests

- Open the pull request against `master`.
- Complete the checklist in the pull request template.
- Make sure that the CI checks pass. The STE lint check is advisory.
