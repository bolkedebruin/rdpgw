# Image for the winbind integration test (make test-integration): Go plus
# Samba's ntlm_auth and winbindd as a standalone server. No domain
# controller is involved: ntlm_auth answers NEGOTIATE on its own, and
# winbindd checks AUTHENTICATE against two local test users.
FROM golang:1.27

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends winbind samba-common-bin \
 && rm -rf /var/lib/apt/lists/*

COPY smb.conf /etc/samba/smb.conf

# Must match "netbios name" in smb.conf.
ENV RDPGW_TEST_NETBIOS_NAME=GW

# Two users in Samba's local password database, known only inside this
# image. The test lets the first one log on and uses the second as a user
# outside the required "group".
ENV RDPGW_TEST_USER=alice \
    RDPGW_TEST_PASSWORD=integration-Passw0rd \
    RDPGW_TEST_OTHER_USER=bob \
    RDPGW_TEST_OTHER_PASSWORD=integration-Passw0rd-2
RUN useradd -M "$RDPGW_TEST_USER" && useradd -M "$RDPGW_TEST_OTHER_USER" \
 && printf '%s\n%s\n' "$RDPGW_TEST_PASSWORD" "$RDPGW_TEST_PASSWORD" | smbpasswd -s -a "$RDPGW_TEST_USER" \
 && printf '%s\n%s\n' "$RDPGW_TEST_OTHER_PASSWORD" "$RDPGW_TEST_OTHER_PASSWORD" | smbpasswd -s -a "$RDPGW_TEST_OTHER_USER"

COPY entrypoint.sh /entrypoint.sh
# Run through sh, so that the mode of the file in the checkout does not matter.
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
