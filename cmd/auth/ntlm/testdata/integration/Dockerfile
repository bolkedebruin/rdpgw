# Image for the winbind integration test (make test-integration): Go plus
# Samba's ntlm_auth. No domain controller is involved and winbindd is not
# started; ntlm_auth answers NEGOTIATE on its own, which is all the test
# needs to check the CHALLENGE that Samba produces.
FROM golang:1.27

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends winbind \
 && rm -rf /var/lib/apt/lists/*

COPY smb.conf /etc/samba/smb.conf

# Must match "netbios name" in smb.conf.
ENV RDPGW_TEST_NETBIOS_NAME=GW
