# Domain controller for the winbind end-to-end test (make test-e2e): a
# Samba Active Directory domain controller with a few test accounts.
FROM debian:trixie-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      samba samba-ad-dc samba-ad-provision samba-common-bin winbind krb5-user \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
# Run through sh, so that the mode of the file in the checkout does not matter.
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
