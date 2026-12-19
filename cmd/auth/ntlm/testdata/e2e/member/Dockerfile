# Domain member for the winbind end-to-end test (make test-e2e): Go plus
# Samba's ntlm_auth and winbindd. The entry point joins the domain of the
# dc service and then runs the tests.
FROM golang:1.27

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      winbind samba-common-bin krb5-user \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
# Run through sh, so that the mode of the file in the checkout does not matter.
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
