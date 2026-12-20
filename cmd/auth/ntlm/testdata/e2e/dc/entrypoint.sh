#!/bin/sh
# Makes the test domain, then runs Samba as its domain controller. The
# domain exists only in this container: each start makes a new one.
#
# Accounts, all with the password RDPGW_TEST_PASSWORD:
#   alice    member of the group
#   Carol    member of the group, with a capital letter in the name
#   bob      not a member of the group
#   dave     member of the group, disabled
#   WS1$     a machine account that is a member of the group
set -e

: "${RDPGW_TEST_REALM:?}" "${RDPGW_TEST_DOMAIN:?}" "${RDPGW_TEST_GROUP:?}" "${RDPGW_TEST_PASSWORD:?}"

# Samba answers the DNS queries of the member. It sends the queries for
# other names to the resolver that the container engine gave this
# container.
forwarder=$(awk '$1 == "nameserver" { print $2; exit }' /etc/resolv.conf)

# xattr_tdb keeps the Windows permissions of the files in a database.
# Without it, Samba writes them to file attributes, and that needs a
# privileged container.

rm -f /etc/samba/smb.conf
samba-tool domain provision \
	--realm="$RDPGW_TEST_REALM" --domain="$RDPGW_TEST_DOMAIN" --server-role=dc \
	--dns-backend=SAMBA_INTERNAL --adminpass="$RDPGW_TEST_PASSWORD" \
	--option="dns forwarder = $forwarder" \
	--option="vfs objects = dfs_samba4 acl_xattr xattr_tdb"

samba-tool group add "$RDPGW_TEST_GROUP"
for user in alice Carol bob dave; do
	samba-tool user create "$user" "$RDPGW_TEST_PASSWORD"
done
samba-tool computer create WS1
samba-tool user setpassword 'WS1$' --newpassword="$RDPGW_TEST_PASSWORD"
samba-tool group addmembers "$RDPGW_TEST_GROUP" 'alice,Carol,dave,WS1$'
samba-tool user disable dave

exec samba --foreground --no-process-group --debug-stdout
