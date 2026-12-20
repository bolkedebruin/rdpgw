#!/bin/sh
# Joins the test domain, starts winbindd, then runs the command.
set -e

: "${RDPGW_TEST_REALM:?}" "${RDPGW_TEST_DOMAIN:?}" "${RDPGW_TEST_PASSWORD:?}"
: "${RDPGW_TEST_USE_DEFAULT_DOMAIN:?}"

# A domain member finds the domain controller through DNS, so the domain
# controller must be the resolver of this container.
dc=$(getent hosts dc | awk '{ print $1; exit }')
if [ -z "$dc" ]; then
	echo "cannot find the address of the dc service" >&2
	exit 1
fi
echo "nameserver $dc" > /etc/resolv.conf

cat > /etc/samba/smb.conf <<CONF
[global]
   security = ads
   realm = $RDPGW_TEST_REALM
   workgroup = $RDPGW_TEST_DOMAIN
   winbind use default domain = $RDPGW_TEST_USE_DEFAULT_DOMAIN
   idmap config * : backend = tdb
   idmap config * : range = 3000-7999
   idmap config $RDPGW_TEST_DOMAIN : backend = rid
   idmap config $RDPGW_TEST_DOMAIN : range = 10000-999999
CONF
printf '[libdefaults]\n default_realm = %s\n dns_lookup_kdc = true\n' "$RDPGW_TEST_REALM" > /etc/krb5.conf

# The domain controller can still be in its start. Not all compose tools
# wait for the health check of the dc service, so try again for some time.
i=0
until net ads join --no-dns-updates -U "Administrator%$RDPGW_TEST_PASSWORD" >/tmp/join.log 2>&1; do
	i=$((i + 1))
	if [ "$i" -gt 30 ]; then
		cat /tmp/join.log >&2
		echo "cannot join the domain" >&2
		exit 1
	fi
	sleep 2
done
cat /tmp/join.log

mkdir -p /run/samba
winbindd -D
i=0
until wbinfo -t >/dev/null 2>&1; do
	i=$((i + 1))
	if [ "$i" -gt 100 ]; then
		echo "winbindd cannot use the trust with the domain" >&2
		exit 1
	fi
	sleep 0.2
done
exec "$@"
