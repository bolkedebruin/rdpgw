#!/bin/sh
# Starts winbindd, then runs the command.
set -e
mkdir -p /run/samba
winbindd -D
i=0
until wbinfo -p >/dev/null 2>&1; do
	i=$((i + 1))
	if [ "$i" -gt 50 ]; then
		echo "winbindd did not come up" >&2
		exit 1
	fi
	sleep 0.1
done
exec "$@"
