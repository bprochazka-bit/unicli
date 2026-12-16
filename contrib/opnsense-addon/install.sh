#!/bin/sh
# Install the UniCLI add-on on OPNsense (run as root on the router, from
# the directory holding this script).  Re-running it is harmless.
set -e
cd "$(dirname "$0")/files"
for f in $(find . -type f); do
    install -d -o root -g wheel "/$(dirname "$f")"
    mode=644; case "$f" in *.sh) mode=755;; esac
    install -o root -g wheel -m $mode "$f" "/$f"
    echo "installed /${f#./}"
done
rm -f /var/lib/php/tmp/opnsense_acl_cache.json /var/lib/php/tmp/opnsense_menu_cache.xml  # so the new privilege is listed
service configd restart
echo "test: configctl unicli bridge fdb"
configctl unicli bridge fdb | head -5
echo "Now give the API key's user the privilege 'UniCLI: bridge forwarding tables (read-only)'"
echo "(System > Access > Users, edit the user, Effective Privileges)."
