#!/bin/sh
# Remove the UniCLI add-on from OPNsense (run as root on the router).
rm -f /usr/local/opnsense/service/conf/actions.d/actions_unicli.conf
rm -rf /usr/local/opnsense/scripts/unicli
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/Unicli
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/Unicli
rm -f /var/lib/php/tmp/opnsense_acl_cache.json /var/lib/php/tmp/opnsense_menu_cache.xml  # so the new privilege is listed
service configd restart
echo "removed; the privilege disappears from users with it on the next save"
