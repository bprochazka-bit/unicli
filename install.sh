#!/bin/sh
# Install unifi-native system-wide. Re-run after updating the source.
set -eu
cd "$(dirname "$0")"
PREFIX=/opt/unifi-native
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
python3 -c 'import cryptography, paramiko' 2>/dev/null || \
    apt-get install -y python3-cryptography python3-paramiko
command -v dnsmasq >/dev/null || apt-get install -y dnsmasq-base
install -d $PREFIX
rm -rf $PREFIX/unifi_native
cp -r unifi_native $PREFIX/
find $PREFIX -name __pycache__ -prune -exec rm -rf {} +
install -m 644 README.md $PREFIX/ 2>/dev/null || true
for cmd in unifid:server unifictl:cli; do
    name=${cmd%%:*}; mod=${cmd##*:}
    cat > /usr/local/bin/$name <<W
#!/bin/sh
exec /usr/bin/python3 -I -c 'import sys; sys.path.insert(0, "$PREFIX"); from unifi_native.$mod import main; sys.argv[0] = "$name"; raise SystemExit(main())' "\$@"
W
    chmod 755 /usr/local/bin/$name
done
install -d /etc/unifi-native
[ -e /etc/unifi-native/config.toml ] || install -m 644 packaging/config.toml /etc/unifi-native/config.toml
install -m 644 packaging/unifi-native.service packaging/unifi-native-dhcp.service /etc/systemd/system/
systemctl daemon-reload
echo "installed. Service mode:   systemctl enable --now unifi-native"
echo "           DHCP only:      systemctl enable --now unifi-native-dhcp"
