#!/bin/sh
# Install UniCLI system-wide. Re-run after updating the source.
set -eu
cd "$(dirname "$0")"
PREFIX=/opt/unicli
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
python3 -c 'import cryptography, paramiko, lzo' 2>/dev/null || \
    apt-get install -y python3-cryptography python3-paramiko python3-lzo
command -v dnsmasq >/dev/null || apt-get install -y dnsmasq-base
install -d $PREFIX
rm -rf $PREFIX/unicli
cp -r unicli $PREFIX/
find $PREFIX -name __pycache__ -prune -exec rm -rf {} +
install -m 644 README.md $PREFIX/ 2>/dev/null || true
for cmd in uniclid:server unicli:cli; do
    name=${cmd%%:*}; mod=${cmd##*:}
    cat > /usr/local/bin/$name <<W
#!/bin/sh
exec /usr/bin/python3 -I -c 'import sys; sys.path.insert(0, "$PREFIX"); from unicli.$mod import main; sys.argv[0] = "$name"; raise SystemExit(main())' "\$@"
W
    chmod 755 /usr/local/bin/$name
done
install -d /etc/unicli
getent group unicli >/dev/null || groupadd --system unicli   # socket_group: who may use unicli without sudo
getent group unicli-ro >/dev/null || groupadd --system unicli-ro   # readonly_group: who may look, not change
[ -e /etc/unicli/config.toml ] || install -m 644 packaging/config.toml /etc/unicli/config.toml
install -m 644 packaging/unicli.service packaging/unicli-dhcp.service packaging/unicli-radius.service \
    /etc/systemd/system/
systemctl daemon-reload
echo "installed. Service mode:   systemctl enable --now unicli"
echo "           DHCP only:      systemctl enable --now unicli-dhcp"
echo "           RADIUS server:  apt install freeradius; unicli radius server enable"
echo "after an update, restart what runs: systemctl try-restart unicli unicli-dhcp unicli-radius"
