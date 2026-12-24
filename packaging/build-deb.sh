#!/bin/sh
# Build a Debian package of UniCLI: packaging/build-deb.sh [OUTDIR]
#
# The package installs the commands, the systemd units and an example
# configuration, and creates the unicli / unicli-ro groups. It enables and
# starts nothing: UniCLI also runs on demand (every unicli command does the
# work itself, as root). For service mode: systemctl enable --now unicli
# Needs only dpkg-deb; builds as any user (file owners are set to root).
set -eu
cd "$(dirname "$0")/.."
OUT=$(realpath -m "${1:-dist}")
VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' unicli/__init__.py)
if git rev-parse --git-dir >/dev/null 2>&1; then
    VERSION="$VERSION+git$(git log -1 --format=%cd --date=format:%Y%m%d%H%M%S).$(git rev-parse --short HEAD)"
    # the same version for unicli-web built from this tree (it depends on this exact one)
    # uncommitted changes: stamp the newest changed file, so each rebuild is a newer version
    # (the same in both packages' builds) and apt installs it
    DIRTY=$(git status --porcelain -- unicli unicli_web packaging | cut -c4- | sed 's/.* -> //')
    [ -z "$DIRTY" ] || VERSION="$VERSION.dirty$(echo "$DIRTY" | while IFS= read -r f; do
        find "$f" -type f -not -path '*/__pycache__/*' -printf '%TY%Tm%Td%TH%TM%TS\n' 2>/dev/null; done |
        cut -d. -f1 | sort | tail -1)"
fi
PKG=unicli
# who built it: DEBFULLNAME / DEBEMAIL, else the last commit's author
if [ -n "${DEBEMAIL:-}" ]; then
    MAINT="${DEBFULLNAME:-UniCLI} <$DEBEMAIL>"
elif git rev-parse --git-dir >/dev/null 2>&1; then
    MAINT=$(git log -1 --format='%an <%ae>')
else
    MAINT="UniCLI <root@localhost>"
fi
LIB=/usr/lib/unicli
DOC=/usr/share/doc/$PKG
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT

# the program (a private module directory: nothing in the system's Python path)
install -d "$ROOT$LIB"
cp -r unicli "$ROOT$LIB/"
find "$ROOT$LIB" \( -name __pycache__ -o -name '*.pyc' \) -prune -exec rm -rf {} +
for cmd in uniclid:server unicli:cli; do
    name=${cmd%%:*}; mod=${cmd##*:}
    install -d "$ROOT/usr/bin"
    cat > "$ROOT/usr/bin/$name" <<W
#!/bin/sh
exec /usr/bin/python3 -I -c 'import sys; sys.path.insert(0, "$LIB"); from unicli.$mod import main; sys.argv[0] = "$name"; raise SystemExit(main())' "\$@"
W
    chmod 755 "$ROOT/usr/bin/$name"
done

# units (installed, not enabled), configuration, documentation
install -d "$ROOT/usr/lib/systemd/system" "$ROOT/etc/unicli" "$ROOT$DOC" "$ROOT/usr/share/$PKG"
for u in unicli unicli-dhcp unicli-radius; do
    sed -e "s|/usr/local/bin/uniclid|/usr/bin/uniclid|" -e "s|file:///opt/unicli/README.md|file://$DOC/README.md|" \
        "packaging/$u.service" > "$ROOT/usr/lib/systemd/system/$u.service"
done
install -m 644 packaging/config.toml "$ROOT/etc/unicli/config.toml"
install -m 644 README.md "$ROOT$DOC/README.md"
cp -r contrib/opnsense-addon "$ROOT/usr/share/$PKG/"       # the optional router add-on (copied to the router)
cat > "$ROOT$DOC/copyright" <<C
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: UniCLI

Files: *
Copyright: the UniCLI authors
License: see the UniCLI source repository
C
gzip -9n -c > "$ROOT$DOC/changelog.Debian.gz" <<L
$PKG ($VERSION) unstable; urgency=medium

  * Built from the UniCLI source tree.

 -- $MAINT  $(date -R)
L

# maintainer scripts
install -d "$ROOT/DEBIAN"
UNITS="unicli.service unicli-dhcp.service unicli-radius.service"
cat > "$ROOT/DEBIAN/control" <<C
Package: $PKG
Version: $VERSION
Architecture: all
Maintainer: $MAINT
Depends: python3 (>= 3.11), python3-cryptography, python3-paramiko, python3-lzo, iproute2
Recommends: dnsmasq-base, iputils-ping
Suggests: freeradius, ffmpeg
Section: net
Priority: optional
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Description: network device controller for UniFi, OPNsense, Omada and others
 UniCLI adopts, configures and monitors switches, access points, routers
 and cameras (UniFi, TP-Link Omada EAP and Easy Smart, OPNsense,
 RTLPlayground, Tapo) from the command line, a TUI or a shell.
 .
 It runs on demand (each unicli command does the work, as root) or as a
 service that keeps collecting status: systemctl enable --now unicli.
 The package enables no service by itself.
C
echo /etc/unicli/config.toml > "$ROOT/DEBIAN/conffiles"
cat > "$ROOT/DEBIAN/postinst" <<S
#!/bin/sh
set -e
if [ "\$1" = configure ]; then
    getent group unicli >/dev/null || groupadd --system unicli        # may use the service without sudo
    getent group unicli-ro >/dev/null || groupadd --system unicli-ro  # may look, not change
    python3 -m compileall -q $LIB >/dev/null 2>&1 || true
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        # an upgrade restarts what runs; nothing is enabled or started otherwise
        [ -z "\$2" ] || systemctl try-restart $UNITS || true
    fi
    [ -n "\$2" ] || echo "UniCLI installed. Service mode: systemctl enable --now unicli (see $DOC/README.md)"
fi
exit 0
S
cat > "$ROOT/DEBIAN/prerm" <<S
#!/bin/sh
set -e
if [ "\$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now $UNITS >/dev/null 2>&1 || true
fi
if [ "\$1" = remove ] || [ "\$1" = upgrade ]; then
    find $LIB -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
fi
exit 0
S
cat > "$ROOT/DEBIAN/postrm" <<S
#!/bin/sh
set -e
[ ! -d /run/systemd/system ] || systemctl daemon-reload || true
if [ "\$1" = purge ]; then
    echo "UniCLI's state (/var/lib/unicli: adopted devices, keys, history) is kept; remove it by hand if wanted"
fi
exit 0
S
chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

# modes independent of the builder's umask: 755 directories and programs, 644 the rest
chmod 755 "$ROOT"
find "$ROOT" -type d -exec chmod 755 {} +
find "$ROOT" -type f ! -perm -u+x -exec chmod 644 {} +
find "$ROOT" -type f -perm -u+x -exec chmod 755 {} +

mkdir -p "$OUT"
DEB="$OUT/${PKG}_${VERSION}_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$DEB" >/dev/null
echo "$DEB"
