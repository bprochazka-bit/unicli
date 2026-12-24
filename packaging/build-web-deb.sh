#!/bin/sh
# Build the Debian package of the UniCLI web interface: packaging/build-web-deb.sh [OUTDIR]
#
# unicli-web is a self-contained HTTPS server (Python standard library, the
# page's JavaScript and CSS included: nothing is loaded from elsewhere) in
# front of the UniCLI service's sockets. It needs the unicli package of the
# same version and the service running (systemctl enable --now unicli).
# The package creates the unicli-web system user; it enables and starts
# nothing: add a user (unicli-web user add NAME --role admin), then
# systemctl enable --now unicli-web.
set -eu
cd "$(dirname "$0")/.."
OUT=$(realpath -m "${1:-dist}")
VERSION=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' unicli/__init__.py)
if git rev-parse --git-dir >/dev/null 2>&1; then
    VERSION="$VERSION+git$(git log -1 --format=%cd --date=format:%Y%m%d%H%M%S).$(git rev-parse --short HEAD)"
    # uncommitted changes: stamp the newest changed file, so each rebuild is a newer version
    # (the same in both packages' builds) and apt installs it
    DIRTY=$(git status --porcelain -- unicli unicli_web packaging | cut -c4- | sed 's/.* -> //')
    [ -z "$DIRTY" ] || VERSION="$VERSION.dirty$(echo "$DIRTY" | while IFS= read -r f; do
        find "$f" -type f -not -path '*/__pycache__/*' -printf '%TY%Tm%Td%TH%TM%TS\n' 2>/dev/null; done |
        cut -d. -f1 | sort | tail -1)"
fi
PKG=unicli-web
if [ -n "${DEBEMAIL:-}" ]; then
    MAINT="${DEBFULLNAME:-UniCLI} <$DEBEMAIL>"
elif git rev-parse --git-dir >/dev/null 2>&1; then
    MAINT=$(git log -1 --format='%an <%ae>')
else
    MAINT="UniCLI <root@localhost>"
fi
LIB=/usr/lib/unicli-web
DOC=/usr/share/doc/$PKG
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT

install -d "$ROOT$LIB" "$ROOT/usr/bin"
cp -r unicli_web "$ROOT$LIB/"
find "$ROOT$LIB" \( -name __pycache__ -o -name '*.pyc' \) -prune -exec rm -rf {} +
# UniCLI's own modules come from the unicli package (/usr/lib/unicli)
cat > "$ROOT/usr/bin/unicli-web" <<W
#!/bin/sh
exec /usr/bin/python3 -I -c 'import sys; sys.path[:0] = ["$LIB", "/usr/lib/unicli"]; from unicli_web.server import main; sys.argv[0] = "unicli-web"; raise SystemExit(main())' "\$@"
W
chmod 755 "$ROOT/usr/bin/unicli-web"

install -d "$ROOT/usr/lib/systemd/system" "$ROOT/etc/unicli" "$ROOT$DOC"
install -m 644 packaging/unicli-web.service "$ROOT/usr/lib/systemd/system/unicli-web.service"
install -m 644 packaging/web.toml "$ROOT/etc/unicli/web.toml"
install -m 644 README.md "$ROOT$DOC/README.md"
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

install -d "$ROOT/DEBIAN"
cat > "$ROOT/DEBIAN/control" <<C
Package: $PKG
Version: $VERSION
Architecture: all
Maintainer: $MAINT
Depends: unicli (= $VERSION), python3 (>= 3.11), python3-cryptography, adduser | passwd
Suggests: ffmpeg
Section: net
Priority: optional
Installed-Size: $(du -sk "$ROOT" | cut -f1)
Description: web interface for the UniCLI network controller
 A self-contained HTTPS web interface for everything the unicli command
 line does: dashboard, topology map, devices and ports, clients, site
 networks and Wi-Fi, DHCP, RADIUS, alerts, cameras, backups, firmware and
 templates, plus a form for every API call.
 .
 It needs no other web server and loads nothing from the internet. Users
 are admins (the UniCLI control socket) or read-only (the read-only socket).
 ffmpeg lets the browser play camera recordings.
C
echo /etc/unicli/web.toml > "$ROOT/DEBIAN/conffiles"
cat > "$ROOT/DEBIAN/postinst" <<S
#!/bin/sh
set -e
if [ "\$1" = configure ]; then
    getent group unicli >/dev/null || groupadd --system unicli
    getent group unicli-ro >/dev/null || groupadd --system unicli-ro
    if ! getent passwd unicli-web >/dev/null; then
        useradd --system --user-group --home-dir /var/lib/unicli-web --no-create-home \\
            --shell /usr/sbin/nologin --comment "UniCLI web interface" unicli-web
    fi
    usermod -a -G unicli,unicli-ro unicli-web
    [ ! -e /etc/unicli/web-users.json ] || chgrp unicli-web /etc/unicli/web-users.json
    python3 -m compileall -q $LIB >/dev/null 2>&1 || true
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        [ -z "\$2" ] || systemctl try-restart unicli-web.service || true
    fi
    if [ -z "\$2" ]; then
        echo "unicli-web installed. Add a user:  unicli-web user add NAME --role admin"
        echo "then:  systemctl enable --now unicli-web   (https://127.0.0.1:8443/; see /etc/unicli/web.toml)"
    fi
fi
exit 0
S
cat > "$ROOT/DEBIAN/prerm" <<S
#!/bin/sh
set -e
if [ "\$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now unicli-web.service >/dev/null 2>&1 || true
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
    rm -rf /var/lib/unicli-web            # the self-signed certificate and passing clip copies
    echo "the web users (/etc/unicli/web-users.json) and the unicli-web system user are kept"
fi
exit 0
S
chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

chmod 755 "$ROOT"
find "$ROOT" -type d -exec chmod 755 {} +
find "$ROOT" -type f ! -perm -u+x -exec chmod 644 {} +
find "$ROOT" -type f -perm -u+x -exec chmod 755 {} +

mkdir -p "$OUT"
DEB="$OUT/${PKG}_${VERSION}_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$DEB" >/dev/null
echo "$DEB"
