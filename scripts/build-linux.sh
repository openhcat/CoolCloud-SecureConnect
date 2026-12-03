#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "Building CoolCloud SecureConnect (Linux)…"
cargo build --release

VERSION="0.1.0"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
ROOT="dist/deb"
rm -rf "$ROOT"
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/bin" "$ROOT/usr/share/doc/coolcloud-secureconnect"

cp target/release/secureconnect "$ROOT/usr/bin/secureconnect"
cp README.md "$ROOT/usr/share/doc/coolcloud-secureconnect/README.md"
cp LICENSE "$ROOT/usr/share/doc/coolcloud-secureconnect/LICENSE"

cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: coolcloud-secureconnect
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: openvpn
Maintainer: CoolCloud <coolcloud.support@hatcat.me>
Description: CoolCloud SecureConnect tunnel client
 Enrolls a workstation with a CoolCloud Enterprise instance, stores the
 OpenVPN profile, asks for a PIN and can start the tunnel at login.
CONTROL

dpkg-deb --build --root-owner-group "$ROOT" "dist/coolcloud-secureconnect_${VERSION}_${ARCH}.deb"
echo "DEB written to dist/coolcloud-secureconnect_${VERSION}_${ARCH}.deb"
echo "Sign the package with dpkg-sig or your repository tooling before distributing."
