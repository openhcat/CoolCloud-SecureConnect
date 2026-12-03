#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "Building CoolCloud SecureConnect (macOS)…"
cargo build --release

APP="dist/CoolCloud SecureConnect.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/secureconnect "$APP/Contents/MacOS/secureconnect"
cp README.md "$APP/Contents/Resources/README.md"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>CoolCloud SecureConnect</string>
  <key>CFBundleDisplayName</key><string>CoolCloud SecureConnect</string>
  <key>CFBundleIdentifier</key><string>com.coolcloud.secureconnect</string>
  <key>CFBundleVersion</key><string>0.1.0</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleExecutable</key><string>secureconnect</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><false/>
</dict>
</plist>
PLIST

# Ad-hoc signing keeps Gatekeeper honest during local testing. Replace "-" with
# your Developer ID before publishing.
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP" || true
fi

if command -v hdiutil >/dev/null 2>&1; then
  hdiutil create -volname "CoolCloud SecureConnect" -srcfolder "$APP" -ov -format UDZO \
    "dist/CoolCloud-SecureConnect.dmg"
  echo "DMG written to dist/CoolCloud-SecureConnect.dmg"
else
  echo "hdiutil not found; the .app bundle is in dist/."
fi

echo "Notarize and sign with your Developer ID before distributing."
