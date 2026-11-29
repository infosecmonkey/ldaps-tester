#!/bin/bash
# Build "LDAPS Tester.app" in dist/. The app runs the same binary as the CLI;
# launched without arguments it opens the GUI.
set -euo pipefail
cd "$(dirname "$0")/.."

# Universal binary (Apple Silicon + Intel) when both targets are installed:
#   rustup target add aarch64-apple-darwin x86_64-apple-darwin
BIN=target/release/ldaps-tester
if rustup target list --installed 2>/dev/null | grep -q x86_64-apple-darwin &&
   rustup target list --installed 2>/dev/null | grep -q aarch64-apple-darwin; then
    cargo build --release --target aarch64-apple-darwin
    cargo build --release --target x86_64-apple-darwin
    mkdir -p target/universal
    lipo -create -output target/universal/ldaps-tester \
        target/aarch64-apple-darwin/release/ldaps-tester \
        target/x86_64-apple-darwin/release/ldaps-tester
    BIN=target/universal/ldaps-tester
else
    cargo build --release
fi

APP="dist/LDAPS Tester.app"
VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/ldaps-tester"
cp assets/LDAPS-Tester.icns "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>               <string>LDAPS Tester</string>
  <key>CFBundleDisplayName</key>        <string>LDAPS Tester</string>
  <key>CFBundleIdentifier</key>         <string>local.ldaps-tester</string>
  <key>CFBundleExecutable</key>         <string>ldaps-tester</string>
  <key>CFBundleIconFile</key>           <string>AppIcon</string>
  <key>CFBundlePackageType</key>        <string>APPL</string>
  <key>CFBundleShortVersionString</key> <string>${VERSION}</string>
  <key>CFBundleVersion</key>            <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>     <string>11.0</string>
  <key>NSHighResolutionCapable</key>    <true/>
</dict>
</plist>
PLIST

# Ad-hoc signature so macOS runs it locally without complaint.
codesign --force --deep --sign - "$APP" >/dev/null
echo "Built $APP"
echo "Open it with:  open \"$APP\"   (or drag it to /Applications)"
