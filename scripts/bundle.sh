#!/bin/sh
# Build rêve in release mode and lay it out as it ships: `bundle.sh <dir>` makes <dir>/rêve.app on
# macOS and <dir>/reve on Linux. Requires scripts/bootstrap.py to have run once.
# REVE_SIGN_IDENTITY names a Developer ID certificate. Without it, other Macs refuse the app.
set -eu
out=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cargo build --release --locked -p reve-desktop --message-format=json-render-diagnostics >"$tmp/build.json"
# Cargo reports where this build put the app, and the hashed OUT_DIR that holds the worker.
python3 -I - "$tmp" <<'EOF'
import json, os, sys

tmp = sys.argv[1]
for line in open(os.path.join(tmp, "build.json")):
    message = json.loads(line)
    if message.get("executable") and message["target"]["name"] == "rêve":
        os.symlink(message["executable"], os.path.join(tmp, "app"))
    elif message.get("reason") == "build-script-executed":
        worker = os.path.join(message["out_dir"], "reve-decompile-worker")
        if os.path.isfile(worker):
            os.symlink(worker, os.path.join(tmp, "worker"))
EOF
if [ ! -e "$tmp/worker" ]; then
  echo "The decompiler worker was not built; see the cargo warnings above." >&2
  exit 1
fi

# The app looks for the worker beside itself and for the specs in ../Resources/sleigh.
lay_out() {
  mkdir -p "$1" "$2/sleigh/Ghidra/Processors/x86/data"
  cp "$tmp/app" "$1/reve"
  cp "$tmp/worker" "$1/reve-decompile-worker"
  cp -R .tools/sleigh/Ghidra/Processors/x86/data/languages "$2/sleigh/Ghidra/Processors/x86/data/"
  cp .tools/sleigh/LICENSE "$2/sleigh/LICENSE"
}

if [ "$(uname)" != Darwin ]; then
  rm -rf "$out/reve"
  lay_out "$out/reve/bin" "$out/reve/Resources"
  cp LICENSE "$out/reve/LICENSE"
  strip "$out/reve/bin/reve" "$out/reve/bin/reve-decompile-worker"
  exit
fi

app="$out/rêve.app"
contents="$app/Contents"
rm -rf "$app"
lay_out "$contents/MacOS" "$contents/Resources"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' apps/desktop/Cargo.toml | head -1)

# Same 1/8 padding as the runtime Dock icon in apps/desktop/src/app/macos.rs.
sed 's/viewBox="0 0 1039 1039"/width="1024" height="1024" viewBox="-117.875 -131.875 1298.75 1298.75"/' \
  brand/reve.svg >"$tmp/icon.svg"
sips -s format png "$tmp/icon.svg" --out "$tmp/icon.png" >/dev/null
mkdir "$tmp/reve.iconset"
for size in 16 32 128 256 512; do
  sips -z $size $size "$tmp/icon.png" --out "$tmp/reve.iconset/icon_${size}x${size}.png" >/dev/null
  double=$((size * 2))
  sips -z $double $double "$tmp/icon.png" --out "$tmp/reve.iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$tmp/reve.iconset" -o "$contents/Resources/reve.icns"

cat >"$contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>rêve</string>
  <key>CFBundleDisplayName</key><string>rêve</string>
  <key>CFBundleIdentifier</key><string>com.elazdi.reve</string>
  <key>CFBundleExecutable</key><string>reve</string>
  <key>CFBundleIconFile</key><string>reve</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key><string>Binary</string>
      <key>CFBundleTypeRole</key><string>Viewer</string>
      <key>LSHandlerRank</key><string>Alternate</string>
      <key>LSItemContentTypes</key>
      <array>
        <string>public.unix-executable</string>
        <string>public.data</string>
      </array>
    </dict>
  </array>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

# Notarization needs the hardened runtime and a timestamp, and the worker signed before the app.
sign() {
  codesign --force --options runtime ${REVE_SIGN_IDENTITY:+--timestamp} \
    --sign "${REVE_SIGN_IDENTITY:--}" "$1"
}
sign "$contents/MacOS/reve-decompile-worker"
sign "$app"
codesign --verify --deep --strict "$app"
