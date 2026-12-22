#!/bin/sh
# Build rêve in release mode and install it as a self-contained /Applications/rêve.app.
# Rerun after pulling to update. Requires scripts/bootstrap.py to have run once.
set -eu
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cargo build --release -p reve-desktop --message-format=json-render-diagnostics >"$tmp/build.json"
# The worker is built into its build script's hashed OUT_DIR, which cargo reports for this build.
worker=$(python3 -I - "$tmp/build.json" <<'EOF'
import json, os, sys

for line in open(sys.argv[1]):
    message = json.loads(line)
    if message.get("reason") == "build-script-executed":
        worker = os.path.join(message["out_dir"], "reve-decompile-worker")
        if os.path.isfile(worker):
            print(worker)
EOF
)
if [ -z "$worker" ]; then
  echo "The decompiler worker was not built; see the cargo warnings above." >&2
  exit 1
fi

version=$(sed -n 's/^version = "\(.*\)"/\1/p' apps/desktop/Cargo.toml | head -1)
languages=.tools/sleigh/Ghidra/Processors/x86/data/languages
app="/Applications/rêve.app"

bundle="$tmp/rêve.app"
contents="$bundle/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources/sleigh/Ghidra/Processors/x86/data"

cp target/release/rêve "$contents/MacOS/reve"
cp "$worker" "$contents/MacOS/reve-decompile-worker"
cp -R "$languages" "$contents/Resources/sleigh/Ghidra/Processors/x86/data/"
cp .tools/sleigh/LICENSE "$contents/Resources/sleigh/LICENSE"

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

codesign --force --deep --sign - "$bundle"
rm -rf "$app"
ditto "$bundle" "$app"
# macOS 26 shrinks a non-squircle bundle icon onto a gray plate; a custom Finder icon is shown as-is.
osascript -l JavaScript - "$app/Contents/Resources/reve.icns" "$app" <<'EOF' >/dev/null
ObjC.import("AppKit");
function run([icns, app]) {
  const icon = $.NSImage.alloc.initWithContentsOfFile(icns);
  if (!$.NSWorkspace.sharedWorkspace.setIconForFileOptions(icon, app, 0)) throw new Error("setIcon failed");
}
EOF
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app"
echo "Installed $app"
