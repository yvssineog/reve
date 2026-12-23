#!/bin/sh
# Build rêve and install it as a self-contained /Applications/rêve.app.
# Rerun after pulling to update. Requires scripts/bootstrap.py to have run once.
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$(dirname "$0")/bundle.sh" "$tmp"

app="/Applications/rêve.app"
rm -rf "$app"
ditto "$tmp/rêve.app" "$app"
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
