#!/bin/bash
# Builds "File Seal.app": the window, the File Seal program and the picture reader in one folder, so all three are always the same version.
# Usage: bash build.sh OUTPUT_FOLDER PROGRAM READER VERSION [extra swiftc flags]      Nothing here is signed with a paid certificate, only sealed for this Mac (ad hoc).
set -euo pipefail
OUT="${1:?output folder}"; PROGRAM="${2:?the sonsetseal program}"; READER="${3:?the sonsetseal-reader program}"; VERSION="${4:?version}"; shift 4
HERE="$(cd "$(dirname "$0")" && pwd)"; APP="$OUT/File Seal.app"; C="$APP/Contents"
rm -rf "$APP"; mkdir -p "$C/MacOS" "$C/Helpers" "$C/Resources/Fonts"
swiftc -O -parse-as-library -target arm64-apple-macos13.0 "$@" "$HERE"/*.swift -module-name FileSeal -o "$C/MacOS/File Seal"
cp "$PROGRAM" "$C/Helpers/sonsetseal"; cp "$READER" "$C/Helpers/sonsetseal-reader"; chmod 755 "$C/Helpers/"*
cp "$HERE"/Fonts/*.ttf "$HERE/Fonts/OFL.txt" "$C/Resources/Fonts/"
SET="$OUT/icon.iconset"; rm -rf "$SET"; mkdir "$SET"
for s in 16 32 128 256; do sips -z $s $s "$HERE/logo.png" --out "$SET/icon_${s}x$s.png" >/dev/null; sips -z $((s*2)) $((s*2)) "$HERE/logo.png" --out "$SET/icon_${s}x$s@2x.png" >/dev/null; done
iconutil -c icns "$SET" -o "$C/Resources/icon.icns"; rm -rf "$SET"
sed "s/VERSION/$VERSION/g" "$HERE/Info.plist" > "$C/Info.plist"
xattr -cr "$APP" 2>/dev/null || true
# The two programs inside already carry the seal their own build gave them, so they stay byte for byte the ones released on their own.
codesign --force --sign - --timestamp=none "$APP" 2>/dev/null
codesign --verify --deep --strict "$APP" && echo "Built $APP"
