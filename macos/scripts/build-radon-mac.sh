#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/../.."
architecture="$(uname -m)"
identity="${RADON_SIGN_IDENTITY:--}"
case "${RADON_BUILD_MODE:-local}" in
    local) ;;
    release)
        [[ "$identity" == "Developer ID Application:"* && -n "${RADON_NOTARY_PROFILE:-}" ]] || {
            echo 'Release requires RADON_SIGN_IDENTITY="Developer ID Application: …" and RADON_NOTARY_PROFILE.' >&2
            exit 2
        }
        ;;
    *) echo 'RADON_BUILD_MODE must be local or release.' >&2; exit 2 ;;
esac
version="$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' macos/scripts/RadonMac-Info.plist)"
mkdir -p .build/local-cache .build/go-cache dist
staging="$(mktemp -d "$PWD/dist/.radon-build.XXXXXX")"
app="$PWD/dist/Radon.app"
bundle="$staging/Radon.app"
archive="Radon-$version-macos-$architecture.zip"
previous="$staging/previous.app"
trap 'if [[ ! -e "$previous" || -e "$app" ]]; then rm -rf "$staging"; fi' EXIT
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources"

GOCACHE="${GOCACHE:-$PWD/.build/go-cache}" go -C core build -trimpath -o "$bundle/Contents/MacOS/radon-core" .
GOCACHE="${GOCACHE:-$PWD/.build/go-cache}" CGO_ENABLED=1 go -C core build -trimpath -o "$bundle/Contents/MacOS/radon-helper" ./cmd/radon-helper
flags=()
if [[ "$identity" == '-' && "${RADON_BUILD_MODE:-local}" == local ]]; then flags+=(-D RADON_LOCAL); fi
swiftc ${flags[@]+"${flags[@]}"} -O -target "$architecture-apple-macos14.0" -parse-as-library \
    -module-cache-path "$PWD/.build/local-cache" -module-name RadonMac \
    macos/Sources/RadonMac/*.swift -o "$bundle/Contents/MacOS/RadonMac"
swift -module-cache-path "$PWD/.build/local-cache" macos/scripts/render-radon-icon.swift "$staging"
iconutil -c icns "$staging/Radon.iconset" -o "$bundle/Contents/Resources/Radon.icns"
install -m 644 "$staging/RadonMenu.png" licenses/AmneziaWG.txt licenses/Telegram-CDN.txt "$bundle/Contents/Resources/"
install -m 644 macos/scripts/RadonMac-Info.plist "$bundle/Contents/Info.plist"

sign=(--force --options runtime --sign "$identity")
if [[ "$identity" == '-' ]]; then
    sign+=(--timestamp=none)
else
    sign+=(--timestamp)
fi
codesign "${sign[@]}" "$bundle/Contents/MacOS/radon-core"
codesign "${sign[@]}" --identifier app.radon.helper "$bundle/Contents/MacOS/radon-helper"
codesign "${sign[@]}" "$bundle"
codesign --verify --deep --strict "$bundle"
ditto -c -k --sequesterRsrc --keepParent "$bundle" "$staging/$archive"
if [[ "${RADON_BUILD_MODE:-local}" == release ]]; then
    xcrun notarytool submit "$staging/$archive" --keychain-profile "$RADON_NOTARY_PROFILE" --wait
    xcrun stapler staple "$bundle"
    xcrun stapler validate "$bundle"
    rm -f "$staging/$archive"
    ditto -c -k --sequesterRsrc --keepParent "$bundle" "$staging/$archive"
fi

if [[ -e "$app" ]]; then mv "$app" "$previous"; fi
if ! mv "$bundle" "$app"; then
    if [[ -e "$previous" ]]; then mv "$previous" "$app"; fi
    exit 1
fi
mv -f "$staging/$archive" "$PWD/dist/$archive"
printf '%s\n' "$app" "$PWD/dist/$archive"
