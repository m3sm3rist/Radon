#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
: "${RADON_ANDROID_CERT_SHA256:?Set the trusted release certificate SHA-256}"
for key in RADON_ANDROID_STORE_FILE RADON_ANDROID_STORE_PASSWORD RADON_ANDROID_KEY_ALIAS RADON_ANDROID_KEY_PASSWORD; do
    if [[ -z "${!key:-}" ]]; then printf 'Missing release signing variable: %s\n' "$key" >&2; exit 2; fi
done
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
if [[ -n "$sdk" ]]; then
    export PATH="$sdk/cmdline-tools/latest/bin:$sdk/build-tools/35.0.0:$PATH"
fi
command -v apkanalyzer >/dev/null
command -v apksigner >/dev/null
(
    cd "$root/android"
    ./gradlew :app:assembleRelease
)
apk="$root/android/app/build/outputs/apk/release/app-release.apk"
"$root/android/tools/checks/verify-release-apk.sh" "$apk"
mkdir -p -- "$root/dist"
stage=$(mktemp "$root/dist/.radon-release.XXXXXXXX")
trap 'rm -f -- "$stage"' EXIT
cp -- "$apk" "$stage"
chmod 644 "$stage"
mv -f -- "$stage" "$root/dist/Radon-Android-arm64-release.apk"
printf 'Release APK: %s\n' "$root/dist/Radon-Android-arm64-release.apk"
