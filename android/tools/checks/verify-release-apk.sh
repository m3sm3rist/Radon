#!/usr/bin/env bash
set -euo pipefail
apk=${1:?usage: verify-release-apk.sh path-to-release.apk}
expected=${RADON_ANDROID_CERT_SHA256:?Set the trusted release certificate SHA-256 from your build configuration}
normalize() { tr -d ': \r\n' | tr '[:upper:]' '[:lower:]'; }
expected=$(printf '%s' "$expected" | normalize)
[[ "$expected" =~ ^[a-f0-9]{64}$ ]]
[[ "$(apkanalyzer manifest debuggable "$apk")" == 'false' ]]
reported=$(apksigner verify --print-certs "$apk")
actual=$(printf '%s\n' "$reported" | awk -F ': ' '/^Signer #[0-9]+ certificate SHA-256 digest: / {print $2}')
[[ "$actual" != *$'\n'* && "$(printf '%s' "$actual" | normalize)" == "$expected" ]]
printf 'Release signature and debuggable=false verified: %s\n' "$apk"
