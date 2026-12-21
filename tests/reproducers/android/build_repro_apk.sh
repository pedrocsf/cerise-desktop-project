#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
BUILD_TOOLS="$(ls -d "$SDK_ROOT"/build-tools/* 2>/dev/null | sort -V | tail -n 1)"
PLATFORM_JAR="$(ls -d "$SDK_ROOT"/platforms/android-*/android.jar 2>/dev/null | sort -V | tail -n 1)"
OUT_APK="${1:-$SCRIPT_DIR/maltrace_reproducer.apk}"

if [ -z "$BUILD_TOOLS" ] || [ -z "$PLATFORM_JAR" ]; then
  echo "Android SDK build-tools or platform android.jar not found under $SDK_ROOT" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$WORK_DIR/classes" "$WORK_DIR/dex"
javac --release 11 -classpath "$PLATFORM_JAR" -d "$WORK_DIR/classes" \
  "$SCRIPT_DIR/src/com/maltrace/reproducer/MainActivity.java"
"$BUILD_TOOLS/d8" --output "$WORK_DIR/dex" --lib "$PLATFORM_JAR" \
  "$WORK_DIR"/classes/com/maltrace/reproducer/*.class

"$BUILD_TOOLS/aapt2" link \
  -o "$WORK_DIR/unaligned.apk" \
  -I "$PLATFORM_JAR" \
  --manifest "$SCRIPT_DIR/AndroidManifest.xml"

python3 -c "
import zipfile
with zipfile.ZipFile('$WORK_DIR/unaligned.apk', 'a') as zf:
    zf.write('$WORK_DIR/dex/classes.dex', 'classes.dex')
"

"$BUILD_TOOLS/zipalign" -f 4 "$WORK_DIR/unaligned.apk" "$WORK_DIR/aligned.apk"

KEYSTORE="$WORK_DIR/debug.jks"
keytool -genkeypair -v -keystore "$KEYSTORE" -storepass android -keypass android \
  -alias maltrace -keyalg RSA -keysize 2048 -validity 365 \
  -dname "CN=MalTrace Reproducer, O=MalTrace, C=BR" >/dev/null 2>&1

"$BUILD_TOOLS/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
  --out "$OUT_APK" "$WORK_DIR/aligned.apk"

echo "Built signed reproducer APK: $OUT_APK"
