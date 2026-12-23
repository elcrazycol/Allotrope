#!/bin/bash
# Builds the Android APK (Rust JNI core + minimal Java VpnService UI).
# Requirements: Android SDK (platform 35, build-tools 36.1.0), Android NDK r27c,
# Rust target aarch64-linux-android, JDK 17+.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
export ANDROID_HOME="$SDK"
export ANDROID_SDK_ROOT="$SDK"
NDK="${ANDROID_NDK_HOME:-$SDK/ndk/r27c}"
HOST_TAG="darwin-x86_64"
if [ "$(uname -s)" = "Linux" ]; then
    HOST_TAG="linux-x86_64"
fi
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
if [ ! -x "$TOOLCHAIN/aarch64-linux-android26-clang" ]; then
    echo "Android NDK r27c not found at $NDK (set ANDROID_NDK_HOME)" >&2
    exit 1
fi
API=26
export CC_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android${API}-clang"
export CXX_aarch64_linux_android="$TOOLCHAIN/aarch64-linux-android${API}-clang++"
export AR_aarch64_linux_android="$TOOLCHAIN/llvm-ar"
export RANLIB_aarch64_linux_android="$TOOLCHAIN/llvm-ranlib"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android${API}-clang"
export CARGO_HTTP_MULTIPLEXING=false

echo "==> building Rust core for aarch64-linux-android"
(cd "$ROOT" && cargo build --release -p atp-android --target aarch64-linux-android)

echo "==> copying native library"
OUT_LIB="$HERE/app/src/main/jniLibs/arm64-v8a"
mkdir -p "$OUT_LIB"
cp "$ROOT/target/aarch64-linux-android/release/libatp_android.so" "$OUT_LIB/libatp_android.so"

echo "==> building APK"
"$HERE/gradlew" -p "$HERE" --no-daemon assembleDebug
ls -lh "$HERE/app/build/outputs/apk/debug/app-debug.apk"
echo "install: adb install -r '$HERE/app/build/outputs/apk/debug/app-debug.apk'"
