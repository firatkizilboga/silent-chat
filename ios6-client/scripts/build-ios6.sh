#!/usr/bin/env bash
# Cross-compile SilentChat + OpenSSL 3.5 + libsilent + libsilentclient + silentchatd
# for jailbroken iOS 6.1.6 (32-bit armv7, iPod touch 4G) and package a .deb.
#
# Required env vars:
#   IOS6_SDK=/path/to/iPhoneOS6.1.sdk   (e.g. from https://github.com/theos/sdks)
#   OPENSSL_SRC=/path/to/openssl-3.5.9  (extracted OpenSSL 3.5 source tarball)
#
# Optional env vars:
#   CACERT_PEM=/path/to/cacert.pem      (defaults to curl.se/ca/cacert.pem or system bundle)
#   CLANG=clang                         (defaults to xcrun clang on macOS, clang on Linux)
#   LDID=ldid

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
REPO_DIR="$(cd "$ROOT_DIR/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build/ios6-armv7"
STAGE_DIR="$BUILD_DIR/deb-stage"

: "${IOS6_SDK:?Set IOS6_SDK=/path/to/iPhoneOS6.1.sdk}"
: "${OPENSSL_SRC:?Set OPENSSL_SRC=/path/to/openssl-3.5.x}"

if [ "$(uname -s)" = "Darwin" ]; then
    CLANG="${CLANG:-$(xcrun --find clang)}"
    CLANGXX="${CLANGXX:-$(xcrun --find clang++)}"
    AR="${AR:-$(xcrun --find ar)}"
    RANLIB="${RANLIB:-$(xcrun --find ranlib)}"
else
    CLANG="${CLANG:-clang}"
    CLANGXX="${CLANGXX:-clang++}"
    AR="${AR:-llvm-ar}"
    RANLIB="${RANLIB:-llvm-ranlib}"
fi
LDID="${LDID:-ldid}"

COMMON_FLAGS="-target armv7-apple-ios6.0 -arch armv7 -isysroot $IOS6_SDK -miphoneos-version-min=6.0 -O2"
CFLAGS="$COMMON_FLAGS"
CXXFLAGS="$COMMON_FLAGS -std=c++17 -stdlib=libc++"
OBJCFLAGS="$COMMON_FLAGS -fobjc-arc"

mkdir -p "$BUILD_DIR/openssl" "$BUILD_DIR/libs" "$STAGE_DIR"

echo "==> [1/6] Cross-compiling OpenSSL 3.5 (armv7 static)..."
if [ ! -f "$BUILD_DIR/openssl/install/lib/libcrypto.a" ]; then
    (
        cd "$BUILD_DIR/openssl"
        # OpenSSL's iphoneos-cross target reads CROSS_TOP/SDKs/CROSS_SDK; derive them
        # if IOS6_SDK is inside a standard .../SDKs/iPhoneOS6.1.sdk tree, or pass explicit -isysroot.
        SDK_ABS="$(cd "$IOS6_SDK" && pwd)"
        export CROSS_TOP="$(dirname "$(dirname "$SDK_ABS")")"
        export CROSS_SDK="$(basename "$SDK_ABS")"
        CC="$CLANG" \
        CFLAGS="$CFLAGS -DBROKEN_CLANG_ATOMICS" \
        AR="$AR" RANLIB="$RANLIB" \
        "$OPENSSL_SRC/Configure" iphoneos-cross \
            no-shared no-tests no-dso no-async no-engine no-ui-console \
            --prefix="$BUILD_DIR/openssl/install"
        make -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)" build_libs
        make install_dev
    )
fi

OSSL_INC="$BUILD_DIR/openssl/install/include"
OSSL_LIB="$BUILD_DIR/openssl/install/lib"

echo "==> [2/6] Cross-compiling libsilent (armv7 static)..."
"$CLANG" $CFLAGS -std=c99 -I"$REPO_DIR/libsilent/include" -I"$OSSL_INC" \
    -c "$REPO_DIR/libsilent/src/silent_core.c" -o "$BUILD_DIR/libs/silent_core.o"
"$CLANGXX" $CXXFLAGS -I"$REPO_DIR/libsilent/include" -I"$OSSL_INC" \
    -c "$REPO_DIR/libsilent/src/silent.cpp" -o "$BUILD_DIR/libs/silent.o"
"$AR" rcs "$BUILD_DIR/libs/libsilent.a" "$BUILD_DIR/libs/silent_core.o" "$BUILD_DIR/libs/silent.o"

echo "==> [3/6] Cross-compiling libsilentclient (armv7 static)..."
"$CLANGXX" $CXXFLAGS -I"$REPO_DIR/libsilentclient/include" -I"$REPO_DIR/libsilent/include" -I"$OSSL_INC" \
    -c "$REPO_DIR/libsilentclient/src/sc_vault.cpp" -o "$BUILD_DIR/libs/sc_vault.o"
"$CLANGXX" $CXXFLAGS -I"$REPO_DIR/libsilentclient/include" -I"$REPO_DIR/libsilent/include" -I"$OSSL_INC" \
    -c "$REPO_DIR/libsilentclient/src/sc_client.cpp" -o "$BUILD_DIR/libs/sc_client.o"
"$CLANGXX" $CXXFLAGS -I"$REPO_DIR/libsilentclient/include" -I"$REPO_DIR/libsilent/include" -I"$OSSL_INC" \
    -c "$REPO_DIR/libsilentclient/src/sc_http_posix.cpp" -o "$BUILD_DIR/libs/sc_http_posix.o"
"$AR" rcs "$BUILD_DIR/libs/libsilentclient.a" \
    "$BUILD_DIR/libs/sc_vault.o" "$BUILD_DIR/libs/sc_client.o" "$BUILD_DIR/libs/sc_http_posix.o"

echo "==> [4/6] Cross-compiling SilentChat.app (UIKit armv7)..."
"$CLANGXX" $CXXFLAGS -I"$ROOT_DIR/src" -I"$REPO_DIR/libsilentclient/include" -I"$OSSL_INC" \
    -c "$ROOT_DIR/src/sc_ios_bridge.cpp" -o "$BUILD_DIR/libs/sc_ios_bridge.o"

APP_OBJS=()
for mfile in main.m SCAppDelegate.m SCUnlockViewController.m SCChatListViewController.m SCChatViewController.m; do
    obj="$BUILD_DIR/libs/${mfile%.m}.o"
    "$CLANG" $OBJCFLAGS -I"$ROOT_DIR/src" -I"$ROOT_DIR/app" -I"$REPO_DIR/libsilentclient/include" \
        -c "$ROOT_DIR/app/$mfile" -o "$obj"
    APP_OBJS+=("$obj")
done

"$CLANGXX" $CXXFLAGS \
    "${APP_OBJS[@]}" "$BUILD_DIR/libs/sc_ios_bridge.o" \
    "$BUILD_DIR/libs/libsilentclient.a" "$BUILD_DIR/libs/libsilent.a" \
    "$OSSL_LIB/libssl.a" "$OSSL_LIB/libcrypto.a" \
    -framework UIKit -framework Foundation -framework CoreGraphics -framework QuartzCore -framework CoreFoundation \
    -framework AVFoundation -framework MediaPlayer -framework MobileCoreServices \
    -o "$BUILD_DIR/SilentChat"
"$LDID" -S"$ROOT_DIR/app/entitlements.plist" "$BUILD_DIR/SilentChat"

echo "==> [5/6] Cross-compiling silentchatd (RTC sleep-wake daemon)..."
"$CLANGXX" $CXXFLAGS -I"$OSSL_INC" \
    "$ROOT_DIR/daemon/silentchatd.cpp" \
    "$OSSL_LIB/libssl.a" "$OSSL_LIB/libcrypto.a" \
    -framework CoreFoundation \
    -o "$BUILD_DIR/silentchatd"
"$LDID" -S "$BUILD_DIR/silentchatd"

echo "==> [6/6] Packaging .deb..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/DEBIAN" \
         "$STAGE_DIR/Applications/SilentChat.app" \
         "$STAGE_DIR/usr/libexec" \
         "$STAGE_DIR/Library/LaunchDaemons"

cp "$ROOT_DIR/debian/control" "$STAGE_DIR/DEBIAN/control"
cp "$ROOT_DIR/debian/postinst" "$STAGE_DIR/DEBIAN/postinst"
cp "$ROOT_DIR/debian/prerm" "$STAGE_DIR/DEBIAN/prerm"
chmod 0755 "$STAGE_DIR/DEBIAN/postinst" "$STAGE_DIR/DEBIAN/prerm"

cp "$BUILD_DIR/SilentChat" "$STAGE_DIR/Applications/SilentChat.app/SilentChat"
cp "$ROOT_DIR/app/Info.plist" "$STAGE_DIR/Applications/SilentChat.app/Info.plist"
for icon in "$ROOT_DIR"/app/Icon*.png; do
    [ -f "$icon" ] && cp "$icon" "$STAGE_DIR/Applications/SilentChat.app/"
done
cp "$ROOT_DIR/scripts/deapple.sh" "$STAGE_DIR/Applications/SilentChat.app/deapple.sh"
chmod 0755 "$STAGE_DIR/Applications/SilentChat.app/SilentChat" "$STAGE_DIR/Applications/SilentChat.app/deapple.sh"

# Bundle modern CA roots (ISRG Root X1 / Let's Encrypt) for OpenSSL 3.5 on iOS 6
if [ -n "${CACERT_PEM:-}" ] && [ -f "$CACERT_PEM" ]; then
    cp "$CACERT_PEM" "$STAGE_DIR/Applications/SilentChat.app/cacert.pem"
elif [ -f /etc/ssl/certs/ca-certificates.crt ]; then
    cp /etc/ssl/certs/ca-certificates.crt "$STAGE_DIR/Applications/SilentChat.app/cacert.pem"
elif [ -f /etc/ssl/cert.pem ]; then
    cp /etc/ssl/cert.pem "$STAGE_DIR/Applications/SilentChat.app/cacert.pem"
else
    echo "WARNING: No cacert.pem found; set CACERT_PEM=/path/to/cacert.pem before deploying."
fi

cp "$BUILD_DIR/silentchatd" "$STAGE_DIR/usr/libexec/silentchatd"
chmod 0755 "$STAGE_DIR/usr/libexec/silentchatd"
cp "$ROOT_DIR/daemon/com.silentchat.daemon.plist" "$STAGE_DIR/Library/LaunchDaemons/com.silentchat.daemon.plist"

OUT_DEB="$ROOT_DIR/build/silentchat-ios6_1.0.0_iphoneos-arm.deb"
dpkg-deb --root-owner-group -Zgzip -b "$STAGE_DIR" "$OUT_DEB"
echo "Built: $OUT_DEB"
echo "Install on iPod via SSH:"
echo "  scp $OUT_DEB root@<ipod-ip>:/tmp/"
echo "  ssh root@<ipod-ip> 'dpkg -i /tmp/silentchat-ios6_1.0.0_iphoneos-arm.deb'"
