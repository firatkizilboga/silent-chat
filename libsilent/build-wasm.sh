#!/bin/sh
set -eu
: "${OPENSSL_SOURCE:?Set OPENSSL_SOURCE to the absolute path of OpenSSL 3.5 source}"
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build=${OPENSSL_BUILD:-"$root/build/openssl"}
dest=${1:-"$root/../web-react/public/libsilent"}
mkdir -p "$build" "$dest"

if [ ! -f "$build/libcrypto.a" ] || [ ! -f "$build/include/openssl/opensslv.h" ]; then
  (
    cd "$build"
    if [ ! -f Makefile ]; then
      CC=emcc AR=emar RANLIB=emranlib perl "$OPENSSL_SOURCE/Configure" linux-generic32 \
        no-shared no-asm no-threads no-tests no-ui-console no-dso no-module no-sock \
        no-afalgeng no-engine no-secure-memory -DOPENSSL_NO_ATOMICS
    fi
    make CROSS_COMPILE= CC=emcc AR=emar RANLIB=emranlib build_generated
    make -j"${JOBS:-4}" CROSS_COMPILE= CC=emcc AR=emar RANLIB=emranlib libcrypto.a
  )
fi

obj="$build/silent_core.o"
emcc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -fvisibility=hidden \
  -DSILENT_BUILDING -I"$root/include" \
  -c "$root/src/silent_core.c" -o "$obj"

em++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror \
  -fvisibility=hidden -fvisibility-inlines-hidden -DSILENT_BUILDING \
  -I"$root/include" -I"$build/include" -I"$OPENSSL_SOURCE/include" \
  "$root/src/silent.cpp" "$obj" "$build/libcrypto.a" \
  -sMODULARIZE -sEXPORT_ES6 -sALLOW_MEMORY_GROWTH \
  -sENVIRONMENT=web,node -sEXPORTED_RUNTIME_METHODS=HEAPU8,HEAPU32 \
  -sEXPORTED_FUNCTIONS=_malloc,_free,_silent_version,_silent_get_suite_info,_silent_generate,_silent_identity_create,_silent_identity_free,_silent_identity_suite,_silent_identity_public,_silent_public_validate,_silent_auth_sign,_silent_auth_verify,_silent_seal,_silent_open \
  -o "$dest/silent.mjs"
