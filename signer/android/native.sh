#!/bin/sh
# Builds the Rust library of one variant and the JNI binding over it.
#   native.sh host <variant> <out>                      for the JVM tests on this machine
#   native.sh android <variant> <out> <ndk> <min-sdk>   arm64-v8a, into <out>/arm64-v8a
# <variant> is shipped or devicetest. HANDSAL_CARGO names a rustup cargo when the one on PATH has no Android target.
set -eu
kind=$1 variant=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
ffi=$here/../ffi
jni=$here/library/src/main/c
cargo=${HANDSAL_CARGO:-cargo}
case $cargo in */*) PATH=$(dirname "$cargo"):$PATH ;; esac
export PATH

name=handsal_ffi
[ "$variant" = shipped ] || name=handsal_ffi_$variant
package=handsal-ffi-$variant

case $kind in
host)
    "$cargo" build --quiet --manifest-path "$ffi/Cargo.toml" --package "$package"
    mkdir -p "$out"
    case $(uname -s) in
    Darwin)
        cp "$ffi/target/debug/lib$name.dylib" "$out/libhandsal_ffi.dylib"
        install_name_tool -id @loader_path/libhandsal_ffi.dylib "$out/libhandsal_ffi.dylib"
        codesign --force --sign - "$out/libhandsal_ffi.dylib" 2>/dev/null
        suffix=dylib platform=darwin origin=
        ;;
    *)
        cp "$ffi/target/debug/lib$name.so" "$out/libhandsal_ffi.so"
        suffix=so platform=linux origin='-Wl,-rpath,$ORIGIN'
        ;;
    esac
    # the JVM's jni.h: the NDK's one belongs to Android's C library
    : "${JAVA_HOME:?JAVA_HOME names the JDK}"
    cc -shared -fPIC -Wall -Wextra -Werror -fvisibility=hidden $origin \
        -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$platform" -I"$ffi/include" -I"$jni" \
        "$jni/handsal_jni.c" -L"$out" -lhandsal_ffi -o "$out/libhandsal_jni.$suffix"
    if [ "$variant" = devicetest ]; then
        cc -shared -fPIC -Wall -Wextra -Werror -fvisibility=hidden $origin \
            -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/$platform" -I"$ffi/include" -I"$jni" \
            "$here/devicetest/src/main/c/conformance_jni.c" -L"$out" -lhandsal_ffi \
            -o "$out/libhandsal_conformance_jni.$suffix"
    fi
    ;;
android)
    ndk=$4 api=$5
    set -- "$ndk"/toolchains/llvm/prebuilt/*/bin
    bin=$1
    clang=$bin/aarch64-linux-android$api-clang
    CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$clang "$cargo" rustc --quiet --release --lib \
        --manifest-path "$ffi/Cargo.toml" --package "$package" --target aarch64-linux-android -- \
        -C link-arg=-Wl,-soname,libhandsal_ffi.so -C link-arg=-Wl,-z,max-page-size=16384
    abi=$out/arm64-v8a
    mkdir -p "$abi"
    cp "$ffi/target/aarch64-linux-android/release/lib$name.so" "$abi/libhandsal_ffi.so"
    "$clang" -shared -fPIC -O2 -Wall -Wextra -Werror -fvisibility=hidden -Wl,-z,max-page-size=16384 \
        -I"$ffi/include" -I"$jni" "$jni/handsal_jni.c" -L"$abi" -lhandsal_ffi -o "$abi/libhandsal_jni.so"
    if [ "$variant" = devicetest ]; then
        "$clang" -shared -fPIC -O2 -Wall -Wextra -Werror -fvisibility=hidden -Wl,-z,max-page-size=16384 \
            -I"$ffi/include" -I"$jni" "$here/devicetest/src/main/c/conformance_jni.c" -L"$abi" -lhandsal_ffi \
            -o "$abi/libhandsal_conformance_jni.so"
    fi
    ;;
*)
    echo "native.sh: unknown kind $kind" >&2
    exit 2
    ;;
esac
