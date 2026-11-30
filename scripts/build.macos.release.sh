#!/bin/bash
set -xe

HOST_ARCH="$(uname -m)"
TARGET_ARCH="${TARGET_ARCH:-$HOST_ARCH}"
CMAKE_ARCH_ARGS=()
DEPS_DIR=""
INSTALL_PREFIX="/usr/local"

if [ "$TARGET_ARCH" != "$HOST_ARCH" ]; then
    DEPS_DIR="/tmp/macos-deps-${TARGET_ARCH}"
    INSTALL_PREFIX="$DEPS_DIR"
    rm -rf "$DEPS_DIR" /tmp/macos-cross-src
    mkdir -p "$DEPS_DIR" /tmp/macos-cross-src
    CMAKE_ARCH_ARGS+=("-DCMAKE_OSX_ARCHITECTURES=${TARGET_ARCH}")

    brew reinstall rapidjson pkgconfig

    git clone https://github.com/madler/zlib --branch v1.3.2 --depth=1 /tmp/macos-cross-src/zlib
    cmake -S /tmp/macos-cross-src/zlib -B /tmp/macos-cross-src/zlib-build \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$DEPS_DIR" \
        -DZLIB_BUILD_TESTING=OFF \
        -DZLIB_BUILD_SHARED=OFF \
        -DZLIB_BUILD_STATIC=ON \
        "${CMAKE_ARCH_ARGS[@]}" > /dev/null
    cmake --build /tmp/macos-cross-src/zlib-build -j6 > /dev/null
    cmake --install /tmp/macos-cross-src/zlib-build > /dev/null

    git clone https://github.com/PCRE2Project/pcre2 --branch pcre2-10.47 --depth=1 /tmp/macos-cross-src/pcre2
    git -C /tmp/macos-cross-src/pcre2 submodule update --init --depth=1
    cmake -S /tmp/macos-cross-src/pcre2 -B /tmp/macos-cross-src/pcre2-build \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$DEPS_DIR" \
        -DBUILD_SHARED_LIBS=OFF \
        -DBUILD_STATIC_LIBS=ON \
        -DPCRE2_BUILD_PCRE2GREP=OFF \
        -DPCRE2_BUILD_TESTS=OFF \
        -DPCRE2_SUPPORT_JIT=AUTO \
        "${CMAKE_ARCH_ARGS[@]}" > /dev/null
    cmake --build /tmp/macos-cross-src/pcre2-build -j6 > /dev/null
    cmake --install /tmp/macos-cross-src/pcre2-build > /dev/null

    ZLIB_STATIC_LIB="$DEPS_DIR/lib/libz.a"
    PCRE2_STATIC_LIB="$DEPS_DIR/lib/libpcre2-8.a"
else
    brew reinstall rapidjson zlib pcre2 pkgconfig
    ZLIB_STATIC_LIB="$(brew --prefix zlib)/lib/libz.a"
    PCRE2_STATIC_LIB="$(brew --prefix pcre2)/lib/libpcre2-8.a"
fi

#git clone https://github.com/curl/curl --depth=1 --branch curl-7_88_1
#cd curl
#./buildconf > /dev/null
#./configure --with-ssl=/usr/local/opt/openssl@1.1 --without-mbedtls --disable-ldap --disable-ldaps --disable-rtsp --without-libidn2 > /dev/null
#cmake -DCMAKE_USE_SECTRANSP=ON -DHTTP_ONLY=ON -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_USE_LIBSSH2=OFF . > /dev/null
#make -j8 > /dev/null
#cd ..

git clone https://github.com/jbeder/yaml-cpp --depth=1
cd yaml-cpp
cmake -DCMAKE_BUILD_TYPE=Release -DYAML_CPP_BUILD_TESTS=OFF -DYAML_CPP_BUILD_TOOLS=OFF -DCMAKE_INSTALL_PREFIX="$INSTALL_PREFIX" "${CMAKE_ARCH_ARGS[@]}" . > /dev/null
make -j6 > /dev/null
sudo make install > /dev/null
cd ..

git clone https://github.com/ftk/quickjspp --depth=1
cd quickjspp
cmake -DCMAKE_BUILD_TYPE=Release "${CMAKE_ARCH_ARGS[@]}" .
make quickjs -j6 > /dev/null
sudo install -d "$INSTALL_PREFIX/lib/quickjs/"
sudo install -m644 quickjs/libquickjs.a "$INSTALL_PREFIX/lib/quickjs/"
sudo install -d "$INSTALL_PREFIX/include/quickjs/"
sudo install -m644 quickjs/quickjs.h quickjs/quickjs-libc.h "$INSTALL_PREFIX/include/quickjs/"
sudo install -m644 quickjspp.hpp "$INSTALL_PREFIX/include/"
cd ..

git clone https://github.com/PerMalmberg/libcron --depth=1
cd libcron
git submodule update --init
cmake -DCMAKE_BUILD_TYPE=Release "${CMAKE_ARCH_ARGS[@]}" .
make libcron -j6
sudo install -d "$INSTALL_PREFIX/lib/"
sudo install -m644 libcron/out/Release/liblibcron.a "$INSTALL_PREFIX/lib/"
sudo install -d "$INSTALL_PREFIX/include/libcron/"
sudo install -m644 libcron/include/libcron/* "$INSTALL_PREFIX/include/libcron/"
sudo install -d "$INSTALL_PREFIX/include/date/"
sudo install -m644 libcron/externals/date/include/date/* "$INSTALL_PREFIX/include/date/"
cd ..

git clone https://github.com/ToruNiina/toml11 --branch="v4.4.0" --depth=1
cd toml11
cmake -DCMAKE_CXX_STANDARD=11 -DCMAKE_INSTALL_PREFIX="$INSTALL_PREFIX" .
sudo make install -j6 > /dev/null
cd ..

CMAKE_SUB_ARGS=(-DCMAKE_BUILD_TYPE=Release "${CMAKE_ARCH_ARGS[@]}")
if [ -n "$DEPS_DIR" ]; then
    export PKG_CONFIG_PATH="$DEPS_DIR/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    CMAKE_SUB_ARGS+=(
        "-DCMAKE_PREFIX_PATH=$DEPS_DIR"
        "-DPCRE2_ROOT=$DEPS_DIR"
        "-DPCRE2_INCLUDE_DIR=$DEPS_DIR/include"
        "-DPCRE2_LIBRARY=$PCRE2_STATIC_LIB"
    )
fi

cmake "${CMAKE_SUB_ARGS[@]}" .
make -j6
rm -f subconverter
# shellcheck disable=SC2046
c++ -arch "${TARGET_ARCH}" -Xlinker -unexported_symbol -Xlinker "*" -o base/subconverter -framework CoreFoundation -framework Security $(find CMakeFiles/subconverter.dir/src/ -name "*.o") "$ZLIB_STATIC_LIB" "$PCRE2_STATIC_LIB" $(find . -name "*.a") -lcurl -O3

file base/subconverter
lipo -verify_arch "${TARGET_ARCH}" base/subconverter
otool -L base/subconverter
if otool -L base/subconverter | grep -Eq '/usr/local|/opt/homebrew'; then
    echo "ERROR: non-system dynamic library dependency detected in base/subconverter" >&2
    exit 1
fi

python -m ensurepip
sudo python -m pip install gitpython
python scripts/update_rules.py -c scripts/rules_config.conf

cd base
chmod +rx subconverter
chmod +r ./*
cd ..
mv base subconverter

set +xe
