#!/usr/bin/env bash
# mayhem/build.sh — build PhASAR (sanitized) + its libFuzzer harnesses, standalone reproducers and
# the known-answer selftest that mayhem/test.sh runs. Idempotent and offline: the git submodules
# come from /opt/toolchains/deps (Dockerfile), LLVM 17 from apt.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
SANITIZER_FLAGS="${SANITIZER_FLAGS-"-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g"}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${SRC:=/mayhem}"
export CC CXX
cd "$SRC"

# Upstream's submodules (external/ is gitignored) — restore them from the in-image cache.
dep() { # <external dir> <deps name>
  if [ ! -f "external/$1/CMakeLists.txt" ]; then
    rm -rf "external/$1"; mkdir -p "external/$1"
    cp -a "/opt/toolchains/deps/$2/src/." "external/$1/"
    chmod -R u+w "external/$1"
  fi
}
dep json json-098eebd
dep json-schema-validator json-schema-validator-9abddfa
dep CRoaring CRoaring-d39b6c4

FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1"

cmake -S mayhem/harnesses -B build-mayhem -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_SCAN_FOR_MODULES=OFF \
  -DCMAKE_C_FLAGS="$FLAGS" -DCMAKE_CXX_FLAGS="$FLAGS" \
  -DCMAKE_C_FLAGS_RELEASE="" -DCMAKE_CXX_FLAGS_RELEASE="" \
  -DPHASAR_LLVM_VERSION=17.0 -DLLVM_DIR=/usr/lib/llvm-17/lib/cmake/llvm \
  -DBUILD_SHARED_LIBS=OFF -DPHASAR_ALLOW_LTO_IN_RELEASE_BUILD=OFF -DPHASAR_TARGET_ARCH="" \
  -DPHASAR_BUILD_UNITTESTS=OFF -DPHASAR_BUILD_IR=OFF -DPHASAR_ENABLE_INTEGRATIONTESTS=OFF \
  -DPHASAR_BUILD_TOOLS=OFF -DPHASAR_USE_Z3=OFF -DBUILD_PHASAR_CLANG=OFF -DPHASAR_ENABLE_WARNINGS=OFF -DROARING_USE_CPM=OFF -DENABLE_ROARING_TESTS=OFF \
  -DLSAN_OFF_SRC="$SRC/mayhem/lsan_off.cc" -DFUZZ_ENGINE="$LIB_FUZZING_ENGINE" -DSTANDALONE_MAIN="$STANDALONE_FUZZ_MAIN"

HARNESSES="fuzz_alias_ir fuzz_icfg_ir fuzz_ifds_ir fuzz_aliasset_json fuzz_callgraph_json fuzz_taintconfig_json fuzz_typehierarchy_json"
TARGETS="phasar_selftest"
for h in $HARNESSES; do TARGETS="$TARGETS $h $h-standalone"; done
# shellcheck disable=SC2086
cmake --build build-mayhem -j"$MAYHEM_JOBS" --target $TARGETS

for h in $HARNESSES; do
  install -m 755 "build-mayhem/$h" "build-mayhem/$h-standalone" "$SRC/"
done
install -m 755 build-mayhem/phasar_selftest "$SRC/phasar_selftest"
