#!/usr/bin/env bash
# build_webkit_asan.sh — Build WebKit JSC with ASan on Linux (Ubuntu/Debian)
# Usage: bash build_webkit_asan.sh [--jsc-only|--gtk]
#
# Requirements:
#   sudo apt install cmake ninja-build python3 libicu-dev ruby perl \
#        libglib2.0-dev libgtk-3-dev libsoup-3.0-dev clang-17 llvm-17

set -euo pipefail

MODE="${1:---jsc-only}"   # --jsc-only (fast) or --gtk (full browser)
JOBS=$(nproc)
WEBKIT_DIR="$(pwd)/WebKit"
BUILD_DIR="$(pwd)/WebKitBuild/ASan"

# ── Verify clang ──────────────────────────────────────────────────────────────
CLANG=$(command -v clang-17 || command -v clang-16 || command -v clang || true)
if [[ -z "$CLANG" ]]; then
    echo "[ERROR] clang not found. Install with: sudo apt install clang"
    exit 1
fi
CLANGXX="${CLANG/clang/clang++}"
echo "[INFO] Using compiler: $CLANG"

# ── Clone WebKit (shallow) ────────────────────────────────────────────────────
if [[ ! -d "$WEBKIT_DIR" ]]; then
    echo "[INFO] Cloning WebKit (shallow)..."
    git clone --depth=1 https://github.com/WebKit/WebKit.git "$WEBKIT_DIR"
fi

cd "$WEBKIT_DIR"

# ── CMake configuration ───────────────────────────────────────────────────────
mkdir -p "$BUILD_DIR"
echo "[INFO] Configuring CMake with ASan..."

cmake -B "$BUILD_DIR" \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER="$CLANG" \
    -DCMAKE_CXX_COMPILER="$CLANGXX" \
    -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g1" \
    -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g1 -std=c++20" \
    -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" \
    -DCMAKE_SHARED_LINKER_FLAGS="-fsanitize=address,undefined" \
    -DENABLE_SANITIZERS="address;undefined" \
    -DENABLE_JIT=ON \
    -DENABLE_DFG_JIT=ON \
    -DENABLE_FTL_JIT=ON \
    -DENABLE_WEBASSEMBLY=OFF \
    -DENABLE_STATIC_JSC=OFF \
    -DUSE_SYSTEM_MALLOC=OFF \
    $(if [[ "$MODE" == "--gtk" ]]; then
        echo "-DPORT=GTK -DENABLE_MINIBROWSER=ON"
    else
        echo "-DPORT=JSCOnly -DENABLE_MINIBROWSER=OFF"
    fi)

# ── Build ─────────────────────────────────────────────────────────────────────
echo "[INFO] Building with $JOBS cores (this takes 30-90 min)..."
cmake --build "$BUILD_DIR" --parallel "$JOBS" -- -k 0

# ── Locate jsc binary ─────────────────────────────────────────────────────────
JSC_BIN="$BUILD_DIR/bin/jsc"
if [[ ! -f "$JSC_BIN" ]]; then
    JSC_BIN=$(find "$BUILD_DIR" -name "jsc" -type f | head -1)
fi

if [[ -z "$JSC_BIN" ]]; then
    echo "[ERROR] jsc binary not found after build."
    exit 1
fi

echo ""
echo "[SUCCESS] Build complete!"
echo "  JSC binary: $JSC_BIN"
echo ""
echo "[INFO] Run the fuzzer with:"
echo "  JSC_BINARY=\"$JSC_BIN\" python3 fuzzer_agent.py"
echo ""
echo "[INFO] Verify ASan is working:"
echo "  WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 \\"
echo "  ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \\"
echo "  $JSC_BIN -e 'print(1+1)'"
