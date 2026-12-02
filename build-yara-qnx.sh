#!/usr/bin/env bash
# build-yara-qnx.sh — reproducible build of YARA v4.6.0 for QNX 8.0
# (x86_64-pc-nto-qnx8.0.0) plus an on-target smoke test under QEMU.
#
# This is the slice-1 route (see yara-build-log.md) in executable
# form, with one slice-2 hygiene change: after bootstrap, the
# committed parser files are restored from the tag, so the finished
# tree's diff against upstream is exactly the one port patch.
#
# What it does, in order:
#   1. Checks host prerequisites and the QNX SDP.
#   2. Fresh clone of VirusTotal/yara at tag v4.6.0 into ./build-fresh/
#      (a scratch dir this script owns; it is wiped and recreated).
#   3. Applies yara-4.6.0-qnx.patch (the filemap.c madvise fix — the
#      entire port delta).
#   4. ./bootstrap.sh, then restores the committed parser files.
#   5. ./configure for the QNX cross build (crypto off; the five
#      HAVE_* defines ride in CFLAGS — YARA ships no config.h).
#   6. make, then verifies the CLI is a genuine QNX ELF.
#   7. Smoke test on the target: builds the 16 MB FAT transfer image
#      from yara-testdata/ and runs yara_boot.py — version must print
#      4.6.0, proof.yar must match hit.txt and must not match miss.txt.
#
# Known, stated limitation of the result: process scanning is off
# (USE_NO_PROC, upstream design for unknown hosts); file scanning is
# fully functional. The hash module and PE crypto features are off
# because OpenSSL is not wired in (--without-crypto).
#
# Env overrides: QNX_SDP (default ~/workspace/tools/qnx/qnx800),
# JOBS (default 2), SKIP_SMOKE=1 to stop after the ELF check.
set -euo pipefail

WORK="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDP="${QNX_SDP:-$HOME/workspace/tools/qnx/qnx800}"
JOBS="${JOBS:-2}"
YARA_VERSION="4.6.0"
BUILD_DIR="$WORK/build-fresh"
SRC="$BUILD_DIR/yara-$YARA_VERSION"
PATCH="$WORK/yara-4.6.0-qnx.patch"
HOST_TRIPLE="x86_64-pc-nto-qnx8.0.0"
BUILD_TRIPLE="x86_64-pc-linux-gnu"
CFLAGS_QNX="-O2 -DHAVE_STRLCPY=1 -DHAVE_STRLCAT=1 -DHAVE_MEMMEM=1 -DHAVE_TIMEGM=1 -DHAVE_CLOCK_GETTIME=1"
PARSER_FILES="libyara/grammar.c libyara/grammar.h libyara/hex_grammar.c libyara/hex_grammar.h libyara/re_grammar.c libyara/re_grammar.h libyara/lexer.c libyara/hex_lexer.c libyara/re_lexer.c"

say() { printf '\n== %s ==\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# --- 1. prerequisites -------------------------------------------------
say "checking prerequisites"
for tool in git autoreconf make patch file qemu-system-x86_64 mkfs.vfat mcopy python3; do
  command -v "$tool" >/dev/null 2>&1 || die "missing host tool: $tool
  (Debian/Ubuntu: sudo apt-get install -y git autoconf automake libtool make patch file qemu-system-x86 dosfstools mtools python3)"
done
[ -f "$SDP/qnxsdp-env.sh" ] || die "QNX SDP not found at $SDP (set QNX_SDP)"
[ -f "$PATCH" ] || die "port patch not found: $PATCH"
[ -d "$WORK/yara-testdata" ] || die "smoke-test data not found: $WORK/yara-testdata"
[ -f "$WORK/yara_boot.py" ] || die "smoke-test harness not found: $WORK/yara_boot.py"
[ -f "$WORK/qnx-image/output/ifs.bin" ] || die "QNX boot image not found under $WORK/qnx-image/output"
[ -f "$HOME/.qnx/license/licenses" ] || echo "note: no license copy at ~/.qnx/license/licenses — qcc may fail; see SPIKE-LOG.md for the /root-vs-\$HOME quirk"

# --- 2. fresh checkout -------------------------------------------------
say "fresh clone of yara v$YARA_VERSION"
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"
git clone --depth 1 --branch "v$YARA_VERSION" \
  https://github.com/VirusTotal/yara.git "$SRC"

# --- 3. the one port patch ---------------------------------------------
say "applying the QNX port patch"
cd "$SRC"
patch -p1 < "$PATCH"

# --- 4. bootstrap + pin committed parsers -------------------------------
say "bootstrap (autoreconf)"
./bootstrap.sh
# autoreconf regenerates the committed parser files; restore the
# tag's versions so the tree diff stays exactly the one patch. The
# checkout also refreshes their mtimes, so make will not regenerate
# them (their .y/.l sources are older).
git checkout -- $PARSER_FILES
touch $PARSER_FILES

# --- 5. configure -------------------------------------------------------
say "configure (cross: $HOST_TRIPLE, crypto off)"
# shellcheck disable=SC1091
. "$SDP/qnxsdp-env.sh" >/dev/null
./configure --host="$HOST_TRIPLE" --build="$BUILD_TRIPLE" \
  CC=qcc --without-crypto CFLAGS="$CFLAGS_QNX"

# --- 6. build + ELF check ------------------------------------------------
say "make -j$JOBS"
make -j"$JOBS"
file ./yara | grep -q "ldqnx" \
  || die "build finished but ./yara is not a QNX ELF: $(file ./yara)"
echo "QNX ELF verified: $(file ./yara | cut -c1-140)"
echo "tree diff vs v$YARA_VERSION (should be the one patch only):"
git diff --stat

# --- 7. on-target smoke test ---------------------------------------------
if [ "${SKIP_SMOKE:-0}" = "1" ]; then
  say "SKIP_SMOKE=1 — stopping after the ELF check"
  exit 0
fi
say "smoke test on the QNX target (QEMU)"
SMOKE_IMG="$BUILD_DIR/smoke-transfer.img"
dd if=/dev/zero of="$SMOKE_IMG" bs=1M count=16 status=none
mkfs.vfat -F 16 "$SMOKE_IMG" >/dev/null
mcopy -i "$SMOKE_IMG" "$SRC/yara" ::yara
mcopy -i "$SMOKE_IMG" "$WORK/yara-testdata/proof.yar" ::proof.yar
mcopy -i "$SMOKE_IMG" "$WORK/yara-testdata/hit.txt" ::hit.txt
mcopy -i "$SMOKE_IMG" "$WORK/yara-testdata/miss.txt" ::miss.txt
python3 "$WORK/yara_boot.py" \
  --image "$WORK/qnx-image/output/ifs.bin" \
  --disk "$WORK/qnx-image/output/disk-qemu" \
  --transfer "$SMOKE_IMG" \
  --log "$BUILD_DIR/smoke-boot.log"
say "BUILD + SMOKE TEST PASSED"
echo "binary : $SRC/yara"
echo "log    : $BUILD_DIR/smoke-boot.log"
