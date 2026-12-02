# YARA 4.6.0 on QNX 8.0

A port of [YARA](https://github.com/VirusTotal/yara) 4.6.0 to the
QNX 8.0 real-time operating system (x86-64 target), with a
reproducible build script and upstream test-suite results from the
target itself.

YARA is the pattern-matching tool used by malware researchers and
incident responders to describe patterns in files and scan for them.
QNX 8.0 is a real-time OS used in embedded systems, including
automotive and medical devices. This project makes YARA's file
scanning and rules engine run natively on QNX 8.0, so files on a QNX
system can be scanned with standard YARA rules.

Entry for the QNX Global Hackathon (qnx.devpost.com), category:
Open-Source Contribution & Ports. Upstream project:
https://github.com/VirusTotal/yara (tag v4.6.0). This repository is
not a fork; it contains the port patch, the QNX build files, and
the test evidence. Upstream YARA is BSD 2-Clause licensed; the
patch in this repository is offered under the same terms.

## The port is one patch

The entire source delta against upstream v4.6.0 is one change in
`libyara/filemap.c` (`yara-4.6.0-qnx.patch`, 8 added lines):

QNX does not provide the BSD spelling `madvise` / `MADV_SEQUENTIAL`
used by the file-mapping code. Under `#if defined(__QNX__)`, the
patch calls the POSIX forms instead — `posix_madvise` with
`POSIX_MADV_SEQUENTIAL`. Same hint, same ignored return value;
nothing else in the tree is modified. A fresh build's
`git diff --stat` against the v4.6.0 tag shows exactly this one
file (see `evidence/build-fresh-run.log`).

The build is configured with `--without-crypto`, because OpenSSL
is not wired into this build (see Limitations).

## Build and run

### Prerequisites

- A Linux host (the reference build used Ubuntu 24.04) with:
  `git`, `autoconf`, `automake`, `libtool`, `make`, `patch`,
  `file`, `qemu-system-x86_64`, `dosfstools`, `mtools`, `python3`.
  On Debian/Ubuntu:
  `sudo apt-get install -y git autoconf automake libtool make patch file qemu-system-x86 dosfstools mtools python3`
- QNX SDP 8.0 installed (free for non-commercial use through the
  QNX Everywhere program; a myQNX account and license acceptance
  are required). Default location expected by the script:
  `~/workspace/tools/qnx/qnx800` — override with the `QNX_SDP`
  environment variable.
- A QNX license visible to the toolchain (the SDP environment
  reads `~/.qnx/license/licenses`).
- A QEMU target image for QNX 8.0 built with the SDP's
  `mkqnximage` tool, placed at `qnx-image/output/` (the script
  needs `ifs.bin` and the `disk-qemu` disk image from that
  output). The target is QEMU; no hardware is required.

### Steps

```sh
./build-yara-qnx.sh
```

The script performs the whole route and stops on any failure:

1. Checks host prerequisites and the QNX SDP.
2. Fresh clone of VirusTotal/yara at tag v4.6.0 into
   `./build-fresh/` (a scratch directory the script owns).
3. Applies `yara-4.6.0-qnx.patch`.
4. Runs `./bootstrap.sh`, then restores the parser files committed
   in the tag, so the finished tree's diff against upstream is
   exactly the one port patch.
5. Configures the cross build for `x86_64-pc-nto-qnx8.0.0` with
   the SDP's `qcc`: `--without-crypto`, and five `HAVE_*` feature
   defines passed in CFLAGS (YARA ships no config.h, so the
   defines must ride on the command line):
   `HAVE_STRLCPY`, `HAVE_STRLCAT`, `HAVE_MEMMEM`, `HAVE_TIMEGM`,
   `HAVE_CLOCK_GETTIME`.
6. `make`, then verifies the resulting `yara` binary is a genuine
   QNX ELF (`file` must report the QNX interpreter
   `/usr/lib/ldqnx-64.so.2`).
7. Smoke test on the target: stages the binary, the proof rule
   (`yara-testdata/proof.yar`), and two samples onto a FAT
   transfer image and boots QNX 8.0 under QEMU via
   `scripts/yara_boot.py`. The run must print version 4.6.0, the
   rule `QNXPortProof` must match `hit.txt`, and it must not match
   `miss.txt`. On success the script prints
   `BUILD + SMOKE TEST PASSED`.

Environment overrides: `QNX_SDP` (SDP location), `JOBS`
(parallel make jobs, default 2), `SKIP_SMOKE=1` (stop after the
ELF check).

Toolchain: QNX SDP 8.0, `qcc` targeting x86_64
(`gcc_ntox86_64`). Target: QNX 8.0.0 x86_64 under QEMU
(qemu-system-x86_64, TCG emulation, 512 MB RAM).

## Test results: 17 of 17 on the target

YARA's upstream test suite was run on QNX 8.0 itself (not on the
build host). The configured check programs were staged with the
upstream `tests/data` fixtures onto a transfer image and run one
by one in the QEMU guest by `scripts/tests_boot.py`, with per-test
exit codes captured.

All 17 programs in this configure's check set passed (exit
code 0): test-arena, test-alignment, test-atoms, test-api,
test-rules, test-pe, test-elf, test-version, test-bitmask,
test-math, test-stack, test-re-split, test-async, test-iterators,
test-exec, test-string, test-dotnet. Zero failures, zero timeouts.
Machine-readable results: `evidence/tests-results.json`. Full
serial transcript: `evidence/tests-boot.log`.

Five upstream test programs are absent from the check set because
their features are off in this configure; they are not failures:
test-magic (no libmagic), test-pb (no protobuf-c), test-exception
(gated on a POSIX conditional that is false for the nto-qnx
host), test-macho and test-dex (modules off).

## Limitations — stated plainly

- **Process scanning is off.** YARA is built with `USE_NO_PROC`
  (the upstream design for hosts without a supported process
  memory API), so scanning the memory of a running process is not
  available. File scanning — the primary use — is fully
  functional, as the test results above show.
- **Crypto features are off.** The build uses `--without-crypto`
  because OpenSSL is not wired in. The `hash` module and the PE
  module's crypto-dependent features are therefore unavailable.
  Wiring in the QNX OpenSSL port would remove this limitation; it
  has not been done yet.
- The build currently targets x86-64 only. An aarch64le build has
  not been attempted.

## Repository layout

- `yara-4.6.0-qnx.patch` — the entire port delta (one file,
  8 lines).
- `build-yara-qnx.sh` — reproducible build + on-target smoke test.
- `scripts/yara_boot.py` — QEMU boot/serial harness for the smoke
  test.
- `scripts/tests_boot.py` — driver that runs the upstream test
  suite inside the guest.
- `yara-testdata/` — the proof rule (`proof.yar`, rule
  `QNXPortProof`) and its positive/negative samples (`hit.txt`,
  `miss.txt`).
- `evidence/` — `tests-results.json` (per-test results),
  `tests-boot.log` (full test-run transcript), `build-fresh-run.log`
  and `smoke-boot.log` (the verified fresh-build run),
  `slice1-yara-boot.log` (the original port proof, Nov 25, 2026),
  and `EVIDENCE-EXCERPTS.md` (the key lines, quoted).
