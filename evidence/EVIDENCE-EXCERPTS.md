# Evidence excerpts — YARA 4.6.0 on QNX 8.0

Short excerpts from the full logs in this folder. Full files:
`tests-boot.log`, `tests-results.json`, `build-fresh-run.log`,
`smoke-boot.log`, `slice1-yara-boot.log`.

## 1. Fresh-build binary is a genuine QNX ELF

From `build-fresh-run.log` (the end-to-end run of
`../build-yara-qnx.sh`, Dec 2, 2026):

```
QNX ELF verified: ./yara: ELF 64-bit LSB pie executable, x86-64,
version 1 (SYSV), dynamically linked, interpreter
/usr/lib/ldqnx-64.so.2, ...
```

Binary size in the fresh build: 528,712 bytes.

## 2. Fresh tree diff vs upstream v4.6.0 is exactly the one patch

From `build-fresh-run.log`:

```
tree diff vs v4.6.0 (should be the one patch only):
 libyara/filemap.c | 8 ++++++++
 1 file changed, 8 insertions(+)
```

## 3. On-target smoke test (fresh build, under QEMU)

From `smoke-boot.log` — guest is QNX 8.0.0 x86_64:

```
# uname -a
QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
# ./yara --version
4.6.0
# ./yara proof.yar hit.txt; echo SCAN_DONE
QNXPortProof hit.txt
SCAN_DONE
# ./yara proof.yar miss.txt; echo SCAN_DONE
SCAN_DONE
```

The rule `QNXPortProof` matched the file containing the proof string
and produced no match on the clean file. The build script's verdict
line, from `build-fresh-run.log`:

```
[yara] version ok: True, hit matched: True, miss clean: True
== BUILD + SMOKE TEST PASSED ==
```

## 4. Upstream test suite on the target: 17 of 17 pass

From `tests-boot.log`: each of the 17 configured check programs was
run individually on QNX 8.0.0 x86_64 under QEMU and reported
`TEST_RC=0` — 17 occurrences of `TEST_RC=0`, no non-zero exit codes.
Per-test results (exit codes and guest wall times) are in
`tests-results.json`:

test-arena, test-alignment, test-atoms, test-api (22.4s),
test-rules (37.6s), test-pe, test-elf, test-version, test-bitmask,
test-math, test-stack, test-re-split, test-async, test-iterators,
test-exec, test-string, test-dotnet — all pass.

Five upstream test programs are absent from this configure's check
set (not failures): test-magic (no libmagic), test-pb (no
protobuf-c), test-exception (POSIX conditional false for the
nto-qnx host), test-macho and test-dex (modules off in this
configure).

## 5. Slice-1 proof (Nov 25, 2026)

`slice1-yara-boot.log` records the original port proof with the
slice-1 binary (532,984 bytes): same QNX 8.0.0 guest, `--version`
printed 4.6.0, `QNXPortProof` matched hit.txt, miss.txt unmatched.
