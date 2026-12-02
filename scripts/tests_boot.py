#!/usr/bin/env python3
"""tests_boot.py — run the YARA `make check` test programs on the QNX
target under QEMU and record per-test results.

Reuses the serial/QEMU machinery from yara_boot.py (slice-1 harness)
unchanged; only the guest command sequence differs:

  1. Boot the mkqnximage guest (ifs.bin + disk-qemu), sync to its ksh
     serial shell exactly as yara_boot.run_live does.
  2. Mount the FAT transfer image at /transfer (whole-disk /dev/hd1
     first, /dev/hd1t11 fallback — slice-1 diagnosis).
  3. Stage the test tree to the writable qnx6 partition:
     /transfer/bin + /transfer/tests -> /data/yt, chmod +x the bins.
  4. cd /data/yt, export TOP_SRCDIR=TOP_BUILDDIR=/data/yt (the tests
     resolve fixtures as $TOP_SRCDIR/tests/data/...; a few use plain
     relative tests/data/... paths, which the cwd covers).
  5. Run each test program in turn, capturing its exit code. A test
     that exceeds its per-test timeout is interrupted with Ctrl-C and
     recorded as TIMEOUT so one hang cannot stall the whole suite.
  6. Write a JSON results file next to the serial log and print a
     PASS/FAIL/TIMEOUT summary. Exit 0 iff every test passed.

Usage:
  python3 tests_boot.py --image qnx-image/output/ifs.bin \
      --disk qnx-image/output/disk-qemu \
      --transfer yara-tests-transfer.img \
      [--per-test-timeout 900] [--log tests-boot.log] \
      [--results tests-results.json]
"""
import argparse
import json
import os
import re
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from yara_boot import (  # noqa: E402
    SerialGuest, start_qemu, PROMPT_RE, LOGIN_RE, PASSWORD_RE)

TESTS = [
    "test-arena", "test-alignment", "test-atoms", "test-api",
    "test-rules", "test-pe", "test-elf", "test-version",
    "test-bitmask", "test-math", "test-stack", "test-re-split",
    "test-async", "test-iterators", "test-exec", "test-string",
    "test-dotnet",
]


def boot_and_sync(guest, log):
    """Mirror yara_boot.run_live's console sync sequence."""
    STARTUP_DONE_RE = re.compile(rb"Startup complete")
    have_prompt = False
    try:
        idx, _ = guest.wait_for_any((LOGIN_RE, STARTUP_DONE_RE), 300, log)
        if idx == 0:
            guest.send("root")
            idx2, _ = guest.wait_for_any((PROMPT_RE, PASSWORD_RE), 120, log)
            if idx2 == 1:
                guest.send("")
                guest.wait_for(PROMPT_RE, 120, log)
            have_prompt = True
    except TimeoutError:
        pass
    if not have_prompt:
        out = guest.run_command("echo SLICE3-READY", 60, log)
        if b"SLICE3-READY" not in out:
            raise TimeoutError("shell sync marker not echoed")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--image", required=True)
    ap.add_argument("--disk", required=True)
    ap.add_argument("--transfer", required=True)
    ap.add_argument("--per-test-timeout", type=int, default=900)
    ap.add_argument("--log", default="tests-boot.log")
    ap.add_argument("--results", default="tests-results.json")
    args = ap.parse_args()

    for p in (args.image, args.disk, args.transfer):
        if not os.path.exists(p):
            print(f"[tests] not found: {p}")
            return 2

    tmpdir = tempfile.mkdtemp(prefix="qnx-tests-")
    sock_path = os.path.join(tmpdir, "serial.sock")
    log = open(args.log, "w", encoding="utf-8")
    qemu = None
    results = {}
    try:
        qemu = start_qemu(args.image, args.transfer, sock_path, 600,
                          disk=args.disk)
        guest = SerialGuest(sock_path, 600)
        guest.connect(wait_s=120)
        boot_and_sync(guest, log)
        guest.run_command("uname -a", 60, log)

        mounted = False
        for dev in ("/dev/hd1", "/dev/hd1t11"):
            out = guest.run_command(
                f"mount -t dos {dev} /transfer 2>&1; echo MOUNT_RC=$?",
                60, log)
            if b"MOUNT_RC=0" in out:
                mounted = True
                break
        if not mounted:
            print("[tests] transfer drive did not mount")
            return 1
        guest.run_command("ls /transfer", 60, log)
        guest.run_command(
            "mkdir /data/yt 2>/dev/null; "
            "cp -r /transfer/bin /data/yt/bin && "
            "cp -r /transfer/tests /data/yt/tests && "
            "chmod +x /data/yt/bin/* && echo STAGE_OK", 600, log)
        out = guest.run_command("ls /data/yt/bin | wc -l; "
                                "ls /data/yt/tests/data | head -3", 120, log)
        print(f"[tests] staged bin count line: {out[-120:]!r}")
        guest.run_command("cd /data/yt", 60, log)
        guest.run_command("export TOP_SRCDIR=/data/yt", 60, log)
        guest.run_command("export TOP_BUILDDIR=/data/yt", 60, log)

        for t in TESTS:
            print(f"[tests] running {t} ...", flush=True)
            started = time.time()
            try:
                out = guest.run_command(
                    f"./bin/{t}; echo TEST_RC=$?", args.per_test_timeout,
                    log)
                m = re.search(rb"TEST_RC=(\d+)", out)
                rc = int(m.group(1)) if m else None
                results[t] = {
                    "status": "pass" if rc == 0 else "fail",
                    "rc": rc,
                    "seconds": round(time.time() - started, 1),
                }
            except (TimeoutError, EOFError, OSError) as e:
                results[t] = {
                    "status": "timeout",
                    "rc": None,
                    "seconds": round(time.time() - started, 1),
                    "note": f"interrupted: {e}",
                }
                # Ctrl-C the guest shell back to a prompt and resync.
                try:
                    guest.sock.sendall(b"\x03")
                    guest.buf = b""
                    guest.wait_for(PROMPT_RE, 120, log)
                    guest.run_command("echo RESYNC_OK", 60, log)
                except Exception as e2:  # shell lost; stop the suite
                    print(f"[tests] shell unrecoverable after {t}: {e2}")
                    results[t]["note"] += "; shell lost, suite aborted"
                    break
            print(f"[tests] {t}: {results[t]['status']} "
                  f"(rc={results[t]['rc']}, {results[t]['seconds']}s)",
                  flush=True)
    except (TimeoutError, EOFError, OSError) as e:
        print(f"[tests] FAILED: {e}")
        return 1
    finally:
        log.close()
        if qemu is not None:
            qemu.terminate()
            try:
                qemu.wait(timeout=15)
            except Exception:
                qemu.kill()

    with open(args.results, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, sort_keys=True)
    npass = sum(1 for r in results.values() if r["status"] == "pass")
    nfail = sum(1 for r in results.values() if r["status"] == "fail")
    ntime = sum(1 for r in results.values() if r["status"] == "timeout")
    print(f"[tests] SUMMARY: {npass} pass, {nfail} fail, "
          f"{ntime} timeout, {len(results)} run of {len(TESTS)}")
    return 0 if (nfail == 0 and ntime == 0
                 and len(results) == len(TESTS)) else 1


if __name__ == "__main__":
    sys.exit(main())
