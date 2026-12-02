#!/usr/bin/env python3
"""yara_boot.py — drive the QNX image under QEMU over its serial
console, stage the cross-compiled YARA binary + a proof rule + two
sample files from a FAT transfer image, and run a real scan on the
target. Adapted from slice3_boot.py (Nov 18 spike harness — SerialGuest
and QEMU startup machinery unchanged; only the guest command sequence
and proof condition differ).

Usage:
  python3 yara_boot.py --image <qnx-disk.img> --transfer <fat-img> \
      [--timeout 600] [--log yara-boot.log]

Proof (all three required): `./yara --version` prints 4.6.0 on the
target; `./yara proof.yar hit.txt` reports the QNXPortProof rule;
`./yara proof.yar miss.txt` reports nothing.

What it does (live mode):
  1. Starts qemu-system-x86_64, TCG (no /dev/kvm in this VM), 512 MB
     guest RAM, -machine pc, serial console on a unix socket.
     Boot form depends on the image the SDP ships:
       *.ifs  -> -kernel <image>   (QNX boot image)
       *.img / *.qcow2 / *.raw -> -drive file=<image>,format=raw,if=ide
     The image path is discovered by slice3.sh; this script takes it
     as an argument and refuses to guess.
  2. Connects to the serial socket, waits for a login prompt (sends
     "root" — the quickstart image's documented no-password root
     shell) or a "#" shell prompt.
  3. Runs: uname -a ; mount the transfer drive ; ls it ;
     /transfer/hello-qnx ; captures every line.
  4. Prints QNX-PROOF lines and exits 0 only if the hello program's
     proof output was seen; otherwise exits 1 with the log path.

Transfer drive: a FAT image built by slice3.sh (mkfs.vfat + mcopy)
holding the cross-compiled hello-qnx. In the guest it is mounted as
  mount -t dos /dev/hd1 /transfer
(the FAT image is a superfloppy with no partition table, so QNX
exposes the whole disk as /dev/hd1; /dev/hd1t11 is tried as a
fallback. QNX mount creates /transfer itself — the IFS root is
read-only and mkdir fails there.)

Only the Python standard library is used (socket + subprocess).
No pexpect, no extra installs.
"""
import argparse
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

PROMPT_RE = re.compile(rb"(^|\n)#\s*$")
LOGIN_RE = re.compile(rb"login:\s*$", re.IGNORECASE)
PASSWORD_RE = re.compile(rb"password:\s*$", re.IGNORECASE)


def log_line(log, data: bytes):
    text = data.decode("utf-8", "replace")
    sys.stdout.write(text)
    sys.stdout.flush()
    log.write(text)
    log.flush()


class SerialGuest:
    """A QEMU serial console over a unix socket."""

    def __init__(self, sock_path, timeout=600):
        self.sock_path = sock_path
        self.timeout = timeout
        self.sock = None
        self.buf = b""

    def connect(self, wait_s=120):
        deadline = time.time() + wait_s
        last = None
        while time.time() < deadline:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(5)
                s.connect(self.sock_path)
                self.sock = s
                return
            except OSError as e:
                last = e
                time.sleep(2)
        raise TimeoutError(f"could not connect to {self.sock_path}: {last}")

    def _read_more(self):
        try:
            chunk = self.sock.recv(4096)
        except socket.timeout:
            return b""
        if not chunk:
            raise EOFError("serial socket closed (QEMU exited?)")
        return chunk

    def wait_for(self, pattern, timeout, log):
        deadline = time.time() + timeout
        while time.time() < deadline:
            m = pattern.search(self.buf)
            if m:
                out, self.buf = self.buf[: m.end()], self.buf[m.end():]
                log_line(log, out)
                return out
            self.buf += self._read_more()
        raise TimeoutError(f"timed out waiting for {pattern.pattern!r}; "
                           f"tail so far: {self.buf[-500:]!r}")

    def send(self, text):
        self.sock.sendall(text.encode() + b"\r\n")

    def wait_for_any(self, patterns, timeout, log):
        """Wait for the first of several patterns; return (index, matched)."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            for i, pat in enumerate(patterns):
                m = pat.search(self.buf)
                if m:
                    out, self.buf = self.buf[: m.end()], self.buf[m.end():]
                    log_line(log, out)
                    return i, out
            self.buf += self._read_more()
        raise TimeoutError(
            f"timed out waiting for any of "
            f"{[p.pattern for p in patterns]!r}; "
            f"tail so far: {self.buf[-500:]!r}")

    def run_command(self, cmd, timeout, log):
        """Send one command, return its output up to the next prompt.

        Two guards (both diagnosed Nov 18): the buffer is drained
        before sending so a stale prompt can't match early, and the
        wait is for the command's own terminal ECHO first — the guest
        prints a spare "# " after an empty line, so matching a bare
        prompt can return the previous step's output (probe2 showed
        every step shifted one command behind, and the mount's
        MOUNT_RC=0 was never read). Only after the echo is seen do
        we wait for the prompt.
        """
        self.buf = b""
        self.send(cmd)
        # Wait for the terminal echo of this exact command.
        self.wait_for(re.compile(re.escape(cmd.encode())), timeout, log)
        return self.wait_for(PROMPT_RE, timeout, log)

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass


def start_qemu(image, transfer, sock_path, timeout, disk=None):
    """Start QEMU. Returns the Popen handle. Boot form by image suffix.

    mkqnximage images (Nov 18 route) come as a pair: ifs.bin (multiboot
    kernel, passed with -kernel) + disk-qemu (raw system disk, IDE 0).
    A standalone .ifs works the same way with disk=None; a .img/.raw/
    .qcow2/.vmdk disk image boots from the drive alone.
    """
    cmd = [
        "qemu-system-x86_64",
        "-m", "512",
        "-machine", "pc",
        "-accel", "tcg",
        # -cpu max: runimage's flag. Diagnosed Nov 18 — with QEMU's
        # default qemu64 CPU the guest produced ZERO serial bytes in
        # 6 min (two boot paths); with -cpu max the same image boots
        # to "Startup complete" in ~2 min under TCG.
        "-cpu", "max",
        "-smp", "1",
        "-display", "none",
        "-serial", f"unix:{sock_path},server,nowait",
        "-monitor", "none",
    ]
    low = image.lower()
    base = os.path.basename(low)
    if low.endswith(".ifs") or base == "ifs.bin":
        cmd += ["-kernel", image]
    elif low.endswith((".img", ".raw", ".qcow2", ".vmdk")):
        fmt = "qcow2" if low.endswith(".qcow2") else (
            "vmdk" if low.endswith(".vmdk") else "raw")
        cmd += ["-drive", f"file={image},format={fmt},if=ide,index=0"]
    else:
        raise ValueError(
            f"unknown QNX image form: {image} "
            "(expected .ifs/ifs.bin boot image or .img/.raw/.qcow2/.vmdk "
            "disk image)")
    if disk:
        dlow = disk.lower()
        dfmt = "qcow2" if dlow.endswith(".qcow2") else (
            "vmdk" if dlow.endswith(".vmdk") else "raw")
        cmd += ["-drive", f"file={disk},format={dfmt},if=ide,index=0"]
    if transfer:
        cmd += ["-drive", f"file={transfer},format=raw,if=ide,index=1"]
    print(f"[slice3] qemu: {' '.join(cmd)}")
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)


def run_live(image, transfer, timeout, log_path, disk=None):
    if not os.path.exists(image):
        print(f"[slice3] image not found: {image}")
        return 2
    if disk and not os.path.exists(disk):
        print(f"[slice3] disk not found: {disk}")
        return 2
    if transfer and not os.path.exists(transfer):
        print(f"[slice3] transfer image not found: {transfer}")
        return 2
    tmpdir = tempfile.mkdtemp(prefix="qnx-slice3-")
    sock_path = os.path.join(tmpdir, "serial.sock")
    log = open(log_path, "w", encoding="utf-8")
    qemu = None
    try:
        qemu = start_qemu(image, transfer, sock_path, timeout, disk=disk)
        guest = SerialGuest(sock_path, timeout)
        guest.connect(wait_s=120)
        # Console phases (diagnosed Nov 18 from a manual stdio boot):
        # the image's startup.sh runs `ksh -l` on ser1 directly — there
        # is NO "login:" prompt; the shell prints one "# " prompt early
        # (buried mid-stream among boot messages) and then waits. So:
        # wait for boot to finish, then send an empty line to elicit a
        # fresh prompt. A "login:" prompt (other images) is still
        # handled first if it appears.
        STARTUP_DONE_RE = re.compile(rb"Startup complete")
        have_prompt = False
        try:
            idx, _ = guest.wait_for_any(
                (LOGIN_RE, STARTUP_DONE_RE), 300, log)
            if idx == 0:  # a login: prompt appeared
                guest.send("root")
                idx2, _ = guest.wait_for_any(
                    (PROMPT_RE, PASSWORD_RE), 120, log)
                if idx2 == 1:  # root has no password in this image
                    guest.send("")
                    guest.wait_for(PROMPT_RE, 120, log)
                have_prompt = True
        except TimeoutError:
            pass  # neither prompt nor startup-done seen; try a nudge
        if not have_prompt:
            # Sync with the shell via a marker command (NOT an empty
            # line: an empty line makes ksh print a spare "# ", which
            # shifted every later step one command behind — probe2,
            # Nov 18). The marker's echo + output give a deterministic
            # sync point: one prompt after it, no spares.
            out = guest.run_command("echo SLICE3-READY", 60, log)
            if b"SLICE3-READY" not in out:
                raise TimeoutError("shell sync marker not echoed")
        guest.run_command("uname -a", 60, log)
        if transfer:
            mounted = False
            # Device order diagnosed Nov 18 by a live probe: the FAT
            # transfer image is a superfloppy (no partition table), so
            # QNX exposes the WHOLE disk as /dev/hd1 — there is no
            # /dev/hd1t11. Try the whole disk first. Also: /transfer
            # does not exist and cannot be mkdir'd (the IFS root is
            # read-only); QNX mount creates the mountpoint itself —
            # the probe's `mount -t dos /dev/hd1 /transfer` returned
            # MOUNT_RC=0 and hello-qnx was visible under /transfer.
            for dev in ("/dev/hd1", "/dev/hd1t11"):
                out = guest.run_command(
                    f"mount -t dos {dev} /transfer 2>&1; echo MOUNT_RC=$?",
                    60, log)
                if b"MOUNT_RC=0" in out:
                    mounted = True
                    break
            if not mounted:
                print("[slice3] transfer drive did not mount; "
                      "device naming needs a live look (see log)")
                return 1
            guest.run_command("ls -l /transfer", 60, log)
            # FAT files land without the exec bit (dosfs gives 666)
            # and the IFS root is read-only, so stage everything onto
            # the writable qnx6 /data partition and run there
            # (diagnosed Nov 18 on the hello proof).
            guest.run_command(
                "cp /transfer/yara /data/yara && chmod +x /data/yara && "
                "cp /transfer/proof.yar /data/proof.yar && "
                "cp /transfer/hit.txt /data/hit.txt && "
                "cp /transfer/miss.txt /data/miss.txt && "
                "echo STAGE_OK", 60, log)
            guest.run_command("cd /data", 60, log)
            out_ver = guest.run_command("./yara --version", 180, log)
            out_hit = guest.run_command(
                "./yara proof.yar hit.txt; echo SCAN_DONE", 180, log)
            out_miss = guest.run_command(
                "./yara proof.yar miss.txt; echo SCAN_DONE", 180, log)
            out = out_ver + out_hit + out_miss
        else:
            out = b""
            out_ver = out_hit = out_miss = b""
        # Proof = all three: the binary reports its version on the
        # target, the rule matches the planted-string file, and it
        # does NOT match the clean file. ("QNXPortProof" appears in
        # no command echo, so it can only come from yara's own match
        # output.)
        ver_ok = b"4.6.0" in out_ver
        hit_ok = b"QNXPortProof" in out_hit
        miss_ok = b"QNXPortProof" not in out_miss
        proof = ver_ok and hit_ok and miss_ok
        print(f"[yara] version ok: {ver_ok}, hit matched: {hit_ok}, "
              f"miss clean: {miss_ok}")
        print(f"[slice3] proof seen: {proof}")
        return 0 if proof else 1
    except (TimeoutError, EOFError, OSError) as e:
        print(f"[slice3] FAILED: {e}")
        return 1
    finally:
        log.close()
        if qemu is not None:
            qemu.terminate()
            try:
                qemu.wait(timeout=15)
            except subprocess.TimeoutExpired:
                qemu.kill()


# ---------------- mock guest (self-test only) ----------------

MOCK_BANNER = (b"QNX Neutrino 8.0\r\n"
               b"Starting serial console...\r\n"
               b"login: ")
MOCK_CMDS = {
    b"uname -a": b"QNX localhost 8.0.0 2026/01/01 x86_64\r\n",
    b"mount -t dos /dev/hd1t11 /transfer 2>&1; echo MOUNT_RC=$?":
        b"MOUNT_RC=0\r\n",
    b"ls -l /transfer": b"-rwxr-xr-x  1 root  root  12345 hello-qnx\r\n",
    b"/transfer/hello-qnx":
        b"QNX-PROOF: hello from QNX\r\n"
        b"QNX-PROOF: sysname=QNX nodename=localhost release=8.0.0 "
        b"version=2026/01/01 machine=x86_64\r\n",
    # Same chained invocation run_live uses (chmod-in-place, else
    # copy to /data and run there); the mock answers it with the
    # same proof so the mock test covers the live path.
    b"chmod +x /transfer/hello-qnx 2>/dev/null; "
    b"/transfer/hello-qnx 2>/dev/null || "
    b"{ cp /transfer/hello-qnx /data/hello-qnx && "
    b"chmod +x /data/hello-qnx && /data/hello-qnx; }":
        b"QNX-PROOF: hello from QNX\r\n"
        b"QNX-PROOF: sysname=QNX nodename=localhost release=8.0.0 "
        b"version=2026/01/01 machine=x86_64\r\n",
}


def _mock_guest(sock_path, ready):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(1)
    ready.set()
    conn, _ = srv.accept()
    conn.sendall(MOCK_BANNER)
    buf = b""
    while True:
        try:
            chunk = conn.recv(4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        while b"\r\n" in buf or b"\n" in buf:
            line, buf = re.split(rb"\r?\n", buf, maxsplit=1)
            line = line.strip()
            conn.sendall(line + b"\r\n")  # terminal echo, as a real tty
            if line == b"root":
                conn.sendall(b"# ")
            elif line in MOCK_CMDS:
                conn.sendall(MOCK_CMDS[line] + b"# ")
            elif line:
                conn.sendall(b"sh: unknown command\r\n# ")
    conn.close()
    srv.close()


def mock_test():
    """Run the live driver path against a fake guest on a socket."""
    tmpdir = tempfile.mkdtemp(prefix="qnx-slice3-mock-")
    sock_path = os.path.join(tmpdir, "serial.sock")
    ready = threading.Event()
    t = threading.Thread(target=_mock_guest, args=(sock_path, ready),
                         daemon=True)
    t.start()
    ready.wait(timeout=10)
    log_path = os.path.join(tmpdir, "mock.log")
    log = open(log_path, "w", encoding="utf-8")
    try:
        guest = SerialGuest(sock_path, 60)
        guest.connect(wait_s=10)
        guest.wait_for(LOGIN_RE, 10, log)
        guest.send("root")
        guest.wait_for(PROMPT_RE, 10, log)
        guest.run_command("uname -a", 10, log)
        out = guest.run_command(
            "mount -t dos /dev/hd1t11 /transfer 2>&1; echo MOUNT_RC=$?",
            10, log)
        assert b"MOUNT_RC=0" in out, "mount step failed in mock"
        guest.run_command("ls -l /transfer", 10, log)
        out = guest.run_command(
            "chmod +x /transfer/hello-qnx 2>/dev/null; "
            "/transfer/hello-qnx 2>/dev/null || "
            "{ cp /transfer/hello-qnx /data/hello-qnx && "
            "chmod +x /data/hello-qnx && /data/hello-qnx; }",
            10, log)
        assert b"QNX-PROOF: hello from QNX" in out, "proof missing in mock"
        assert b"machine=x86_64" in out, "uname proof missing in mock"
        print("[slice3 mock-test] PASS — driver drove the fake guest, "
              "captured the proof lines")
        return 0
    except Exception as e:
        print(f"[slice3 mock-test] FAIL: {e}")
        return 1
    finally:
        log.close()
        t.join(timeout=2)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--image", help="QNX boot image (.ifs, ifs.bin, or disk .img/.raw/.qcow2/.vmdk)")
    ap.add_argument("--disk", help="system disk image (raw/.qcow2/.vmdk) on IDE 0 when --image is a kernel .ifs/ifs.bin")
    ap.add_argument("--transfer", help="FAT image holding hello-qnx")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--log", default="slice3-boot.log")
    ap.add_argument("--mock-test", action="store_true",
                    help="self-test the driver against a fake guest")
    args = ap.parse_args()
    if args.mock_test:
        return mock_test()
    if not args.image:
        ap.error("--image is required (or --mock-test)")
    return run_live(args.image, args.transfer, args.timeout, args.log,
                    disk=args.disk)


if __name__ == "__main__":
    sys.exit(main())
