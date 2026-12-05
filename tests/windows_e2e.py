"""Windows release CLI acceptance test. Requires Python 3.11+ and pywinpty."""

import argparse
import hashlib
import os
from pathlib import Path
import queue
import random
import signal
import subprocess
import tempfile
import threading
import time

from winpty import PtyProcess

PASSWORD = "offline-synthetic-44!"
WRONG = "different-synthetic-99!"
MIB = 1024 * 1024


class Terminal:
    def __init__(self, binary, directory, arguments):
        self.process = PtyProcess.spawn(
            [str(binary), *map(str, arguments)], cwd=str(directory), dimensions=(24, 300)
        )
        self.events = queue.Queue()
        self.output = ""
        self.offset = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        try:
            while True:
                value = self.process.read(4096)
                if not value:
                    break
                self.events.put(value)
        except EOFError:
            pass
        finally:
            self.events.put(None)

    def password(self, prompt, value):
        end = time.monotonic() + 20
        while prompt not in self.output[self.offset:]:
            block = self.events.get(timeout=max(0, end - time.monotonic()))
            if block is None:
                raise AssertionError(f"Exited before {prompt!r}: {self.output!r}")
            self.output += block
        self.offset = self.output.index(prompt, self.offset) + len(prompt)
        self.process.write(value + "\r")

    def finish(self):
        end = time.monotonic() + 45
        while True:
            block = self.events.get(timeout=max(0, end - time.monotonic()))
            if block is None:
                break
            self.output += block
        self.process.wait()
        assert PASSWORD not in self.output, "password echoed"
        assert WRONG not in self.output, "incorrect password echoed"
        return self.process.exitstatus, self.output

    def kill(self):
        if self.process.isalive():
            os.kill(self.process.pid, signal.SIGTERM)
            self.process.wait()


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def acceptance(binary, directory):
    def command(*arguments, password=PASSWORD, confirm=None, success=True):
        terminal = Terminal(binary, directory, arguments)
        try:
            terminal.password("Vault password:", password)
            if confirm is not None:
                terminal.password("Confirm password:", confirm)
            status, output = terminal.finish()
            assert (status == 0) == success, (arguments, status, output)
            print(f"PASS {arguments}", flush=True)
            return output
        finally:
            terminal.kill()

    def interrupted(arguments, destination, confirm=None):
        terminal = Terminal(binary, directory, arguments)
        try:
            terminal.password("Vault password:", PASSWORD)
            if confirm is not None:
                terminal.password("Confirm password:", confirm)
            end = time.monotonic() + 30
            while time.monotonic() < end:
                stages = list(directory.glob(".localvault-stage-*"))
                if stages and stages[0].stat().st_size >= MIB:
                    break
                assert terminal.process.isalive(), "operation exited before forced termination"
                time.sleep(0.005)
            else:
                raise AssertionError("staging file never reached 1 MiB")
        finally:
            terminal.kill()
        assert not (directory / destination).exists()
        for path in stages:
            path.unlink()
        print(f"PASS forced termination with staged data and absent output: {arguments[0]}", flush=True)

    big = directory / "large-source.bin"
    small = directory / "sensitive-marker.txt"
    empty = directory / "empty"
    random_bytes = random.Random(529)
    with big.open("wb") as stream:
        for _ in range(128):
            stream.write(random_bytes.randbytes(MIB))
    small.write_bytes(b"synthetic-payload-unique\n")
    empty.touch()
    assert subprocess.check_output([binary, "--version"]).strip() == b"localvault 0.1.0"
    assert b"localvault backup" in subprocess.check_output([binary, "--help"])

    command("create", "mismatch.lv", small.name, confirm=WRONG, success=False)
    assert not (directory / "mismatch.lv").exists()

    interrupted(("create", "crashed.lv", big.name), "crashed.lv", confirm=PASSWORD)
    command("create", "vault.lv", small.name, empty.name, big.name, confirm=PASSWORD)
    vault = directory / "vault.lv"
    with vault.open("rb") as stream:
        header = stream.read(MIB)
        assert small.name.encode() not in header
        assert small.read_bytes() not in header
    listed = command("list", vault.name)
    assert all(name in listed for name in (small.name, empty.name, big.name)), listed
    command("verify", vault.name)
    assert "authentication failed" in command("verify", vault.name, password=WRONG, success=False)
    assert "already exists" in command("create", vault.name, small.name, confirm=PASSWORD, success=False)

    command("backup", vault.name, "backup.lv")
    original_hash = digest(vault)
    assert digest(directory / "backup.lv") == original_hash
    vault.unlink()
    command("restore", "backup.lv", "restored.lv")
    restored = directory / "restored.lv"
    assert digest(restored) == original_hash
    interrupted(("extract", restored.name, 3, "crashed.bin"), "crashed.bin")
    command("extract", restored.name, 1, "small.out")
    command("extract", restored.name, 2, "empty.out")
    command("extract", restored.name, 3, "large.out")
    assert (directory / "small.out").read_bytes() == small.read_bytes()
    assert (directory / "empty.out").stat().st_size == 0
    assert digest(directory / "large.out") == digest(big)
    print(f"PASS SHA-256 round trip for 128 MiB: {digest(big)}", flush=True)

    with restored.open("r+b") as stream:
        stream.seek(-1, os.SEEK_END)
        before = stream.read(1)
        stream.seek(-1, os.SEEK_END)
        stream.write(bytes([before[0] ^ 1]))
    damaged_listing = command("list", restored.name, success=False)
    assert small.name not in damaged_listing
    command("extract", restored.name, 3, "damaged.out", success=False)
    assert not (directory / "damaged.out").exists()
    assert not list(directory.glob(".localvault-stage-*"))

    target = directory / "junction-target"
    target.mkdir()
    junction = directory / "junction"
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(target)], check=True)
    try:
        command("backup", "backup.lv", junction / "escaped.lv", success=False)
        assert not (target / "escaped.lv").exists()
        (directory / "backup.lv").replace(target / "source.lv")
        rejection = command("backup", junction / "source.lv", "escaped.lv", success=False)
        assert "unsafe path" in rejection, repr(rejection)
        assert not (directory / "escaped.lv").exists()
    finally:
        junction.rmdir()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="localvault-e2e-") as root:
        acceptance(options.binary.resolve(strict=True), Path(root))
