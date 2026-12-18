"""Type the owner passphrase into the signer in a real terminal session.

The Rust tests in terminal.rs give the signer a terminal that is not its
controlling one, where Ctrl-C can never send a signal. Here each run is a
session of its own, as under a shell on Linux or macOS. Shown: Ctrl-C ends
the prompt as a refusal and not as a signal, echo is back afterwards, and the
passphrase is in nothing another program can read about the process while it
holds it.

    python3 -B runtime/crypto/authority/tests/session.py target/debug/bunker-authority
"""
import fcntl
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import termios
import time

PHRASE = b"synthetic-only test phrase"
NEW, AGAIN, ASK = b"16 characters or more: ", b"Type it again: ", b"Owner passphrase: "


def listed(pid):
    """What any program of this account can read about a running process."""
    try:
        if sys.platform == "linux":
            return b"".join(open(f"/proc/{pid}/{name}", "rb").read() for name in ("cmdline", "environ"))
        return subprocess.run(["/bin/ps", "-E", "-ww", "-o", "command=", "-p", str(pid)],
                              capture_output=True, timeout=10).stdout
    except OSError:
        return b""


def session(exe, args, typed):
    """Runs the signer with a new controlling terminal. typed is a list of (prompt, keys)."""
    out, child_out = os.pipe()
    term, line = pty.openpty()
    pid = os.fork()
    if pid == 0:
        os.setsid()
        fcntl.ioctl(line, termios.TIOCSCTTY, 0)
        os.dup2(line, 0)
        os.dup2(child_out, 1)
        os.dup2(line, 2)
        os.closerange(3, 64)
        os.execve(exe, [exe, *args], {})
    os.close(child_out)
    screen, seen, start = b"", b"", 0
    for prompt, keys in typed:
        end = time.monotonic() + 20
        while prompt not in screen[start:]:
            assert time.monotonic() < end, f"The terminal never showed {prompt!r}"
            if select.select([term], [], [], 0.2)[0]:
                screen += os.read(term, 1024)
        assert not termios.tcgetattr(line)[3] & termios.ECHO, "The prompt was open with echo on"
        start = len(screen)
        os.write(term, keys)
        time.sleep(0.05)
        seen += listed(pid)
    # Keep reading the screen until the signer is gone: macOS holds an exiting
    # program until its last words to the terminal have been read.
    answer, status, more, end = b"", None, True, time.monotonic() + 30
    while status is None:
        assert time.monotonic() < end, "The signer never finished"
        for fd in select.select([term, out] if more else [term], [], [], 0.1)[0]:
            if fd == term:
                try:
                    screen += os.read(term, 1024)
                except OSError:
                    pass
            else:
                chunk = os.read(out, 4096)
                answer, more = answer + chunk, bool(chunk)
        done, code = os.waitpid(pid, os.WNOHANG)
        status = code if done else None
    while more and (chunk := os.read(out, 4096)):
        answer += chunk
    while select.select([term], [], [], 0.2)[0] and (chunk := os.read(term, 1024)):
        screen += chunk
    # This end of the terminal stayed open, so on Linux its settings can still
    # be read. macOS takes the terminal away when its session ends.
    try:
        echo = bool(termios.tcgetattr(line)[3] & termios.ECHO)
    except termios.error:
        echo = sys.platform != "linux" and None
    for fd in (term, line, out):
        os.close(fd)
    return status, answer, screen, seen, echo


if __name__ == "__main__":
    exe = os.path.abspath(sys.argv[1])
    os.umask(0o077)
    work = tempfile.mkdtemp(prefix="signer-session-")
    try:
        vault = os.path.join(work, "owner.vault")
        line = PHRASE + b"\n"
        status, owner, screen, seen, echo = session(exe, ["init", vault], [(NEW, line), (AGAIN, line)])
        assert status == 0 and len(owner.strip()) == 64 and echo is not False, (status, owner, screen)
        assert b"init" in seen, "The process was never listed while it held the passphrase"
        assert PHRASE not in seen and PHRASE not in screen and PHRASE not in owner
        print("CHECK typed twice, vault made; passphrase not on the screen, in the arguments or the environment", flush=True)

        status, again, screen, seen, echo = session(exe, ["public-key", vault], [(ASK, line)])
        assert status == 0 and again == owner and PHRASE not in seen + screen and echo is not False
        print("CHECK the same passphrase opens the vault from a terminal", flush=True)

        # Ctrl-C in a controlling terminal would normally kill the process and
        # leave echo off. Here it is a key: the signer refuses and exits by itself.
        status, answer, screen, _, echo = session(exe, ["public-key", vault], [(ASK, PHRASE[:9] + b"\x03")])
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 1, f"Ctrl-C ended the signer with status {status}"
        assert answer == b"" and b"authority request denied" in screen and PHRASE[:9] not in screen and echo is not False
        print("CHECK Ctrl-C is a refusal, not a signal" + (", and echo is back" if echo else ""), flush=True)
        print(f"PASS signer terminal session on {sys.platform}", flush=True)
    finally:
        shutil.rmtree(work)
