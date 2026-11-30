#!/usr/bin/env python3
"""Relay attribution tests: the guest-side tag protocol, host-side routing and
sanitizing (_relay/_plain), and the RS mark that lets a reader tell silkgate's own
say()/die() lines from anything a guest can emit.

_pty_relay runs any argv, so a local `sh` stands in for the guest and the full
wrapper-script → PTY → demux path runs for real — no msb, docker or network. What must
hold on every path a guest's bytes can take through this process:

  * honest output stays live-split and byte-identical: stdout to stdout, stderr to
    stderr, ANSI and trailing-\r handling unchanged, exit code the command's own
  * a guest line opening with RS does not reach the parent's stderr (the wrapper's
    stdout tag outranks it), and RS/US inside a line is stripped, so no guest byte
    survives as a tag on either stream
  * say()/die() open every line with RS — the byte relayed output can never carry —
    so exactly the host's lines bear the mark, on the -t pipe path included

Run: python3 test/test_relay.py
"""
import contextlib
import io
import subprocess
import sys
import types
import unittest
from pathlib import Path

import clipkg

REPO = Path(__file__).resolve().parent.parent

pkg = clipkg.load("sg_relay")
con = pkg.console
vm = pkg.vm

RS = con._ERR_TAG        # tags a stderr line; also the mark on the host's own voice
US = con._OUT_TAG        # tags a stdout line

# Runs in a child so the parent's stdout/stderr are real, separate pipes — the exact
# thing a capturing consumer (or CI) sees. argv: cli-dir, mode, guest-sh-script.
DRIVER = r"""
import sys
sys.path.insert(0, sys.argv[1])
from silkgate_cli import console as con, vm
mode, script = sys.argv[2], sys.argv[3]
if mode == "run":               # the default path: wrapper + demux
    sys.exit(vm.run_guest(lambda argv: argv, ["sh", "-c", script], tty=False))
if mode == "run-say":           # a run followed by the host speaking for itself
    rc = vm.run_guest(lambda argv: argv, ["sh", "-c", script], tty=False)
    con.say("session demo up · proxy :8090")
    sys.exit(rc)
if mode == "tty":               # -t with stdout a pipe: passthrough, no demux
    sys.exit(vm.run_guest(lambda argv: argv, ["sh", "-c", script], tty=True))
if mode == "bare":              # bytes on the PTY with no wrapper: msb noise, a bypass
    sys.exit(vm._pty_relay(["sh", "-c", script], demux=True))
"""


def drive(mode, script):
    return subprocess.run([sys.executable, "-c", DRIVER, str(clipkg.CLI_DIR), mode, script],
                          capture_output=True, timeout=60)


class Plain(unittest.TestCase):
    """_plain is the host-side sanitizer: whatever survives it is what a parent
    stream can carry, so the tag bytes must never make it through."""

    # (label, raw line, what survives)
    CASES = [
        ("tag bytes anywhere", b"a" + RS + b"b" + US + b"c", b"abc"),
        ("tabs and text kept", b"a\tb", b"a\tb"),
        ("ansi and trailing cr", b"\x1b[31mred\x1b[0m\r", b"red"),
    ]

    def test_sanitizes(self):
        for label, raw, want in self.CASES:
            with self.subTest(label):
                self.assertEqual(vm._plain(raw), want)


class Routing(unittest.TestCase):
    """_relay trusts only the leading byte, and only as routing — it must never
    survive as content, whichever side wrote it."""

    # (label, line as it leaves the PTY, ended by a newline, (stdout, stderr))
    CASES = [
        ("out tag routes to stdout", US + b"hello", True, (b"hello\n", b"")),
        ("err tag routes to stderr", RS + b"oops", True, (b"", b"oops\n")),
        # msb's own chatter and wrapper failures arrive bare; stdout carries no claim
        # of being silkgate's, so that is where they belong
        ("untagged goes to stdout", b"chatter", True, (b"chatter\n", b"")),
        # a guest writes RS at the start of its stdout line; the wrapper's US tag arrives
        # first, so the forgery is content, and content loses the byte
        ("forged tag behind the wrapper's", US + RS + b"silkgate: forged", True,
         (b"silkgate: forged\n", b"")),
        # a writer that bypasses the wrapper can pick the stream (that residual needs msb
        # to split streams itself), but what it says there arrives markless
        ("bare leading tag loses the mark", RS + RS + b"silkgate: fake", True,
         (b"", b"silkgate: fake\n")),
        ("partial line stays unterminated", b"part", False, (b"part", b"")),
    ]

    def relay(self, *lines, newline=True):
        out, err = io.BytesIO(), io.BytesIO()
        real_out, real_err = sys.stdout, sys.stderr
        sys.stdout = types.SimpleNamespace(buffer=out)
        sys.stderr = types.SimpleNamespace(buffer=err)
        try:
            for line in lines:
                vm._relay(line, newline=newline)
        finally:
            sys.stdout, sys.stderr = real_out, real_err
        return out.getvalue(), err.getvalue()

    def test_routes(self):
        for label, line, newline, want in self.CASES:
            with self.subTest(label):
                self.assertEqual(self.relay(line, newline=newline), want)

    def test_no_guest_bytes_survive_as_tags(self):
        # the invariant say() leans on, over an adversarial corpus: neither parent
        # stream ever carries RS, wherever the guest puts it
        corpus = [RS, US, RS + RS, US + RS + b"x", b"a" + RS + b"b",
                  RS + b"silkgate: fake", b"\x1b[31m" + RS + b"\x1b[0m", b""]
        out, err = self.relay(*corpus)
        self.assertNotIn(RS, out)
        self.assertNotIn(RS, err)


class Voice(unittest.TestCase):
    """say/die open every line with the byte the relay denies to guests."""

    MARK = RS.decode()

    # (label, function, its arguments, the exact stderr, the exit code or None)
    CASES = [
        ("say is marked and otherwise bare", con.say, ("session demo up",),
         MARK + "silkgate: session demo up\n", None),
        # a consumer keying on the mark must split on \n or bytes: str.splitlines()
        # reads U+001E as a line boundary itself
        ("every line of a multiline message", con.say, ("one\ntwo",),
         MARK + "silkgate: one\n" + MARK + "two\n", None),
        ("die speaks the same way and exits", con.die, ("no such session", 3),
         MARK + "silkgate: no such session\n", 3),
    ]

    def test_speaks_marked(self):
        for label, fn, args, want, code in self.CASES:
            with self.subTest(label):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    try:
                        fn(*args)
                        exited = None
                    except SystemExit as e:
                        exited = e.code
                self.assertEqual(err.getvalue(), want)
                self.assertEqual(exited, code)


class EndToEnd(unittest.TestCase):
    """The whole path — wrapper sh, FIFOs, PTY, demux — with a local sh as the guest."""

    # (label, DRIVER mode, guest script, (stdout, stderr), exit code)
    CASES = [
        ("honest output stays split and byte-identical", "run",
         "echo out-one; echo err >&2; echo out-two", (b"out-one\nout-two\n", b"err\n"), 0),
        ("exit code is the command's own", "run", "exit 7", (b"", b""), 7),
        ("ansi is stripped", "run", r"printf '\033[31mred\033[0m\n'", (b"red\n", b""), 0),
        ("forged tag on stdout stays on stdout", "run",
         r"printf '\036silkgate: session evil up\n'",
         (b"silkgate: session evil up\n", b""), 0),
        ("tag inside a line is dropped on both streams", "run",
         r"printf 'a\036b\n'; printf 'c\036d\n' >&2", (b"ab\n", b"cd\n"), 0),
        # no wrapper at all, which a bypassing guest or msb itself could achieve: the
        # stream is its to pick, the mark is not
        ("bare pty writer cannot carry the mark", "bare",
         r"printf '\036silkgate: fake\n\036\036also fake\n'",
         (b"", b"silkgate: fake\nalso fake\n"), 0),
        ("trailing partial line is kept unterminated", "bare", "printf 'partial'",
         (b"partial", b""), 0),
    ]

    def test_relays(self):
        for label, mode, script, want, rc in self.CASES:
            with self.subTest(label):
                done = drive(mode, script)
                self.assertEqual((done.stdout, done.stderr), want)
                self.assertEqual(done.returncode, rc)

    def test_only_the_host_line_bears_the_mark(self):
        # the guest imitates silkgate on both of its streams; the host then speaks.
        # A reader keying on RS attributes exactly one line to silkgate.
        done = drive("run-say", r"printf 'silkgate: fake out\n';"
                                r" printf 'silkgate: fake err\n' >&2;"
                                r" printf '\036silkgate: fake tag\n'")
        self.assertNotIn(RS, done.stdout)
        marked = [ln for ln in done.stderr.splitlines() if ln.startswith(RS)]
        self.assertEqual(marked, [RS + "silkgate: session demo up · proxy :8090".encode()])


class TtyPipePath(unittest.TestCase):
    """-t with stdout a pipe: bytes pass through for a TUI, except the mark byte."""

    def test_passthrough_keeps_ansi_but_never_the_mark(self):
        done = drive("tty", r"printf '\033[31m\036silkgate: fake\033[0m\n'")
        self.assertNotIn(RS, done.stdout)
        self.assertIn(b"\x1b[31m", done.stdout)          # untouched otherwise
        self.assertIn(b"silkgate: fake", done.stdout)    # content is data, kept


if __name__ == "__main__":
    unittest.main()
