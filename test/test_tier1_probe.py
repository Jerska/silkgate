#!/usr/bin/env python3
"""Tier-1 probe tests: the guest command silkgate builds, the probe script's own branching
(run under a real sh with a stub bash/timeout, so no msb, docker or network is needed), and
the decision taken on every probe outcome.

Run: python3 test/test_tier1_probe.py
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import clipkg

REPO = Path(__file__).resolve().parent.parent

pkg = clipkg.load("sg_tier1_probe")
con = pkg.console
mt = pkg.mitm
vm = pkg.vm

TARGET_HOST = vm.TIER1_PROBE_TARGET.partition(":")[0]


class ProbeCmd(unittest.TestCase):
    def test_posix_sh_with_both_connects_bounded(self):
        cmd = vm.tier1_probe_cmd(8093)
        self.assertEqual(cmd[:2], ["sh", "-c"])
        script = cmd[2]
        host, _, port = vm.TIER1_PROBE_TARGET.partition(":")
        self.assertIn(f"/dev/tcp/{host}/{port}", script)
        self.assertIn(f"/dev/tcp/{mt.PROXY_ALIAS}/8093", script)
        # every connect is timeout-bounded: this runs on the hot path of every up/run
        self.assertEqual(script.count("timeout 1 bash"), 2)


class ProbeScript(unittest.TestCase):
    """The script's branching, under a real sh, with stubs deciding each connect."""

    # (label, exit code of the outside connect, of the proxy connect, the stubs on PATH,
    #  the token the script prints). 124 is timeout's exit for a dropped SYN.
    CASES = [
        ("denied outside, reachable proxy", 1, 0, ("bash", "timeout"), "TIER1_OK"),
        ("dropped outside reads as denied", 124, 0, ("bash", "timeout"), "TIER1_OK"),
        ("outside connects", 0, 0, ("bash", "timeout"), "TIER1_LEAK"),
        ("leak reported over a dead proxy", 0, 1, ("bash", "timeout"), "TIER1_LEAK"),
        ("unreachable proxy", 1, 1, ("bash", "timeout"), "TIER1_NOPROXY"),
        ("no bash is untestable", 1, 0, ("timeout",), "TIER1_UNTESTABLE:bash"),
        ("no timeout is untestable", 1, 0, ("bash",), "TIER1_UNTESTABLE:timeout"),
    ]

    def probe(self, outside, proxy, stubs):
        """Run the probe script with PATH holding only `stubs`: a no-op `bash` (found, never
        run) and a `timeout` whose exit code fakes each connect by peeking at its argv."""
        bodies = {
            "bash": "exit 0\n",
            "timeout": f'case "$*" in *"{TARGET_HOST}"*) exit {outside};; esac\n'
                       f"exit {proxy}\n",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name in stubs:
                exe = Path(tmp) / name
                exe.write_text("#!/bin/sh\n" + bodies[name])
                exe.chmod(0o755)
            script = vm.tier1_probe_cmd(8093)[2]
            done = subprocess.run(["/bin/sh", "-c", script], capture_output=True,
                                  text=True, env=dict(os.environ, PATH=tmp))
            self.assertEqual(done.returncode, 0, done.stderr)
            return done.stdout.strip()

    def test_outcomes(self):
        for label, outside, proxy, stubs, token in self.CASES:
            with self.subTest(label):
                self.assertEqual(self.probe(outside, proxy, stubs), token)


class Verdict(unittest.TestCase):
    """Which outcomes hand the session over: exactly one, TIER1_OK from a clean run."""

    # (label, probe stdout, exec error, what the refusal names). None in the last column
    # hands the session over; "" refuses without naming anything in particular.
    CASES = [
        ("ok", "TIER1_OK\n", None, None),
        ("ok amid other output", "some chatter\nTIER1_OK\n", None, None),
        ("leak names the target", "TIER1_LEAK\n", None, vm.TIER1_PROBE_TARGET),
        ("noproxy names the proxy", "TIER1_NOPROXY\n", None, f"{mt.PROXY_ALIAS}:8093"),
        ("untestable names the tool", "TIER1_UNTESTABLE:bash\n", None, "'bash'"),
        ("no output", "", None, ""),
        ("shell error, no token", "sh: 1: not found\n", None, ""),
        ("unknown token", "TIER1_BOGUS\n", None, ""),
        ("exec error is reported", "", "msb exec exited 7: boom", "msb exec exited 7: boom"),
        # a token from a run msb itself reports as failed proves nothing
        ("exec error outranks an ok token", "TIER1_OK\n", "msb exec exited 1", ""),
    ]

    def test_verdicts(self):
        for label, stdout, error, names in self.CASES:
            with self.subTest(label):
                msg = vm.tier1_verdict(stdout, 8093, error=error)
                if names is None:
                    self.assertIsNone(msg)
                else:
                    self.assertIsNotNone(msg, "an unproven session was handed over")
                    self.assertIn(names, msg)


class Fault(unittest.TestCase):
    """tier1_fault's exec handling: one fresh-client retry for a swallowed exec
    (the msb 0.5.4 relay race), and no retry for anything that is an answer."""

    def setUp(self):
        self.runs, self.run_kwargs, self.notes = [], [], []
        self._orig = (subprocess.run, vm._msb, con.say)
        vm._msb = lambda: "msb"
        con.say = self.notes.append
        self.addCleanup(self._restore)

    def _restore(self):
        subprocess.run, vm._msb, con.say = self._orig

    def fault(self, outcomes):
        """Run tier1_fault with subprocess.run scripted: each entry is either an
        exception to raise or a CompletedProcess to return, one per call."""
        for seen in (self.runs, self.run_kwargs, self.notes):
            seen.clear()
        it = iter(outcomes)
        def run(argv, **kw):
            self.runs.append(argv)
            self.run_kwargs.append(kw)
            out = next(it)
            if isinstance(out, BaseException):
                raise out
            return out
        subprocess.run = run
        return vm.tier1_fault("sb", 8093)

    @staticmethod
    def timeout():
        return subprocess.TimeoutExpired("msb", 15)

    @staticmethod
    def done(returncode=0, stdout="TIER1_OK\n", stderr=""):
        return subprocess.CompletedProcess("msb", returncode, stdout, stderr)

    def test_outcomes(self):
        # (label, scripted exec results, hands over, notes said)
        cases = [
            ("clean first run", [self.done()], True, 0),
            ("timeout then ok retries once", [self.timeout(), self.done()], True, 1),
            ("two timeouts refuse", [self.timeout(), self.timeout()], False, 0),
            ("nonzero exit is an answer", [self.done(returncode=7, stderr="boom\n")],
             False, 0),
        ]
        for label, outcomes, hands_over, noted in cases:
            with self.subTest(label):
                msg = self.fault(outcomes)
                self.assertEqual(msg is None, hands_over, msg)
                self.assertEqual(len(self.runs), len(outcomes), "wrong number of attempts")
                self.assertEqual(len(self.notes), noted, self.notes)
                # a retry is the same probe through a fresh exec client
                self.assertTrue(all(argv == self.runs[0] for argv in self.runs))
                # msb exec waits for stdin EOF, and a detached caller's pipe never
                # closes: every attempt must run with stdin closed
                self.assertEqual([kw.get("stdin") for kw in self.run_kwargs],
                                 [subprocess.DEVNULL] * len(outcomes))


if __name__ == "__main__":
    unittest.main()
