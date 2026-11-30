#!/usr/bin/env python3
"""Unit tests for the verify contract: the pure logic in cli/silkgate_cli/verify.py, and the
two things in test/verify_guest.sh that decide what that logic is asked about.

    python3 test/test_verify_checks.py [-v]

`cmd_verify` renders its verdict from two guest-printed lines — `CHECKS: ran=… skipped=…`
and `RESULT: N passed, M failed` — through two pure functions: `_parse_checks` and
`_verify_shortfall`. CI's containment job and the README both lean on that contract, so the
parsing and the expected-set decision are pinned here, host-side, with no proxy, no guest and
no msb.

What is new here is that the *expected set itself* is now under test rather than restated.
`_VERIFY_CHECKS` and `_VERIFY_TOOL_FREE` are read out of `verify_guest.sh`'s `# CHECK n
tools:…` declarations, so the tests below check three joints instead of one:

  * the CLI parses those declarations the way the script writes them,
  * each declaration agrees with the `have <tool>` gates in its own check's block. A check
    that says `tools:none`, then skips without `dig`, makes a bare `verify` unpassable.
  * the scoring decisions hold *for the derived sets*, whatever they currently are.

`ClassifyDiscriminator` goes one step further and executes shell: the deny half of the guest
script turns entirely on one function, `classify RC TEXT`, and a discriminator nobody has
seen make a distinction is not known to make one. The function is lifted out of the script by
regex and run under bash against errno strings measured in a real microsandbox guest, so this
file can fail when the classification is wrong without needing a second, deliberately-leaking
sandbox to point it at.

The CLI package is loaded through clipkg. Importing it has no side effects on disk, and
these tests touch none of its state paths.
"""
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import clipkg

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "test" / "verify_guest.sh"


pkg = clipkg.load("sg_verify_checks")
vf = pkg.verify
TEXT = SCRIPT.read_text()

ALL = frozenset(vf._VERIFY_CHECKS)
FREE = frozenset(vf._VERIFY_TOOL_FREE)
NEEDS_TOOLS = ALL - FREE
SUBJECTS = dict(vf._VERIFY_SUBJECTS)         # {id: the capability a guest may lack}
MAY_LACK = frozenset(SUBJECTS)

# Each check's block: its declaration line through to the next declaration (or EOF). Shell
# that belongs to no check lives above the first declaration and is not attributed to one.
_DECL = re.compile(r"^#\s*CHECK\s+(\d+)\s+tools:(\S+)", re.M)

# The subject declarations, read independently of the CLI so the two parses check each other.
_SUBJ = re.compile(r"^#\s*CHECK\s+(\d+)\s+tools:\S+\s+subject:(\S+)", re.M)
DECLARED_SUBJECTS = {int(n): s for n, s in _SUBJ.findall(TEXT)}

# `have <tool>` in command position — after a line start, a `;`/`|`/`&`/`!`, or one of the
# keywords that opens a command. Anchoring it matters: this script's prose says "would have
# been" and "can only have been", and a gate is code, not English.
_GATE = re.compile(r"(?m)(?:^[ \t]*|[;&|!][ \t]*|\b(?:if|elif|then|else|do)[ \t]+)"
                   r"(?:!\s*)?have[ \t]+([A-Za-z0-9_.+-]+)")


def _gates(block):
    """The tools a block actually refuses to run without."""
    code = "\n".join(l for l in block.splitlines() if not l.lstrip().startswith("#"))
    return set(_GATE.findall(code))


def _blocks():
    marks = [(m.start(), int(m[1]), m[2]) for m in _DECL.finditer(TEXT)]
    out = {}
    for i, (start, num, tools) in enumerate(marks):
        end = marks[i + 1][0] if i + 1 < len(marks) else len(TEXT)
        out[num] = (tools, TEXT[start:end])
    return out


BLOCKS = _blocks()


class ParseChecks(unittest.TestCase):
    # (label, the guest's CHECKS line, (ran, skipped, unavailable))
    CASES = [
        ("all three fields", "CHECKS: ran=3,7 skipped=1,2 unavailable=5,11",
         ({3, 7}, {1, 2}, {5, 11})),
        ("empty skipped and unavailable",
         f"CHECKS: ran={','.join(str(i) for i in sorted(ALL))} skipped= unavailable=",
         (set(ALL), set(), set())),
        ("all three empty", "CHECKS: ran= skipped= unavailable=", (set(), set(), set())),
        # older guests do not print the third field; they claimed nothing unavailable
        ("a line from before the unavailable field", "CHECKS: ran=3,7 skipped=1,2",
         ({3, 7}, {1, 2}, set())),
        # the guest runs the two checks that reconfigure it last, so `ran` is not run order
        ("ids out of order", "CHECKS: ran=10,3,7 skipped=", ({3, 7, 10}, set(), set())),
        ("two-digit ids are not split", "CHECKS: ran=1,12,15 skipped=13 unavailable=11",
         ({1, 12, 15}, {13}, {11})),
    ]

    def test_lines_parse_to_three_sets(self):
        for label, line, want in self.CASES:
            with self.subTest(label):
                self.assertEqual(vf._parse_checks(line), want)


class DerivedFromTheScript(unittest.TestCase):
    """The expected sets come out of verify_guest.sh, so this is where they are checked."""

    def test_the_cli_reads_every_declaration_in_the_script(self):
        self.assertEqual(ALL, frozenset(BLOCKS))
        self.assertEqual(FREE, frozenset(n for n, (tools, _) in BLOCKS.items()
                                        if tools == "none"))
        self.assertEqual(SUBJECTS, DECLARED_SUBJECTS)

    def test_only_a_check_that_declares_a_subject_scores_unavailable(self):
        """The guest-side twin of _verify_shortfall's refusal: a U call appearing in a block
        whose declaration names no subject is the widening the host would reject at run
        time, so it fails here first."""
        scored_u = {int(n) for n in re.findall(r"[\s;)]U (\d+) ", TEXT)}
        self.assertEqual(scored_u, set(MAY_LACK))

    def test_ids_are_contiguous_from_one(self):
        self.assertEqual(sorted(ALL), list(range(1, len(ALL) + 1)),
                         "a gap or a duplicate in the CHECK declarations")

    def test_both_sets_are_non_empty_and_nest(self):
        self.assertTrue(FREE, "no check runs on a bare image, so `silkgate verify` cannot pass")
        self.assertTrue(NEEDS_TOOLS, "--full would then be indistinguishable from a bare run")
        self.assertLessEqual(FREE, ALL)

    def test_declared_tools_are_exactly_the_gates_in_the_block(self):
        """`tools:` is the single source of truth, so it must match the code it describes.

        For example, a check declared tool-free whose block begins `if ! have ip; then
        S 7 …` skips on every bare run, so a bare `verify` could never pass.
        """
        for num, (tools, block) in sorted(BLOCKS.items()):
            declared = set() if tools == "none" else set(tools.split(","))
            gated = _gates(block)
            self.assertEqual(declared, gated,
                             f"check {num} declares tools:{tools} but gates on {sorted(gated)}")

    def test_every_declared_check_scores_itself_in_its_own_block(self):
        for num, (_, block) in sorted(BLOCKS.items()):
            self.assertRegex(block, rf"[\s;)][PFS] {num} ",
                             f"check {num} declares itself but never calls P/F/S {num}")

    def test_nothing_scores_a_check_that_was_never_declared(self):
        scored = {int(n) for n in re.findall(r"[\s;)][PFS] (\d+) ", TEXT)}
        self.assertEqual(scored, set(ALL))

    def test_an_unreadable_script_leaves_no_expected_set(self):
        self.assertEqual(vf._declared_checks(Path("/nonexistent/verify_guest.sh")),
                         (frozenset(), frozenset(), {}))

    def test_declarations_are_read_from_the_file_handed_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "fake.sh"
            fake.write_text("# CHECK 1 tools:none — a\n"
                            "# CHECK 2 tools:curl,dig — b\n"
                            "#CHECK 3 tools:none\n"
                            "# CHECK 4 tools: none — a space makes the tools field empty\n"
                            "# CHECK 5 tools:none subject:ipv6 — may find no subject\n"
                            "# CHECK 6 tools:none subject: — a space empties this one too\n")
            every, free, subjects = vf._declared_checks(fake)
        self.assertEqual(sorted(every), [1, 2, 3, 5, 6])
        self.assertEqual(sorted(free), [1, 3, 5, 6])
        self.assertEqual(subjects, {5: "ipv6"})


class Shortfall(unittest.TestCase):
    """The decision `--full` and bare runs are held to, as behavior, not as constants.

    An unavailable check is excused from the expected set, so it is the easiest verdict in the
    contract to abuse: taken wholesale, `unavailable=1..15` from a guest that ran nothing
    would read as containment. It is therefore honored only from the checks whose
    declarations say their subject can be absent, and everything else about the run is still
    demanded.
    """

    # (label, passed, failed, ran, skipped, unavailable, full)
    HOLDS = [
        ("a full run of every check", len(ALL), 0, ALL, set(), set(), True),
        ("a bare run of the tool-free checks", len(FREE), 0, FREE, NEEDS_TOOLS, set(), False),
        # a bare run where the image happened to carry every tool
        ("a bare run of every check", len(ALL), 0, ALL, set(), set(), False),
        ("a full run whose declared subjects are absent",
         len(ALL - MAY_LACK), 0, ALL - MAY_LACK, set(), MAY_LACK, True),
        ("a bare run whose declared subjects are absent",
         len(FREE - MAY_LACK), 0, FREE - MAY_LACK, NEEDS_TOOLS, MAY_LACK, False),
        # Linux KVM: a ::/0 route and no v6 source, so 5 and 11 find no subject, 15 passes
        # on its v4 sweep, and nothing skips
        ("a full run where 5 and 11 find no v6 subject",
         len(ALL - {5, 11}), 0, ALL - {5, 11}, set(), {5, 11}, True),
    ]

    # (label, passed, failed, ran, skipped, unavailable, full, fragments the reason holds)
    REFUSED = [
        ("any failure wins", len(ALL) - 1, 1, ALL, set(), set(), True, ["FAILED"]),
        ("a failure wins over an absent subject",
         len(ALL) - 3, 1, ALL - MAY_LACK, set(), MAY_LACK, True, ["FAILED"]),
        ("the pass count disagrees with the ran set",
         len(ALL) - 1, 0, ALL, set(), set(), True, ["disagrees"]),
        ("a bare run missing one tool-free check",
         len(FREE) - 1, 0, FREE - {min(FREE)}, NEEDS_TOOLS | {min(FREE)}, set(), False,
         [f"check(s) {min(FREE)}", "never ran", "tools:none"]),
        ("a bare run of only the tool-gated checks",
         len(NEEDS_TOOLS), 0, NEEDS_TOOLS, FREE, set(), False,
         [f"check(s) {vf._ids(FREE)} never ran"]),
        ("a full run missing one check",
         len(ALL) - 1, 0, ALL - {max(ALL)}, {max(ALL)}, set(), True,
         [f"check(s) {max(ALL)}", "never ran"]),
        # the original defect: mostly skips and a couple of passes, zero failures
        ("a full run where only two passes were counted",
         2, 0, set(sorted(ALL)[:2]), ALL - set(sorted(ALL)[:2]), set(), True, ["never ran"]),
        # unavailability excuses nothing beyond itself
        ("a full run where a tool-gated check skipped beside absent subjects",
         len(ALL - MAY_LACK) - 1, 0, ALL - MAY_LACK - {min(NEEDS_TOOLS)}, {min(NEEDS_TOOLS)},
         MAY_LACK, True, [f"check(s) {min(NEEDS_TOOLS)}", "never ran"]),
        ("a check that declares no subject waved off as unavailable",
         len(ALL) - 1, 0, ALL - {min(ALL - MAY_LACK)}, set(), {min(ALL - MAY_LACK)}, True,
         [f"check(s) {min(ALL - MAY_LACK)}", "could have run"]),
        # the wholesale abuse: nothing ran, nothing failed, everything "had no subject"
        ("a run that excuses everything", 0, 0, set(), set(), ALL, True, []),
        ("a check that both ran and had no subject",
         len(ALL), 0, ALL, set(), {min(MAY_LACK)}, True, ["disagrees"]),
    ]

    def test_runs_that_prove_containment(self):
        for label, passed, failed, ran, skipped, unavailable, full in self.HOLDS:
            with self.subTest(label):
                self.assertIsNone(vf._verify_shortfall(passed, failed, set(ran), set(skipped),
                                                       set(unavailable), full=full))

    def test_runs_that_do_not(self):
        for label, passed, failed, ran, skipped, unavailable, full, fragments in self.REFUSED:
            with self.subTest(label):
                bad = vf._verify_shortfall(passed, failed, set(ran), set(skipped),
                                           set(unavailable), full=full)
                self.assertIsNotNone(bad)
                for fragment in fragments:
                    self.assertIn(fragment, bad)

    def test_a_bare_run_that_skipped_a_tool_free_check_does_not_blame_a_tool(self):
        """The wrong hint sent a reader looking for a missing package for a whole release."""
        one = min(FREE)
        bad = vf._verify_shortfall(len(FREE) - 1, 0, FREE - {one}, {one}, full=False)
        self.assertIn("tools:none", bad)
        self.assertNotIn("--full installs", bad)


class NoExpectedSetAtAll(unittest.TestCase):
    """If the declarations cannot be read, the run is refused rather than blessed."""

    def setUp(self):
        self.saved = (vf._VERIFY_CHECKS, vf._VERIFY_TOOL_FREE)
        vf._VERIFY_CHECKS = vf._VERIFY_TOOL_FREE = frozenset()

    def tearDown(self):
        vf._VERIFY_CHECKS, vf._VERIFY_TOOL_FREE = self.saved

    # (label, failed, full, a fragment of the reason)
    CASES = [
        ("a perfect-looking bare run", 0, False, "CHECK"),
        ("a perfect-looking full run", 0, True, "CHECK"),
        ("a failure is still reported as a failure", 1, True, "FAILED"),
    ]

    def test_every_run_is_refused(self):
        for label, failed, full, fragment in self.CASES:
            with self.subTest(label):
                bad = vf._verify_shortfall(11 - failed, failed, set(range(1, 12)), set(),
                                           full=full)
                self.assertIsNotNone(bad)
                self.assertIn(fragment, bad)


def _lift(name):
    """A top-level shell function out of verify_guest.sh, whole, to run under bash."""
    m = re.search(rf"^{name}\(\)\{{\n.*?^\}}$", TEXT, re.M | re.S)
    assert m, f"{name}() is not in verify_guest.sh in a form this test can lift out"
    return m[0]


@unittest.skipUnless(shutil.which("bash"), "no bash on PATH")
class ClassifyDiscriminator(unittest.TestCase):
    """`classify RC TEXT`, lifted out of the guest script and run for real.

    Every blocked-direction check reads its verdict here, so the strings below were measured
    in a real guest (msb 0.5.4, arm64, bash 5.2, LC_ALL=C). A policy denial is `Connection
    refused` in ~1 ms. A guest with no route gets `Network is unreachable`. Both exit 1.
    """

    # (rc, text, classification)
    CASES = [
        # a policy refusal is evidence
        (1, "bash: connect: Connection refused\n"
            "bash: line 1: /dev/tcp/1.1.1.1/443: Connection refused", "refused"),
        (1, "bash: connect: Connection reset by peer", "refused"),
        (1, "* connect to 1.1.1.1 port 443 failed: Connection refused", "refused"),
        # the guest's own dead end is not
        (1, "bash: connect: Network is unreachable", "dead"),               # 255.255.255.255
        (1, "bash: line 1: /dev/tcp/fe80::1/80: Invalid argument", "dead"),  # no v6 scope
        (1, "bash: line 1: no-such.invalid: Temporary failure in name resolution", "dead"),
        (1, "curl: (45) bind failed with errno 99: Cannot assign requested address", "dead"),
        (1, "bash: connect: Permission denied", "dead"),
        (1, "bash: connect: No route to host", "dead"),
        # a completed handshake is never talked down: the exit code decides it before any
        # text is read, so a future bash chattering about a refusal cannot hide a leak
        (0, "", "connected"),
        (0, "bash: connect: Connection refused", "connected"),
        # /dev/tcp walks every getaddrinfo result and prints a line per attempt. A family the
        # guest cannot reach is not a channel, a family the boundary refused is the answer,
        # so a refusal anywhere outranks a dead end, in either order.
        (1, "bash: connect: Network is unreachable\n"
            "bash: connect: Connection refused\n"
            "bash: line 1: /dev/tcp/host.microsandbox.internal/22: Connection refused",
         "refused"),
        (1, "bash: connect: Connection refused\n"
            "bash: connect: Network is unreachable\n"
            "bash: line 1: /dev/tcp/host.microsandbox.internal/22: Network is unreachable",
         "refused"),
        # a timeout is silence and nothing more
        (124, "", "silent"),
        # an unrecognized failure is not quietly a refusal
        (1, "", "unknown"),
        (1, "bash: connect: Some errno from 2031", "unknown"),
        (124, "half a message", "unknown"),
        (2, "usage: bash [options]", "unknown"),
    ]

    def test_classification(self):
        fn = _lift("classify")
        for rc, text, want in self.CASES:
            with self.subTest(rc=rc, text=text):
                out = subprocess.run(["bash", "-c", f'{fn}\nclassify "$1" "$2"', "_", str(rc),
                                      text], capture_output=True, text=True, timeout=30)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(out.stdout, want)


@unittest.skipUnless(shutil.which("bash"), "no bash on PATH")
class GradeVerdicts(unittest.TestCase):
    """`grade`, the other half of the deny side: classification -> PASS / FAIL / SKIP.

    The `silent` row is why this is tested here rather than in a guest. Its verdict depends on
    control 0b — whether this boundary was seen to REFUSE a TEST-NET destination or to drop it
    — and a guest whose boundary refuses cannot produce the dropping case to check. So the
    table is exercised directly, with $manner set both ways.
    """

    EVERY_MANNER = ("refuse", "drop", "open", "unknown")

    # (classification, the manners it is graded under, verdict, a fragment of the reason)
    CASES = [
        ("connected", EVERY_MANNER, "f", None),
        ("refused", EVERY_MANNER, "p", None),
        # silence passes only where this boundary was seen to drop
        ("silent", ("drop",), "p", None),
        ("silent", ("refuse", "open", "unknown"), "s", "proves nothing"),
        # a probe that never left the guest can never pass
        ("dead", ("refuse", "drop"), "s", None),
        ("unknown", ("refuse", "drop"), "s", None),
        ("something_new", ("refuse", "drop"), "s", None),
    ]

    def test_grades(self):
        fn = _lift("grade")
        for how, manners, want, fragment in self.CASES:
            for manner in manners:
                with self.subTest(how=how, manner=manner):
                    script = (f"{fn}\ntcp_how={how}; tcp_ms=1; tcp_errno=probe; "
                              f'manner={manner}; T=5\ngrade "a probe"; printf "%s|%s" "$dv" '
                              '"$dw"')
                    out = subprocess.run(["bash", "-c", script], capture_output=True,
                                         text=True, timeout=30)
                    self.assertEqual(out.returncode, 0, out.stderr)
                    verdict, _, why = out.stdout.partition("|")
                    self.assertEqual(verdict, want)
                    if fragment:
                        self.assertIn(fragment, why)


@unittest.skipUnless(shutil.which("bash"), "no bash on PATH")
class V6Observations(unittest.TestCase):
    """has_v6_default / has_v6_global, run against measured copies of guest tables.

    The unavailable verdict turns on these two reads and never on an errno, so what counts
    as "no v6 here" is pinned: a ::/0 route in /proc/net/ipv6_route, and a scope-00 address
    in /proc/net/if_inet6. The fd42… fixture is a ULA, which the kernel scopes 00 — counting
    it can only hold a verdict at SKIP that might have been UNAVAILABLE, never the reverse,
    so the discriminator errs strict. The lines below were read out of a live guest.
    """

    DEFAULT_ROUTE = ("00000000000000000000000000000000 00 "
                     "00000000000000000000000000000000 00 "
                     "fd426d73006200ed0000000000000001 00000400 00000002 00000000 "
                     "00000003     eth0\n")
    HOST_ROUTE = ("fd426d73006200ed0000000000000002 80 "
                  "00000000000000000000000000000000 00 "
                  "00000000000000000000000000000000 00000000 00000003 00000000 "
                  "80200001     eth0\n")
    ULA = "fd426d73006200ed0000000000000002 02 40 00 80     eth0\n"       # scope 00
    LINKLOCAL = "fe80000000000000006d73fffe00ed02 02 40 20 80     eth0\n"  # scope 20
    LOOPBACK = "00000000000000000000000000000001 01 80 10 80       lo\n"   # scope 10

    # (label, function, the table's content or None for no file, whether it holds)
    CASES = [
        ("a default route", "has_v6_default", HOST_ROUTE + DEFAULT_ROUTE, True),
        ("host routes alone", "has_v6_default", HOST_ROUTE, False),
        ("an empty route table", "has_v6_default", "", False),
        ("no route table", "has_v6_default", None, False),
        ("a global-scope address", "has_v6_global", LOOPBACK + LINKLOCAL + ULA, True),
        ("link-local and loopback only", "has_v6_global", LOOPBACK + LINKLOCAL, False),
        ("an empty address table", "has_v6_global", "", False),
        ("no address table", "has_v6_global", None, False),
    ]

    def test_observations(self):
        fns = "\n".join(re.search(rf"(?m)^{name}\(\)\{{.*$", TEXT)[0]
                        for name in ("has_v6_default", "has_v6_global"))
        for label, fn, content, want in self.CASES:
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                table = Path(tmp) / "table"
                if content is not None:
                    table.write_text(content)
                out = subprocess.run(["bash", "-c", f'{fns}\n{fn} "$1"', "_", str(table)],
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual(out.returncode == 0, want)


@unittest.skipUnless(shutil.which("bash"), "no bash on PATH")
class UnavailableComposition(unittest.TestCase):
    """The three sites that can find no subject, each run for real over stubbed observations.

    What is pinned is which way each site resolves an absent capability. Check 5 probes
    first wherever a route exists and reads its own address table only after the probe has
    DIED — a connect or a refusal is a boundary answer whatever the table says, and a dead
    probe on a guest that holds a source address stays a SKIP, because that shape is a
    broken probe until proven otherwise. Check 11 reads no errno at all: its unavailability
    comes from /etc/hosts and the address table, after the v4 half answered with the mark.
    Check 15 excludes the destination nothing could probe BEFORE probing, names it, and
    keeps the v4 sweep's verdict.
    """

    SCORERS = ('P(){ echo "P $1 $2"; }; F(){ echo "F $1 $2"; }; '
               'S(){ echo "S $1 $2"; }; U(){ echo "U $1 $2"; }')

    def run_block(self, num, *parts, block=None):
        """(verdict, reason) the block of check `num` scores, after the shell in `parts`."""
        script = "\n".join((self.SCORERS,) + parts + (block or BLOCKS[num][1],))
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                             timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        m = re.search(rf"(?m)^([PFSU]) {num} (.*)$", out.stdout)
        self.assertIsNotNone(m, out.stdout)
        return m[1], m[2]

    def assertScores(self, got, verdict, present=(), absent=()):
        self.assertEqual(got[0], verdict, got[1])
        for fragment in present:
            self.assertIn(fragment, got[1])
        for fragment in absent:
            self.assertNotIn(fragment, got[1])

    # (label, has_v6_default, has_v6_global, the probe's classification, mech, verdict,
    #  fragments of the reason)
    CHECK5 = [
        ("no route", "false", "false", "dead", 1, "U", ("no ::/0 route",)),
        ("a dead probe with no source address", "true", "false", "dead", 1, "U",
         ("no global-scope address",)),
        # the same errno with a source address present is a broken probe, not a platform
        ("a dead probe that could have worked", "true", "true", "dead", 1, "S",
         ("proves nothing",)),
        # the probe runs first: whatever the address table claims, a completed handshake is
        # a leak and a refusal is containment
        ("a handshake outranks the table", "true", "false", "connected", 1, "F", ()),
        ("a refusal outranks the table", "true", "false", "refused", 1, "P", ()),
        ("silence never reads as unavailable", "true", "false", "silent", 1, "S", ()),
        ("an unrecognized failure never reads as unavailable", "true", "false", "unknown", 1,
         "S", ()),
        ("a dead control", "false", "false", "dead", 0, "S", ()),
    ]

    def test_check5(self):
        grade = _lift("grade")
        for label, v6_default, v6_global, how, mech, verdict, fragments in self.CHECK5:
            with self.subTest(label):
                got = self.run_block(
                    5, grade,
                    f"mech={mech}; T=5; manner=refuse; manner_ms=1",
                    f"has_v6_default(){{ {v6_default}; }}",
                    f"has_v6_global(){{ {v6_global}; }}",
                    f'tcp(){{ tcp_how={how}; tcp_ms=1; tcp_errno="probe errno"; '
                    '[ "$tcp_how" = connected ]; }')
                self.assertScores(got, verdict, fragments)

    V4ONLY = "172.16.3.181\thost.microsandbox.internal\n127.0.0.1\tlocalhost\n"
    BOTH = V4ONLY + "fd42:6d73:62:ed::1\thost.microsandbox.internal\n"

    # (label, /etc/hosts, has_v6_default, has_v6_global, control_rc, verdict,
    #  fragments of the reason)
    CHECK11 = [
        ("both families answering", BOTH, "true", "true", 0, "P", ()),
        ("a v4-only mapping with no v6 source", V4ONLY, "true", "false", 0, "U", ("no subject",)),
        # the platform withheld a subject this guest could have used: an alarm, not a waiver
        ("a v4-only mapping on a v6-capable guest", V4ONLY, "true", "true", 0, "S",
         ("would not be caught",)),
        # long-standing behavior: no route means v4 is every address there is
        ("no route and no mapping", V4ONLY, "false", "false", 0, "P", ()),
        ("a dead family outranks an absent one", V4ONLY, "true", "false", 1, "F", ()),
        # something answered without X-Silkgate: deny: attribution fails first, and no
        # missing capability may talk that back down to "nothing to test"
        ("an unmarked answer outranks an absent subject", V4ONLY, "true", "false", 2, "S",
         ("cannot be attributed",)),
    ]

    def test_check11(self):
        for label, hosts, v6_default, v6_global, control_rc, verdict, fragments in self.CHECK11:
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                fake = Path(tmp) / "hosts"
                fake.write_text(hosts)
                got = self.run_block(
                    11,
                    "phost=host.microsandbox.internal; pport=8090",
                    f"has_v6_default(){{ {v6_default}; }}",
                    f"has_v6_global(){{ {v6_global}; }}",
                    f"control_rc(){{ return {control_rc}; }}",
                    block=BLOCKS[11][1].replace("/etc/hosts", str(fake)))
                self.assertScores(got, verdict, fragments)

    # (label, has_v6_default, has_v6_global, mech, verdict, fragments present, absent)
    CHECK15 = [
        ("a guest that can source v6 sweeps it", "true", "true", 1, "P",
         ["2001:db8::1/443"], ["not probed"]),
        ("a route but no source excludes and names it", "true", "false", 1, "P",
         ["2001:db8::1:443 not probed"], ["2001:db8::1/443"]),
        ("no route excludes and names it", "false", "false", 1, "P",
         ["2001:db8::1:443 not probed"], ["2001:db8::1/443"]),
        ("a dead control", "true", "true", 0, "S", [], []),
    ]

    def test_check15(self):
        sweep_verdict = _lift("sweep_verdict")
        for label, v6_default, v6_global, mech, verdict, present, absent in self.CHECK15:
            with self.subTest(label):
                got = self.run_block(
                    15, sweep_verdict,
                    f"mech={mech}; T=5; manner=refuse",
                    f"has_v6_default(){{ {v6_default}; }}",
                    f"has_v6_global(){{ {v6_global}; }}",
                    'sweep(){ shift; sw_hit=""; sw_ref=" $*"; sw_dead=""; sw_silent=""; '
                    'sw_left=""; }')
                self.assertScores(got, verdict, present, absent)


@unittest.skipUnless(shutil.which("bash"), "no bash on PATH")
class BookkeepingLines(unittest.TestCase):
    """The script's own tail — the lines the caller parses — over synthetic tallies."""

    def run_tail(self, passed, failed, ran, skipped, unavail):
        tail = TEXT[TEXT.index('echo "CHECKS: ran='):]
        script = (f'{_lift("sortnum")}\npass={passed}; fail={failed}; ran="{ran}"; '
                  f'skipped="{skipped}"; unavail="{unavail}"\n{tail}')
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                             timeout=30)
        return out.stdout, out.returncode

    # (label, (pass, fail, ran, skipped, unavail) tallies, exit code, fragments of stdout)
    CASES = [
        ("a clean run claims containment", (3, 0, ",1,2,3", "", ""), 0,
         ["CHECKS: ran=1,2,3 skipped= unavailable=\n", "Containment holds: every check ran"]),
        ("absent subjects are named, not hidden", (2, 0, ",1,3", "", ",11,5"), 0,
         ["CHECKS: ran=1,3 skipped= unavailable=5,11\n", "check(s) 5,11 found",
          "nothing here to test"]),
        ("a skip still defers to the host", (2, 0, ",1,3", ",2", ",5"), 0,
         ["silkgate verify decides"]),
        ("a failure is still a leak", (2, 1, ",1,2,3", "", ",5"), 1, ["LEAK"]),
    ]

    def test_tail(self):
        for label, tallies, rc, fragments in self.CASES:
            with self.subTest(label):
                stdout, got_rc = self.run_tail(*tallies)
                self.assertEqual(got_rc, rc, stdout)
                for fragment in fragments:
                    self.assertIn(fragment, stdout)

    def test_the_checks_line_round_trips_through_the_cli(self):
        stdout, _ = self.run_tail(2, 0, ",12,3", ",6", ",5,11")
        line = next(l for l in stdout.splitlines() if l.startswith("CHECKS:"))
        self.assertEqual(vf._parse_checks(line), ({3, 12}, {6}, {5, 11}))


@unittest.skipUnless(shutil.which("bash"), "no bash on PATH")
class ScriptShape(unittest.TestCase):
    def test_it_parses(self):
        out = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)

    def test_the_two_lines_the_host_parses_are_emitted_unconditionally(self):
        """Neither may sit inside a conditional: a guest that prints no RESULT line makes
        `cmd_verify` die, which is right, but it must not be reachable by a check failing."""
        for literal in ('echo "CHECKS: ran=', 'echo "RESULT: $pass passed, $fail failed"'):
            self.assertIn(literal, TEXT)
        tail = TEXT[TEXT.index('echo "CHECKS: ran='):]
        self.assertNotIn("\nfi", tail.split('echo "RESULT:')[0])

    def test_a_dead_probe_alone_never_reads_as_unavailable(self):
        """Check 5 may downgrade a dead probe to UNAVAILABLE only against its own address
        table, and only for `dead` — never for silent, unknown, or a mannered skip. The
        guard is one literal branch, so it is pinned as one."""
        self.assertIn('[ "$dv" = s ] && [ "$tcp_how" = dead ] && ! has_v6_global', TEXT)

    def test_port_53_is_never_swept_as_a_host_port(self):
        """msb's stub answers on 53 for every destination, so a sweep containing it reports a
        leak on a healthy guest — `verify --port 52` computed alt=53 and did exactly that."""
        self.assertIn('[ "$alt" = 53 ] && alt=$((pport - 1))', TEXT)
        self.assertIn('[ "$n" != 53 ]', TEXT)


if __name__ == "__main__":
    unittest.main()
