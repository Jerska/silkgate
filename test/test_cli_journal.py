#!/usr/bin/env python3
"""Durable-session tests for cli/silkgate: the journal, the archive, --brief, the meta
additions and the exec marker in the relay.

    python3 test/test_cli_journal.py [-v]

Stdlib only, no docker/msb/mitmproxy: the msb seams (_remove_sandbox, _run_msb_logs,
subprocess into msb/mitmdump) are stubbed, following test_cli_branch_ingest.py. The
module's state paths derive from $HOME at import time, so it loads with $HOME at a
scratch directory. Nothing here may touch a real ~/.silkgate: live sessions use it.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import clipkg

REPO = Path(__file__).resolve().parent.parent


# Everything the CLI would write lives under one scratch home for the whole run.
_SCRATCH = Path(tempfile.mkdtemp(prefix="silkgate-journal-tests-"))
pkg = clipkg.load("sg_cli_journal", home=_SCRATCH)
sg = pkg.commands
gt = pkg.git
pt = pkg.paths
con = pkg.console
tl = pkg.tools
prof = pkg.profile
mt = pkg.mitm
im = pkg.images
br = pkg.briefing
ss = pkg.sessions
vm = pkg.vm
lc = pkg.lifecycle

import rule_engine  # in mitmaddon/, on sys.path once the package is loaded

for _knob in ("SILKGATE_LOG_RETAIN_DAYS", "SILKGATE_CAPTURE_RETAIN_DAYS",
              "SILKGATE_ARCHIVE_RETAIN_DAYS"):
    os.environ.pop(_knob, None)

RULE = "api.anthropic.com/** GET\n"


def tearDownModule():
    shutil.rmtree(_SCRATCH, ignore_errors=True)


class JournalCase(unittest.TestCase):
    """Shared fixture: fresh registry/archive dirs and the refusal assertion."""

    def setUp(self):
        self.assertTrue(str(pt.SESSIONS_DIR).startswith(str(_SCRATCH)),
                        "tests must never point at a real ~/.silkgate")
        self.tmp = Path(tempfile.mkdtemp(dir=_SCRATCH))
        pt.SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        pt.ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, pt.SESSIONS_DIR, ignore_errors=True)
        self.addCleanup(shutil.rmtree, pt.ARCHIVE_DIR, ignore_errors=True)

    def refuses(self, needle, fn, *args, **kwargs):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            fn(*args, **kwargs)
        self.assertNotEqual(caught.exception.code, 0)
        self.assertIn(needle, err.getvalue())
        return err.getvalue()

    def write_session(self, name, sid=None, **extra):
        sdir = ss.session_dir(name)
        sdir.mkdir(parents=True)
        (sdir / "rules.txt").write_text(RULE)
        meta = {"name": name, "sandbox": f"sg-{name}", "port": 8090, **extra}
        if sid is not None:
            meta["sid"] = sid
        ss._write_json(sdir / "meta.json", meta)
        return meta

    def journal_events(self, path):
        return [rec.get("event") for rec in ss._read_journal(path)]


# -- the journal helper ---------------------------------------------------------

ARGV_LIMIT = ss._JOURNAL_ARGV_LIMIT

# label, argv handed to _journal, argv the record holds. One record stays a few KiB however
# large the prompt, because the archive inherits the journal whole.
ARGV_CASES = [
    ("under the cap", ["claude", "-p", "q" * 100], ["claude", "-p", "q" * 100]),
    ("exactly the cap", ["claude", "q" * (ARGV_LIMIT - 6)],
     ["claude", "q" * (ARGV_LIMIT - 6)]),
    ("one prompt over the cap: whole leading elements, the prompt's head, a mark",
     ["claude", "-p", "p" * (3 * ARGV_LIMIT)],
     ["claude", "-p", "p" * (ARGV_LIMIT - 8) + "..."]),
    ("elements past the cut are dropped, the mark says more followed",
     ["a" * ARGV_LIMIT, "never-recorded", "nor-this"], ["a" * ARGV_LIMIT, "..."]),
]

# label, journal.jsonl bytes (None: no file), the events read back. A crash can tear an
# append mid-line, and one bad line must not hide the history around it.
JOURNAL_FILES = [
    ("missing file", None, []),
    ("empty file", b"", []),
    ("torn, binary, and non-object lines are skipped",
     (json.dumps({"ts": "t", "event": "created"}) + "\n" + '{"ts": "torn' + "\n"
      + "\xff\xfe garbage\n" + "[1, 2]\n" + "\n"
      + json.dumps({"ts": "t", "event": "down"}) + "\n").encode("utf-8", "replace"),
     ["created", "down"]),
]


class TestJournal(JournalCase):

    def test_appends_parseable_lines(self):
        self.write_session("j1")
        ss._journal("j1", "exec_start", exec_id="cafe1234", argv=["echo", "hi"],
                    tty=False, env_names=["FOO"], via="exec")
        ss._journal("j1", "exec_end", exec_id="cafe1234", rc=0)
        records = ss._read_journal(ss.session_dir("j1") / "journal.jsonl")
        self.assertEqual([r["event"] for r in records], ["exec_start", "exec_end"])
        for rec in records:
            self.assertIn("ts", rec)
            self.assertEqual(rec["exec_id"], "cafe1234")
        self.assertEqual(records[0]["argv"], ["echo", "hi"])
        self.assertEqual(records[1]["rc"], 0)

    def test_journal_file_is_private(self):
        self.write_session("j2")
        ss._journal("j2", "down")
        mode = (ss.session_dir("j2") / "journal.jsonl").stat().st_mode
        self.assertEqual(stat.S_IMODE(mode), 0o600,
                         "exec argv holds the operator's prompt — owner-only")

    def test_unwritable_dir_warns_and_never_raises(self):
        """Pins the fail-open policy: bookkeeping must never block (or crash) the
        operation it records."""
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ss._journal("nosuchsession", "down")     # no session dir to write into
        self.assertIn("warning", err.getvalue())
        self.assertIn("could not journal", err.getvalue())

    def test_read_journal_keeps_only_whole_records(self):
        for label, data, events in JOURNAL_FILES:
            with self.subTest(label):
                path = self.tmp / "journal.jsonl"
                path.unlink(missing_ok=True)
                if data is not None:
                    path.write_bytes(data)
                self.assertEqual(self.journal_events(path), events)

    def test_argv_is_clipped_per_record(self):
        for i, (label, argv, recorded) in enumerate(ARGV_CASES):
            with self.subTest(label):
                self.write_session(f"argv{i}")
                ss._journal(f"argv{i}", "exec_start", exec_id="cafe1234", argv=argv)
                path = ss.session_dir(f"argv{i}") / "journal.jsonl"
                self.assertEqual(ss._read_journal(path)[0]["argv"], recorded)


# -- session ids ------------------------------------------------------------------

STAMP = "20250101T000000Z"

# label, sid, whether _SID_RE accepts it. A sid becomes a path component of the archive,
# so anything that could name another directory is refused.
SIDS = [
    ("minted shape", f"{STAMP}-abc-123-abcdef", True),
    ("32-char name", f"{STAMP}-{'a' * 32}-abcdef", True),
    ("empty", "", False),
    ("traversal", "../etc", False),
    ("suffix not hex", f"{STAMP}-x-zzzzzz", False),
    ("suffix uppercase hex", f"{STAMP}-x-ABCDEF", False),
    ("empty name", f"{STAMP}--abcdef", False),
    ("path component in the name", f"{STAMP}-a/b-abcdef", False),
    ("stamp not first", f"x-{STAMP}-abcdef", False),
    ("33-char name", f"{STAMP}-{'a' * 33}-abcdef", False),
    ("no stamp at all", "a" * 40, False),
]


class TestSid(JournalCase):

    def test_new_sid_matches_the_validator(self):
        sid = ss._new_sid("abc-123")
        self.assertTrue(ss._SID_RE.fullmatch(sid), sid)
        self.assertIn("-abc-123-", sid)

    def test_sids_are_unique(self):
        self.assertNotEqual(ss._new_sid("x"), ss._new_sid("x"))

    def test_sid_re(self):
        for label, sid, valid in SIDS:
            with self.subTest(label, sid=sid):
                self.assertEqual(bool(ss._SID_RE.fullmatch(sid)), valid)


# -- meta reads: live and archived ----------------------------------------------------

# label, planted meta fields, the stderr needle naming the refused field. Meta fields reach
# msb argv, git argv (the UI's diff reads archived metas too), an rmtree decision, and the
# archive rename, so a planted value is refused, never used.
PLANTED = [
    ("sandbox read as an msb flag", {"sandbox": "--net-rule=allow@x"}, "names sandbox"),
    ("branch read as a git option", {"branch": "-evil", "base": "0" * 40}, "names branch"),
    ("checkout with a base that is not a sha", {"checkout": "HEAD", "base": "not-a-sha"},
     "names base"),
    ("relative git_dir", {"git_dir": "relative/.git"}, "invalid git_dir"),
    ("git_dir with a newline", {"git_dir": "/has\nnewline/.git"}, "invalid git_dir"),
    ("git_dir with an escape", {"git_dir": "/has\x1b[31mcolor/.git"}, "invalid git_dir"),
    ("relative workspace", {"workspace": "../../etc"}, "invalid workspace"),
    ("sid escaping the archive", {"sid": "../../../../tmp/silkgate-escape"}, "names sid"),
    ("absolute sid", {"sid": "/tmp/silkgate-escape"}, "names sid"),
    ("sid with a path component", {"sid": f"{STAMP}-a/b-abcdef"}, "names sid"),
]


class TestMetaReads(JournalCase):
    """read_archived_meta holds the archive to read_meta's bar: both go through one field
    check, and each refuses a planted meta rather than return it."""

    SID = f"{STAMP}-aaa111-abcdef"

    def plant_archive(self, sid, meta):
        adir = pt.ARCHIVE_DIR / sid
        adir.mkdir(parents=True, exist_ok=True)
        (adir / "meta.json").write_text(json.dumps(meta))

    def meta(self, **extra):
        return {"name": "aaa111", "sandbox": "sg-aaa111", "sid": self.SID, **extra}

    def test_bad_sid_is_refused_before_it_reads_anything(self):
        for label, sid, valid in SIDS:
            if not valid:
                with self.subTest(label, sid=sid):
                    self.refuses("invalid archive sid", ss.read_archived_meta, sid)

    def test_absent_archive_is_none(self):
        self.assertIsNone(ss.read_archived_meta(self.SID))

    def test_archived_meta_must_agree_with_its_directory(self):
        self.plant_archive(self.SID, self.meta(sid=f"{STAMP}-bbb222-abcdef"))
        self.refuses("refusing it", ss.read_archived_meta, self.SID)

    def test_planted_field_is_refused_on_both_reads(self):
        for i, (label, extra, needle) in enumerate(PLANTED):
            with self.subTest(label, read="archived"):
                self.plant_archive(self.SID, self.meta(**extra))
                err = self.refuses(needle, ss.read_archived_meta, self.SID)
                self.assertIn("refusing it", err)
            with self.subTest(label, read="live"):
                self.write_session(f"live{i}", **extra)
                err = self.refuses(needle, ss.read_meta, f"live{i}")
                self.assertIn("refusing it", err)

    def test_wellformed_meta_is_returned(self):
        meta = self.meta(checkout="v1", base="0" * 40, git_dir="/repo/.git",
                         workspace="/repo/.silkgate/sandboxes/aaa111", ended="t")
        self.plant_archive(self.SID, meta)
        self.assertEqual(ss.read_archived_meta(self.SID), meta)

    def test_list_archived_metas_is_chronological_and_skips_foreign_dirs(self):
        older = "20240101T000000Z-old-abcdef"
        newer = "20250101T000000Z-new-abcdef"
        self.plant_archive(newer, {"name": "new", "sid": newer})
        self.plant_archive(older, {"name": "old", "sid": older})
        (pt.ARCHIVE_DIR / "not-a-sid").mkdir()
        self.assertEqual([m["sid"] for m in ss.list_archived_metas()], [older, newer])


# -- teardown: the archive lands complete -------------------------------------------

# label, SILKGATE_SNAPSHOT_TAIL_LINES (None: unset), the tail_n msb is asked for. A value
# that does not parse as a positive integer keeps the default.
TAIL_KNOB = [
    ("unset", None, lc._SNAPSHOT_TAIL_LINES),
    ("positive integer", "123", 123),
    ("not a number", "junk", lc._SNAPSHOT_TAIL_LINES),
    ("zero", "0", lc._SNAPSHOT_TAIL_LINES),
    ("negative", "-5", lc._SNAPSHOT_TAIL_LINES),
    ("not an integer", "1.5", lc._SNAPSHOT_TAIL_LINES),
]


class TestTeardownArchive(JournalCase):

    def teardown(self, meta, *, logs=(["line one", "line two"], None), removed=True,
                 archive=True):
        """_teardown_session with the msb seams stubbed; returns captured stderr."""
        err = io.StringIO()
        with mock.patch.object(lc, "_remove_sandbox", lambda sandbox: removed), \
                mock.patch.object(vm, "_run_msb_logs",
                                  lambda sandbox, tail_n=None, since=None: logs), \
                contextlib.redirect_stderr(err):
            lc._teardown_session(meta, archive=archive)
        return err.getvalue()

    def claim(self, port, name):
        d = pt.SESSIONS_DIR / ".ports"
        d.mkdir(exist_ok=True)
        (d / str(port)).write_text(json.dumps({"name": name, "pid": os.getpid()}))
        return d / str(port)

    def test_archive_lands_complete(self):
        sid = ss._new_sid("t1")
        meta = self.write_session("t1", sid=sid)
        ss._journal("t1", "exec_start", exec_id="cafe1234", argv=["true"], tty=False,
                    env_names=[], via="exec")
        claim = self.claim(8090, "t1")
        self.teardown(meta)
        adir = pt.ARCHIVE_DIR / sid
        self.assertFalse(ss.session_dir("t1").exists())
        self.assertFalse(claim.exists(), "the port claim outlived the session")
        archived = json.loads((adir / "meta.json").read_text())
        self.assertEqual(archived["sid"], sid)
        self.assertIn("ended", archived)
        self.assertEqual((adir / "rules.txt").read_text(), RULE)
        self.assertEqual((adir / "output.log").read_text(), "line one\nline two\n")
        self.assertEqual(self.journal_events(adir / "journal.jsonl")[-1], "down",
                         "down is the journal's last word")

    def test_prefeature_meta_gets_a_sid_minted(self):
        meta = self.write_session("t2")                  # no sid, as old metas have none
        self.teardown(meta)
        entries = [d for d in pt.ARCHIVE_DIR.iterdir() if d.is_dir()]
        self.assertEqual(len(entries), 1)
        self.assertTrue(ss._SID_RE.fullmatch(entries[0].name), entries[0].name)
        self.assertEqual(json.loads((entries[0] / "meta.json").read_text())["sid"],
                         entries[0].name)

    def test_snapshot_failure_warns_and_teardown_completes(self):
        sid = ss._new_sid("t3")
        meta = self.write_session("t3", sid=sid)
        err = self.teardown(meta, logs=(None, "guest is gone"))
        self.assertIn("no guest-output snapshot", err)
        adir = pt.ARCHIVE_DIR / sid
        self.assertTrue((adir / "meta.json").exists(), "teardown must finish regardless")
        self.assertFalse((adir / "output.log").exists())

    def test_archive_false_removes_the_session_whole(self):
        meta = self.write_session("t4", sid=ss._new_sid("t4"))
        self.teardown(meta, archive=False)
        self.assertFalse(ss.session_dir("t4").exists())
        self.assertEqual(list(pt.ARCHIVE_DIR.iterdir()), [],
                         "a session never handed over leaves no archive")

    def test_rename_failure_warns_and_teardown_completes(self):
        meta = self.write_session("t5", sid=ss._new_sid("t5"))
        blocker = self.tmp / "blocker"
        blocker.write_text("")                           # ARCHIVE_DIR.mkdir must fail
        with mock.patch.object(pt, "ARCHIVE_DIR", blocker / "archive"):
            err = self.teardown(meta)
        self.assertIn("could not archive", err)
        self.assertFalse(ss.session_dir("t5").exists(),
                         "the teardown must complete even when the archive cannot")

    def test_unremovable_sandbox_still_keeps_the_session(self):
        meta = self.write_session("t6", sid=ss._new_sid("t6"))
        err = io.StringIO()
        with mock.patch.object(lc, "_remove_sandbox", lambda sandbox: False), \
                mock.patch.object(vm, "_run_msb_logs",
                                  lambda sandbox, tail_n=None, since=None: ([], None)), \
                contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            lc._teardown_session(meta)
        self.assertTrue(ss.session_dir("t6").exists(),
                        "enforcement stays fail-closed: no removal, no archive")
        self.assertEqual(list(pt.ARCHIVE_DIR.iterdir()), [])

    def test_snapshot_byte_knob_slices_before_the_write_keeping_the_tail(self):
        sid = ss._new_sid("t8")
        meta = self.write_session("t8", sid=sid)
        lines = [f"line {i:04d} " + "x" * 90 for i in range(200)]   # ~20 KiB
        with mock.patch.dict(os.environ, {"SILKGATE_SNAPSHOT_MAX_BYTES": "1024"}):
            self.teardown(meta, logs=(lines, None))
        data = (pt.ARCHIVE_DIR / sid / "output.log").read_bytes()
        self.assertLessEqual(len(data), 1024)
        self.assertTrue(data.endswith((lines[-1] + "\n").encode()),
                        "the snapshot keeps the tail, not the head")
        self.assertNotIn(lines[0].encode(), data)

    def test_snapshot_tail_lines_knob_reaches_msb(self):
        for label, value, tail_n in TAIL_KNOB:
            with self.subTest(label, value=value), mock.patch.dict(os.environ):
                os.environ.pop("SILKGATE_SNAPSHOT_TAIL_LINES", None)
                if value is not None:
                    os.environ["SILKGATE_SNAPSHOT_TAIL_LINES"] = value
                seen = []

                def spy_logs(sandbox, tail_n=None, since=None):
                    seen.append(tail_n)
                    return [], None

                with mock.patch.object(vm, "_run_msb_logs", spy_logs):
                    lc._snapshot_output("sg-t9", self.tmp)
                self.assertEqual(seen, [tail_n])

    def test_planted_sid_is_refused_before_the_rename(self):
        """A hostile sid in a live meta must never become the rename destination:
        `down` reaches its meta only through read_meta, which refuses it, so the
        session dir stays put and nothing lands where the sid points."""
        planted = [("relative escape", "../../../../tmp/silkgate-repro-escaped"),
                   ("absolute path", str(self.tmp / "absolute-escape"))]
        for i, (label, bad) in enumerate(planted):
            with self.subTest(label):
                self.write_session(f"esc{i}", sid=bad)
                with mock.patch.object(tl, "preflight", lambda *a: None):
                    self.refuses("refusing it", sg.cmd_down,
                                 types.SimpleNamespace(name=f"esc{i}"))
                self.assertTrue(ss.session_dir(f"esc{i}").exists(),
                                "the refusal must come before any move")
                escaped = (pt.ARCHIVE_DIR / bad).resolve()
                self.assertFalse(escaped.exists(),
                                 f"the session dir escaped to {escaped}")


# -- archive retention ---------------------------------------------------------------

RETAIN_COUNT, RETAIN_DAYS = lc.ARCHIVE_RETAIN_COUNT, lc.ARCHIVE_RETAIN_DAYS

# label, archives (newest first), whether they are past the age limit,
# SILKGATE_ARCHIVE_RETAIN_DAYS, how many survive. An archive goes only when it is both
# beyond the newest-count guard and past the age limit, and 0 keeps everything.
PRUNE_CASES = [
    ("beyond the count and past the age", RETAIN_COUNT + 5, True, None, RETAIN_COUNT),
    ("past the age, within the count", 5, True, None, 5),
    ("beyond the count, within the age", RETAIN_COUNT + 10, False, None, RETAIN_COUNT + 10),
    ("knob at 0", RETAIN_COUNT + 10, True, "0", RETAIN_COUNT + 10),
]


class TestPruneArchive(JournalCase):

    def archive_dir(self, i, age_days):
        sid = f"20200101T{i:06d}Z-s{i}-abcdef"
        d = pt.ARCHIVE_DIR / sid
        d.mkdir(parents=True)
        past = time.time() - age_days * 86400
        os.utime(d, (past, past))
        return d

    def test_removal_needs_both_beyond_count_and_beyond_age(self):
        for label, count, old, knob, kept in PRUNE_CASES:
            with self.subTest(label), mock.patch.dict(os.environ):
                shutil.rmtree(pt.ARCHIVE_DIR)
                pt.ARCHIVE_DIR.mkdir()
                if knob is not None:
                    os.environ["SILKGATE_ARCHIVE_RETAIN_DAYS"] = knob
                newest_first = [self.archive_dir(i, RETAIN_DAYS + 10 + i if old else 0)
                                for i in range(count)]
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    lc._prune_archive()
                self.assertEqual([d for d in newest_first if d.exists()],
                                 newest_first[:kept])
                pruned = count - kept
                self.assertEqual(err.getvalue().count("pruned "), 1 if pruned else 0,
                                 "one summary line, and only when something went")
                if pruned:
                    self.assertIn(f"pruned {pruned} archived session(s)", err.getvalue())

    def test_foreign_dirs_are_never_touched(self):
        foreign = pt.ARCHIVE_DIR / "keep-me"
        foreign.mkdir()
        past = time.time() - 400 * 86400
        os.utime(foreign, (past, past))
        for i in range(RETAIN_COUNT + 5):
            self.archive_dir(i, age_days=RETAIN_DAYS + 10 + i)
        with contextlib.redirect_stderr(io.StringIO()):
            lc._prune_archive()
        self.assertTrue(foreign.exists())


# -- --brief -----------------------------------------------------------------------

class TestBrief(JournalCase):

    def test_read_brief_refusals(self):
        self.assertIsNone(sg._read_brief(None))
        self.refuses("cannot read --brief", sg._read_brief, str(self.tmp / "absent.md"))
        big = self.tmp / "big.md"
        big.write_bytes(b"x" * (sg._BRIEF_MAX_BYTES + 1))
        self.refuses("over the 1 MiB limit", sg._read_brief, str(big))

    def test_context_points_at_the_brief_only_when_one_lands(self):
        pointer = f"Your task brief is at `{br.GUEST_BRIEF}`. Read it first."
        ruleset = prof.load_ruleset("")
        with_brief = br.session_context([], ruleset, persistent=False, brief=True)
        self.assertIn(pointer, with_brief)
        self.assertLess(with_brief.index(pointer), with_brief.index("## What's installed"),
                        "the pointer comes before everything else the guest reads")
        without = br.session_context([], ruleset, persistent=False)
        self.assertNotIn("BRIEF.md", without)

    def test_context_for_keys_the_pointer_on_the_flag(self):
        args = types.SimpleNamespace(no_context=False, branch=None, checkout=None,
                                     brief="/tmp/task.md")
        ctx, _ = sg._context_for(args, [], prof.load_ruleset(""), (), persistent=False)
        self.assertIn("BRIEF.md", ctx)
        args.brief = None
        ctx, _ = sg._context_for(args, [], prof.load_ruleset(""), (), persistent=False)
        self.assertNotIn("BRIEF.md", ctx)

    def test_provision_writes_brief_and_copy_file_argv(self):
        """The exact context.md --copy-file pattern, asserted on the built msb argv —
        no real msb runs."""
        seen = {}

        def fake_run(argv, **kwargs):
            seen["argv"] = argv
            return types.SimpleNamespace(returncode=0)

        ruleset = rule_engine.RuleSet.parse(RULE)
        with mock.patch.object(vm, "_msb", lambda: "msb"), \
                mock.patch.object(sg.subprocess, "run", fake_run):
            lc._provision_session("br1", "img:1", 8090, RULE, ruleset, [], None, [],
                                  {}, context="ctx", context_paths=(br.GUEST_CONTEXT,),
                                  brief=b"# the task\n")
        sdir = ss.session_dir("br1")
        self.assertEqual((sdir / "brief.md").read_bytes(), b"# the task\n")
        pairs = [seen["argv"][i + 1] for i, a in enumerate(seen["argv"])
                 if a == "--copy-file"]
        self.assertIn(f"{sdir / 'brief.md'}:{br.GUEST_BRIEF}", pairs)
        self.assertIn(f"{sdir / 'context.md'}:{br.GUEST_CONTEXT}", pairs)
        self.assertEqual(self.journal_events(sdir / "journal.jsonl"), ["created"],
                         "the session appears with its journal already begun")
        meta = json.loads((sdir / "meta.json").read_text())
        self.assertTrue(ss._SID_RE.fullmatch(meta["sid"]), "sid persisted at provision")


# -- meta additions ------------------------------------------------------------------

# label, silkgate argv, meta fields expected, meta fields that must be absent. Both commands
# record what was asked for: env names (never values), the ruleset's hash, and tty for run.
ASK_CASES = [
    ("run", ["run", "-e", "TOKEN=secretvalue", "-e", "AA=1", "--", "true"],
     {"env_names": ["AA", "TOKEN"], "tty": False, "allow_git_dir": False},
     ("base_ref", "brief_path")),
    ("up", ["up", "--name", "m1", "-e", "TOKEN=secretvalue"],
     {"env_names": ["TOKEN"], "allow_git_dir": False},
     ("tty", "base_ref", "brief_path")),
]

# label, argv before --brief, argv after it, whether the brief is the session default.
# up's --brief is the session default, landed at provision and recorded in meta. run's is
# per exec: journaled on its exec_start, never at provision, never in the session meta.
BRIEF_FLAG_CASES = [
    ("up", ["up", "--name", "m2"], [], True),
    ("run", ["run"], ["--", "true"], False),
]

# label, --branch, --checkout, the base_ref recorded (None: absent). base_ref is the
# operator's spelling of the base, for display.
BASE_REF_CASES = [
    ("--branch alone", "nb", None, "HEAD"),
    ("--branch from --checkout", "nb", "v1", "v1"),
    ("--checkout alone", None, "v1", "v1"),
    ("neither", None, None, None),
]


class TestMetaAdditions(JournalCase):

    def spy_main(self, argv):
        """cmd_run/cmd_up driven to the _provision_session call and stopped there."""
        seen = {}

        def spy(name, image, port, rules_text, ruleset, mounts, ws, env, meta_extra,
                context=None, context_paths=(), settings=None, settings_paths=(),
                memory=None, cpus=None, brief=None):
            seen.update(meta=meta_extra, brief=brief, rules_text=rules_text)
            raise SystemExit(42)

        with mock.patch.object(tl, "preflight", lambda *a: None), \
                mock.patch.object(im, "ensure_image", lambda *a, **k: "img:1"), \
                mock.patch.object(mt, "_proxy_running", lambda: True), \
                mock.patch.object(mt, "ensure_proxy",
                                  lambda port: {"log": "/dev/null", "ports": [8090]}), \
                mock.patch.object(mt, "pick_port", lambda proxy, name: 8090), \
                mock.patch.object(lc, "_provision_session", spy), \
                mock.patch.object(mt, "_release_port", lambda *a, **k: None), \
                mock.patch.object(mt, "stop_proxy", lambda *a, **k: None), \
                mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as caught:
            pkg.main.main()
        self.assertEqual(caught.exception.code, 42, argv)
        return seen

    def test_run_and_up_record_the_ask(self):
        for label, argv, expected, absent in ASK_CASES:
            with self.subTest(label):
                seen = self.spy_main(argv)
                meta = seen["meta"]
                self.assertEqual({k: meta.get(k) for k in expected}, expected)
                for key in absent:
                    self.assertNotIn(key, meta)
                self.assertNotIn("secretvalue", json.dumps(meta), "names only, never values")
                self.assertEqual(meta["rules_sha256"],
                                 hashlib.sha256(seen["rules_text"].encode()).hexdigest())

    def test_brief_is_session_meta_only_for_up(self):
        brief = self.tmp / "task.md"
        brief.write_bytes(b"# do the thing\n")
        for label, before, after, session_default in BRIEF_FLAG_CASES:
            with self.subTest(label):
                seen = self.spy_main(before + ["--brief", str(brief)] + after)
                if session_default:
                    self.assertEqual(seen["brief"], b"# do the thing\n")
                    self.assertEqual(seen["meta"]["brief_path"], str(brief.resolve()))
                    self.assertEqual(seen["meta"]["brief_sha256"],
                                     hashlib.sha256(b"# do the thing\n").hexdigest())
                else:
                    self.assertIsNone(seen["brief"])
                    self.assertNotIn("brief_path", seen["meta"])
                    self.assertNotIn("brief_sha256", seen["meta"])

    def test_base_ref_is_the_operators_spelling(self):
        for label, branch, checkout, base_ref in BASE_REF_CASES:
            with self.subTest(label):
                args = types.SimpleNamespace(env=[], allow_git_dir=False, branch=branch,
                                             checkout=checkout, brief=None)
                meta = sg._observability_meta(args, RULE, None)
                self.assertEqual(meta.get("base_ref"), base_ref)
                if base_ref is None:
                    self.assertNotIn("base_ref", meta)


# -- the per-exec brief ------------------------------------------------------------

# label, the session's default brief, the exec's own --brief, the brief_source journaled.
# The exec's own brief wins. The default is stored and re-landed per exec like an own
# brief, so an earlier exec's brief cannot shadow it.
EXEC_BRIEF_CASES = [
    ("own brief", None, b"# this exec's ask\n", "flag"),
    ("session default", b"# the default\n", None, "default"),
    ("own brief beats the default", b"# the default\n", b"# my own\n", "flag"),
    ("no brief anywhere", None, None, None),
]


class TestExecBrief(JournalCase):
    """The brief-per-exec contract: the resolved bytes are stored at
    briefs/<exec_id>.md, journaled with their sha256 and source, and landed in the guest
    before the command runs."""

    def run_exec(self, name, flag=None, land_error=None):
        """cmd_exec with the guest seams stubbed -> the landed (sandbox, data) list."""
        landed = []

        def fake_land(sandbox, data):
            landed.append((sandbox, data))
            return land_error

        args = types.SimpleNamespace(name=name, env=[], tty=False, brief=flag,
                                     cmd=["--", "true"])
        with mock.patch.object(sg, "_land_brief_in_guest", fake_land), \
                mock.patch.object(vm, "run_guest", lambda *a, **k: 0), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit):
            sg.cmd_exec(args)
        return landed

    def test_exec_brief_resolution(self):
        for i, (label, default, own, source) in enumerate(EXEC_BRIEF_CASES):
            with self.subTest(label):
                name = f"x{i}"
                self.write_session(name)
                sdir = ss.session_dir(name)
                if default is not None:
                    (sdir / "brief.md").write_bytes(default)
                flag = None
                if own is not None:
                    flag = self.tmp / f"own{i}.md"
                    flag.write_bytes(own)
                landed = self.run_exec(name, flag=flag and str(flag))
                start = ss._read_journal(sdir / "journal.jsonl")[0]
                self.assertEqual(start["event"], "exec_start")
                self.assertEqual(start.get("brief_source"), source)
                if source is None:
                    self.assertNotIn("brief_sha256", start)
                    self.assertEqual(landed, [])
                    self.assertFalse((sdir / "briefs").exists())
                    continue
                brief = own if own is not None else default
                self.assertEqual(start["brief_sha256"], hashlib.sha256(brief).hexdigest())
                self.assertEqual((sdir / "briefs" / f"{start['exec_id']}.md").read_bytes(),
                                 brief)
                self.assertEqual(landed, [(f"sg-{name}", brief)])

    def test_failed_landing_dies_before_the_exec_starts(self):
        self.write_session("x5")
        f = self.tmp / "task.md"
        f.write_bytes(b"# ask\n")
        ran = []
        args = types.SimpleNamespace(name="x5", env=[], tty=False, brief=str(f),
                                     cmd=["--", "true"])
        with mock.patch.object(sg, "_land_brief_in_guest",
                               lambda sandbox, data: "guest is gone"), \
                mock.patch.object(vm, "run_guest",
                                  lambda *a, **k: ran.append(1) or 0):
            self.refuses("could not land the brief", sg.cmd_exec, args)
        self.assertEqual(ran, [], "the command must not run without its brief")
        self.assertEqual(self.journal_events(ss.session_dir("x5") / "journal.jsonl"),
                         [], "no exec_start for an exec that never started")

    def test_attach_inherits_the_session_default(self):
        self.write_session("x6", command=["claude"])
        (ss.session_dir("x6") / "brief.md").write_bytes(b"# the default\n")
        landed = []
        with mock.patch.object(sg, "_land_brief_in_guest",
                               lambda s, d: landed.append((s, d)) or None), \
                mock.patch.object(vm, "run_guest", lambda *a, **k: 0), \
                self.assertRaises(SystemExit):
            sg.cmd_attach(types.SimpleNamespace(name="x6"))
        start = ss._read_journal(ss.session_dir("x6") / "journal.jsonl")[0]
        self.assertEqual(start["brief_source"], "default")
        self.assertEqual(landed, [("sg-x6", b"# the default\n")])

    def test_landing_feeds_the_brief_on_stdin_and_swaps_atomically(self):
        seen = {}

        def fake_run(argv, **kwargs):
            seen["argv"], seen["kwargs"] = argv, kwargs
            return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        with mock.patch.object(vm, "_msb", lambda: "msb"), \
                mock.patch.object(sg.subprocess, "run", fake_run):
            self.assertIsNone(sg._land_brief_in_guest("sg-x", b"# ask\n"))
        script = seen["argv"][seen["argv"].index("-c") + 1]
        self.assertIn(f"cat > {br.GUEST_BRIEF}.tmp", script)
        self.assertIn(f"mv {br.GUEST_BRIEF}.tmp {br.GUEST_BRIEF}", script)
        self.assertEqual(seen["kwargs"]["input"], b"# ask\n",
                         "a megabyte brief rides stdin, never argv")

    def test_oversized_flag_brief_still_dies(self):
        self.write_session("x7")
        big = self.tmp / "big.md"
        big.write_bytes(b"x" * (sg._BRIEF_MAX_BYTES + 1))
        args = types.SimpleNamespace(name="x7", env=[], tty=False, brief=str(big),
                                     cmd=["--", "true"])
        with mock.patch.object(vm, "run_guest", lambda *a, **k: 0):
            self.refuses("over the 1 MiB limit", sg.cmd_exec, args)

    def test_run_journals_its_exec_brief(self):
        """cmd_run's --brief is per-exec: stored under the run's session, journaled
        on its exec_start with source flag, and landed before the command."""
        f = self.tmp / "task.md"
        f.write_bytes(b"# run ask\n")
        landed = []

        def fake_provision(name, image, port, rules_text, ruleset, mounts, ws, env,
                           meta_extra, context=None, context_paths=(), settings=None,
                           settings_paths=(), memory=None, cpus=None, brief=None):
            self.assertIsNone(brief, "run's brief never rides the provision copy")
            self.write_session(name, **meta_extra)

        with mock.patch.object(tl, "preflight", lambda *a: None), \
                mock.patch.object(im, "ensure_image", lambda *a, **k: "img:1"), \
                mock.patch.object(mt, "_proxy_running", lambda: True), \
                mock.patch.object(mt, "ensure_proxy",
                                  lambda port: {"log": "/dev/null", "ports": [8090]}), \
                mock.patch.object(mt, "pick_port", lambda proxy, name: 8090), \
                mock.patch.object(lc, "_provision_session", fake_provision), \
                mock.patch.object(vm, "tier1_fault", lambda *a, **k: None), \
                mock.patch.object(sg, "_land_brief_in_guest",
                                  lambda s, d: landed.append((s, d)) or None), \
                mock.patch.object(vm, "run_guest", lambda *a, **k: 0), \
                mock.patch.object(lc, "_teardown_session",
                                  lambda meta, archive=True: None), \
                mock.patch.object(mt, "_release_port", lambda *a, **k: None), \
                mock.patch.object(mt, "stop_proxy", lambda *a, **k: None), \
                mock.patch.object(sys, "argv",
                                  ["silkgate", "run", "--brief", str(f),
                                   "--no-tty", "--", "true"]), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as caught:
            pkg.main.main()
        self.assertEqual(caught.exception.code, 0)
        sdirs = [d for d in pt.SESSIONS_DIR.iterdir() if not d.name.startswith(".")]
        self.assertEqual(len(sdirs), 1)
        recs = ss._read_journal(sdirs[0] / "journal.jsonl")
        start = next(r for r in recs if r["event"] == "exec_start")
        self.assertEqual(start["via"], "run")
        self.assertEqual(start["brief_source"], "flag")
        self.assertEqual(start["brief_sha256"],
                         hashlib.sha256(b"# run ask\n").hexdigest())
        self.assertEqual((sdirs[0] / "briefs" / f"{start['exec_id']}.md").read_bytes(),
                         b"# run ask\n")
        self.assertEqual(landed, [(f"sg-{sdirs[0].name}", b"# run ask\n")])


# -- exec journal write points ---------------------------------------------------------

# label, what run_guest does (an rc to return, or an exception to raise), the rc on
# exec_end. The bracket closes however the exec ends: a Ctrl-C is 130, the shell's
# convention, and an exit without an int status is null. meta.last_rc follows a known rc.
EXEC_END_CASES = [
    ("guest command exits", 7, 7),
    ("Ctrl-C", KeyboardInterrupt(), 130),
    ("die with an exit status", SystemExit(5), 5),
    ("die without one", SystemExit("not an int"), None),
]

# label, guest token, its detail, the harvest's verdict, the result and detail journaled.
HARVEST_CASES = [
    ("no commits", "SILKGATE_NO_COMMITS", "", True, "no_commits", None),
    ("branch deleted in the guest", "SILKGATE_NO_BRANCH", "", True, "no_branch", None),
    ("guest unreachable", "SILKGATE_ERROR", "timed out", False, "failed", "timed out"),
]


class TestExecJournal(JournalCase):

    def run_cmd(self, fn, args, rc=7):
        captured = {}

        def fake_run_guest(build_argv, cmd, *, tty, on_line=None, exec_id=None):
            captured.update(cmd=list(cmd), tty=tty, exec_id=exec_id)
            return rc

        with mock.patch.object(vm, "run_guest", fake_run_guest), \
                self.assertRaises(SystemExit) as caught:
            fn(args)
        self.assertEqual(caught.exception.code, rc)
        return captured

    def test_cmd_exec_brackets_run_guest(self):
        self.write_session("e1")
        args = types.SimpleNamespace(name="e1", env=["FOO=secret"], tty=False,
                                     cmd=["--", "echo", "hi"])
        captured = self.run_cmd(sg.cmd_exec, args)
        records = ss._read_journal(ss.session_dir("e1") / "journal.jsonl")
        self.assertEqual([r["event"] for r in records], ["exec_start", "exec_end"])
        start, end = records
        self.assertEqual(start["via"], "exec")
        self.assertEqual(start["argv"], ["echo", "hi"])
        self.assertEqual(start["env_names"], ["FOO"])
        self.assertNotIn("secret", json.dumps(records))
        self.assertEqual(start["exec_id"], end["exec_id"])
        self.assertEqual(start["exec_id"], captured["exec_id"],
                         "the journaled id is the one threaded into the relay")
        self.assertRegex(start["exec_id"], r"^[0-9a-f]{8}$")

    def test_cmd_attach_brackets_run_guest(self):
        self.write_session("e2", command=["claude"])
        args = types.SimpleNamespace(name="e2")
        self.run_cmd(sg.cmd_attach, args, rc=0)
        records = ss._read_journal(ss.session_dir("e2") / "journal.jsonl")
        self.assertEqual([r["event"] for r in records], ["exec_start", "exec_end"])
        self.assertEqual(records[0]["via"], "attach")
        self.assertIs(records[0]["tty"], True)

    def test_exec_end_records_how_the_exec_ended(self):
        for i, (label, outcome, rc) in enumerate(EXEC_END_CASES):
            with self.subTest(label):
                name = f"end{i}"
                self.write_session(name)
                args = types.SimpleNamespace(name=name, env=[], tty=False,
                                             cmd=["--", "true"])

                def run_guest(*a, **k):
                    if isinstance(outcome, BaseException):
                        raise outcome
                    return outcome

                with mock.patch.object(vm, "run_guest", run_guest), \
                        self.assertRaises((SystemExit, KeyboardInterrupt)):
                    sg.cmd_exec(args)
                records = ss._read_journal(ss.session_dir(name) / "journal.jsonl")
                self.assertEqual([r["event"] for r in records], ["exec_start", "exec_end"])
                self.assertEqual(records[1]["rc"], rc)
                meta = ss._read_json(ss.session_dir(name) / "meta.json")
                self.assertEqual(meta.get("last_rc"), rc)
                if rc is None:
                    self.assertNotIn("last_rc", meta)

    def test_harvest_journals_its_verdict(self):
        for i, (label, token, detail, ok, result, recorded) in enumerate(HARVEST_CASES):
            with self.subTest(label):
                meta = self.write_session(f"h{i}", branch="agent/x", base="0" * 40,
                                          git_dir="/g/.git", workspace="/w")
                with mock.patch.object(gt, "_bundle_in_guest", lambda m: (token, detail)), \
                        contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(gt._harvest_branch(meta), ok)
                records = ss._read_journal(ss.session_dir(f"h{i}") / "journal.jsonl")
                self.assertEqual([(r["event"], r["result"], r["detail"]) for r in records],
                                 [("harvest", result, recorded)])

    def test_harvest_verdict_survives_a_dead_journal(self):
        """The guard the spec pins: a journal failure cannot change the return value."""
        meta = {"name": "gone99", "branch": "agent/x", "base": "0" * 40,
                "workspace": "/w"}                        # no session dir to journal into
        err = io.StringIO()
        with mock.patch.object(gt, "_bundle_in_guest",
                               lambda m: ("SILKGATE_NO_BRANCH", "")), \
                contextlib.redirect_stderr(err):
            self.assertTrue(gt._harvest_branch(meta))
        self.assertIn("could not journal", err.getvalue())


# -- ls: exec summaries and archived rows ----------------------------------------------

# label, the live session's journal as (event, rc) pairs, its EXECS and EXIT cells. EXIT
# is the newest exec_end's rc, and "-" where none closed or the rc is unknown.
EXEC_CELLS = [
    ("no exec yet", [], ["0", "-"]),
    ("newest exec_end wins", [("exec_start", None), ("exec_end", 7),
                              ("exec_start", None), ("exec_end", 0)], ["2", "0"]),
    ("exec without an end", [("exec_start", None)], ["1", "-"]),
    ("unknown rc", [("exec_start", None), ("exec_end", None)], ["1", "-"]),
]


class TestLsAll(JournalCase):

    def ls_output(self, show_all=False):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sg.cmd_ls(types.SimpleNamespace(all=show_all))
        return out.getvalue()

    def archive_session(self, name="old1", rc=3):
        sid = ss._new_sid(name)
        adir = pt.ARCHIVE_DIR / sid
        adir.mkdir(parents=True)
        ss._write_json(adir / "meta.json", {"name": name, "sid": sid, "port": 8091,
                                            "created": ss.now_iso(),
                                            "ended": ss.now_iso()})
        ss._journal_into(adir, "created")
        ss._journal_into(adir, "exec_start", exec_id="cafe1234", argv=["true"])
        ss._journal_into(adir, "exec_end", exec_id="cafe1234", rc=rc)
        ss._journal_into(adir, "down")
        return sid

    def test_default_ls_has_no_archived_rows(self):
        self.write_session("live1", created=ss.now_iso())
        self.archive_session()
        out = self.ls_output()
        header, row = out.splitlines()[:2]
        self.assertEqual(header.split(), ["NAME", "STATUS", "PORT", "MOUNTS", "AGE",
                                          "EXECS", "EXIT"])
        self.assertEqual(row.split()[0], "live1")
        self.assertNotIn("old1", out)
        self.assertNotIn("archived", out)

    def test_exec_cells_summarise_the_journal(self):
        for i, (label, journal, cells) in enumerate(EXEC_CELLS):
            with self.subTest(label):
                name = f"cells{i}"
                self.write_session(name, created=ss.now_iso())
                for event, rc in journal:
                    fields = {"rc": rc} if event == "exec_end" else {"argv": ["true"]}
                    ss._journal(name, event, exec_id=f"e{i}", **fields)
                row = next(ln for ln in self.ls_output().splitlines()
                           if ln.split()[0] == name)
                self.assertEqual(row.split()[-2:], cells)

    def test_all_appends_archived_rows_with_their_sid(self):
        self.write_session("live1", sid=ss._new_sid("live1"), created=ss.now_iso())
        sid = self.archive_session(rc=3)
        out = self.ls_output(show_all=True)
        lines = out.splitlines()
        self.assertEqual(lines[0].split()[-1], "ID")
        arch = next(ln for ln in lines if "archived" in ln)
        cols = arch.split()
        self.assertEqual(cols[0], "old1")
        self.assertEqual(cols[1], "archived")
        self.assertEqual(cols[-1], sid, "the final ID column is the sid")
        self.assertEqual(cols[-3:-1], ["1", "3"])

    def test_all_alone_still_lists_an_empty_registry_as_archived_rows(self):
        sid = self.archive_session()
        out = self.ls_output(show_all=True)
        self.assertNotIn("no sessions", out)
        self.assertIn(sid, out)


# -- the exec marker in the relay ------------------------------------------------------

EXECS = vm.GUEST_EXECS

# label, tty, exec_id, what the wrapper must carry, what it must not. A marked exec merges
# its header into any caller-provided value, writes a pidfile, and keeps its shell (no
# exec), because the shell's EXIT trap removes the pidfile. An unmarked one adds nothing.
MARKER_CASES = [
    ("marked, no tty", False, "cafe1234",
     ["X-Silkgate-Exec: cafe1234", "${ANTHROPIC_CUSTOM_HEADERS:+",
      "export ANTHROPIC_CUSTOM_HEADERS", "mkdir -p", f"{EXECS}/cafe1234.pid",
      f'trap "rm -f {EXECS}/cafe1234.pid'],
     []),
    ("marked, tty", True, "beef5678",
     ["X-Silkgate-Exec: beef5678", "${ANTHROPIC_CUSTOM_HEADERS:+",
      "export ANTHROPIC_CUSTOM_HEADERS", "mkdir -p", f"{EXECS}/beef5678.pid",
      f'trap "rm -f {EXECS}/beef5678.pid'],
     ['exec "$@"']),
    ("unmarked, tty", True, None,
     ['exec "$@"'],
     ["X-Silkgate-Exec", "ANTHROPIC_CUSTOM_HEADERS", "trap"]),
    ("unmarked, no tty", False, None,
     [],
     ["X-Silkgate-Exec", "ANTHROPIC_CUSTOM_HEADERS", "trap"]),
]


class TestExecMarker(JournalCase):

    def built_argv(self, tty, exec_id):
        seen = {}

        def fake_relay(argv, *, demux, on_line=None):
            seen["argv"] = argv
            return 0

        with mock.patch.object(vm, "_pty_relay", fake_relay):
            vm.run_guest(lambda c: ["msb", "exec", "-q", "sg-x", "--"] + c,
                         ["echo", "hi"], tty=tty, exec_id=exec_id)
        return " ".join(seen["argv"])

    def test_relay_wrapper(self):
        for label, tty, exec_id, present, absent in MARKER_CASES:
            with self.subTest(label):
                text = self.built_argv(tty, exec_id)
                for needle in present:
                    self.assertIn(needle, text)
                for needle in absent:
                    self.assertNotIn(needle, text)

    def test_marker_merges_and_writes_the_pidfile_for_real(self):
        """The wrapper run by a real sh: an existing header value keeps its line, the
        marker lands appended on a new one, the pidfile holds the shell's pid while
        the command runs, and the wrapper's EXIT trap removes it after."""
        execs = self.tmp / "execs"
        pidfile = execs / "cafe1234.pid"
        lines = []
        quiet = io.TextIOWrapper(io.BytesIO())           # the relay writes stdout.buffer
        with mock.patch.object(vm, "GUEST_EXECS", str(execs)), \
                mock.patch.dict(os.environ,
                                {"ANTHROPIC_CUSTOM_HEADERS": "X-Existing: keepme"}), \
                contextlib.redirect_stdout(quiet):
            rc = vm.run_guest(lambda argv: argv,
                              ["sh", "-c", 'printf "%s\\n" "$ANTHROPIC_CUSTOM_HEADERS"; '
                                           'cat "$0"; echo', str(pidfile)],
                              tty=False, on_line=lines.append, exec_id="cafe1234")
        self.assertEqual(rc, 0)
        self.assertEqual(lines[:2], ["X-Existing: keepme", "X-Silkgate-Exec: cafe1234"])
        self.assertTrue(lines[2].isdigit(), lines)       # read mid-run: it existed then
        self.assertFalse(pidfile.exists(), "the EXIT trap removes the pidfile")

    def test_pidfile_failure_does_not_fail_the_exec(self):
        blocker = self.tmp / "blocker"
        blocker.write_text("")                            # mkdir -p under a file fails
        quiet = io.TextIOWrapper(io.BytesIO())
        with mock.patch.object(vm, "GUEST_EXECS", str(blocker / "execs")), \
                contextlib.redirect_stdout(quiet):
            rc = vm.run_guest(lambda argv: argv, ["sh", "-c", "exit 0"],
                              tty=False, exec_id="cafe1234")
        self.assertEqual(rc, 0, "the pidfile is best-effort; the command still runs")


# -- capture-file wiring ----------------------------------------------------------------

class TestCaptureWiring(JournalCase):

    def setUp(self):
        super().setUp()
        pt.LOG_DIR.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, pt.LOG_DIR, ignore_errors=True)

    @staticmethod
    def fake_proc():
        proc = mock.MagicMock()
        proc.poll.return_value = None
        proc.pid = 4242
        return proc

    def spawn(self, fn, *args):
        seen = {}
        real_popen = sg.subprocess.Popen

        def fake_popen(argv, **kwargs):
            seen["env"] = kwargs.get("env")
            return self.fake_proc()

        with mock.patch.object(tl, "which", return_value="mitmdump"), \
                mock.patch.object(sg.subprocess, "Popen", fake_popen), \
                mock.patch.object(mt.socket, "create_connection", mock.MagicMock()):
            result = fn(*args)
        return result, seen["env"]

    def test_start_proxy_names_a_capture_file(self):
        (_, log_path), env = self.spawn(mt.start_proxy, RULE, 18090)
        capture = env["SILKGATE_EGRESS_CAPTURE_FILE"]
        self.assertEqual(Path(capture).parent, pt.LOG_DIR)
        self.assertRegex(Path(capture).name, r"^capture-.*\.jsonl$")

    def test_start_shared_proxy_records_capture_in_its_meta(self):
        meta, env = self.spawn(mt.start_shared_proxy, 18090)
        self.assertEqual(meta["capture"], env["SILKGATE_EGRESS_CAPTURE_FILE"])
        self.assertRegex(Path(meta["capture"]).name, r"^capture-.*\.jsonl$")

    def test_cmd_proxy_names_a_capture_file(self):
        proc = self.fake_proc()
        proc.wait.return_value = 0
        proc.poll.return_value = 0
        seen = {}

        def fake_popen(argv, **kwargs):
            seen["env"] = kwargs.get("env")
            return proc

        with mock.patch.object(tl, "which", return_value="mitmdump"), \
                mock.patch.object(sg.subprocess, "Popen", fake_popen), \
                self.assertRaises(SystemExit):
            sg.cmd_proxy(types.SimpleNamespace(with_=None, rule=[RULE.strip()],
                                               port=18090))
        self.assertIn("SILKGATE_EGRESS_CAPTURE_FILE", seen["env"])

    def log_file(self, name, age_days):
        p = pt.LOG_DIR / name
        p.write_text("x\n")
        past = time.time() - age_days * 86400
        os.utime(p, (past, past))
        return p

    def test_capture_prunes_on_its_own_week_knob(self):
        n = mt.LOG_RETAIN_COUNT + 2
        for i in range(n):
            age = 8 + i * 0.5                            # every file > 7d and < 30d old
            self.log_file(f"capture-{i:02d}.jsonl", age_days=age)
            self.log_file(f"events-{i:02d}.jsonl", age_days=age)
        with contextlib.redirect_stderr(io.StringIO()):
            mt._prune_logs()
        names = sorted(p.name for p in pt.LOG_DIR.iterdir())
        self.assertIn("capture-00.jsonl", names)
        self.assertNotIn(f"capture-{n - 1:02d}.jsonl", names,
                         "capture beyond count+week must go")
        self.assertIn(f"events-{n - 1:02d}.jsonl", names,
                      "events keep the 30-day knob")

    def test_capture_knob_zero_keeps_captures_only(self):
        n = mt.LOG_RETAIN_COUNT + 2
        for i in range(n):
            self.log_file(f"capture-{i:02d}.jsonl", age_days=mt.LOG_RETAIN_DAYS + 10 + i)
            self.log_file(f"proxy-{i:02d}.log", age_days=mt.LOG_RETAIN_DAYS + 10 + i)
        os.environ["SILKGATE_CAPTURE_RETAIN_DAYS"] = "0"
        self.addCleanup(os.environ.pop, "SILKGATE_CAPTURE_RETAIN_DAYS", None)
        with contextlib.redirect_stderr(io.StringIO()):
            mt._prune_logs()
        names = sorted(p.name for p in pt.LOG_DIR.iterdir())
        self.assertIn(f"capture-{n - 1:02d}.jsonl", names,
                      "the capture knob at 0 keeps every capture file")
        self.assertNotIn(f"proxy-{n - 1:02d}.log", names,
                         "each knob turns off only its own kinds")

    def test_live_capture_file_survives_a_full_prune(self):
        live = self.log_file("capture-00-live.jsonl", age_days=90)
        ss._write_json(pt.PROXY_JSON, {"pid": os.getpid(), "capture": str(live)})
        self.addCleanup(pt.PROXY_JSON.unlink)
        for i in range(1, mt.LOG_RETAIN_COUNT + 6):
            self.log_file(f"capture-{i:02d}.jsonl", age_days=40 + i)
        with contextlib.redirect_stderr(io.StringIO()):
            mt._prune_logs()
        self.assertTrue(live.exists(), "pruned the capture file a live proxy is writing")


if __name__ == "__main__":
    unittest.main()
