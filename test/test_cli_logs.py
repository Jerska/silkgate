#!/usr/bin/env python3
"""Log-retention, standalone-proxy and audit-follow tests for cli/silkgate.

Everything runs against a temp home — never ~/.silkgate — that setUp points the CLI's
paths at (clipkg.use_home), fake executables on PATH where a binary is unavoidable, and
mocks elsewhere, so no docker, msb or mitmproxy is needed. The CLI package is loaded
through clipkg, as a copy private to this module.

    python3 test/test_cli_logs.py -v

What is covered:
  * _prune_logs: removal needs BOTH beyond-count AND beyond-age, and is announced; the
    files a live proxy is writing survive a prune that removes their neighbours;
    retention can be turned off; only silkgate's own log patterns are touched
  * every log-creating path (start_proxy, start_shared_proxy, cmd_proxy) applies it
  * cmd_proxy's mitmdump argv: one listener per PROXY_BINDS address (loopback both
    families by default, never a wildcard --listen-port) and rawtcp off
  * ensure_ca: one-shot --no-server generation — no listener, key never handed out
  * _audit_match/_read_from, and `logs --audit -f` trusting the control socket's
    identity over a pid that may have been recycled
"""
import contextlib
import io
import itertools
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import clipkg

REPO = Path(__file__).resolve().parents[1]
CLI = REPO / "cli" / "silkgate"

# The module reads SILKGATE_PROXY_BIND at import; the tests assert the default.
os.environ.pop("SILKGATE_PROXY_BIND", None)
os.environ.pop("SILKGATE_LOG_RETAIN_DAYS", None)

pkg = clipkg.load("sg_cli_logs")
MOD = pkg.commands
LOGS = pkg.logs
PATHS = pkg.paths
CONSOLE = pkg.console
TOOLS = pkg.tools
MITM = pkg.mitm
SESSIONS = pkg.sessions

RULE = "api.anthropic.com/** GET"

# Fake mitmdump for the ensure_ca path: records its argv, refuses to be a server (a
# listener during CA generation is the exact regression these tests exist to catch),
# and writes the CA pair into the confdir it was told — never a default location.
FAKE_MITMDUMP_CA_SRC = r"""
import os, json, sys
rec = os.environ.get("FAKE_MITM_ARGV")
if rec:
    with open(rec, "w") as fh:
        json.dump(sys.argv[1:], fh)
if "--no-server" not in sys.argv:
    sys.exit(3)
confdir = None
for i, a in enumerate(sys.argv):
    if a == "--set" and i + 1 < len(sys.argv) and sys.argv[i + 1].startswith("confdir="):
        confdir = sys.argv[i + 1].split("=", 1)[1]
if not confdir:
    sys.exit(4)
os.makedirs(confdir, exist_ok=True)
with open(os.path.join(confdir, "mitmproxy-ca-cert.pem"), "w") as fh:
    fh.write("CERT\n")
with open(os.path.join(confdir, "mitmproxy-ca.pem"), "w") as fh:
    fh.write("KEY\n")
sys.exit(0)
"""


class _ControlSock(threading.Thread):
    """Answers the control protocol on a unix socket path, in-process — so the kernel
    names this test process as the peer, which is all _proxy_ident needs."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.path = str(path)
        self.srv = socket.socket(socket.AF_UNIX)
        self.srv.bind(self.path)
        self.srv.listen(8)
        self.start()

    def run(self):
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    # Not `_handle`: Thread carries an instance attribute of that name from 3.13 on, which
    # shadows a method of the same name on a subclass. The thread then starts with a
    # _thread._ThreadHandle as its target, nothing answers the socket, and every caller of
    # _proxy_ident times out and reads "no proxy" — three failures with no visible cause.
    @staticmethod
    def _serve(conn):
        with conn:
            f = conn.makefile("rw")
            for _ in f:
                f.write('{"ok": true}\n')
                f.flush()

    def close(self):
        self.srv.close()
        try:
            os.unlink(self.path)
        except OSError:
            pass


def _dead_pid():
    """A pid that no process holds: a reaped child's."""
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid


def _args(name, **kw):
    base = dict(follow=False, tail=None, since=None, interval=0.01, audit=True)
    base.update(kw)
    return types.SimpleNamespace(name=name, **base)


class SilkgateTest(unittest.TestCase):
    """Base: every path the module writes points into a temp tree, never ~/.silkgate."""

    maxDiff = None

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="sglog-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        clipkg.use_home(self, pkg, self.root)
        PATHS.LOG_DIR.mkdir(parents=True)
        PATHS.SESSIONS_DIR.mkdir(parents=True)
        self.enterContext(mock.patch.dict(os.environ))
        os.environ.pop("SILKGATE_LOG_RETAIN_DAYS", None)

    # -- helpers ---------------------------------------------------------------

    def log_file(self, name, age_days=0.0, text="x\n"):
        p = PATHS.LOG_DIR / name
        p.write_text(text)
        if age_days:
            past = time.time() - age_days * 86400
            os.utime(p, (past, past))
        return p

    def empty_log_dir(self):
        """A fresh LOG_DIR and no proxy.json, for a table row that needs its own."""
        shutil.rmtree(PATHS.LOG_DIR)
        PATHS.LOG_DIR.mkdir()
        PATHS.PROXY_JSON.unlink(missing_ok=True)

    def proxy_meta(self, pid=None, log=None, events=None, base=8090):
        meta = {"pid": pid or os.getpid(), "base_port": base,
                "ports": list(range(base, base + MITM.POOL_SIZE)),
                "log": str(log or (PATHS.LOG_DIR / "proxy-live.log")),
                "sock": str(PATHS.PROXY_SOCK)}
        if events is not None:
            meta["events"] = str(events)
        SESSIONS._write_json(PATHS.PROXY_JSON, meta)
        return meta

    def write_session(self, name, port=8090):
        sdir = SESSIONS.session_dir(name)
        sdir.mkdir(parents=True)
        (sdir / "rules.txt").write_text(RULE + "\n")
        SESSIONS._write_json(sdir / "meta.json",
                        {"name": name, "sandbox": "sg-" + name, "port": port})

    def log_names(self):
        return sorted(p.name for p in PATHS.LOG_DIR.iterdir())

    def start_sleeper(self):
        """A live process that is definitely not the proxy. Cleanups run LIFO: kill,
        then wait, so nothing leaks and nothing blocks."""
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        return proc

    @staticmethod
    def fake_proc():
        """A mitmdump that stays up (poll) and, waited on, exits 0."""
        proc = mock.MagicMock()
        proc.poll.return_value = None
        proc.wait.return_value = 0
        proc.pid = 4242
        return proc


# -- retention (_prune_logs) ---------------------------------------------------

# (label, files, age of file i in days, SILKGATE_LOG_RETAIN_DAYS, how many survive).
# File i=0 is the newest.
RETENTION_CASES = (
    ("beyond count and age: pruned to the count",
     MITM.LOG_RETAIN_COUNT + 5, lambda i: MITM.LOG_RETAIN_DAYS + 10 + i, None,
     MITM.LOG_RETAIN_COUNT),
    ("age alone: the last runs stay reviewable after a gap",
     5, lambda i: 400 + i, None, 5),
    ("count alone: a burst of recent starts is history",
     MITM.LOG_RETAIN_COUNT + 10, lambda i: 0, None, MITM.LOG_RETAIN_COUNT + 10),
    ("retention off: 0 keeps everything",
     MITM.LOG_RETAIN_COUNT + 10, lambda i: 400 + i, "0", MITM.LOG_RETAIN_COUNT + 10),
)

# Each kind has its own newest-count bucket.
LOG_KINDS = ("proxy-{:02d}.log", "proxy-{:02d}.rules", "standalone-{:02d}.rules",
             "events-{:02d}.jsonl")

# (proxy.json key, the live file it names, the file's kind).
LIVE_FILES = (("log", "proxy-live.log", "proxy-{:02d}.log"),
              ("events", "events-live.jsonl", "events-{:02d}.jsonl"),
              ("capture", "capture-live.jsonl", "capture-{:02d}.jsonl"))


class PruneLogsTest(SilkgateTest):

    def prune(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            MITM._prune_logs()
        return err.getvalue()

    def test_removal_needs_both_beyond_count_and_beyond_age(self):
        for label, n, age, knob, survivors in RETENTION_CASES:
            with self.subTest(label):
                self.empty_log_dir()
                if knob is None:
                    os.environ.pop("SILKGATE_LOG_RETAIN_DAYS", None)
                else:
                    os.environ["SILKGATE_LOG_RETAIN_DAYS"] = knob
                for i in range(n):
                    self.log_file(f"proxy-{i:02d}.log", age_days=age(i))
                err = self.prune()
                self.assertEqual(self.log_names(),
                                 [f"proxy-{i:02d}.log" for i in range(survivors)],
                                 "the newest files are the ones kept")
                if survivors == n:
                    self.assertEqual(err, "")
                else:
                    self.assertIn(f"pruned {n - survivors}", err,
                                  "removals must be announced, not silent")
                    self.assertIn("SILKGATE_LOG_RETAIN_DAYS=0", err,
                                  "the announcement must say how to keep everything")

    def test_every_kind_is_pruned_on_its_own_and_foreign_files_untouched(self):
        n = MITM.LOG_RETAIN_COUNT + 2
        for i in range(n):
            for kind in LOG_KINDS:
                self.log_file(kind.format(i), age_days=MITM.LOG_RETAIN_DAYS + 10 + i)
        self.log_file("NOTES.log", age_days=999)         # a user's file, not our pattern
        self.prune()
        names = set(self.log_names())
        self.assertIn("NOTES.log", names)
        for kind in LOG_KINDS:
            with self.subTest(kind):
                kept = sorted(names & {kind.format(i) for i in range(n)})
                self.assertEqual(kept, [kind.format(i) for i in range(MITM.LOG_RETAIN_COUNT)],
                                 "each kind keeps its own newest LOG_RETAIN_COUNT")

    def test_files_the_live_proxy_writes_survive_a_full_prune(self):
        """The live file is the oldest of its kind, and proxy.json names it: everything
        beyond count+age goes except that one."""
        for key, live_name, kind in LIVE_FILES:
            with self.subTest(key):
                self.empty_log_dir()
                live = self.log_file(live_name, age_days=90)
                SESSIONS._write_json(PATHS.PROXY_JSON, {"pid": os.getpid(), key: str(live)})
                for i in range(MITM.LOG_RETAIN_COUNT + 5):
                    self.log_file(kind.format(i), age_days=40 + i)
                self.prune()
                self.assertTrue(live.exists(), f"pruned the {key} file a live proxy writes")
                self.assertEqual(len(self.log_names()), MITM.LOG_RETAIN_COUNT + 1,
                                 "the live file must not displace or spare other candidates")


# -- retention applied where logs are created -----------------------------------

class CreationSitePruneTest(SilkgateTest):

    SITES = (("start_proxy", lambda: MITM.start_proxy(RULE + "\n", 18090)),
             ("start_shared_proxy", lambda: MITM.start_shared_proxy(18090)),
             ("cmd_proxy", lambda: MOD.cmd_proxy(
                 types.SimpleNamespace(with_=None, rule=[RULE], port=18090))))

    def test_every_log_creating_path_prunes_and_spares_the_live_log(self):
        self.enterContext(mock.patch.object(TOOLS, "which", return_value="mitmdump"))
        self.enterContext(mock.patch.object(MOD.subprocess, "Popen",
                                            return_value=self.fake_proc()))
        self.enterContext(mock.patch.object(MITM.socket, "create_connection"))
        for label, start in self.SITES:
            with self.subTest(label):
                self.empty_log_dir()
                live = self.log_file("proxy-live.log", age_days=90)
                self.proxy_meta(log=live)
                n = MITM.LOG_RETAIN_COUNT + 3
                for i in range(n):
                    self.log_file(f"proxy-{i:02d}.log",
                                  age_days=MITM.LOG_RETAIN_DAYS + 10 + i)
                with contextlib.redirect_stderr(io.StringIO()):
                    try:
                        start()
                    except SystemExit as e:              # cmd_proxy exits with mitmdump
                        self.assertEqual(e.code, 0)
                self.assertFalse((PATHS.LOG_DIR / f"proxy-{n - 1:02d}.log").exists(),
                                 f"{label} did not prune old logs")
                self.assertTrue(live.exists(), "pruned the previous proxy's still-live log")


# -- cmd_proxy: bind and rawtcp --------------------------------------------------

class CmdProxyTest(SilkgateTest):

    # (PROXY_BINDS, or None for the import-time default; port; the --mode values).
    BIND_CASES = (
        (None, 18090, ["regular@127.0.0.1:18090", "regular@::1:18090"]),
        (("10.0.0.2",), 19000, ["regular@10.0.0.2:19000"]),
    )

    def run_cmd_proxy(self, port=18090):
        with mock.patch.object(TOOLS, "which", return_value="mitmdump"), \
             mock.patch.object(MOD.subprocess, "Popen",
                               return_value=self.fake_proc()) as popen:
            with self.assertRaises(SystemExit) as ctx:
                MOD.cmd_proxy(types.SimpleNamespace(with_=None, rule=[RULE], port=port))
        self.assertEqual(ctx.exception.code, 0)
        return popen.call_args[0][0], popen.call_args[1]["env"]

    def test_one_listener_per_bind_and_rawtcp_off(self):
        """`silkgate proxy` binds each PROXY_BINDS address, never every interface, and
        runs with the raw-TCP fallback off. The default is each loopback family; a guest
        on another machine opts in through SILKGATE_PROXY_BIND, read at import."""
        for binds, port, want in self.BIND_CASES:
            with self.subTest(binds=binds):
                with contextlib.ExitStack() as stack:
                    if binds is not None:
                        stack.enter_context(mock.patch.object(MITM, "PROXY_BINDS", binds))
                    argv, _ = self.run_cmd_proxy(port)
                pairs = list(zip(argv, argv[1:]))
                self.assertEqual([m for f, m in pairs if f == "--mode"], want)
                self.assertIn(("--set", "rawtcp=false"), pairs,
                              "raw-TCP fallback left on: an unparsable CONNECT becomes "
                              "a tunnel")
                self.assertNotIn("--listen-port", argv,
                                 "--listen-port binds every interface: allowlist + "
                                 "credential injection offered to the whole LAN")

    def test_rules_snapshot_and_single_ruleset_env(self):
        argv, env = self.run_cmd_proxy()
        self.assertNotIn("SILKGATE_EGRESS_SESSIONS_DIR", env,
                         "the addon needs exactly one ruleset source")
        rules_file = Path(env["SILKGATE_EGRESS_RULES"])
        self.assertEqual(rules_file.parent, PATHS.LOG_DIR)
        self.assertTrue(rules_file.name.startswith("standalone-"))
        self.assertIn(RULE, rules_file.read_text())


# -- ensure_ca: one-shot, no listener --------------------------------------------

class EnsureCaTest(SilkgateTest):

    def setUp(self):
        super().setUp()
        fakebin = self.root / "bin"
        fakebin.mkdir()
        exe = fakebin / "mitmdump"
        exe.write_text(f"#!{sys.executable}\n{FAKE_MITMDUMP_CA_SRC}")
        exe.chmod(0o755)
        self.argv_rec = self.root / "mitm-argv.json"
        os.environ["PATH"] = f"{fakebin}:{os.environ['PATH']}"
        os.environ["FAKE_MITM_ARGV"] = str(self.argv_rec)

    def test_first_run_generates_one_shot_with_no_server(self):
        """CA generation on first run starts no listening mitmdump: a rule-less server on
        a wildcard port would be open while it runs. The fake refuses to run as a server."""
        cert = MITM.ensure_ca()
        self.assertEqual(cert, PATHS.CA_DIR / "egress-ca.pem")
        self.assertEqual(cert.read_text(), "CERT\n")
        argv = json.loads(self.argv_rec.read_text())
        self.assertIn("--no-server", argv)
        self.assertIn(f"confdir={PATHS.MITM_CA.parent}", argv)
        self.assertNotIn("--listen-port", argv)
        self.assertNotIn("--listen-host", argv)
        self.assertFalse((PATHS.CA_DIR / "mitmproxy-ca.pem").exists(),
                         "the private key must never leave the confdir")

    def test_existing_ca_starts_nothing(self):
        PATHS.MITM_CA.parent.mkdir(parents=True)
        PATHS.MITM_CA.write_text("EXISTING\n")
        cert = MITM.ensure_ca()
        self.assertEqual(cert.read_text(), "EXISTING\n")
        self.assertFalse(self.argv_rec.exists(), "mitmdump ran though the CA exists")


# -- audit records: parsing and filtering ----------------------------------------

_FOO = '[12:00:00.123] {"decision": "allow", "host": "h", "session": "foo"}'


class AuditMatchTest(SilkgateTest):

    # (label, log line, the session asked for, whether the line is its record).
    CASES = (
        ("this session's record", _FOO, "foo", True),
        ("another session's record", _FOO, "bar", False),
        # The record keeps growing: the reader filters on "session" alone.
        ("a record with fields this reader does not know",
         "[12:00:00.123] " + json.dumps(
             {"date": "2026-08-04", "status": 200, "bytes_in": 512, "bytes_out": 2048,
              "decision": "allow", "host": "h", "path": "/", "session": "foo"}),
         "foo", True),
        ("mitmdump chatter", "[12:00:00.123] client connect", "foo", False),
        ("no braces at all", "no braces at all", "foo", False),
        ("cut-off JSON", '[12:00:00.123] {"session": "foo"', "foo", False),
        ("an empty line", "", "foo", False),
    )

    def test_audit_match(self):
        for label, line, session, want in self.CASES:
            with self.subTest(label):
                self.assertIs(LOGS._audit_match(line, session), want)


class ReadFromTest(SilkgateTest):

    def test_only_whole_lines_advance_the_offset(self):
        p = PATHS.LOG_DIR / "a.log"
        p.write_bytes(b"one\ntwo\npart")
        lines, off = LOGS._read_from(p, 0)
        self.assertEqual((lines, off), (["one", "two"], 8))
        self.assertEqual(LOGS._read_from(p, off), ([], 8),
                         "a half-written trailing line must be left for the next poll")
        p.write_bytes(b"one\ntwo\npartial done\n")
        lines, _ = LOGS._read_from(p, off)
        self.assertEqual(lines, ["partial done"])

    def test_unreadable_file_reports_none(self):
        self.assertEqual(LOGS._read_from(PATHS.LOG_DIR / "gone.log", 5), (None, 5))


# -- logs --audit ------------------------------------------------------------------

class LogsAuditTest(SilkgateTest):

    def audit_log(self, *recs, name="proxy-live.log"):
        path = PATHS.LOG_DIR / name
        lines = ["[12:00:00.000] " + (json.dumps(r) if isinstance(r, dict) else r)
                 for r in recs]
        path.write_text("".join(ln + "\n" for ln in lines))
        return path

    def test_one_shot_prints_only_this_sessions_records(self):
        path = self.audit_log({"session": "foo", "decision": "allow", "host": "a"},
                              "client connect",
                              {"session": "bar", "decision": "deny", "host": "b"},
                              {"session": "foo", "decision": "deny", "host": "c",
                               "date": "2026-08-04", "status": 403, "bytes_out": 0})
        self.proxy_meta(log=path)
        self.write_session("foo")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            LOGS._logs_audit(_args("foo"))
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all('"session": "foo"' in ln for ln in lines))
        self.assertIn('"status": 403', lines[1],
                      "a record with fields this reader does not know is shown as-is")

    def test_tail_trims_the_first_view(self):
        path = self.audit_log({"session": "foo", "host": "a"},
                              {"session": "foo", "host": "b"},
                              {"session": "foo", "host": "c"})
        self.proxy_meta(log=path)
        self.write_session("foo")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            LOGS._logs_audit(_args("foo", tail=1))
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        self.assertIn('"host": "c"', out.getvalue())

    def test_follow_stops_when_nothing_answers_the_control_socket(self):
        """A live pid in proxy.json isn't proof of the proxy: after an unclean exit the
        pid can be recycled. With nothing on the control socket, follow stops instead of
        trusting os.kill(pid, 0) forever."""
        sleeper = self.start_sleeper()
        path = self.audit_log({"session": "foo", "decision": "allow"})
        self.proxy_meta(pid=sleeper.pid, log=path)       # a pid that IS alive — just not
        self.write_session("foo")                        # the proxy: no socket answers
        polls = itertools.count()

        def guarded_sleep(_):
            if next(polls) >= 3:
                raise AssertionError("follow kept polling on pid liveness alone")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(LOGS.time, "sleep", guarded_sleep), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                LOGS._logs_audit(_args("foo", follow=True))
        self.assertIn("shared proxy is gone", err.getvalue())

    def test_follow_emits_new_lines_while_the_proxy_answers(self):
        path = self.audit_log({"session": "foo", "decision": "allow", "host": "a"})
        self.proxy_meta(log=path)
        self.write_session("foo")
        srv = _ControlSock(PATHS.PROXY_SOCK)
        self.addCleanup(srv.close)
        steps = itertools.count()

        def scripted_sleep(_):
            step = next(steps)
            if step == 0:                                # new lines land between polls
                with open(path, "a") as fh:
                    fh.write('[12:00:01.000] {"session": "bar", "decision": "deny"}\n'
                             '[12:00:01.500] {"session": "foo", "decision": "deny", '
                             '"host": "b", "date": "2026-08-04", "status": 403}\n')
            elif step == 1:                              # `silkgate down foo` elsewhere
                shutil.rmtree(SESSIONS.session_dir("foo"))
            else:
                raise AssertionError("follow did not stop after its session went away")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(LOGS.time, "sleep", scripted_sleep), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit):
                LOGS._logs_audit(_args("foo", follow=True))
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 2, out.getvalue())
        self.assertIn('"host": "a"', lines[0])
        self.assertIn('"status": 403', lines[1])
        self.assertNotIn("bar", out.getvalue())


# -- ls: proxy health by identity ---------------------------------------------------

class CmdLsTest(SilkgateTest):

    def ls_output(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            MOD.cmd_ls(types.SimpleNamespace())
        return out.getvalue()

    def test_recycled_pid_is_not_reported_alive(self):
        """`ls` never reports `proxy: pid N alive` about an unrelated process that holds
        a recycled pid."""
        sleeper = self.start_sleeper()
        self.proxy_meta(pid=sleeper.pid)                 # alive, but not the proxy
        self.assertIn("proxy: not running", self.ls_output())

    def test_socket_owner_is_reported_alive_over_a_stale_record(self):
        srv = _ControlSock(PATHS.PROXY_SOCK)
        self.addCleanup(srv.close)
        self.proxy_meta(pid=_dead_pid())                 # record lies; the socket doesn't
        out = self.ls_output()
        self.assertIn("alive", out)
        self.assertIn(str(os.getpid()), out,
                      "the pid shown must be the socket owner's, not the record's")

    def test_socket_without_record_is_reported_not_silently_dropped(self):
        srv = _ControlSock(PATHS.PROXY_SOCK)
        self.addCleanup(srv.close)
        out = self.ls_output()
        self.assertIn("proxy.json", out)
        self.assertNotIn("not running", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
