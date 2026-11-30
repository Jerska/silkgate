#!/usr/bin/env python3
"""`silkgate ui` tests: the events-file tailer, the history reader and the HTTP API.

Everything runs against a temp home — never ~/.silkgate — that setUp points the CLI's
paths at, with UI_DIR beside it (so the static routes serve a fixture directory: the
real ui/ assets are not this module's contract). The CLI package is loaded through
clipkg, as a copy private to this module; no mitmproxy is needed. The
HTTP tests bind ("127.0.0.1", 0) and drive the server through http.client; the SSE tests
speak the protocol over a raw socket with a deadline, because http.client has no notion
of a response that never ends.

    python3 test/test_ui.py -v

What is covered:
  * _EventsTailer: EOF start, appended records with per-line cursors, a torn trailing
    line left for the next poll, in-place truncation, a proxy restart swapping the
    events path, a stale start cursor, and no proxy at all
  * _events_history/_event_passes: merge order across retained files, every filter
    (since/until/session/decision/method/host), session=null, the limit, garbage lines
  * the guards: the loopback-only bind; the CSRF/rebinding matrix (Host and Origin) on
    every route; POST-only control; static routes from a fixed map, so traversal and
    test files 404; nosniff/CSP on every response; 400 on every malformed query
  * HTTP: /api/sessions (proxy liveness by socket identity, state/last_rc, the archived
    list), /api/events and /api/capture history with the live cursor, the events filters
  * SSE, for the audit and the capture stream: retry preamble, record frames carrying
    resumable cursor ids, heartbeats while no proxy runs, Last-Event-ID resume yielding
    only the suffix, a reset on proxy restart
  * /api/session/<ident> (live + archived, unknown idents 404 on every endpoint, the
    briefs map with its per-exec/default/workspace source labeling, no symlink follow),
    /output (TTL cache, caps), /api/metrics (TTL, empty registry, cached failures),
    /diff (guest/host modes, 409s, 429, truncation, the no-pager seam), /api/search
    (substring, session, caps), and the control plane (freeze/resume round-trip, kill
    argv, down through the stubbed teardown, archived sessions refused)
  * the shipped ui/ sources (NOT the fixtures): no markup sinks, and every reference
    in a served file resolves to a _UI_ROUTES key
  * cmd_ui: dies understandably without ui/ assets and on a taken port
"""
import contextlib
import hashlib
import http.client
import io
import json
import os
import posixpath
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

import clipkg

REPO = Path(__file__).resolve().parents[1]
CLI = REPO / "cli" / "silkgate"

pkg = clipkg.load("sg_ui")
MOD = pkg.commands
UI = pkg.ui_server
GIT = pkg.git
PATHS = pkg.paths
MITM = pkg.mitm
SESSIONS = pkg.sessions
VM = pkg.vm

_BASE = "0" * 40
_BRANCH_META = dict(branch="agent/x", base=_BASE, git_dir="/g/.git", workspace="/w")


def event(**kw):
    """One audit record with the addon's shape; keywords override any field."""
    rec = {"ts": "2026-08-04T12:00:00.000+00:00", "decision": "allow", "id": "f1",
           "method": "GET", "host": "api.anthropic.com", "port": 443,
           "path": "/v1/messages", "reason": "rule", "session": "demo",
           "listen_port": 8090}
    rec.update(kw)
    return rec


def capture_event(**kw):
    """One capture record with the addon's shape; keywords override any field."""
    rec = {"ts": "2026-08-04T12:00:00+00:00", "kind": "turn_start", "id": "f1",
           "session": "demo", "exec": "cafe1234", "model": "claude-fable-5"}
    rec.update(kw)
    return rec


# Host egress secrets, and one text that leaks both. ODD carries a quote and a backslash,
# so inside a JSON body it reads escaped.
TOKEN = "sk-ant-oat01-TESTTOKEN-0123"
ODD = 'abc"def\\ghi-0123'
HOST_SECRETS = {"SILKGATE_EGRESS_SECRET_ANTHROPIC": f"Authorization: Bearer {TOKEN}",
                "SILKGATE_EGRESS_SECRET_ODD": f"x-api-key: {ODD}"}
LEAK = f"leaked {TOKEN} and {ODD}"


# The two trails share a layout. (proxy.json key and file prefix, the other trail's,
# the history endpoint, the stream endpoint, one record).
TRAILS = (("events", "capture", "/api/events", "/api/stream", event),
          ("capture", "events", "/api/capture", "/api/capture/stream", capture_event))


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


class UiTest(unittest.TestCase):
    """Base: every path the module touches points into a temp tree, never ~/.silkgate,
    and UI_DIR points at a fixture directory this class populates."""

    maxDiff = None

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="sgui-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        clipkg.use_home(self, pkg, self.root)
        self.enterContext(mock.patch.object(UI, "UI_DIR", self.root / "ui"))
        PATHS.LOG_DIR.mkdir(parents=True)
        PATHS.SESSIONS_DIR.mkdir(parents=True)
        UI.UI_DIR.mkdir()
        # The UI server's caches and busy set live once per process. Every test
        # starts them cold so no test reads another's answers.
        UI._METRICS_CACHE.update(at=None, payload=None)
        UI._OUTPUT_CACHE.clear()
        UI._DIFF_BUSY.clear()
        self.assets = {"index.html": "<!doctype html><title>silkgate</title>\n",
                       "app.js": "export {};\n", "store.js": "export const x = 1;\n",
                       "style.css": "body { }\n",
                       "router.js": "export {};\n", "capture.js": "export {};\n",
                       "pricing.js": "export {};\n", "render.js": "export {};\n",
                       "views/overview.js": "export {};\n",
                       "views/session.js": "export {};\n",
                       "views/calls.js": "export {};\n"}
        for name, text in self.assets.items():
            p = UI.UI_DIR / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)

    # -- helpers ---------------------------------------------------------------

    def events_file(self, name, *recs):
        p = PATHS.LOG_DIR / name
        p.write_text("".join(json.dumps(r) + "\n" for r in recs))
        return p

    def empty_log_dir(self):
        """A fresh LOG_DIR and no proxy.json, for a table row that needs its own."""
        shutil.rmtree(PATHS.LOG_DIR)
        PATHS.LOG_DIR.mkdir()
        PATHS.PROXY_JSON.unlink(missing_ok=True)

    def proxy_meta(self, events=None, **extra):
        meta = {"pid": os.getpid(), "base_port": 8090,
                "ports": list(range(8090, 8090 + MITM.POOL_SIZE)),
                "log": str(PATHS.LOG_DIR / "proxy-live.log"),
                "sock": str(PATHS.PROXY_SOCK), "started": "2026-08-04T11:00:00+00:00"}
        if events is not None:
            meta["events"] = str(events)
        meta.update(extra)
        SESSIONS._write_json(PATHS.PROXY_JSON, meta)
        return meta

    def write_session(self, name, port=8090, rules="api.anthropic.com/** GET\n",
                      **extra):
        sdir = SESSIONS.session_dir(name)
        sdir.mkdir(parents=True)
        (sdir / "rules.txt").write_text(rules)
        SESSIONS._write_json(sdir / "meta.json",
                        {"name": name, "sandbox": "sg-" + name, "port": port, **extra})
        return sdir

    def write_archive(self, name="old1", **extra):
        """One archived session dir under the repointed ARCHIVE_DIR -> (sid, dir)."""
        sid = SESSIONS._new_sid(name)
        adir = PATHS.ARCHIVE_DIR / sid
        adir.mkdir(parents=True)
        SESSIONS._write_json(adir / "meta.json",
                        {"name": name, "sandbox": "sg-" + name, "port": 8091,
                         "sid": sid, "created": "2026-08-04T10:00:00+00:00",
                         "ended": "2026-08-04T12:00:00+00:00", **extra})
        return sid, adir


# -- the tailer -------------------------------------------------------------------

class EventsTailerTest(UiTest):

    def test_no_proxy_yields_nothing_and_keeps_waiting(self):
        t = UI._EventsTailer()
        for label, meta in (("no proxy.json", None), ("an empty record", {}),
                            ("a record without an events file", {"log": "x"})):
            with self.subTest(label):
                self.assertEqual(t.poll(meta), [])

    def test_starts_at_eof_and_streams_appends_with_cursors(self):
        first = event(id="old")
        p = self.events_file("events-live.jsonl", first)
        meta = {"events": str(p)}
        t = UI._EventsTailer()
        self.assertEqual(t.poll(meta), [], "history is /api/events' job, not the stream's")
        line_a, line_b = json.dumps(event(id="a")), json.dumps(event(id="b"))
        with open(p, "a") as fh:
            fh.write(line_a + "\n" + line_b + "\n")
        out = t.poll(meta)
        base = len(json.dumps(first)) + 1
        self.assertEqual(out, [
            ("record", line_a, f"events-live.jsonl:{base + len(line_a) + 1}"),
            ("record", line_b, f"events-live.jsonl:{base + len(line_a) + len(line_b) + 2}"),
        ])
        self.assertEqual(t.poll(meta), [], "nothing new, nothing emitted")

    def test_cursor_resumes_mid_file(self):
        line_a, line_b = json.dumps(event(id="a")), json.dumps(event(id="b"))
        p = PATHS.LOG_DIR / "events-live.jsonl"
        p.write_text(line_a + "\n" + line_b + "\n")
        t = UI._EventsTailer(f"events-live.jsonl:{len(line_a) + 1}")
        out = t.poll({"events": str(p)})
        self.assertEqual([(k, v) for k, v, _ in out], [("record", line_b)],
                         "resume must yield only what follows the cursor")

    def test_torn_trailing_line_waits_for_its_newline(self):
        p = self.events_file("events-live.jsonl")
        meta = {"events": str(p)}
        t = UI._EventsTailer()
        t.poll(meta)
        line = json.dumps(event(id="a"))
        with open(p, "a") as fh:
            fh.write(line[:10])                      # a write caught mid-line
        self.assertEqual(t.poll(meta), [])
        with open(p, "a") as fh:
            fh.write(line[10:] + "\n")
        out = t.poll(meta)
        self.assertEqual([(k, v) for k, v, _ in out], [("record", line)],
                         "the completed line must arrive whole, not split")

    def test_truncation_resets_and_replays_from_zero(self):
        line_a = json.dumps(event(id="a"))
        p = self.events_file("events-live.jsonl", event(id="x"), event(id="y"))
        meta = {"events": str(p)}
        t = UI._EventsTailer()
        t.poll(meta)                                 # now at EOF of the two-line file
        p.write_text(line_a + "\n")                  # shorter: truncated in place
        out = t.poll(meta)
        self.assertEqual(out[0], ("reset", None, "events-live.jsonl:0"))
        self.assertEqual([(k, v) for k, v, _ in out[1:]], [("record", line_a)])

    def test_proxy_restart_swaps_the_file_and_adopts_it_from_zero(self):
        old = self.events_file("events-old.jsonl", event(id="x"))
        t = UI._EventsTailer()
        t.poll({"events": str(old)})
        line = json.dumps(event(id="fresh"))
        new = PATHS.LOG_DIR / "events-new.jsonl"
        new.write_text(line + "\n")
        out = t.poll({"events": str(new)})
        self.assertEqual(out[0], ("reset", None, "events-new.jsonl:0"))
        self.assertEqual(out[1], ("record", line, f"events-new.jsonl:{len(line) + 1}"),
                         "a fresh file is short: replaying it from 0 is the resync")

    def test_stale_cursor_resets_to_the_live_files_eof(self):
        p = self.events_file("events-live.jsonl", event(id="x"))
        t = UI._EventsTailer("events-gone.jsonl:57")
        out = t.poll({"events": str(p)})
        size = p.stat().st_size
        self.assertEqual(out, [("reset", None, f"events-live.jsonl:{size}")],
                         "an unknown cursor must not replay the whole live file — the "
                         "client refetches history on reset")
        self.assertEqual(t.poll({"events": str(p)}), [])

    def test_garbage_line_is_skipped_but_advances_the_cursor(self):
        p = self.events_file("events-live.jsonl")
        meta = {"events": str(p)}
        t = UI._EventsTailer()
        t.poll(meta)
        line = json.dumps(event(id="a"))
        with open(p, "a") as fh:
            fh.write("not json\n" + line + "\n")
        out = t.poll(meta)
        self.assertEqual([(k, v) for k, v, _ in out], [("record", line)])
        self.assertEqual(out[0][2], f"events-live.jsonl:{p.stat().st_size}")


# -- history ------------------------------------------------------------------------

def _at(hhmm):
    return datetime.fromisoformat(f"2026-08-04T{hhmm}:00+00:00")


class EventsHistoryTest(UiTest):

    # Three records, then (label, filters, the ids that pass).
    RECORDS = (event(id="a", session="demo", decision="allow", method="GET",
                     host="api.anthropic.com", ts="2026-08-04T12:00:00+00:00"),
               event(id="b", session="other", decision="deny", method="POST",
                     host="pypi.org", ts="2026-08-04T13:00:00+00:00"),
               event(id="c", session=None, decision="deny", method="GET",
                     host="evil.example", ts="2026-08-04T14:00:00+00:00"))
    FILTER_CASES = (
        ("session", {"session": "demo"}, ["a"]),
        ("session=null selects the unattributed records", {"session": "null"}, ["c"]),
        ("decision", {"decision": "deny"}, ["b", "c"]),
        ("method compares case-folded", {"method": "post"}, ["b"]),
        ("host is a case-folded substring", {"host": "PYPI"}, ["b"]),
        ("since", {"since": _at("12:30")}, ["b", "c"]),
        ("until", {"until": _at("13:30")}, ["a", "b"]),
        ("since and until", {"since": _at("12:30"), "until": _at("13:30")}, ["b"]),
        ("since and session=null", {"since": _at("12:30"), "session": "null"}, ["c"]),
    )

    def test_merges_files_in_stamp_order_and_skips_garbage(self):
        self.events_file("events-02.jsonl", event(id="c"))
        p = self.events_file("events-01.jsonl", event(id="a"), event(id="b"))
        with open(p, "a") as fh:
            fh.write("mitmdump chatter, not json\n[7]\n")   # a list parses; only dicts pass
        got = UI._events_history({}, 100)
        self.assertEqual([r["id"] for r in got], ["a", "b", "c"],
                         "filename order is chronological order")

    def test_limit_keeps_the_newest(self):
        self.events_file("events-01.jsonl", *(event(id=f"r{i}") for i in range(6)))
        got = UI._events_history({}, 2)
        self.assertEqual([r["id"] for r in got], ["r4", "r5"])

    def test_filters(self):
        self.events_file("events-01.jsonl", *self.RECORDS)
        for label, filters, want in self.FILTER_CASES:
            with self.subTest(label):
                got = UI._events_history(filters, 100)
                self.assertEqual([r["id"] for r in got], want)

    def test_time_filter_excludes_records_without_a_usable_ts(self):
        self.events_file("events-01.jsonl", event(id="a", ts="not a time"),
                         event(id="b", ts="2026-08-04T12:00:00"),      # naive: unusable
                         event(id="c", ts="2026-08-04T12:00:00+00:00"))
        got = UI._events_history({"since": _at("00:00")}, 100)
        self.assertEqual([r["id"] for r in got], ["c"],
                         "a record that cannot be placed in time fails a time filter")


# -- the HTTP server -----------------------------------------------------------------

class UiServerTest(UiTest):
    """Base for the endpoint tests: a live server on an ephemeral loopback port."""

    def setUp(self):
        super().setUp()
        self.server = UI._ui_server(0)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]

    def request(self, path, method="GET", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        return resp, resp.read()

    def get_json(self, path):
        resp, body = self.request(path)
        return resp, json.loads(body)

    def post_json(self, path, headers=None):
        resp, body = self.request(path, method="POST", headers=headers)
        return resp, json.loads(body)

    def assertSecured(self, resp):
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("Content-Security-Policy"),
                         "default-src 'self'")

    def stub_guest_seams(self):
        """Every seam that reaches msb, a guest or the teardown, stubbed to record its
        call and fail. Returns the list of calls."""
        reached = []

        def seam(name, answer):
            def stub(*a, **kw):
                reached.append(name)
                return answer
            return stub

        for target, name, answer in (
                (MOD, "_down_session", False),
                (UI, "_diff_in_guest", (None, None, "stubbed")),
                (UI, "_kill_in_guest", ("SILKGATE_ERROR", "stubbed")),
                (UI, "_run_msb_metrics", None),
                (VM, "_run_msb_logs", (None, "stubbed"))):
            self.enterContext(mock.patch.object(target, name, seam(name, answer)))
        return reached


class UiHttpTest(UiServerTest):

    # (request path, fixture asset served, Content-Type prefix).
    STATIC_ROUTES = (
        ("/", "index.html", "text/html"),
        ("/app.js", "app.js", "text/javascript"),
        ("/store.js", "store.js", "text/javascript"),
        ("/style.css", "style.css", "text/css"),
        ("/router.js", "router.js", "text/javascript"),
        ("/capture.js", "capture.js", "text/javascript"),
        ("/pricing.js", "pricing.js", "text/javascript"),
        ("/render.js", "render.js", "text/javascript"),
        ("/views/overview.js", "views/overview.js", "text/javascript"),
        ("/views/session.js", "views/session.js", "text/javascript"),
        ("/views/calls.js", "views/calls.js", "text/javascript"),
    )

    # Paths that are not _UI_ROUTES keys, though a file may sit behind them.
    UNSERVED = (
        "/nope",
        "/index.html",                               # "/" alone routes it
        "/../proxy.json",
        "/./app.js",
        "/app.js/../../.silkgate/proxy.json",
        "/views/../store.js",
        "/views/../../.silkgate/proxy.json",
        "/store.test.js",                            # ui/'s node tests are not served
        "/fixtures.test.js",
        "/views/",
        "/views/nope.js",
    )

    # (method, path, status). Only POST reaches the control plane, and only there.
    METHOD_CASES = (
        ("POST", "/", 405),
        ("POST", "/api/events", 405),
        ("PUT", "/api/events", 405),
        ("PUT", "/api/session/s1/freeze", 405),
        ("PATCH", "/api/session/s1/resume", 405),
        ("DELETE", "/api/session/s1/down", 405),
        ("OPTIONS", "/api/session/s1/exec/cafe1234/kill", 405),
        ("HEAD", "/", 405),
        ("GET", "/api/session/s1/freeze", 404),
        ("GET", "/api/session/s1/resume", 404),
        ("GET", "/api/session/s1/down", 404),
        ("GET", "/api/session/s1/diff", 404),
        ("GET", "/api/session/s1/exec/cafe1234/kill", 404),
    )

    # (path, why it is malformed). Each must answer 400.
    BAD_QUERIES = (
        ("/api/events?since=2026-08-04T13:00:00", "a naive since: no UTC offset"),
        ("/api/events?until=2026-08-04T13:00:00", "a naive until"),
        ("/api/events?since=yesterday", "not ISO-8601"),
        ("/api/events?limit=many", "limit not an integer"),
        ("/api/events?limit=0", "limit below 1"),
        ("/api/events?limit=-3", "limit negative"),
        ("/api/capture?limit=many", "capture limit not an integer"),
        ("/api/capture?limit=0", "capture limit below 1"),
        ("/api/search?q=", "an empty query"),
        ("/api/search?q=ab", "a query below the minimum length"),
        ("/api/search?q=pypi&limit=0", "search limit below 1"),
        ("/api/session/s3/output?tail=abc", "tail not an integer"),
        ("/api/session/s3/output?tail=0", "tail below 1"),
        ("/api/session/s3/output?tail=-1", "tail negative"),
    )

    def test_binds_loopback_only(self):
        """No auth, by design: the loopback bind is the boundary."""
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_routed_assets_serve_with_their_type_and_security_headers(self):
        for path, name, ctype in self.STATIC_ROUTES:
            with self.subTest(path):
                resp, body = self.request(path)
                self.assertEqual(resp.status, 200)
                self.assertEqual(body.decode(), self.assets[name])
                self.assertTrue(resp.headers["Content-Type"].startswith(ctype))
                self.assertSecured(resp)

    def test_unrouted_paths_404_even_with_a_file_behind_them(self):
        PATHS.PROXY_JSON.write_text("{}")             # a real target for the traversal
        (UI.UI_DIR / "store.test.js").write_text("export {};\n")
        (UI.UI_DIR / "fixtures.test.js").write_text("export {};\n")
        for path in self.UNSERVED:
            with self.subTest(path):
                resp, _ = self.request(path)
                self.assertEqual(resp.status, 404)
                self.assertSecured(resp)

    def test_only_post_reaches_the_control_plane(self):
        sdir = self.write_session("s1", rules="pypi.org/** GET\n")
        reached = self.stub_guest_seams()
        for method, path, status in self.METHOD_CASES:
            with self.subTest(f"{method} {path}"):
                resp, _ = self.request(path, method=method)
                self.assertEqual(resp.status, status)
                self.assertSecured(resp)
        self.assertEqual(reached, [], "a refused method reached a guest seam")
        self.assertEqual((sdir / "rules.txt").read_text(), "pypi.org/** GET\n")
        self.assertFalse((sdir / "journal.jsonl").exists(), "a refused method acted")

    def test_malformed_queries_are_400(self):
        self.write_session("s3")
        for path, why in self.BAD_QUERIES:
            with self.subTest(why):
                resp, _ = self.request(path)
                self.assertEqual(resp.status, 400, path)

    def test_proxy_running_is_the_control_sockets_answer(self):
        """A proxy.json record alone is no proof: its pid may be recycled. Only an
        answer on the control socket reads as running."""
        # (label, proxy.json present, control socket answers, reads as running).
        cases = (("no record, no socket", False, False, False),
                 ("a stale record alone", True, False, False),
                 ("a record and a live socket", True, True, True))
        live = self.events_file("events-live.jsonl")
        for label, record, answers, running in cases:
            with self.subTest(label):
                PATHS.PROXY_JSON.unlink(missing_ok=True)
                if record:
                    self.proxy_meta(events=live)
                with contextlib.ExitStack() as stack:
                    if answers:
                        stack.callback(_ControlSock(PATHS.PROXY_SOCK).close)
                    resp, got = self.get_json("/api/sessions")
                self.assertEqual(resp.status, 200)
                self.assertIs(got["proxy"]["running"], running)
                if running:
                    self.assertEqual(got["proxy"]["events"], str(live))
                    self.assertEqual(got["proxy"]["ports"][0], 8090)
                else:
                    self.assertIsNone(got["proxy"]["pid"])

    def test_history_pages_carry_the_live_cursor(self):
        """/api/events and /api/capture each read their own trail only, and name the
        live file's end as the cursor the stream resumes from; null with no proxy."""
        for key, other, history, _, record in TRAILS:
            with self.subTest(history):
                self.empty_log_dir()
                self.events_file(f"{key}-01.jsonl", record(id="a"), record(id="b"))
                self.events_file(f"{other}-01.jsonl", record(id="other-trail"))
                _, got = self.get_json(history)
                self.assertEqual([r["id"] for r in got["events"]], ["a", "b"])
                self.assertIsNone(got["cursor"])
                live = self.events_file(f"{key}-02.jsonl", record(id="c"))
                self.proxy_meta(**{key: str(live)})
                _, got = self.get_json(history)
                self.assertEqual([r["id"] for r in got["events"]], ["a", "b", "c"])
                self.assertEqual(got["cursor"], f"{key}-02.jsonl:{live.stat().st_size}")

    def test_events_queries_reach_the_filters(self):
        self.events_file("events-01.jsonl",
                         event(id="a", session="demo", decision="allow",
                               ts="2026-08-04T12:00:00+00:00"),
                         event(id="b", session=None, decision="deny",
                               ts="2026-08-04T13:00:00+00:00"),
                         event(id="c", session="demo", decision="deny",
                               host="pypi.org", method="POST",
                               ts="2026-08-04T14:00:00+00:00"))
        for query, want in (("session=demo", ["a", "c"]),
                            ("session=null", ["b"]),
                            ("decision=deny", ["b", "c"]),
                            ("method=post", ["c"]),
                            ("host=pypi", ["c"]),
                            ("session=demo&decision=deny", ["c"]),
                            ("limit=1", ["c"]),
                            ("since=2026-08-04T12:30:00%2b00:00", ["b", "c"]),
                            ("until=2026-08-04T13:30:00%2b00:00", ["a", "b"])):
            with self.subTest(query):
                _, got = self.get_json(f"/api/events?{query}")
                self.assertEqual([r["id"] for r in got["events"]], want)

    def test_events_limit_is_capped(self):
        self.events_file("events-01.jsonl", *(event(id=f"r{i}") for i in range(3)))
        with mock.patch.object(UI, "UI_EVENTS_LIMIT_MAX", 2):
            resp, got = self.get_json("/api/events?limit=1000")
        self.assertEqual(resp.status, 200)
        self.assertEqual([r["id"] for r in got["events"]], ["r1", "r2"])


# -- SSE over a raw socket -------------------------------------------------------------

class UiStreamTest(UiServerTest):

    # 20 s, not 5: the stream tests wait on real socket reads, and a loaded machine
    # (the sharded runner beside other suites) has pushed a 5 s wait past its deadline.
    DEADLINE = 20.0

    def setUp(self):
        super().setUp()
        # Real time still passes; only the waits shrink so the suite stays fast.
        self.enterContext(mock.patch.object(UI, "UI_STREAM_POLL", 0.02))
        self.enterContext(mock.patch.object(UI, "UI_STREAM_HEARTBEAT", 0.2))

    def sse_open(self, cursor_header=None, cursor_param=None, endpoint="/api/stream"):
        """Open an SSE endpoint raw; return the socket once the response head + the
        retry preamble arrived, with whatever body bytes followed them. Without a
        cursor the stream starts at the live file's EOF, sampled at the server's own
        pace — so a deterministic test pins its start with one, exactly as the real
        client does."""
        s = socket.create_connection(("127.0.0.1", self.port), timeout=self.DEADLINE)
        self.addCleanup(s.close)
        path = endpoint + (f"?cursor={cursor_param}" if cursor_param else "")
        req = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n"
        if cursor_header is not None:
            req += f"Last-Event-ID: {cursor_header}\r\n"
        s.sendall((req + "\r\n").encode())
        head = self.read_until(s, b"\r\n\r\n")
        self.assertIn(b" 200 ", head.split(b"\r\n", 1)[0])
        self.assertIn(b"Content-Type: text/event-stream", head)
        self.assertIn(b"Cache-Control: no-cache", head)
        self.assertIn(b"X-Content-Type-Options: nosniff", head)
        self.assertNotIn(b"Content-Length:", head, "an endless body cannot have one")
        body = head.split(b"\r\n\r\n", 1)[1]
        body = self.read_until(s, b"retry: 2000\n\n", got=body)
        return s, body

    def read_until(self, sock, token, got=b""):
        """Bytes received until `token` has been seen, bounded by a deadline."""
        deadline = time.monotonic() + self.DEADLINE
        data = got
        while token not in data:
            if time.monotonic() >= deadline:
                self.fail(f"SSE deadline: waited for {token!r}, got {data!r}")
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                self.fail(f"stream closed while waiting for {token!r}: {data!r}")
            data += chunk
        return data

    def test_records_arrive_as_frames_with_cursor_ids(self):
        """Each stream follows its own trail: a record on the other one never shows."""
        for key, other, _, stream, record in TRAILS:
            with self.subTest(stream):
                self.empty_log_dir()
                live = self.events_file(f"{key}-live.jsonl")
                noise = self.events_file(f"{other}-live.jsonl")
                self.proxy_meta(**{key: str(live), other: str(noise)})
                # The cursor is the /api/events (or /api/capture) handover.
                s, _ = self.sse_open(cursor_param=f"{key}-live.jsonl:0", endpoint=stream)
                with open(noise, "a") as fh:
                    fh.write(json.dumps(record(id="noise")) + "\n")
                line = json.dumps(record(id="signal"))
                with open(live, "a") as fh:
                    fh.write(line + "\n")
                frame = f"id: {key}-live.jsonl:{len(line) + 1}\ndata: {line}\n\n"
                data = self.read_until(s, frame.encode())
                s.close()
                self.assertNotIn(b"noise", data)
                self.assertNotIn(b"event: reset", data,
                                 "a cursor for the live file resumes, it does not reset")

    def test_frames_mask_host_secrets(self):
        self.enterContext(mock.patch.dict(os.environ, HOST_SECRETS))
        live = self.events_file("events-live.jsonl", event(id="leak", path="/" + LEAK))
        self.proxy_meta(events=live)
        s, body = self.sse_open(cursor_header="events-live.jsonl:0")
        data = self.read_until(s, b'"id": "leak"', got=body)
        for form in (TOKEN, ODD, json.dumps(ODD)[1:-1]):
            self.assertNotIn(form.encode(), data)
        self.assertIn(b"<redacted>", data)

    def test_heartbeats_flow_while_no_proxy_runs(self):
        s, _ = self.sse_open()                       # no proxy.json at all
        data = self.read_until(s, b": alive\n\n")
        self.assertNotIn(b"data:", data, "nothing to say but the pipe stays warm")

    def test_last_event_id_resume_yields_only_the_suffix(self):
        line_a, line_b = json.dumps(event(id="a")), json.dumps(event(id="b"))
        live = PATHS.LOG_DIR / "events-live.jsonl"
        live.write_text(line_a + "\n" + line_b + "\n")
        self.proxy_meta(events=live)
        s, body = self.sse_open(cursor_header=f"events-live.jsonl:{len(line_a) + 1}")
        data = self.read_until(s, line_b.encode(), got=body)
        self.assertNotIn(line_a.encode(), data,
                         "the record before the cursor must not be replayed")
        self.assertIn(f"id: events-live.jsonl:{len(line_a) + len(line_b) + 2}".encode(),
                      data)

    def test_proxy_restart_mid_stream_sends_reset_then_the_new_file(self):
        old = self.events_file("events-old.jsonl", event(id="x"))
        self.proxy_meta(events=old)
        s, _ = self.sse_open(cursor_header=f"events-old.jsonl:{old.stat().st_size}")
        (PATHS.LOG_DIR / "events-new.jsonl").write_text("")   # a restart begins empty …
        self.proxy_meta(events=PATHS.LOG_DIR / "events-new.jsonl")
        got = self.read_until(s, b"event: reset")
        line = json.dumps(event(id="fresh"))
        with open(PATHS.LOG_DIR / "events-new.jsonl", "a") as fh:   # … then records land
            fh.write(line + "\n")
        data = self.read_until(s, line.encode(), got=got)
        self.assertIn(f"id: events-new.jsonl:{len(line) + 1}\ndata: {line}\n\n".encode(),
                      data, "after the reset, the stream follows the adopted file")
        self.assertNotIn(b'"id": "x"', data, "the old file's history is not replayed")


# -- CSRF / rebinding ------------------------------------------------------------------

class UiGuardTest(UiServerTest):
    """What a hostile web page can send through the host's browser: a foreign Origin,
    or a DNS-rebound name in Host. Either is refused before any route runs."""

    # (label, request headers). http.client sends a loopback Host unless one is given.
    FOREIGN = (
        ("a foreign origin", {"Origin": "https://evil.example"}),
        ("a null origin", {"Origin": "null"}),
        ("an origin with loopback as a subdomain", {"Origin": "http://127.0.0.1.evil.example"}),
        ("an origin with loopback as userinfo", {"Origin": "http://localhost@evil.example"}),
        ("a loopback origin on a non-web scheme", {"Origin": "ftp://127.0.0.1"}),
        ("a file origin", {"Origin": "file://"}),
        ("a loopback origin on another port", {"Origin": "http://127.0.0.1:3000"}),
        ("a loopback origin on the default port", {"Origin": "http://localhost"}),
        ("a loopback https origin on this port", {"Origin": "https://127.0.0.1:{port}"}),
        ("a loopback origin with a bad port", {"Origin": "http://127.0.0.1:x"}),
        ("a rebound host", {"Host": "evil.example"}),
        ("a rebound host with a port", {"Host": "evil.example:8642"}),
        ("a private address host", {"Host": "10.1.2.3:80"}),
        ("a host with loopback as a subdomain", {"Host": "127.0.0.1.evil.example"}),
        ("an empty host", {"Host": ""}),
    )

    # (method, path): every route, the static ones and the control plane included.
    ROUTES = (
        ("GET", "/"), ("GET", "/app.js"), ("GET", "/api/sessions"), ("GET", "/api/events"),
        ("GET", "/api/capture"), ("GET", "/api/stream"), ("GET", "/api/capture/stream"),
        ("GET", "/api/metrics"), ("GET", "/api/search?q=pypi"), ("GET", "/api/session/s9"),
        ("GET", "/api/session/s9/output"),
        ("POST", "/api/session/s9/freeze"), ("POST", "/api/session/s9/resume"),
        ("POST", "/api/session/s9/down"), ("POST", "/api/session/s9/diff"),
        ("POST", "/api/session/s9/exec/cafe1234/kill"),
    )

    # (label, request headers) that a loopback client sends. Each must pass.
    LOOPBACK = (
        ("http.client's own Host", {}),
        ("localhost with a port", {"Host": "localhost:1"}),
        ("127.0.0.1 without a port", {"Host": "127.0.0.1"}),
        ("bracketed ::1", {"Host": "[::1]:8642"}),
        ("this server as 127.0.0.1", {"Origin": "http://127.0.0.1:{port}"}),
        ("this server as localhost", {"Origin": "http://localhost:{port}"}),
        ("this server as [::1]", {"Origin": "http://[::1]:{port}"}),
    )

    def headers(self, headers):
        """The row's headers, with {port} filled in as this test server's port."""
        return {k: v.format(port=self.port) for k, v in headers.items()}

    def test_foreign_requests_are_refused_on_every_route(self):
        sdir = self.write_session("s9", rules="pypi.org/** GET\n", **_BRANCH_META)
        reached = self.stub_guest_seams()
        for label, headers in self.FOREIGN:
            for method, path in self.ROUTES:
                with self.subTest(label, route=f"{method} {path}"):
                    resp, body = self.request(path, method=method,
                                              headers=self.headers(headers))
                    self.assertEqual(resp.status, 403)
                    self.assertEqual(json.loads(body), {"error": "forbidden"})
        self.assertEqual(reached, [], "a refused request reached a guest seam")
        self.assertEqual((sdir / "rules.txt").read_text(), "pypi.org/** GET\n")
        self.assertFalse((sdir / "journal.jsonl").exists(), "a refused request acted")

    def test_loopback_requests_pass(self):
        for label, headers in self.LOOPBACK:
            with self.subTest(label):
                resp, _ = self.request("/api/sessions", headers=self.headers(headers))
                self.assertEqual(resp.status, 200)


# -- /api/sessions --------------------------------------------------------------------

class UiSessionsListTest(UiServerTest):

    def test_live_rows_carry_state_and_last_rc(self):
        self.write_session("foo", last_rc=7)
        self.write_session("bar")
        _, got = self.get_json("/api/sessions")
        self.assertEqual([s["name"] for s in got["sessions"]], ["bar", "foo"])
        by_name = {s["name"]: s for s in got["sessions"]}
        self.assertEqual(by_name["foo"]["state"], "live")
        self.assertEqual(by_name["foo"]["last_rc"], 7)
        self.assertNotIn("last_rc", by_name["bar"])

    def test_archived_rows_are_the_newest_fifty_reduced(self):
        old = [self.write_archive(f"s{i}")[0] for i in range(3)]
        _, got = self.get_json("/api/sessions")
        self.assertEqual([a["sid"] for a in got["archived"]], old[::-1],
                         "newest first")
        self.assertEqual(set(got["archived"][0]), {"sid", "name", "created", "ended"},
                         "reduced rows; /api/session/<sid> has the rest")
        with mock.patch.object(UI, "UI_ARCHIVED_LIMIT", 2):
            _, got = self.get_json("/api/sessions")
        self.assertEqual(len(got["archived"]), 2)
        self.assertEqual(got["archived"][0]["sid"], old[-1])

    def test_archived_row_carries_branch_only_when_the_meta_names_one(self):
        # A branch meta must also name a valid base, or read_archived_meta
        # refuses the whole meta (_check_meta_fields).
        withb, _ = self.write_archive("withb", branch="agent/x", base=_BASE)
        plain, _ = self.write_archive("plain")
        _, got = self.get_json("/api/sessions")
        by_sid = {a["sid"]: a for a in got["archived"]}
        self.assertEqual(by_sid[withb]["branch"], "agent/x")
        self.assertNotIn("branch", by_sid[plain])


# -- /api/session/<ident> ---------------------------------------------------------------

class UiSessionDetailTest(UiServerTest):

    # (label, archived, the operator's brief.md, the workspace's BRIEF.md, the briefs
    # map as {key: (source, text)}). The workspace brief is guest-writable: it is the
    # fallback for a live session with no operator brief, and labeled so.
    BRIEF_CASES = (
        ("the workspace brief is the live fallback",
         False, None, "# guest-authored\n", {"workspace": ("workspace", "# guest-authored\n")}),
        ("an operator brief beats the fallback",
         False, "# the operator's ask\n", "# guest-authored\n",
         {"default": ("default", "# the operator's ask\n")}),
        ("an archived session has no fallback",
         True, None, "# too late\n", {}),
        ("an archived operator brief still serves",
         True, "# archived ask\n", None, {"default": ("default", "# archived ask\n")}),
    )

    # Idents that name no session. Each is a 404 on every endpoint, never a path.
    UNKNOWN_IDENTS = ("..", ".", "no-such", "20990101T000000Z-gone-abcdef", "a" * 33,
                      "x%2f..%2fy", "planted")
    IDENT_ROUTES = (("GET", "/api/session/{}"), ("GET", "/api/session/{}/output"),
                    ("POST", "/api/session/{}/freeze"), ("POST", "/api/session/{}/resume"),
                    ("POST", "/api/session/{}/down"), ("POST", "/api/session/{}/diff"),
                    ("POST", "/api/session/{}/exec/cafe1234/kill"))

    def test_live_session_detail(self):
        self.write_session("s1", rules="pypi.org/** GET\n")
        SESSIONS._journal("s1", "created", meta={})
        SESSIONS._journal("s1", "exec_start", exec_id="cafe1234", argv=["true"])
        cap = self.events_file("capture-01.jsonl")
        resp, got = self.get_json("/api/session/s1")
        self.assertEqual(resp.status, 200)
        self.assertEqual(got["state"], "live")
        self.assertEqual(got["session"]["name"], "s1")
        self.assertEqual([r["event"] for r in got["journal"]],
                         ["created", "exec_start"])
        self.assertEqual(got["rules"], "pypi.org/** GET\n")
        self.assertEqual(got["briefs"], {}, "no brief anywhere: an empty map")
        self.assertNotIn("brief", got, "the singular field is gone — briefs is the map")
        self.assertEqual(got["pointers"]["captures"], [str(cap)])
        self.assertIsNone(got["pointers"]["events"], "no proxy runs")

    def test_archived_session_detail(self):
        sid, adir = self.write_archive("olda")
        (adir / "rules.txt").write_text("RULES\n")
        SESSIONS._journal_into(adir, "down")
        _, got = self.get_json(f"/api/session/{sid}")
        self.assertEqual(got["state"], "archived")
        self.assertEqual(got["session"]["sid"], sid)
        self.assertEqual([r["event"] for r in got["journal"]], ["down"])
        self.assertEqual(got["rules"], "RULES\n")

    def test_brief_sources(self):
        for i, (label, archived, operator, workspace, want) in enumerate(self.BRIEF_CASES):
            with self.subTest(label):
                ws = self.root / f"ws{i}"
                ws.mkdir()
                if workspace is not None:
                    (ws / "BRIEF.md").write_text(workspace)
                if archived:
                    ident, sdir = self.write_archive(f"b{i}", workspace=str(ws))
                else:
                    ident, sdir = f"b{i}", self.write_session(f"b{i}", workspace=str(ws))
                if operator is not None:
                    (sdir / "brief.md").write_text(operator)
                _, got = self.get_json(f"/api/session/{ident}")
                self.assertEqual({k: (v["source"], v["text"]) for k, v in got["briefs"].items()},
                                 want)

    def test_exec_briefs_are_keyed_by_exec_id_with_journaled_sources(self):
        sdir = self.write_session("s6")
        (sdir / "brief.md").write_bytes(b"# the default\n")
        bdir = sdir / "briefs"
        bdir.mkdir()
        (bdir / "cafe1234.md").write_bytes(b"# exec one's own ask\n")
        (bdir / "beef5678.md").write_bytes(b"# the default\n")
        (bdir / "not-an-exec-id.md").write_bytes(b"planted\n")
        SESSIONS._journal("s6", "exec_start", exec_id="cafe1234", argv=["true"],
                     brief_sha256="x", brief_source="flag")
        SESSIONS._journal("s6", "exec_start", exec_id="beef5678", argv=["true"],
                     brief_sha256="y", brief_source="default")
        _, got = self.get_json("/api/session/s6")
        self.assertEqual(sorted(got["briefs"]),
                         ["beef5678", "cafe1234", "default"],
                         "one entry per exec brief plus the session default; a "
                         "foreign file in briefs/ is never served")
        self.assertEqual(got["briefs"]["cafe1234"]["source"], "flag")
        self.assertEqual(got["briefs"]["cafe1234"]["text"], "# exec one's own ask\n")
        self.assertEqual(got["briefs"]["beef5678"]["source"], "default",
                         "the journal's exec_start record labels each entry")
        self.assertEqual(
            got["briefs"]["cafe1234"]["sha256"],
            hashlib.sha256(b"# exec one's own ask\n").hexdigest(),
            "the sha covers the bytes served")
        self.assertFalse(got["briefs"]["cafe1234"]["truncated"])

    # (label, how the guest plants <workspace>/BRIEF.md). None may answer as a brief.
    PLANTED_BRIEFS = (
        ("a symlink to a host file", lambda brief, secret: brief.symlink_to(secret)),
        ("a FIFO no one writes", lambda brief, secret: os.mkfifo(brief)),
        ("a directory", lambda brief, secret: brief.mkdir()),
    )

    def test_a_planted_workspace_brief_answers_nothing(self):
        secret = self.root / "secret.txt"
        secret.write_text("host secret\n")
        for i, (label, plant) in enumerate(self.PLANTED_BRIEFS):
            with self.subTest(label):
                ws = self.root / f"ws{i}"
                ws.mkdir()
                plant(ws / "BRIEF.md", secret)
                self.write_session(f"s4{i}", workspace=str(ws))
                _, got = self.get_json(f"/api/session/s4{i}")
                self.assertEqual(got["briefs"], {})

    def test_the_read_itself_refuses_a_symlink(self):
        # A guest can swap BRIEF.md for a symlink after any check, so the read must refuse
        # it on its own.
        secret = self.root / "secret.txt"
        secret.write_text("host secret\n")
        link = self.root / "BRIEF.md"
        link.symlink_to(secret)
        self.assertIsNone(UI._brief_entry(link, "workspace"))

    def test_briefs_are_capped_and_marked_truncated(self):
        sdir = self.write_session("s5")
        (sdir / "brief.md").write_bytes(b"x" * (UI.UI_BRIEF_MAX_BYTES + 5))
        (sdir / "briefs").mkdir()
        (sdir / "briefs" / "cafe1234.md").write_bytes(
            b"y" * (UI.UI_BRIEF_MAX_BYTES + 5))
        _, got = self.get_json("/api/session/s5")
        for key in ("default", "cafe1234"):
            with self.subTest(key):
                self.assertTrue(got["briefs"][key]["truncated"])
                self.assertEqual(len(got["briefs"][key]["text"]), UI.UI_BRIEF_MAX_BYTES)

    def test_unknown_idents_are_404_on_every_endpoint(self):
        """A planted meta.json naming another session is refused like no session."""
        sdir = SESSIONS.session_dir("planted")
        sdir.mkdir(parents=True)
        SESSIONS._write_json(sdir / "meta.json", {"name": "other"})
        reached = self.stub_guest_seams()
        with contextlib.redirect_stderr(io.StringIO()):
            for ident in self.UNKNOWN_IDENTS:
                for method, route in self.IDENT_ROUTES:
                    path = route.format(ident)
                    with self.subTest(f"{method} {path}"):
                        resp, _ = self.request(path, method=method)
                        self.assertEqual(resp.status, 404)
        self.assertEqual(reached, [])


# -- /api/session/<ident>/output --------------------------------------------------------

class UiOutputTest(UiServerTest):

    # (label, what msb answers, status, payload). Either answer is cached for the TTL.
    LIVE_CASES = (
        ("msb answered", (["line"], None), 200,
         {"source": "live", "lines": ["line"], "truncated": False}),
        ("msb failed", (None, "sandbox gone"), 502,
         {"error": "cannot read guest output: sandbox gone"}),
    )

    def test_archived_output_reads_the_snapshot(self):
        sid, adir = self.write_archive("olda")
        (adir / "output.log").write_text("one\ntwo\nthree\n")
        _, got = self.get_json(f"/api/session/{sid}/output?tail=2")
        self.assertEqual(got, {"source": "archive", "lines": ["two", "three"],
                               "truncated": True})
        _, got = self.get_json(f"/api/session/{sid}/output")
        self.assertEqual(got["lines"], ["one", "two", "three"])
        self.assertFalse(got["truncated"])

    def test_live_output_costs_one_msb_call_per_ttl(self):
        """N open tabs cost one subprocess per TTL, and a dead sandbox is not re-poked
        every poll."""
        for i, (label, answer, status, payload) in enumerate(self.LIVE_CASES):
            with self.subTest(label):
                self.write_session(f"o{i}")
                calls = []

                def fake_logs(sandbox, tail_n=None, since=None):
                    calls.append((sandbox, tail_n))
                    return answer

                with mock.patch.object(VM, "_run_msb_logs", fake_logs):
                    resp, got = self.get_json(f"/api/session/o{i}/output")
                    again, cached = self.get_json(f"/api/session/o{i}/output")
                self.assertEqual((resp.status, got), (status, payload))
                self.assertEqual((again.status, cached), (status, payload))
                self.assertEqual(calls, [(f"sg-o{i}", UI.UI_OUTPUT_TAIL)])

    def test_tail_is_capped(self):
        self.write_session("s3")
        seen = []

        def fake_logs(sandbox, tail_n=None, since=None):
            seen.append(tail_n)
            return [], None

        with mock.patch.object(VM, "_run_msb_logs", fake_logs):
            self.get_json("/api/session/s3/output?tail=999999")
        self.assertEqual(seen, [UI.UI_OUTPUT_TAIL_MAX])


# -- /api/metrics ------------------------------------------------------------------------

class UiMetricsTest(UiServerTest):

    # (label, what msb answers, the rows served). Either answer is cached for the TTL.
    TTL_CASES = (
        ("msb answered: its sandbox row becomes the session's",
         [{"name": "sg-s1", "cpu_pct": 12, "mem_mib": 256}],
         [{"session": "s1", "cpu_pct": 12, "mem_mib": 256}]),
        ("msb failed: a hung msb is not re-poked", None, []),
    )

    def test_empty_registry_skips_the_subprocess(self):
        calls = []
        with mock.patch.object(UI, "_run_msb_metrics",
                               lambda: calls.append(1) or []):
            resp, got = self.get_json("/api/metrics")
        self.assertEqual(resp.status, 200)
        self.assertEqual(got["metrics"], [])
        self.assertEqual(got["ttl"], UI.UI_METRICS_TTL)
        self.assertIn("sampled", got)
        self.assertEqual(calls, [], "no live sessions: nothing to ask msb about")

    def test_one_msb_call_per_ttl(self):
        self.write_session("s1")
        for label, answer, rows in self.TTL_CASES:
            with self.subTest(label):
                UI._METRICS_CACHE.update(at=None, payload=None)
                calls = []

                def fake_metrics():
                    calls.append(1)
                    return answer

                with mock.patch.object(UI, "_run_msb_metrics", fake_metrics):
                    _, first = self.get_json("/api/metrics")
                    _, second = self.get_json("/api/metrics")
                self.assertEqual(len(calls), 1)
                self.assertEqual(first["metrics"], rows)
                self.assertEqual(second, first)

    def test_memory_gauge_is_served_as_rss_beside_an_untouched_limit(self):
        """msb's memory gauge is the VMM process's host RSS, which can honestly read
        above the guest cap — so the row names it memory_rss_bytes and keeps the
        limit a separate field, never a denominator."""
        self.write_session("s1")
        fake = [{"name": "sg-s1", "cpu_percent": 3, "memory_bytes": 880_000_000,
                 "memory_limit_bytes": 512 << 20, "uptime_secs": 60}]
        with mock.patch.object(UI, "_run_msb_metrics", lambda: fake):
            _, got = self.get_json("/api/metrics")
        row = got["metrics"][0]
        self.assertEqual(row["memory_rss_bytes"], 880_000_000)
        self.assertNotIn("memory_bytes", row, "the ambiguous name must not survive")
        self.assertEqual(row["memory_limit_bytes"], 512 << 20)
        self.assertEqual(row["cpu_percent"], 3, "other gauges pass through unchanged")


# -- /api/session/<ident>/diff ------------------------------------------------------------

class UiDiffTest(UiServerTest):

    # (label, meta fields) of a live session with a git checkout in the guest.
    GUEST_CASES = (
        ("a branch session", {**_BRANCH_META, "workspace_derived": True}),
        ("a checkout session", {"checkout": "HEAD", "base": _BASE, "git_dir": "/g/.git"}),
    )

    # (label, archived, meta fields, error fragment). Every seam is stubbed to fail.
    REFUSALS = (
        ("a live session without git", False, {}, "no git checkout"),
        ("the guest did not answer", False, {**_BRANCH_META, "workspace_derived": True},
         "guest did not answer"),
        ("an archived session without a branch", True, {}, "no branch"),
        ("an archived branch never harvested", True, _BRANCH_META, "never harvested"),
        ("the host git failed", True, {**_BRANCH_META, "branch_ingested": "1" * 40},
         "host git diff failed"),
    )

    def branch_session(self, name="b1"):
        return self.write_session(name, **_BRANCH_META, workspace_derived=True)

    def test_live_git_session_diffs_in_the_guest(self):
        for i, (label, fields) in enumerate(self.GUEST_CASES):
            with self.subTest(label):
                self.write_session(f"g{i}", **fields)
                seen = []

                def fake_diff(meta):
                    seen.append(meta["name"])
                    return " M a.py\n", "diff --git a/a.py b/a.py\n", None

                with mock.patch.object(UI, "_diff_in_guest", fake_diff):
                    resp, got = self.post_json(f"/api/session/g{i}/diff")
                self.assertEqual(resp.status, 200)
                self.assertEqual(got, {"mode": "guest", "status": " M a.py\n",
                                       "diff": "diff --git a/a.py b/a.py\n",
                                       "truncated": False})
                self.assertEqual(seen, [f"g{i}"])

    def test_refusals_are_409(self):
        self.enterContext(mock.patch.object(
            UI, "_diff_in_guest", lambda meta: (None, None, "guest did not answer")))
        self.enterContext(mock.patch.object(GIT, "_git", lambda *a: None))
        for i, (label, archived, fields, fragment) in enumerate(self.REFUSALS):
            with self.subTest(label):
                if archived:
                    ident, _ = self.write_archive(f"r{i}", **fields)
                else:
                    ident = f"r{i}"
                    self.write_session(ident, **fields)
                resp, got = self.post_json(f"/api/session/{ident}/diff")
                self.assertEqual(resp.status, 409)
                self.assertIn(fragment, got["error"])

    def test_diff_is_capped_and_marked_truncated(self):
        self.branch_session()
        with mock.patch.object(UI, "_diff_in_guest",
                               lambda meta: ("", "d" * 64, None)), \
                mock.patch.object(UI, "_DIFF_MAX_BYTES", 16):
            _, got = self.post_json("/api/session/b1/diff")
        self.assertTrue(got["truncated"])
        self.assertEqual(got["diff"], "d" * 16)

    def test_busy_session_answers_429(self):
        self.branch_session()
        UI._DIFF_BUSY.add("b1")
        try:
            resp, got = self.post_json("/api/session/b1/diff")
        finally:
            UI._DIFF_BUSY.discard("b1")
        self.assertEqual(resp.status, 429)
        self.assertIn("already running", got["error"])

    def test_archived_ingested_branch_diffs_on_the_host(self):
        sid, _ = self.write_archive("olda", **_BRANCH_META, branch_ingested="1" * 40)
        seen = {}

        def fake_git(git_dir, *argv):
            seen["git_dir"], seen["argv"] = git_dir, argv
            return types.SimpleNamespace(returncode=0, stdout="the host diff")

        with mock.patch.object(GIT, "_git", fake_git):
            resp, got = self.post_json(f"/api/session/{sid}/diff")
        self.assertEqual(resp.status, 200)
        self.assertEqual(got, {"mode": "host", "status": "", "diff": "the host diff",
                               "truncated": False})
        self.assertEqual(seen["git_dir"], "/g/.git")
        self.assertEqual(seen["argv"],
                         ("diff", f"{_BASE}..refs/heads/agent/x"))

    def test_diff_seam_builds_a_no_pager_git_argv(self):
        """The in-guest gits must never page: a pager blocks the exec against its
        timeout and draws its chrome on the guest console, which the session's
        output snapshot reads. Output must ride the captured exec channel alone."""
        for meta in ({"sandbox": "sg-b1", "branch": "agent/x", "base": _BASE},
                     {"sandbox": "sg-c1", "checkout": "HEAD", "base": _BASE}):
            with self.subTest(meta["sandbox"]):
                seen = {}

                def fake_run(argv, **kwargs):
                    seen["argv"], seen["kwargs"] = argv, kwargs
                    return types.SimpleNamespace(
                        returncode=0, stdout="SILKGATE_DIFF_SPLIT\n", stderr="")

                with mock.patch.object(VM, "_msb", lambda: "msb"), \
                        mock.patch.object(MOD.subprocess, "run", fake_run):
                    UI._diff_in_guest(meta)
                script = seen["argv"][seen["argv"].index("-c") + 1]
                self.assertIn("git --no-pager status --porcelain", script)
                self.assertIn('git --no-pager diff "$1"', script)
                self.assertIn("GIT_PAGER=cat", script)
                self.assertNotRegex(script, r"(?<!--no-pager )git (status|diff)",
                                    "every git in the seam must carry --no-pager")
                self.assertEqual(seen["argv"][-1], meta["base"],
                                 "the base rides argv, never spliced into the script")
                self.assertTrue(seen["kwargs"].get("capture_output"),
                                "diff output is captured host-side, off the console")


# -- /api/capture -------------------------------------------------------------------------

class UiCaptureTest(UiServerTest):

    def test_history_merges_files_and_filters_by_session(self):
        self.events_file("capture-01.jsonl", capture_event(id="a"),
                         capture_event(id="b", session="other"))
        self.events_file("capture-02.jsonl", capture_event(id="c"))
        for query, want in (("", ["a", "b", "c"]),
                            ("?session=demo", ["a", "c"]),
                            ("?limit=1", ["c"])):
            with self.subTest(query or "no query"):
                _, got = self.get_json(f"/api/capture{query}")
                self.assertEqual([r["id"] for r in got["events"]], want)


# -- /api/search --------------------------------------------------------------------------

class UiSearchTest(UiServerTest):

    # (query, the hits as "source:id-or-event"). The fixture holds two audit records,
    # one capture record, and one archived journal of session "olds".
    QUERY_CASES = (
        ("q=PYPI", ["audit:a", "journal:exec_start"]),        # case-folded, every source
        ("q=fable", ["capture:c"]),
        ("q=pypi&session=olds", ["journal:exec_start"]),      # a journal's session is its sid
        ("q=evil&session=other", ["audit:b"]),
        ("q=evil&session=demo", []),
    )

    def test_queries(self):
        self.events_file("events-01.jsonl",
                         event(id="a", host="pypi.org"),
                         event(id="b", host="evil.example", session="other"))
        self.events_file("capture-01.jsonl",
                         capture_event(id="c", model="claude-fable-5"))
        _, adir = self.write_archive("olds")
        SESSIONS._journal_into(adir, "exec_start", exec_id="cafe1234",
                               argv=["claude", "-p", "fix pypi build"])
        for query, want in self.QUERY_CASES:
            with self.subTest(query):
                _, got = self.get_json(f"/api/search?{query}")
                hits = sorted(f"{r['source']}:{r['record'].get('id') or r['record']['event']}"
                              for r in got["results"])
                self.assertEqual(hits, want)
                self.assertFalse(got["truncated"])

    def test_result_cap_early_exits_and_marks_truncation(self):
        self.events_file("events-01.jsonl",
                         *(event(id=f"r{i}", host="pypi.org") for i in range(6)))
        _, got = self.get_json("/api/search?q=pypi&limit=3")
        self.assertEqual(len(got["results"]), 3)
        self.assertTrue(got["truncated"])

    def test_scanned_bytes_ceiling_stops_the_scan(self):
        self.events_file("events-01.jsonl", event(id="a", host="pypi.org"))
        self.events_file("events-02.jsonl", event(id="b", host="pypi.org"))
        with mock.patch.object(UI, "UI_SEARCH_MAX_BYTES", 1):
            _, got = self.get_json("/api/search?q=pypi")
        self.assertEqual(len(got["results"]), 1, "one file read, then the ceiling")
        self.assertTrue(got["truncated"])

    def test_newest_file_wins_the_early_exit(self):
        older = self.events_file("events-01.jsonl", event(id="old", host="pypi.org"))
        self.events_file("events-02.jsonl", event(id="new", host="pypi.org"))
        os.utime(older, (1, 1))
        _, got = self.get_json("/api/search?q=pypi&limit=1")
        self.assertEqual(got["results"][0]["record"]["id"], "new")


# -- the control plane ----------------------------------------------------------------

class UiRedactionTest(UiServerTest):
    """A host egress secret that leaked into anything the ui serves reads as <redacted>:
    meta, the journal, both trails, guest output, and search hits."""

    # (label, endpoint). Every endpoint serves the LEAK planted in setUp.
    ENDPOINTS = (
        ("the session list", "/api/sessions"),
        ("the session detail: meta and journal", "/api/session/s1"),
        ("the audit trail", "/api/events"),
        ("the capture trail", "/api/capture"),
        ("guest output", "/api/session/s1/output"),
        ("search hits", "/api/search?q=leaked"),
    )

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.dict(os.environ, HOST_SECRETS))
        sdir = self.write_session("s1", note=LEAK)
        SESSIONS._journal_into(sdir, "exec_start", exec_id="cafe1234",
                               argv=["claude", "-p", LEAK])
        self.events_file("events-01.jsonl", event(path="/" + LEAK))
        self.events_file("capture-01.jsonl", capture_event(model=LEAK))
        self.enterContext(mock.patch.object(VM, "_run_msb_logs", lambda *a, **kw: ([LEAK], None)))

    def test_every_endpoint_masks_host_secrets(self):
        for label, path in self.ENDPOINTS:
            with self.subTest(label):
                resp, body = self.request(path)
                self.assertEqual(resp.status, 200)
                for form in (TOKEN, ODD, json.dumps(ODD)[1:-1]):
                    self.assertNotIn(form.encode(), body)
                self.assertIn(b"<redacted>", body)


class UiControlTest(UiServerTest):

    def states(self, name):
        """The state /api/sessions and /api/session/<name> each report."""
        _, listing = self.get_json("/api/sessions")
        _, detail = self.get_json(f"/api/session/{name}")
        return ({s["name"]: s["state"] for s in listing["sessions"]}[name],
                detail["state"])

    def test_freeze_swaps_the_rules_and_resume_restores_them(self):
        sdir = self.write_session("s1", rules="pypi.org/** GET\n")
        resp, got = self.post_json("/api/session/s1/freeze")
        self.assertEqual((resp.status, got), (200, {"ok": True}))
        self.assertEqual((sdir / "rules.txt").read_text(), "",
                         "an empty ruleset: deny-by-default does the rest")
        self.assertEqual((sdir / "rules.frozen").read_text(), "pypi.org/** GET\n")
        self.assertEqual(self.states("s1"), ("frozen", "frozen"),
                         "both views report the real state, not a stamp")
        resp, got = self.post_json("/api/session/s1/freeze")
        self.assertEqual(resp.status, 409)
        self.assertIn("already frozen", got["error"])
        self.assertEqual((sdir / "rules.frozen").read_text(), "pypi.org/** GET\n",
                         "a second freeze must not overwrite the preserved ruleset")
        resp, got = self.post_json("/api/session/s1/resume")
        self.assertEqual((resp.status, got), (200, {"ok": True}))
        self.assertEqual((sdir / "rules.txt").read_text(), "pypi.org/** GET\n")
        self.assertFalse((sdir / "rules.frozen").exists())
        self.assertEqual(self.states("s1"), ("live", "live"))
        resp, got = self.post_json("/api/session/s1/resume")
        self.assertEqual(resp.status, 409)
        self.assertIn("not frozen", got["error"])
        events = [r["event"] for r in
                  SESSIONS._read_journal(sdir / "journal.jsonl")]
        self.assertEqual(events, ["frozen", "resumed"])

    def test_down_drives_the_shared_teardown_path(self):
        self.write_session("s2")
        seen = {}

        def fake_down(meta):
            seen["meta"] = meta
            return False

        with mock.patch.object(MOD, "_down_session", fake_down):
            resp, got = self.post_json("/api/session/s2/down")
        self.assertEqual((resp.status, got), (200, {"ok": True}))
        self.assertEqual(seen["meta"]["name"], "s2")

    def test_down_failure_is_409_not_a_dead_thread(self):
        self.write_session("s3")

        def dies(meta):
            raise SystemExit(1)

        with mock.patch.object(MOD, "_down_session", dies):
            resp, got = self.post_json("/api/session/s3/down")
        self.assertEqual(resp.status, 409)
        self.assertIn("kept", got["error"])

    def test_kill_builds_the_group_signal_argv(self):
        sdir = self.write_session("k1")
        seen = {}

        def fake_run(argv, **kwargs):
            seen["argv"] = argv
            return types.SimpleNamespace(returncode=0, stdout="SILKGATE_KILLED\n",
                                         stderr="")

        with mock.patch.object(VM, "_msb", lambda: "msb"), \
                mock.patch.object(MOD.subprocess, "run", fake_run):
            resp, got = self.post_json("/api/session/k1/exec/cafe1234/kill")
        self.assertEqual((resp.status, got), (200, {"ok": True}))
        self.assertEqual(seen["argv"][:3], ["msb", "exec", "-q"])
        self.assertIn("sg-k1", seen["argv"])
        script = seen["argv"][seen["argv"].index("-c") + 1] \
            if "-c" in seen["argv"] else " ".join(seen["argv"])
        self.assertIn(f"{VM.GUEST_EXECS}/$1.pid", script)
        self.assertIn('kill -TERM -- -"$pgid"', script)
        self.assertIn('kill -KILL -- -"$pgid"', script)
        self.assertEqual(seen["argv"][-1], "cafe1234",
                         "the exec id rides argv, never spliced into the script")
        events = SESSIONS._read_journal(sdir / "journal.jsonl")
        self.assertEqual([(r["event"], r.get("exec_id")) for r in events],
                         [("killed", "cafe1234")])

    def test_kill_validates_the_exec_id_first(self):
        self.write_session("k2")
        reached = self.stub_guest_seams()
        for bad in ("xyz", "..", "CAFE1234", "cafe12345", "cafe123"):
            with self.subTest(bad):
                resp, _ = self.post_json(f"/api/session/k2/exec/{bad}/kill")
                self.assertEqual(resp.status, 400)
        self.assertEqual(reached, [])

    def test_kill_without_a_pidfile_is_409(self):
        self.write_session("k3")
        with mock.patch.object(UI, "_kill_in_guest",
                               lambda meta, eid: ("SILKGATE_NO_PIDFILE", "")):
            resp, got = self.post_json("/api/session/k3/exec/cafe1234/kill")
        self.assertEqual(resp.status, 409)
        self.assertIn("already ended", got["error"])

    def test_control_refuses_archived_sessions(self):
        sid, _ = self.write_archive("olda")
        reached = self.stub_guest_seams()
        for route in ("freeze", "resume", "down", "exec/cafe1234/kill"):
            with self.subTest(route):
                resp, _ = self.post_json(f"/api/session/{sid}/{route}")
                self.assertEqual(resp.status, 409)
        self.assertEqual(reached, [])


# -- the shipped assets ---------------------------------------------------------------

_BANNED_SINKS = re.compile(
    r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc")
# Path-like specifiers only (./, ../, /): those are the references this server must
# route. A bare specifier cannot be fetched from here whatever the map says, and the
# unanchored form also matched prose like `"rename from", "…"` inside string literals.
_JS_REFS = re.compile(r"""(?:import|from)\s*\(?\s*["'](\.{0,2}/[^"']+)["']""")
_HTML_REFS = re.compile(r"""(?:src|href)\s*=\s*["']([^"']+)["']""")


class ShippedAssetInvariantsTest(unittest.TestCase):
    """Unlike every fixture-based class above (which repoints UI_DIR at a temp
    directory), this one reads the SHIPPED ui/ sources in the repository: the
    invariants are the contract of the real assets. A routed file that does not
    exist yet is skipped — another branch lands it — so the invariants hold for
    whatever actually ships."""

    def served(self):
        for key, (name, _) in UI._UI_ROUTES.items():
            path = REPO / "ui" / name
            if path.is_file():
                yield key, path

    def test_no_markup_sinks_in_the_shipped_sources(self):
        checked = 0
        for path in (REPO / "ui").rglob("*"):
            if path.suffix not in (".js", ".html") or path.name.endswith(".test.js"):
                continue
            checked += 1
            hit = _BANNED_SINKS.search(path.read_text(encoding="utf-8"))
            self.assertIsNone(hit, f"{path.name} uses {hit and hit.group(0)!r} — "
                                   "render through textContent/DOM nodes instead")
        self.assertGreater(checked, 0, "no shipped sources found to check")

    def test_every_reference_in_served_files_resolves_to_a_route(self):
        for key, path in self.served():
            text = path.read_text(encoding="utf-8")
            refs = (_JS_REFS.findall(text) if path.suffix == ".js"
                    else _HTML_REFS.findall(text))
            for ref in refs:
                if "//" in ref or ref.startswith(("data:", "#")):
                    continue                     # not this server's to serve
                resolved = posixpath.normpath(
                    posixpath.join(posixpath.dirname(key), ref))
                self.assertIn(resolved, UI._UI_ROUTES,
                              f"{path.name} references {ref!r} ({resolved}), "
                              "which the server does not route")


# -- cmd_ui ---------------------------------------------------------------------------

class CmdUiTest(UiTest):

    def cmd_ui(self, port):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                UI.cmd_ui(types.SimpleNamespace(port=port))
        self.assertNotEqual(ctx.exception.code, 0)
        return err.getvalue()

    def test_dies_understandably_without_ui_assets(self):
        (UI.UI_DIR / "index.html").unlink()
        msg = self.cmd_ui(port=0)
        self.assertIn("ui", msg)
        self.assertIn(str(UI.UI_DIR), msg)

    def test_dies_naming_the_holder_when_the_port_is_taken(self):
        holder = socket.socket()
        self.addCleanup(holder.close)
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        port = holder.getsockname()[1]
        msg = self.cmd_ui(port=port)
        self.assertIn(str(port), msg)
        self.assertIn("lsof", msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
