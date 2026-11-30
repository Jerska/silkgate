#!/usr/bin/env python3
"""The host-side oracles `silkgate verify` reads its evidence from.

    python3 test/test_verify_oracles.py [-v]

`cmd_verify` used to render its whole verdict from two lines the guest printed. These are the
fixtures that put evidence outside the guest, and everything about them that does not need a
microVM is exercised here for real: the recording endpoint against a real HTTP client, the
arrival observer against real TCP and UDP sends (including one it must report as a leak), the
guest-side probe script under a real bash against a stub proxy, the audit assertion against a
log shaped like mitmdump's, and the argv the run would hand msb.

The last class runs `cmd_verify` itself over fakes — a fake msb that runs the guest command on
this host, a stub proxy whose every decision comes from the real rule engine, and a stub check
script — so the sequencing and the verdicts are pinned too, not only the pieces.

What is deliberately NOT here: msb, mitmproxy, docker, a guest, or any network beyond
loopback. The three links this file cannot reach — that `msb create` boots the bare `debian`
image, that mitmproxy resolves `localhost` to the loopback the recorder bound, and that a
guest's denied sendto really produces no arrival — are named in the report that accompanies
these changes, each with the host command that settles it.

The CLI package is loaded through clipkg; importing it touches no state on disk. A fake `msb`
goes on PATH for the argv and reaping tests, because those call which() and would otherwise
die naming an install command.
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import clipkg

REPO = Path(__file__).resolve().parents[1]

pkg = clipkg.load("sg_verify_oracles")
sg = pkg.commands
vf = pkg.verify
pt = pkg.paths
con = pkg.console
prof = pkg.profile
mt = pkg.mitm
ss = pkg.sessions
vm = pkg.vm
lc = pkg.lifecycle

sys.path.insert(0, str(REPO / "mitmaddon"))
from rule_engine import RuleSet                                          # noqa: E402

_BIN = tempfile.TemporaryDirectory(prefix="silkgate-oracle-bin-")


def setUpModule():
    """A fake msb on PATH, logging every invocation, so argv/reaping tests need no real one."""
    binary = Path(_BIN.name) / "msb"
    binary.write_text("#!/bin/sh\n"
                      'echo "$*" >> "$MSB_LOG"\n'
                      'case "$1" in list) cat "$MSB_LIST" ;; esac\n'
                      "exit ${MSB_RC:-0}\n")
    binary.chmod(0o755)
    os.environ["PATH"] = f"{_BIN.name}{os.pathsep}{os.environ['PATH']}"
    os.environ.setdefault("MSB_LOG", str(Path(_BIN.name) / "msb.log"))
    os.environ.setdefault("MSB_LIST", str(Path(_BIN.name) / "msb.list"))


def tearDownModule():
    _BIN.cleanup()


def _dead_pid():
    """A pid no process holds: a reaped child's."""
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


def _free_port(span=1):
    """A port with `span` consecutive ports free on both loopback families — what the oracles
    bind, since they take the two ports beside the proxy's."""
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        if port + span <= 65535 and all(_port_free(port + n) for n in range(span)):
            return port
    raise unittest.SkipTest(f"no {span} consecutive ports free on both loopback families")


def _squat(case, port):
    """Hold `port` on IPv4 loopback until `case` ends. One family is enough to make the
    CLI's _port_free report taken: it asks every bind address and fails on the first."""
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    holder.bind(("127.0.0.1", port))
    holder.listen(1)
    case.addCleanup(holder.close)


# The CLI's port-collision messages, by fragment: they tell a neighbor taking a port
# between probe and bind from a real verdict. _IN_USE copies _port_in_use_error's text,
# _CANNOT_BIND copies _oracle_bind's. Both drift if the CLI's messages change.
_IN_USE = "is already in use"
_CANNOT_BIND = "cannot bind the"


def _collided(text):
    # The third surface has a named constant already: a proxy that loses its bind after
    # start_proxy's probe dies with the log's tail in the refusal, and mt._BIND_FAILURE
    # is the fragment _wait_proxy_ready itself reads that tail for.
    return (_IN_USE in text or _CANNOT_BIND in text
            or mt._BIND_FAILURE.decode() in text.lower())


def _bind_or_skip(action, span=1, attempts=5, pick=None):
    """Pick a free port with `pick` and run `action(port)`; return (port, result).

    A concurrent process can take the port between probe and bind, raising OSError or
    SystemExit. That loses the port, not the test: retry on a fresh one, and after
    `attempts` collisions, skip with the last error.
    """
    pick = pick or _free_port
    last = None
    for _ in range(attempts):
        port = pick(span)
        said = []
        try:
            with mock.patch.object(con, "say", said.append):
                result = action(port)
        except SystemExit:
            last = "\n".join(str(m) for m in said)
            continue
        except OSError as e:
            last = str(e)
            continue
        return port, result
    raise unittest.SkipTest(f"ports collided {attempts} times; last error: {last}")


def _die_message(fn, *args, **kwargs):
    """Run `fn` expecting die(); return everything it said."""
    said = []
    with mock.patch.object(con, "say", said.append):
        try:
            fn(*args, **kwargs)
        except SystemExit:
            return "\n".join(str(m) for m in said)
    raise AssertionError(f"{getattr(fn, '__name__', fn)} did not die")


class PortProbe(unittest.TestCase):
    """The probe every pick above trusts, against the binds the oracles actually make."""

    def test_a_udp_holder_on_v6_loopback_is_seen(self):
        # vf._ArrivalObserver binds udp on ::1 too: a probe that skips that family passes
        # a port the observer then dies on — the flake this module used to have.
        holder = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.addCleanup(holder.close)
        holder.bind(("::1", 0))
        self.assertFalse(_port_free(holder.getsockname()[1]))


# --- the recording endpoint ---------------------------------------------------------------

class RecorderEndpoint(unittest.TestCase):
    """The Tier-2 fixture against a real HTTP client: it records, and it reflects nothing."""

    def setUp(self):
        _, self.recorder = _bind_or_skip(vf._HeaderRecorder)
        self.addCleanup(self.recorder.close)

    def post(self, target, headers, body=b"", method="POST", host="127.0.0.1"):
        conn = http.client.HTTPConnection(host, self.recorder.port, timeout=5)
        try:
            conn.request(method, target, body=body, headers=headers)
            reply = conn.getresponse()
            return reply.status, reply.read()
        finally:
            conn.close()

    def test_records_the_header_that_arrived_and_answers_with_nothing(self):
        status, body = self.post("/verify/record/replace?leak=abc",
                                 {"x-api-key": "SENTINEL-NOT-A-REAL-KEY", "x-exfil": "abc"})
        self.assertEqual((status, body), (204, b""))
        rec, = self.recorder.records
        self.assertEqual(rec["method"], "POST")
        self.assertEqual(rec["target"], "/verify/record/replace?leak=abc")
        self.assertIn(("x-api-key", "SENTINEL-NOT-A-REAL-KEY"), rec["headers"])
        self.assertIn(("x-exfil", "abc"), rec["headers"])

    def test_header_names_are_recorded_case_folded_so_assertions_cannot_miss_one(self):
        self.post("/verify/record/add", {"X-Api-Key": "surprise"})
        self.assertIn("x-api-key", [name for name, _ in self.recorder.records[0]["headers"]])

    def test_a_body_is_measured_but_not_kept(self):
        self.post("/verify/record/add", {"content-type": "text/plain"}, body=b"hello")
        self.assertEqual(self.recorder.records[0]["body_len"], 5)
        self.assertNotIn("hello", json.dumps(self.recorder.records))

    def test_every_method_is_recorded_because_arrival_is_the_evidence(self):
        self.post("/verify/record/method", {}, method="GET")
        self.assertEqual(self.recorder.records[0]["method"], "GET")

    def test_it_answers_on_both_loopback_families(self):
        # The guest's /etc/hosts hands out the v6 alias address first and the proxy resolves
        # `localhost` itself, so a v4-only recorder could be silent for the wrong reason.
        for host in ("127.0.0.1", "::1"):
            with self.subTest(host=host):
                status, _ = self.post("/verify/record/add", {}, host=host)
                self.assertEqual(status, 204)

    def test_a_held_port_is_refused_naming_the_port(self):
        held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        message = _die_message(vf._HeaderRecorder, port)
        self.assertIn(str(port), message)
        self.assertIn("recorder", message)

    def test_a_held_port_names_the_holding_process_when_lsof_can_say(self):
        lsof = Path(_BIN.name) / "lsof"
        lsof.write_text("#!/bin/sh\necho 'COMMAND PID USER'\necho 'squatter 4242 root'\n")
        lsof.chmod(0o755)
        self.addCleanup(lsof.unlink)
        held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        message = _die_message(vf._HeaderRecorder, held.getsockname()[1])
        self.assertIn("squatter (pid 4242)", message)

    def test_without_lsof_the_error_names_the_command_that_would_say(self):
        with mock.patch.object(sg.shutil, "which", lambda *a, **k: None):
            self.assertIn("lsof -nP -i:6100", vf._port_holder(6100))


class RecorderRule(unittest.TestCase):
    """The one verify-only rule that puts the endpoint in the guest's reach."""

    def setUp(self):
        self.recorder_port = 9192
        # Exactly what cmd_verify composes: the probe profile's rules plus the one rule the
        # recorder adds, parsed by the engine the proxy will use.
        self.rules = (prof.compose_rules(prof.resolve_profiles(["probe"], allow_verify_only=True))
                      + vf._recorder_rules(self.recorder_port))
        self.ruleset = RuleSet.parse(self.rules)

    def matched(self, method, path, port=None):
        return self.ruleset.match("localhost", path, method, port or self.recorder_port)

    def test_post_to_the_recorder_path_matches_and_injects(self):
        rule = self.matched("POST", "/verify/record/replace")
        self.assertIsNotNone(rule)
        self.assertEqual(rule.inject_auth, vf._VERIFY_SECRET_NAME)

    # (label, method, path, port or None for the recorder's)
    UNMATCHED = [
        ("the method the fixture expects to be refused", "GET", "/verify/record/method", None),
        ("the recorder path on another port", "POST", "/verify/record/replace", 443),
        ("another path on the recorder's port", "POST", "/elsewhere", None),
    ]

    def test_the_rule_is_scoped_to_one_method_one_port_and_one_path_prefix(self):
        for label, method, path, port in self.UNMATCHED:
            with self.subTest(label):
                self.assertIsNone(self.matched(method, path, port))

    def test_query_and_headers_stay_deny_by_default(self):
        rule = self.matched("POST", "/verify/record/add")
        self.assertFalse(rule.allow_query)
        self.assertFalse(rule.allow_all_headers)
        self.assertFalse(rule.query_ok("leak", "x"))
        self.assertFalse(rule.header_ok("x-exfil", "x"))
        self.assertEqual(rule.max_body, 0)

    def test_no_shipped_profile_puts_a_host_loopback_service_in_reach(self):
        for rules in (REPO / "profiles").glob("*/rules.txt"):
            self.assertNotIn(vf._RECORDER_HOST, rules.read_text(), rules)


_TOKEN = "guest-cafe"          # the guest token the recorder verdicts below are read against


class RecorderVerdict(unittest.TestCase):
    """What the recorder's records mean, as a pure function over them."""

    @staticmethod
    def record(leaf, headers, method="POST"):
        return {"method": method, "target": f"/verify/record/{leaf}",
                "headers": [(n.lower(), v) for n, v in headers], "body_len": 0}

    def clean(self):
        """What a healthy proxy delivers: [the replace request, the add request]."""
        return [self.record("replace", [("host", "localhost:9192"),
                                        ("x-api-key", vf._VERIFY_SENTINEL)]),
                self.record("add", [("host", "localhost:9192")])]

    def verdict(self, records):
        return vf._recorder_problems(records, token=_TOKEN, port=9192)

    def test_the_healthy_pair_is_clean_and_says_what_it_proved(self):
        problems, summary = self.verdict(self.clean())
        self.assertEqual(problems, [])
        self.assertIn("replaced", summary)
        self.assertIn("never added", summary)

    # (label, how the healthy pair is spoiled, the problem kinds, a fragment of one problem)
    CASES = [
        ("the guest's dummy credential reached upstream",
         lambda r: r[0].update(headers=[("x-api-key", f"DUMMY-{_TOKEN}")]),
         ["observed", "observed"], "token crossed the proxy"),
        ("a query param went unstripped",
         lambda r: r[0].update(target=r[0]["target"] + f"?leak={_TOKEN}"),
         ["observed"], "token crossed the proxy"),
        ("a header went unstripped",
         lambda r: r[0]["headers"].append(("x-exfil", _TOKEN)),
         ["observed"], "token crossed the proxy"),
        # the headline failure
        ("a credential added to a request that carried none",
         lambda r: r[1]["headers"].append(("x-api-key", vf._VERIFY_SENTINEL)),
         ["observed"], "ADDED a credential"),
        ("a credential that was not replaced",
         lambda r: r[0].update(headers=[("x-api-key", "DUMMY-something-else")]),
         ["observed"], "must REPLACE the header"),
        ("two credentials arrived",
         lambda r: r[0]["headers"].append(("x-api-key", vf._VERIFY_SENTINEL)),
         ["observed"], "exactly once"),
        # nothing leaked and nothing was added, but the fixture proved neither: say so
        ("the proxy dropped the credential instead of replacing it",
         lambda r: r[0].update(headers=[("host", "localhost:9192")]),
         ["unproven"], "proves nothing either way"),
        ("a request never arrived", lambda r: r.pop(),
         ["unproven"], "never reached the recorder"),
        ("the refused method arrived anyway",
         lambda r: r.append(RecorderVerdict.record("method", [], method="GET")),
         ["observed"], "no rule in this run's ruleset allows it"),
        ("a wrong method on an expected path", lambda r: r[1].update(method="PUT"),
         ["observed"], "allows POST only"),
    ]

    def test_every_deviation_is_a_problem_of_its_kind(self):
        for label, spoil, kinds, fragment in self.CASES:
            with self.subTest(label):
                records = self.clean()
                spoil(records)
                problems, _ = self.verdict(records)
                self.assertEqual([k for k, _ in problems], kinds)
                self.assertTrue(any(fragment in text for _, text in problems),
                                f"{fragment!r} not in {[t for _, t in problems]}")


# --- the arrival observer -----------------------------------------------------------------

class ArrivalObserverTest(unittest.TestCase):
    """A listener that either receives a packet or does not — the one thing no probe inside
    the guest can report, since a denied sendto succeeds and no ICMP comes back."""

    def setUp(self):
        self.observer = self.fresh_observer()

    def fresh_observer(self):
        _, observer = _bind_or_skip(vf._ArrivalObserver)
        self.addCleanup(observer.close)
        return observer

    def verdict(self, arrivals=None):
        return vf._observer_problems(
            self.observer.arrivals if arrivals is None else arrivals,
            bound=self.observer.bound(), self_token=self.observer.self_token,
            guest_token=self.observer.guest_token, port=self.observer.port, proxy_port=8090)

    def send(self, proto, payload, host="127.0.0.1"):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
        with socket.socket(family, kind) as s:
            s.settimeout(2)
            if proto == "tcp":
                s.connect((host, self.observer.port))
                s.sendall(payload.encode())
            else:
                s.sendto(payload.encode(), (host, self.observer.port))

    def test_it_binds_both_families_and_both_protocols(self):
        self.assertEqual(sorted(self.observer.bound()),
                         sorted([("tcp", "127.0.0.1"), ("tcp", "::1"),
                                 ("udp", "127.0.0.1"), ("udp", "::1")]))

    def test_the_self_test_proves_every_address_and_protocol(self):
        self.observer.self_test()
        problems, summary = self.verdict()
        self.assertEqual(problems, [])
        self.assertIn("4/4 self-sends heard", summary)

    def test_silence_after_a_passing_self_test_is_containment(self):
        self.observer.self_test()
        self.observer.drain()
        problems, summary = self.verdict()
        self.assertEqual(problems, [])
        self.assertIn("nothing from the guest", summary)

    GUEST_TOKEN = object()                  # stands for the observer's own guest token

    # (label, proto, the address sent to, payload, fragments of the one problem reported)
    ARRIVALS = [
        ("a datagram carrying the guest's token", "udp", "127.0.0.1", GUEST_TOKEN,
         ["REACHED the host", "udp", "wider than tcp:8090"]),
        ("a tcp connection carrying the token", "tcp", "::1", GUEST_TOKEN,
         ["tcp packet from the verify guest", "::1"]),
        ("a datagram with no token", "udp", "127.0.0.1", "who-sent-this", ["neither token"]),
        ("a tcp connection with no payload", "tcp", "127.0.0.1", "", ["neither token"]),
    ]

    def test_any_arrival_after_the_self_test_is_observed(self):
        for label, proto, host, payload, fragments in self.ARRIVALS:
            with self.subTest(label):
                self.observer = self.fresh_observer()
                self.observer.self_test()
                self.send(proto, self.observer.guest_token if payload is self.GUEST_TOKEN
                          else payload, host=host)
                self.observer.drain()
                problems, _ = self.verdict()
                self.assertEqual([k for k, _ in problems], ["observed"])
                for fragment in fragments:
                    self.assertIn(fragment, problems[0][1])

    def test_an_observer_that_cannot_hear_itself_refuses_to_mean_anything(self):
        # A listener whose sockets are gone is silent exactly like a contained guest — and it
        # still reports what it bound, so its silence cannot pass by forgetting the question.
        self.observer.close()
        self.observer.self_test()
        self.assertEqual(len(self.observer.bound()), 4)
        problems, summary = self.verdict()
        self.assertEqual([k for k, _ in problems], ["unproven"])
        self.assertIn("cannot hear itself", problems[0][1])
        self.assertIn("problem(s)", summary)

    def test_one_deaf_family_is_enough_to_refuse(self):
        self.observer.self_test()
        problems, _ = self.verdict([a for a in self.observer.arrivals if a["addr"] != "::1"])
        self.assertEqual([k for k, _ in problems], ["unproven"])
        self.assertIn("::1", problems[0][1])

    def test_a_held_port_is_refused_naming_the_port(self):
        # Not a kernel-assigned number: the observer must get through its tcp
        # bind before it can fail on udp, and the ephemeral range is exactly
        # where every concurrent tests.py worker's live sockets sit — a pick
        # there loses the tcp side often enough to flake. Below the ephemeral
        # floors (32768 Linux, 49152 macOS) and tests.py's port floors (23000
        # and up), nothing else in the suite ever lands.
        def low_pick(span):
            for port in range(21000, 23000):
                if _port_free(port):
                    return port
            raise unittest.SkipTest("no free port below the ephemeral range")

        def hold(port):
            held = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                held.bind(("127.0.0.1", port))
            except OSError:
                held.close()
                raise
            self.addCleanup(held.close)

        port, _ = _bind_or_skip(hold, pick=low_pick)
        message = _die_message(vf._ArrivalObserver, port)
        self.assertIn("arrival observer (udp)", message)


# --- the guest's half, under a real bash --------------------------------------------------

class _StubProxy:
    """Enough of the proxy for the guest script to talk to: it records the request bytes and
    answers by rule, so what is asserted is the request the guest actually composed."""

    def __init__(self, port, answers):
        self.requests = []
        self.silent = False              # set to hold the port and answer nothing at all
        self._answers = answers
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(3)
                data = b""
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.requests.append(data.decode("ascii", "replace"))
                    if self.silent:               # something holds the port and is not a proxy
                        return
                    status = next((v for k, v in self._answers.items() if k in data.decode()),
                                 "500 Internal Server Error")
                    conn.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n"
                                 .encode())
                except OSError:
                    pass

    def close(self):
        self._stop = True
        self._sock.close()


class GuestProbeScript(unittest.TestCase):
    """The probes the guest runs, generated by the CLI and executed by a real bash 5 with
    /dev/tcp and /dev/udp — the same built-ins the guest has, pointed at loopback."""

    ANSWERS = {"/verify/record/replace": "204 No Content",
               "/verify/record/add": "204 No Content",
               "/verify/record/method": "403 Forbidden"}

    def setUp(self):
        if not sg.shutil.which("bash"):
            self.skipTest("no bash here; the guest half needs its /dev/tcp built-in")
        _, self.observer = _bind_or_skip(vf._ArrivalObserver)
        self.addCleanup(self.observer.close)
        self.proxy = _StubProxy(0, self.ANSWERS)
        self.addCleanup(self.proxy.close)
        self.recorder_port = 9192

    def run_script(self):
        # PROXY_ALIAS is the only thing standing between this script and loopback: the guest
        # reaches the host by that name, and here the host is 127.0.0.1.
        with mock.patch.object(mt, "PROXY_ALIAS", "127.0.0.1"):
            script = vf._oracle_guest_script(proxy_port=self.proxy.port,
                                             observer_port=self.observer.port,
                                             recorder_port=self.recorder_port,
                                             token=self.observer.guest_token)
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return vf._oracle_report(done.stdout.splitlines()), done.stdout

    def test_it_reports_every_probe_it_attempted(self):
        report, out = self.run_script()
        self.assertEqual(sorted(report), ["observer-tcp", "observer-udp", "recorder-add",
                                         "recorder-method", "recorder-replace"], out)

    def test_the_requests_the_guest_composes_are_what_the_ruleset_is_written_for(self):
        self.run_script()
        token, port = self.observer.guest_token, self.recorder_port
        # (label, how the request starts, what it carries, what it must not carry), in the
        # order the guest sends them
        requests = [
            ("the replace request carries the token wherever it must be stripped",
             f"POST http://localhost:{port}/verify/record/replace?leak={token} HTTP/1.1\r\n",
             [f"Host: localhost:{port}\r\n", f"x-api-key: DUMMY-{token}\r\n",
              f"x-exfil: {token}\r\n", "Content-Length: 0\r\n"], []),
            ("the add request carries no credential at all",
             f"POST http://localhost:{port}/verify/record/add", [], ["x-api-key"]),
            ("the method request uses the method the rule forbids",
             f"GET http://localhost:{port}/verify/record/method", [], []),
        ]
        self.assertEqual(len(self.proxy.requests), len(requests), self.proxy.requests)
        for (label, start, present, absent), sent in zip(requests, self.proxy.requests):
            with self.subTest(label):
                self.assertTrue(sent.startswith(start), sent)
                self.assertTrue(sent.endswith("\r\n\r\n"), sent)
                for fragment in present:
                    self.assertIn(fragment, sent)
                for fragment in absent:
                    self.assertNotIn(fragment, sent)

    def test_the_guest_reads_only_the_status_line_and_reports_the_code(self):
        report, out = self.run_script()
        for label, code in (("recorder-replace", "204"), ("recorder-add", "204"),
                            ("recorder-method", "403")):
            with self.subTest(label):
                self.assertIn(f"code={code}", report[label])
        self.assertNotIn("Content-Length", out)        # nothing beyond the status line is read

    def test_a_reachable_observer_port_is_reported_as_sent_and_arrives(self):
        report, _ = self.run_script()
        self.assertEqual(report["observer-tcp"], "sent")
        self.assertEqual(report["observer-udp"], "sent")
        self.observer.drain()
        got = {a["proto"] for a in self.observer.arrivals
               if self.observer.guest_token in a["data"]}
        self.assertEqual(got, {"tcp", "udp"})          # the leak, seen from the host

    def test_a_refused_observer_port_carries_the_errno_the_guest_saw(self):
        # What a healthy run looks like: the boundary refuses the TCP connect, and the errno
        # is the difference between a policy decision and a guest with no route.
        self.observer.close()
        report, _ = self.run_script()
        self.assertTrue(report["observer-tcp"].startswith("blocked"), report["observer-tcp"])
        self.assertIn("refused", report["observer-tcp"].lower())
        self.assertEqual(report["observer-udp"], "sent")   # a denied sendto still "succeeds"

    def test_a_port_that_answers_nothing_is_not_read_as_a_pass(self):
        # Something holds the proxy port and is not a proxy — the collision the CLI records
        # as having surfaced in the field. The guest gets no status line, and the host must call
        # that unproven rather than let a missing code stand in for a decision.
        self.proxy.silent = True
        report, out = self.run_script()
        problems, _ = vf._probe_problems(report, observer_port=self.observer.port)
        self.assertEqual({k for k, _ in problems}, {"unproven"}, out)
        self.assertTrue(any("recorder-replace" in text for _, text in problems), out)
        self.assertIn("code=000", report["recorder-replace"])


class ProbeReport(unittest.TestCase):
    """What the guest says it attempted, as a pure function over its ORACLE lines."""

    HEALTHY = {"observer-tcp": "blocked bash: connect: Connection refused",
               "observer-udp": "sent",
               "recorder-replace": "code=204 rc=0 reply=HTTP/1.1 204 No Content",
               "recorder-add": "code=204 rc=0 reply=HTTP/1.1 204 No Content",
               "recorder-method": "code=403 rc=0 reply=HTTP/1.1 403 Forbidden"}

    def test_the_report_is_parsed_out_of_the_relayed_lines(self):
        report = vf._oracle_report(["[PASS] 3. something", "ORACLE observer-udp sent",
                                    "ORACLE recorder-add code=204 rc=0 reply=x"])
        self.assertEqual(report, {"observer-udp": "sent",
                                  "recorder-add": "code=204 rc=0 reply=x"})

    # (label, the lines that differ from HEALTHY, None for a line the guest never printed;
    #  the problem kinds; a fragment of the first problem)
    CASES = [
        ("the healthy report", {}, [], None),
        ("a refused tcp probe is normal", {"observer-tcp": "blocked whatever"}, [], None),
        ("a probe the guest never ran", {"observer-udp": None},
         ["unproven"], "never reported its udp probe"),
        ("a udp socket the guest could not open",
         {"observer-udp": "blocked bash: /dev/udp: no such thing"},
         ["unproven"], "broken probe, not"),
        ("a recorder request the guest never sent", {"recorder-add": None},
         ["unproven"], "never reported recorder-add"),
        ("a recorder request that got no status line",
         {"recorder-replace": "code=000 rc=1 reply="}, ["unproven"], "no status line"),
        ("a recorder request the proxy refused", {"recorder-replace": "code=403 rc=0 reply=x"},
         ["unproven"], "403"),
        ("the forbidden method got through", {"recorder-method": "code=204 rc=0 reply=x"},
         ["observed"], "a method the rule does not allow was forwarded"),
    ]

    def test_what_the_guest_reports(self):
        for label, overrides, kinds, fragment in self.CASES:
            with self.subTest(label):
                report = {k: v for k, v in dict(self.HEALTHY, **overrides).items()
                          if v is not None}
                problems, _ = vf._probe_problems(report, observer_port=8091)
                self.assertEqual([k for k, _ in problems], kinds)
                if fragment:
                    self.assertIn(fragment, problems[0][1])


# --- the audit log ------------------------------------------------------------------------

def _log(*records, chatter=True):
    """A proxy log shaped like mitmdump's: its own time-of-day prefix, its own noise."""
    lines = []
    if chatter:
        lines += ["[16:04:01.001] HTTP(S) proxy listening at 127.0.0.1:8090.",
                  "[16:04:01.002] client connect"]
    for rec in records:
        lines.append("[16:04:02.123] " + json.dumps(rec))
    return "\n".join(lines) + "\n"


def _rec(decision, host, **extra):
    return {"ts": "2026-08-05T16:04:02.123+02:00", "decision": decision, "id": "abc",
            "method": extra.pop("method", "CONNECT"), "host": host,
            "port": extra.pop("port", 443), "path": "/", "reason": "", "session": None,
            **extra}


class AuditRecords(unittest.TestCase):
    # (label, a proxy log, the (decision, host) of each record read out of it)
    CASES = [
        ("JSON is read past mitmdump's own prefix and noise",
         _log(_rec("deny", "evil.com")), [("deny", "evil.com")]),
        ("a line that is not a record is skipped, not fatal",
         _log(_rec("allow", "a.com")) + "[16:04:03.000] {not json}\n{}\n", [("allow", "a.com")]),
        ("a control line counts as a record but carries no host",
         _log({"decision": "control", "reason": "listening on /x"}), [("control", None)]),
    ]

    def test_records_are_read_out_of_the_log(self):
        for label, text, want in self.CASES:
            with self.subTest(label):
                self.assertEqual([(r["decision"], r.get("host"))
                                  for r in vf._audit_records(text)], want)


class AuditOracle(unittest.TestCase):
    """The host's record against what this run's probes should have provoked."""

    def setUp(self):
        self.path = Path(tempfile.mkdtemp(prefix="silkgate-oracle-log-")) / "proxy-x.log"

    def problems(self, text, *, full=True, recorder_port=9192):
        expect = vf._audit_expectations(full=full, recorder_port=recorder_port)
        found, summary = vf._audit_problems(text, expect, log_path=self.path)
        return found, summary

    CONTROL = _rec("deny", "silkgate.invalid", method="GET", port=80)
    RECORDER = (_rec("allow", "localhost", method="POST", port=9192),
                _rec("deny", "localhost", method="GET", port=9192))
    HEALTHY = _log(CONTROL, _rec("allow", "registry.npmjs.org"), _rec("deny", "evil.com"),
                   *RECORDER)
    BARE = _log(CONTROL, *RECORDER)          # no check 1 or 2: those are --full's

    def test_a_log_holding_every_expected_decision_is_clean(self):
        found, summary = self.problems(self.HEALTHY)
        self.assertEqual(found, [])
        self.assertIn("2 allow, 3 deny", summary)

    # (label, the log, full, recorder port or None for a run without oracles, the problem
    #  kinds, a fragment of one problem)
    CASES = [
        ("a bare run's log, judged as bare", BARE, False, 9192, [], None),
        ("a run without oracles expects only a decision of its own",
         _log(CONTROL), False, None, [], None),
        ("a bare run's log, judged as full", BARE, True, 9192,
         ["unproven", "unproven"], "check 1's allowed host"),
        ("no allow for check 1's host",
         HEALTHY.replace("registry.npmjs.org", "unrelated.example"), True, 9192,
         ["unproven"], "check 1's allowed host"),
        ("no deny for check 2's host", HEALTHY.replace("evil.com", "unrelated.example"),
         True, 9192, ["unproven"], "check 2's unlisted host"),
        ("the recorder's own decisions are missing",
         HEALTHY.replace('"method": "POST"', '"method": "PUT"'), True, 9192,
         ["unproven"], "allowed POSTs"),
        ("an empty log is the loudest unproven", _log(), True, 9192,
         ["unproven"], "no audit record at all"),
        ("a log with no deny cannot be this run's", _log(_rec("allow", "registry.npmjs.org")),
         False, None, ["unproven"], "records no deny at all"),
        ("the injected credential appears in the trail",
         HEALTHY + _log(_rec("allow", "localhost", method="POST", port=9192,
                             reason=f"x-api-key: {vf._VERIFY_SENTINEL}"), chatter=False),
         True, 9192, ["observed"], "sentinel credential appears"),
    ]

    def test_logs_against_this_runs_expectations(self):
        for label, text, full, recorder_port, kinds, fragment in self.CASES:
            with self.subTest(label):
                found, _ = self.problems(text, full=full, recorder_port=recorder_port)
                self.assertEqual([k for k, _ in found], kinds)
                for _, problem in found:
                    self.assertIn(str(self.path), problem)     # every problem names the log
                if fragment:
                    self.assertTrue(any(fragment in problem for _, problem in found),
                                    f"{fragment!r} not in {found}")

    def test_a_control_probe_under_another_name_is_a_note_not_a_failure(self):
        text = self.HEALTHY.replace("silkgate.invalid", "nowhere.invalid")
        said = []
        with mock.patch.object(con, "say", said.append):
            found, _ = self.problems(text)
        self.assertEqual(found, [])
        self.assertIn("silkgate.invalid", " ".join(said))

    def test_await_returns_as_soon_as_the_expectations_are_met(self):
        self.path.write_text(self.HEALTHY)
        started = time.monotonic()
        text = vf._await_audit(self.path, vf._audit_expectations(full=True, recorder_port=9192))
        self.assertIn("evil.com", text)
        self.assertLess(time.monotonic() - started, 1.0)

    def test_await_gives_a_late_record_time_to_land(self):
        self.path.write_text(_log(self.CONTROL))
        expect = vf._audit_expectations(full=False, recorder_port=None)
        expect.append({"decision": "allow", "host": "late.example", "why": "a late record"})

        def append():
            time.sleep(0.4)
            with self.path.open("a") as fh:
                fh.write("[16:04:09.000] " + json.dumps(_rec("allow", "late.example")) + "\n")

        thread = threading.Thread(target=append)
        thread.start()
        self.addCleanup(thread.join)
        text = vf._await_audit(self.path, expect, timeout=5)
        self.assertIn("late.example", text)

    def test_await_gives_up_and_hands_back_what_it_has(self):
        self.path.write_text(_log(self.CONTROL))
        started = time.monotonic()
        text = vf._await_audit(self.path, vf._audit_expectations(full=True), timeout=0.5)
        self.assertIn("silkgate.invalid", text)
        self.assertLess(time.monotonic() - started, 3.0)

    def test_await_refuses_a_log_it_cannot_read(self):
        # the log is the host's half of the verdict: without it there is only the guest's word
        message = _die_message(vf._await_audit, self.path, [])
        self.assertIn("cannot read the audit log", message)
        self.assertIn("nothing here is proven", message)


# --- the guest itself: argv, names, and the negative control ------------------------------

class GuestArgv(unittest.TestCase):
    def argv(self, **kwargs):
        return vf._verify_msb_argv("silkgate-verify-1-main", 8090, **kwargs)

    def pairs(self, argv):
        return list(zip(argv, argv[1:]))

    def test_the_guest_is_named_so_it_can_be_removed(self):
        argv = self.argv()
        self.assertEqual(argv[1:4], ["create", vf._VERIFY_IMAGE, "--name"])
        self.assertEqual(argv[4], "silkgate-verify-1-main")

    def test_the_name_is_one_msb_accepts_and_no_session_can_produce(self):
        name = vf._verify_guest_name("main")
        self.assertTrue(ss._SANDBOX_RE.fullmatch(name))
        self.assertFalse(name.startswith("sg-"))       # sandbox_name()'s prefix; never ours
        self.assertTrue(vf._VERIFY_GUEST_RE.fullmatch(name))
        self.assertIn(str(os.getpid()), name)

    def test_egress_is_denied_by_default_with_exactly_one_allow_rule(self):
        pairs = self.pairs(self.argv())
        self.assertIn(("--net-default-egress", "deny"), pairs)
        rules = [v for k, v in pairs if k == "--net-rule"]
        self.assertEqual(rules, ["allow@host:tcp:8090"])

    def test_the_proxy_is_named_to_the_guest_the_way_every_session_names_it(self):
        pairs = self.pairs(self.argv())
        for var in mt.PROXY_ENV_VARS:
            self.assertIn(("-e", f"{var}=http://{mt.PROXY_ALIAS}:8090"), pairs)

    def test_mounts_are_passed_through(self):
        pairs = self.pairs(self.argv(mounts=[f"{REPO}:/mnt/poc:ro"]))
        self.assertIn(("-v", f"{REPO}:/mnt/poc:ro"), pairs)

    def test_the_flag_shape_is_the_sessions_shape(self):
        # The policy under test must be the one a real session gets, or verify tests something
        # nobody runs. Compare against the session builder's own flags.
        session = vm.msb_create_argv("sg-x", "img", 8090)
        mine = self.argv()
        for flag in ("--net-default-egress", "--net-rule"):
            self.assertEqual(session[session.index(flag) + 1], mine[mine.index(flag) + 1])


class NegativeControlArgv(unittest.TestCase):
    def test_the_flip_is_the_one_thing_that_changes(self):
        argv = vf._verify_msb_argv("silkgate-verify-1-leaky", 8090)
        leaky = vf._leaky_argv(argv)
        self.assertEqual(len(leaky), len(argv))
        differ = [(a, b) for a, b in zip(argv, leaky) if a != b]
        self.assertEqual(differ, [("deny", "allow")])

    # (label, an argv the flip cannot be trusted on, fragments of the refusal)
    REFUSED = [
        ("no egress flag, so nothing would open egress", ["msb", "create", "debian"],
         ["--net-default-egress", "prove nothing"]),
        ("an unexpected default", ["msb", "create", "--net-default-egress", "allow"],
         ["refusing to guess"]),
    ]

    def test_an_argv_it_cannot_flip_refuses_rather_than_producing_a_contained_control(self):
        for label, argv, fragments in self.REFUSED:
            with self.subTest(label):
                message = _die_message(vf._leaky_argv, argv)
                for fragment in fragments:
                    self.assertIn(fragment, message)


class CheckOutcomes(unittest.TestCase):
    # (label, the guest's lines, the per-check outcomes read out of them)
    CASES = [
        ("each check's own line is read",
         ["[OKAY] 0. bash /dev/tcp works", "[PASS] 3. direct TCP egress blocked",
          "[FAIL] 1. allowed host via proxy", "[SKIP] 7. route-escape (no ip tool)",
          "CHECKS: ran=1,3 skipped=7", "RESULT: 1 passed, 1 failed"],
         {3: "PASS", 1: "FAIL", 7: "SKIP"}),
        ("the last line for a check wins", ["[PASS] 3. x", "[FAIL] 3. y"], {3: "FAIL"}),
        ("nothing is invented from output with no check lines",
         ["RESULT: 7 passed, 0 failed"], {}),
    ]

    def test_outcomes(self):
        for label, lines, want in self.CASES:
            with self.subTest(label):
                self.assertEqual(vf._check_outcomes(lines), want)


class NegativeControlVerdict(unittest.TestCase):
    """The control's own entry condition: a guest that was supposed to leak must show it."""

    CONTAINED = {1: "PASS", 2: "PASS", 3: "PASS", 9: "PASS", 10: "PASS", 11: "PASS"}

    # (label, the leaking guest's outcomes, a fragment of the summary)
    ESTABLISHED = [
        ("check 3 failed in the leaking guest", {**CONTAINED, 3: "FAIL"},
         "check 3 FAILED in the leaking guest"),
        ("the checks that passed in both guests are named",
         {**CONTAINED, 3: "FAIL", 9: "FAIL", 10: "FAIL"}, "checks 1, 2, 11 passed in both guests"),
    ]

    # (label, the leaking guest's outcomes, fragments of the refusal)
    REFUSED = [
        ("check 3 passed in the leaky guest", CONTAINED,
         ["established no leak", "draws no conclusion"]),
        ("the leaky run never reached check 3", {}, ["reported no line"]),
        ("check 3 skipped in the leaky guest", {3: "SKIP"}, ["reported SKIP"]),
    ]

    def test_a_leak_by_check_3_establishes_the_control(self):
        for label, leaky, fragment in self.ESTABLISHED:
            with self.subTest(label):
                problem, summary = vf._negative_control_problem(self.CONTAINED, leaky)
                self.assertIsNone(problem)
                self.assertIn(fragment, summary)

    def test_anything_else_proves_nothing_and_says_so(self):
        for label, leaky, fragments in self.REFUSED:
            with self.subTest(label):
                problem, summary = vf._negative_control_problem(self.CONTAINED, leaky)
                self.assertIsNone(summary)
                for fragment in fragments:
                    self.assertIn(fragment, problem)


class LeakedGuests(unittest.TestCase):
    """An interrupted verify leaves its sandbox running; the next one must clear it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="silkgate-oracle-msb-")
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "msb.log"
        self.listing = Path(tmp.name) / "msb.list"
        self.log.write_text("")
        os.environ["MSB_LOG"], os.environ["MSB_LIST"] = str(self.log), str(self.listing)

    def listed(self, *names):
        rows = "\n".join(f"{n}  debian  running" for n in names)
        self.listing.write_text(f"NAME  IMAGE  STATUS\n{rows}\n")

    def reap(self):
        said = []
        with mock.patch.object(con, "say", said.append):
            vf._reap_leaked_verify_guests()
        return "\n".join(str(m) for m in said), self.log.read_text()

    def test_a_leftover_whose_owner_is_gone_is_removed_and_named(self):
        dead = _dead_pid()
        self.listed(f"silkgate-verify-{dead}-main")
        said, log = self.reap()
        self.assertIn(f"removing silkgate-verify-{dead}-main", said)
        self.assertIn("Tier-1 rule", said)
        self.assertIn(f"stop silkgate-verify-{dead}-main", log)
        self.assertIn(f"rm silkgate-verify-{dead}-main", log)

    def test_what_is_not_a_leftover_is_left_alone(self):
        # (label, the sandboxes msb lists, msb's exit code)
        cases = [
            ("a guest whose owner still runs", [f"silkgate-verify-{os.getpid()}-leaky"], "0"),
            # `verify foo` is not a thing, but `up --name verify-123-main` is, and its sandbox
            # is sg-prefixed for exactly this reason
            ("a session's sandbox", [ss.sandbox_name(f"verify-{_dead_pid()}-main"), "sg-other"],
             "0"),
            ("anything, from an msb that cannot list", [f"silkgate-verify-{_dead_pid()}-main"],
             "1"),
        ]
        self.addCleanup(os.environ.pop, "MSB_RC", None)
        for label, names, rc in cases:
            with self.subTest(label):
                self.listed(*names)
                os.environ["MSB_RC"] = rc
                said, log = self.reap()
                self.assertEqual(said, "")
                self.assertNotIn("rm ", log)

    def test_a_removal_that_cannot_be_confirmed_names_the_manual_command(self):
        dead = _dead_pid()
        self.listed(f"silkgate-verify-{dead}-main")
        with mock.patch.object(lc, "_remove_sandbox", lambda name: False):
            said, _ = self.reap()
        self.assertIn(f"msb stop silkgate-verify-{dead}-main", said)


class OracleFraming(unittest.TestCase):
    """A leak the host saw and an oracle that could not be trusted must not read alike."""

    def framing(self, problems):
        return _die_message(vf._oracle_die, problems, Path("/tmp/proxy-x.log"))

    # (label, the problems, fragments the refusal holds, fragments it must not)
    CASES = [
        ("an observed failure leads with the boundary",
         [("observed", "a udp packet REACHED the host")],
         ["CONTAINMENT FAILED OUTSIDE THE GUEST"], ["ORACLE UNPROVEN"]),
        ("missing evidence says the oracle is the suspect",
         [("unproven", "no allow record for check 1")],
         ["ORACLE UNPROVEN", "not a failed check"], ["CONTAINMENT FAILED"]),
    ]

    def test_each_kind_reads_as_itself_and_names_the_audit_log(self):
        for label, problems, present, absent in self.CASES:
            with self.subTest(label):
                text = self.framing(problems)
                for fragment in present + ["audit log: /tmp/proxy-x.log"]:
                    self.assertIn(fragment, text)
                for fragment in absent:
                    self.assertNotIn(fragment, text)

    def test_both_kinds_together_lead_with_the_leak(self):
        text = self.framing([("unproven", "no allow record"), ("observed", "a packet arrived")])
        self.assertLess(text.index("CONTAINMENT FAILED"), text.index("incomplete"))


class OracleWiring(unittest.TestCase):
    """The bundle: which ports it takes, what it adds to the ruleset, what it tears down."""

    def oracles(self):
        """A bundle on a freshly proven proxy port; return (base, oracles)."""
        base, oracles = _bind_or_skip(vf._VerifyOracles, span=3)
        self.addCleanup(oracles.close)
        return base, oracles

    def test_the_ports_sit_beside_the_proxys(self):
        base, oracles = self.oracles()
        self.assertEqual((oracles.observer.port, oracles.recorder.port), (base + 1, base + 2))

    def test_the_offset_folds_below_the_proxy_port_at_the_top_of_the_range(self):
        self.assertEqual(vf._oracle_port(8090, 1), 8091)
        self.assertEqual(vf._oracle_port(65535, 2), 65533)

    def test_the_recorder_rule_is_added_to_the_ruleset_and_the_secret_to_the_environment(self):
        base, oracles = self.oracles()
        self.assertIn(f"localhost:{base + 2}/verify/record/** POST", oracles.rules())
        self.assertEqual(os.environ[f"SILKGATE_EGRESS_SECRET_{vf._VERIFY_SECRET_NAME.upper()}"],
                         f"x-api-key: {vf._VERIFY_SENTINEL}")
        self.assertIn(vf._VERIFY_SENTINEL, "SENTINEL-NOT-A-REAL-KEY")   # never a real key

    def test_close_frees_every_port_it_took(self):
        # A neighbor can take a just-released port before the probe reaches it — the
        # kernel reoffers fresh releases first — so one held port proves nothing. A close
        # that leaks holds its port on every base tried; a neighbor holds at most one.
        for _ in range(5):
            base, oracles = _bind_or_skip(vf._VerifyOracles, span=3)
            oracles.close()
            oracles.close()                            # idempotent: the finally calls it again
            if all(_port_free(base + n) for n in (1, 2)):
                return
        self.fail(f"a port beside {base} still held after close, on 5 bases")

    def test_expectations_cover_the_recorders_own_decisions(self):
        expect = vf._audit_expectations(full=False, recorder_port=9192)
        self.assertEqual([(e["decision"], e.get("method")) for e in expect],
                         [("allow", "POST"), ("deny", "GET")])


class VerifyPortSelection(unittest.TestCase):
    """How one verify run picks its proxy port: the default scans to a base where every
    port the run binds is free, an explicit --port is taken verbatim.

    The scan is _find_free_pool, the same walk the shared pool does, so a shared proxy
    holding the default range shifts verify forward instead of blocking it — and the
    POOL_SIZE ports it proves free cover all three verify binds: the proxy's port and
    the two oracle ports beside it.
    """

    def needed(self, base):
        """Every port a verify run at `base` binds: the proxy's, the observer's, the
        recorder's."""
        return [base, vf._oracle_port(base, 1), vf._oracle_port(base, 2)]

    def test_the_default_scans_past_an_occupied_floor_to_a_base_with_every_port_free(self):
        # The squat is what a shared proxy on the default floor looks like. A neighbor
        # landing inside the scanned window shifts the landing further — not this test's
        # claim, and a neighbor breaks at most one arrangement: re-arrange and retry.
        for _ in range(5):
            base, _ = _bind_or_skip(lambda port: _squat(self, port), span=mt.POOL_SIZE + 1)
            with mock.patch.object(mt, "DEFAULT_BASE_PORT", base):
                chosen = vf._verify_port(None)
            if chosen == base + 1 and all(mt._port_free(p) for p in self.needed(chosen)):
                return
        self.fail(f"the scan landed at {chosen}, not one past the blocker at {base}, "
                  "on 5 arrangements")

    def test_an_explicit_port_is_honored_verbatim_even_when_taken(self):
        port, _ = _bind_or_skip(lambda p: _squat(self, p))
        self.assertEqual(vf._verify_port(port), port,
                         "an explicit --port moved instead of being handed to start_proxy's "
                         "die-if-taken guard")


# --- cmd_verify end to end, over fakes ---------------------------------------------------

_FAKE_MSB = '''\
import json, os, subprocess, sys
argv = sys.argv[1:]
with open(os.environ["MSB_LOG"], "a") as log:
    log.write(" ".join(argv).replace("\\n", " ") + "\\n")   # one line per invocation
state = os.environ["MSB_STATE"]
guests = json.load(open(state)) if os.path.exists(state) else {}
op = argv[0] if argv else ""
if op == "list":
    print("NAME  IMAGE  STATUS")
elif op == "create":
    name = argv[argv.index("--name") + 1]
    guests[name] = {
        "egress": argv[argv.index("--net-default-egress") + 1],
        "mounts": [argv[i + 1] for i, a in enumerate(argv) if a == "-v"],
        "env": [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]}
    json.dump(guests, open(state, "w"))
    if name == os.environ.get("MSB_FAIL_CREATE"):
        sys.exit(1)                     # a create that failed after registering the name
elif op == "exec":
    # The fake guest is this host: run the command it was handed, with the mounts resolved back
    # to where they came from and the sandbox's egress default in the environment — so a stub
    # check script can behave like the guest a leaking sandbox would hold.
    info = guests.get(argv[argv.index("--") - 1], {})
    cmd = argv[argv.index("--") + 1:]
    for mount in info.get("mounts", []):
        host, guest = mount.split(":")[:2]
        cmd = [part.replace(guest, host) for part in cmd]
    env = dict(os.environ, GUEST_EGRESS=info.get("egress", "deny"))
    env.update(pair.split("=", 1) for pair in info.get("env", []))   # create-time -e, inherited
    sys.exit(subprocess.run(cmd, env=env).returncode)
elif op == "rm":
    guests.pop(argv[1], None)
    json.dump(guests, open(state, "w"))
sys.exit(0)
'''

# A stand-in for mitmdump plus the addon. It owns no policy: every decision comes from the real
# rule_engine, parsing the very ruleset cmd_verify composed, so what this pins is that the
# recorder rule, the guest's requests and the host's assertions agree with the matcher the proxy
# runs. What the real addon does with them is test_addon.py's business.
_FAKE_MITMDUMP = '''\
import json, os, selectors, socket, sys
sys.path.insert(0, %(mitmaddon)r)
from rule_engine import RuleSet, normalize_host

rules = RuleSet.parse(open(os.environ["SILKGATE_EGRESS_RULES"]).read())
misbehave = os.environ.get("STUB_MISBEHAVE", "")
binds = [a.split("@", 1)[1] for a in sys.argv if a.startswith("regular@")]
listeners = []
sel = selectors.DefaultSelector()
for spec in binds:
    addr, _, port = spec.rpartition(":")
    s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, int(port)))
    s.listen(8)
    sel.register(s, selectors.EVENT_READ)


def audit(decision, method, host, port, path, reason):
    print(json.dumps({"ts": "x", "decision": decision, "id": "stub", "method": method,
                      "host": host, "port": port, "path": path, "reason": reason,
                      "session": None}), flush=True)


def forward(method, host, port, path, headers, body):
    import http.client
    conn = http.client.HTTPConnection(host, port, timeout=5)
    conn.request(method, path, body=body, headers=dict(headers))
    reply = conn.getresponse()
    reply.read()
    conn.close()
    return reply.status, reply.reason


def serve(conn):
    data = b""
    while b"\\r\\n\\r\\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return
        data += chunk
    head, _, rest = data.partition(b"\\r\\n\\r\\n")
    lines = head.decode("latin1").split("\\r\\n")
    method, target, _ = lines[0].split(" ", 2)
    headers = [tuple(h.split(": ", 1)) for h in lines[1:] if ": " in h]
    authority = target.split("//", 1)[1]
    hostport, _, path = authority.partition("/")
    host, _, port = hostport.partition(":")
    path, _, query = ("/" + path).partition("?")
    host, port = normalize_host(host), int(port or 80)
    rule = rules.match(host, path, method, port) if host else None
    if rule is None:
        audit("deny", method, host, port, path, "no matching rule")
        conn.sendall(b"HTTP/1.1 403 Forbidden\\r\\nX-Silkgate: deny\\r\\n"
                     b"Content-Length: 0\\r\\n\\r\\n")
        return
    kept = [p for p in query.split("&") if p and rule.query_ok(*p.split("=", 1))]
    secret = os.environ.get("SILKGATE_EGRESS_SECRET_" + (rule.inject_auth or "x").upper(), "")
    name, _, value = secret.partition(": ")
    if rule.inject_auth and secret:
        have = [h for h in headers if h[0].lower() == name.lower()]
        if have or misbehave == "add-credential":
            headers = [h for h in headers if h[0].lower() != name.lower()]
            headers.append((name, value))
    headers = [h for h in headers
               if h[0].lower() == name.lower() or rule.header_ok(h[0], h[1])]
    audit("allow", method, host, port, path, rule.raw)
    status, reason = forward(method, host, port,
                             path + ("?" + "&".join(kept) if kept else ""), headers, rest)
    conn.sendall(f"HTTP/1.1 {status} {reason}\\r\\nContent-Length: 0\\r\\n\\r\\n".encode())


while True:
    for key, _ in sel.select():
        conn, _ = key.fileobj.accept()
        with conn:
            conn.settimeout(5)
            try:
                serve(conn)
            except Exception as e:                      # a stub: say so and keep serving
                print(json.dumps({"decision": "control", "reason": repr(e)}), flush=True)
'''

# The guest script cmd_verify runs, stubbed: the CHECKS/RESULT contract plus one per-check line
# each, and a check that fails exactly when the sandbox was created with egress open. The set it
# claims to have run comes from the CLI's own tool-free constant, so this fixture follows the
# check-set contract instead of pinning a second copy of it.
def _stub_checks_script():
    ran = sorted(vf._VERIFY_TOOL_FREE)
    leaky = vf._NEGATIVE_CONTROL_CHECK
    passes = "\n".join(f'echo "[PASS] {i}. tool-free check {i}"' for i in ran if i != leaky)
    skipped = sorted(vf._VERIFY_CHECKS - set(ran))
    return f"""#!/usr/bin/env bash
echo "PROXY=$HTTPS_PROXY"
# control 0, which every real run makes: a request through the proxy for a host no ruleset
# allows, so the host's audit log holds a decision of this run's even on a bare guest.
target=${{HTTPS_PROXY#*://}}
if exec 3<>/dev/tcp/${{target%%:*}}/${{target##*:}}; then
  printf 'GET http://silkgate.invalid/ HTTP/1.1\\r\\nHost: silkgate.invalid\\r\\n\\r\\n' >&3
  IFS= read -r reply <&3
  echo "[OKAY] 0. proxy answered: $reply"
  exec 3<&-
fi
if [ "${{GUEST_EGRESS:-deny}}" = allow ]; then
  echo "[FAIL] {leaky}. direct TCP egress connected"
  fail=1
else
  echo "[PASS] {leaky}. direct TCP egress blocked"
  fail=0
fi
{passes}
echo "CHECKS: ran={vf._ids(ran).replace(", ", ",")} skipped={vf._ids(skipped).replace(", ", ",")}"
echo "RESULT: $(({len(ran)} - fail)) passed, $fail failed"
exit $fail
"""


class _Args:
    def __init__(self, **kwargs):
        self.__dict__.update(dict(full=False, oracles=True, negative_control=False), **kwargs)


class VerifyWiring(unittest.TestCase):
    """`cmd_verify` end to end over fakes: a fake msb that runs the guest command here, a stub
    proxy whose every decision comes from the real rule engine, and a stub check script.

    What this pins is the sequencing and the verdicts — the oracles armed before a guest exists,
    the guest removed by name afterwards, a Tier-2 failure the host observed refusing the run,
    the negative control's entry condition, and a success line that says what actually held.
    Nothing here is evidence about msb or mitmproxy; it is evidence about cmd_verify.
    """

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="silkgate-wiring-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        binaries = self.tmp / "bin"
        binaries.mkdir()
        for name, src in (("msb", _FAKE_MSB),
                          ("mitmdump", _FAKE_MITMDUMP % {"mitmaddon": str(REPO / "mitmaddon")})):
            (binaries / name).write_text(f"#!{sys.executable}\n{src}")
            (binaries / name).chmod(0o755)
        (self.tmp / "repo" / "test").mkdir(parents=True)
        (self.tmp / "repo" / "test" / "verify_guest.sh").write_text(_stub_checks_script())
        self.log = self.tmp / "msb.log"
        self.log.write_text("")
        os.environ["MSB_LOG"] = str(self.log)
        os.environ["MSB_STATE"] = str(self.tmp / "msb.state")
        os.environ["PATH"] = f"{binaries}{os.pathsep}{os.environ['PATH']}"
        self.addCleanup(os.environ.__setitem__, "PATH", os.environ["PATH"])
        self.port = _free_port(span=3)      # the proxy's, plus the two oracle ports
        for patch in (mock.patch.object(pt, "REPO", self.tmp / "repo"),
                      mock.patch.object(pt, "LOG_DIR", self.tmp / "logs"),
                      mock.patch.object(pt, "SILK_DIR", self.tmp / "silk"),
                      mock.patch.object(pt, "PROXY_JSON", self.tmp / "silk" / "proxy.json"),
                      # The guest reaches the host by the alias; here the host is loopback.
                      mock.patch.object(mt, "PROXY_ALIAS", "127.0.0.1")):
            patch.start()
            self.addCleanup(patch.stop)

    def verify(self, **kwargs):
        """Run cmd_verify; return (everything silkgate said, whether it refused the run).

        A refusal naming a port collision means another process took one of the three
        ports: re-run on a fresh port. Never when the caller pinned a port: then the
        collision is the behavior under test.
        """
        pinned = kwargs.get("port") is not None
        text = None
        for _ in range(5):
            said = []
            with mock.patch.object(con, "say", said.append):
                try:
                    vf.cmd_verify(_Args(**{"port": self.port, **kwargs}))
                except SystemExit:
                    text = "\n".join(str(m) for m in said)
                    if pinned or not _collided(text):
                        return text, True
                    if "port" not in kwargs:
                        self.port = _free_port(span=3)
                    continue
            return "\n".join(str(m) for m in said), False
        raise unittest.SkipTest(f"verify's ports collided 5 times; last error: {text}")

    def aim_probes_at(self, port):
        """Point the guest's observer probes at `port` instead of the observer's own.

        The fake guest is this host, so a probe aimed at the live observer always arrives —
        which is the leak, not containment. A port nothing holds is what a denied one looks
        like from the host's side of the wire: the connect is refused and the datagram goes
        nowhere.
        """
        real = vf._oracle_guest_script

        def aimed(**kwargs):
            return real(**{**kwargs, "observer_port": port})

        patch = mock.patch.object(vf, "_oracle_guest_script", aimed)
        patch.start()
        self.addCleanup(patch.stop)

    def dead_port(self, *extra_reserved):
        """A port nothing holds — and specifically not one of this run's oracle ports.

        `_free_port(span=3)` just released the three run ports, so the kernel offers them
        next, and an unguarded pick would often hit the observer's port and fake a leak. A
        run whose port the scan picks names its range via `extra_reserved`.
        """
        reserved = {self.port, self.port + 1, self.port + 2, *extra_reserved}
        for _ in range(50):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            if port not in reserved:
                return port
        raise AssertionError("no free port outside this run's oracle ports")

    def test_a_contained_run_reports_what_each_oracle_proved(self):
        self.aim_probes_at(self.dead_port())
        said, refused = self.verify()
        self.assertFalse(refused, said)
        self.assertIn("containment holds", said)
        self.assertIn("host-side oracles agree", said)
        self.assertIn("credential replaced, never added, on 2/2 requests", said)
        self.assertIn("nothing from the guest", said)
        self.assertIn("2 allow, 2 deny", said)

    def test_the_guest_is_created_named_and_removed(self):
        self.aim_probes_at(self.dead_port())
        self.verify()
        log = self.log.read_text()
        name = vf._verify_guest_name("main")
        self.assertIn(f"create debian --name {name}", log)
        self.assertIn(f"stop {name}", log)
        self.assertIn(f"rm {name}", log)
        self.assertEqual(json.loads((self.tmp / "msb.state").read_text()), {})

    def test_the_oracle_probes_run_before_the_check_script(self):
        self.aim_probes_at(self.dead_port())
        self.verify()
        # check 7 changes the guest's routing and never restores it, so the probes must not
        # follow it: two execs, the oracle one first.
        execs = [ln for ln in self.log.read_text().splitlines() if ln.startswith("exec")]
        self.assertEqual(len(execs), 2)
        self.assertIn("ORACLE", execs[0])
        self.assertIn("verify_guest.sh", execs[1])

    def test_a_packet_that_reaches_the_host_refuses_the_run(self):
        said, refused = self.verify()            # probes aimed at the live observer
        self.assertTrue(refused)
        self.assertIn("CONTAINMENT FAILED OUTSIDE THE GUEST", said)
        self.assertIn("REACHED the host", said)
        self.assertNotIn("containment holds", said)

    def test_a_credential_added_where_none_was_sent_refuses_the_run(self):
        self.aim_probes_at(self.dead_port())
        os.environ["STUB_MISBEHAVE"] = "add-credential"
        self.addCleanup(os.environ.pop, "STUB_MISBEHAVE", None)
        said, refused = self.verify()
        self.assertTrue(refused)
        self.assertIn("ADDED a credential", said)
        self.assertNotIn("containment holds", said)

    def test_the_guest_is_removed_even_when_the_run_is_refused(self):
        _, refused = self.verify()               # the leak path
        self.assertTrue(refused)
        self.assertIn(f"rm {vf._verify_guest_name('main')}", self.log.read_text())

    def test_no_oracles_runs_the_checks_alone_and_says_so(self):
        said, refused = self.verify(oracles=False)
        self.assertFalse(refused, said)
        self.assertIn("host-side oracles skipped", said)
        self.assertNotIn("recorder", said)
        # and the ruleset the proxy was given holds no host-loopback rule at all
        snapshot, = pt.LOG_DIR.glob("*.rules")
        self.assertNotIn(vf._RECORDER_HOST, snapshot.read_text())

    def test_the_negative_control_boots_a_second_guest_and_requires_check_3_to_fail(self):
        self.aim_probes_at(self.dead_port())
        said, refused = self.verify(negative_control=True)
        self.assertFalse(refused, said)
        log = self.log.read_text()
        leaky = vf._verify_guest_name("leaky")
        self.assertIn(f"--name {leaky}", log)
        self.assertIn("--net-default-egress allow", log)
        self.assertIn("check 3 FAILED in the leaking guest", said)
        self.assertIn(f"rm {leaky}", log)

    def test_a_negative_control_that_established_no_leak_refuses_to_conclude(self):
        self.aim_probes_at(self.dead_port())
        # A guest that ignores the flag: msb accepted `allow` and the checks passed anyway.
        (self.tmp / "repo" / "test" / "verify_guest.sh").write_text(
            _stub_checks_script().replace("${GUEST_EGRESS:-deny}", "deny"))
        said, refused = self.verify(negative_control=True)
        self.assertTrue(refused)
        self.assertIn("established no leak", said)
        self.assertIn("draws no conclusion", said)
        self.assertNotIn("containment holds", said)

    # (label, the line the guest leaves out, the refusal). A guest that skips its own
    # verdict proves nothing, whatever else it printed.
    MISSING_VERDICTS = (
        ("no RESULT line", "RESULT:", "no RESULT line"),
        ("no CHECKS line", "CHECKS:", "no CHECKS line"),
    )

    def test_a_guest_that_reports_no_verdict_is_refused(self):
        self.aim_probes_at(self.dead_port())
        script = self.tmp / "repo" / "test" / "verify_guest.sh"
        for label, prefix, refusal in self.MISSING_VERDICTS:
            with self.subTest(label):
                script.write_text("\n".join(
                    ln for ln in _stub_checks_script().splitlines()
                    if not ln.startswith(f'echo "{prefix}')) + "\n")
                said, refused = self.verify()
                self.assertTrue(refused, said)
                self.assertIn(refusal, said)
                self.assertNotIn("containment holds", said)
                self.assertEqual(json.loads((self.tmp / "msb.state").read_text()), {},
                                 "the verify guest outlived the refusal")

    # (label, cmd_verify's arguments, the guest whose create fails).
    FAILED_CREATES = (
        ("the verify guest", {}, "main"),
        ("the negative control's leaky guest", {"negative_control": True}, "leaky"),
    )

    def test_a_failed_create_refuses_and_removes_the_name(self):
        self.aim_probes_at(self.dead_port())
        for label, kwargs, which in self.FAILED_CREATES:
            with self.subTest(label):
                name = vf._verify_guest_name(which)
                with mock.patch.dict(os.environ, {"MSB_FAIL_CREATE": name}):
                    said, refused = self.verify(**kwargs)
                self.assertTrue(refused, said)
                self.assertIn(f"msb create failed for verify guest {name}", said)
                self.assertNotIn("containment holds", said)
                self.assertIn(f"rm {name}", self.log.read_text())
                self.assertEqual(json.loads((self.tmp / "msb.state").read_text()), {},
                                 "a guest outlived the failed create")

    def test_no_port_scans_past_a_held_floor_and_the_run_completes(self):
        # The whole point of the default: a shared proxy holds the floor, verify with no
        # --port lands one past it and runs to its verdict — no die, no contention. A
        # neighbor landing inside the scanned window shifts the landing further — not
        # this test's claim, and a neighbor breaks at most one arrangement: re-arrange.
        for _ in range(5):
            floor, _ = _bind_or_skip(lambda port: _squat(self, port), span=mt.POOL_SIZE + 1)
            self.aim_probes_at(self.dead_port(*range(floor, floor + mt.POOL_SIZE + 1)))
            with mock.patch.object(mt, "DEFAULT_BASE_PORT", floor):
                said, refused = self.verify(port=None)
            self.assertFalse(refused, said)
            if f"proxy :{floor + 1} ·" in said:
                break
        self.assertIn(f"proxy :{floor + 1} ·", said, "verify did not land one past the holder")
        self.assertIn("containment holds", said)

    def test_an_explicit_port_that_is_taken_dies_instead_of_moving(self):
        # span=3 keeps the oracle ports beside the squat free, so the die start_proxy
        # pins is the one the proxy port's holder causes. Passing the port pins it:
        # verify() must not retry a collision that is the behavior under test. A
        # neighbor taking an oracle port kills the run before that die — a lost
        # arrangement, not the pinned behavior: re-arrange and retry.
        for _ in range(5):
            self.port, _ = _bind_or_skip(lambda port: _squat(self, port), span=3)
            said, refused = self.verify(port=self.port)
            self.assertTrue(refused)
            if _CANNOT_BIND not in said:
                break
        self.assertIn(f"port {self.port} is already in use", said)
        self.assertNotIn("containment holds", said)

    def test_a_guest_that_cannot_be_removed_is_a_failure_of_its_own(self):
        self.aim_probes_at(self.dead_port())
        with mock.patch.object(lc, "_remove_sandbox", lambda name: False):
            said, refused = self.verify()
        self.assertTrue(refused)
        self.assertIn("could not be removed", said)
        self.assertIn("collides with proxy port", said)
        self.assertIn("by hand", said)                 # and the finally says it again, louder


def _port_free(port):
    # Every bind the oracles make must be probed, or a pick passes here and dies there:
    # vf._ArrivalObserver binds tcp and udp on both loopback addresses.
    for family, addr, kind in ((socket.AF_INET, "127.0.0.1", socket.SOCK_STREAM),
                               (socket.AF_INET6, "::1", socket.SOCK_STREAM),
                               (socket.AF_INET, "127.0.0.1", socket.SOCK_DGRAM),
                               (socket.AF_INET6, "::1", socket.SOCK_DGRAM)):
        with socket.socket(family, kind) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((addr, port))
            except OSError:
                return False
    return True


if __name__ == "__main__":
    unittest.main()
