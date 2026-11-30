#!/usr/bin/env python3
"""Unit tests for the input validation and guards in cli/silkgate.

    python3 test/test_cli_validation.py [-v]

Stdlib only, and no docker/msb/mitmproxy: every check here is about what the CLI refuses
before it starts anything. The CLI package is loaded through clipkg, as a copy private to
this module. Importing it has no side effects on disk, but its state paths are derived
from $HOME at import time, so it loads with $HOME at a scratch directory. Nothing here
may touch a real ~/.silkgate: live sessions use it.

Most tests run a table: each row is an input and its expected outcome, checked under
subTest so a failure names the row.
"""
import ast
import contextlib
import io
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import clipkg

REPO = Path(__file__).resolve().parent.parent


# Everything the CLI would write lives under one scratch home for the whole run.
_SCRATCH = Path(tempfile.mkdtemp(prefix="silkgate-tests-"))
pkg = clipkg.load("sg_cli_validation", home=_SCRATCH)
sg = pkg.commands
vf = pkg.verify
gt = pkg.git
pt = pkg.paths
con = pkg.console
prof = pkg.profile
mt = pkg.mitm
im = pkg.images
br = pkg.briefing
ss = pkg.sessions
vm = pkg.vm
mnt = pkg.mount
lc = pkg.lifecycle


def tearDownModule():
    shutil.rmtree(_SCRATCH, ignore_errors=True)


def _git_env():
    """os.environ with every GIT_* override dropped (git honors far more than GIT_DIR —
    GIT_OBJECT_DIRECTORY, GIT_COMMON_DIR, GIT_CEILING_DIRECTORIES, ...) and config pinned
    to nothing, so fixture git sees only its own temp repos. Without this, an inherited
    GIT_DIR sends `git init <dir>`/`git -C <dir> commit` at the parent's repository.
    GIT_EXEC_PATH stays: some installs need it to find git's subcommands at all."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("GIT_") or k == "GIT_EXEC_PATH"}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def secret_env(value):
    """os.environ with no SILKGATE_EGRESS_SECRET_* but the anthropic one, set to `value`
    (left unset when None)."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("SILKGATE_EGRESS_SECRET_")}
    if value is not None:
        env["SILKGATE_EGRESS_SECRET_ANTHROPIC"] = value
    return mock.patch.dict(os.environ, env, clear=True)


def pairs(argv):
    """Each argv element beside its successor, so ("-m", "1G") reads as a flag and value."""
    return list(zip(argv, argv[1:]))


class CliCase(unittest.TestCase):
    """Shared assertions. die() exits non-zero after printing one line to stderr."""

    def setUp(self):
        self.assertTrue(str(pt.SESSIONS_DIR).startswith(str(_SCRATCH)),
                        "tests must never point at a real ~/.silkgate")
        # Resolved, because _mount_pair resolves what it is given and macOS hands out
        # temp paths under /var, which is a symlink to /private/var.
        self.tmp = Path(tempfile.mkdtemp(dir=_SCRATCH)).resolve()

    def refuses(self, needle, fn, *args, **kwargs):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            fn(*args, **kwargs)
        self.assertNotEqual(caught.exception.code, 0)
        self.assertIn(needle, err.getvalue())
        return err.getvalue()

    def refuses_argv(self, needle, flag, argv):
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            pkg.main.main()
        self.assertEqual(caught.exception.code, 2)          # argparse usage error
        self.assertIn(needle, err.getvalue())
        self.assertIn(flag, err.getvalue())                 # the message names the flag
        # Bytes, not str: str.splitlines treats the mark (RS) itself as a line boundary,
        # which is exactly the invisibility the byte check exists to see through.
        for line in err.getvalue().encode().splitlines():   # argparse speaks as the host,
            self.assertTrue(line.startswith(con._ERR_TAG),   # so every line is marked
                            f"unmarked host-voice line: {line!r}")

    def no_preflight(self):
        """Preflight stub for tests about what lies past it — this suite must pass on a
        machine with no docker/msb/mitmproxy installed."""
        return mock.patch.object(con, "preflight", lambda *binaries: None)

    def provision_capture(self, argv):
        """Everything cmd_run/cmd_up hand _provision_session, captured at the call and
        the run stopped there — before any proxy or msb work."""
        seen = {}

        def spy(name, image, port, rules_text, ruleset, mounts, ws, env, meta_extra,
                context=None, context_paths=(), settings=None, settings_paths=(),
                memory=None, cpus=None, brief=None):
            seen.update(name=name, mounts=mounts, ws=ws, env=env, meta=meta_extra,
                        context=context, brief=brief, rules_text=rules_text,
                        settings=settings, settings_paths=settings_paths)
            raise SystemExit(42)

        with self.no_preflight(), \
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


class TestBuildArguments(CliCase):
    """A version and a base image reach a generated Dockerfile that docker builds as
    root on the host, outside the proxy, so both are validated."""

    GOOD_VERSIONS = ["22.11.0", "3.12.7", "2.1.89", "1", "v1.2.3-rc1", "1.0.0+build.5", "a_b"]
    BAD_VERSIONS = ['1" ; echo PWNED-AT-BUILD-TIME ; #', "1$(id)", "1`id`", "1;id", "1 2",
                    "1\nRUN echo x", "-1", ".1", "", "1" * 65, "1&&id", "1|id", "1'x'"]
    GOOD_IMAGES = ["debian:bookworm-slim", "silkgate/node-claude:f357122f17de",
                   "localhost:5000/x/y:1.2", "debian@sha256:" + "a" * 64]
    BAD_IMAGES = ["debian:bookworm-slim\nRUN echo INJECTED-DIRECTIVE", "debian bookworm",
                  "-x", "", "deb$(id)", "deb;id", "deb\rian", "x" * 300]

    def test_charsets(self):
        for check, good, bad in ((prof._version_error, self.GOOD_VERSIONS, self.BAD_VERSIONS),
                                 (prof._image_error, self.GOOD_IMAGES, self.BAD_IMAGES)):
            for value in good:
                with self.subTest(check=check.__name__, accepted=value):
                    self.assertIsNone(check(value))
            for value in bad:
                with self.subTest(check=check.__name__, refused=value):
                    self.assertIsNotNone(check(value))

    def test_profile_rejects_injected_version(self):
        self.assertEqual(prof.Profile("node", "22.11.0").version, "22.11.0")
        self.refuses("invalid version", prof.Profile, "node",
                     '1" ; echo PWNED-AT-BUILD-TIME ; #')

    def test_profile_default_version_is_checked_too(self):
        for profile in ("node", "python", "claude"):
            with self.subTest(profile):
                self.assertIsNone(prof._version_error(prof.Profile(profile).version))


class TestParseTimeRefusals(CliCase):
    """A malformed flag value dies while argparse parses: exit 2, structurally before any
    proxy, image, or msb work, with a marked message that names the flag."""

    BAD_SIZES = ("512", "1g", "1.5G", "G", "512MB", "1 G", "-1G", "")
    BAD_COUNTS = ("0", "-1", "abc", "1.5", "", "01", "+2", "2G")

    REFUSED = [
        # (argv, the refusal's key phrase, the flag it names)
        (["build", "--with", 'node@1" ; echo PWNED-AT-BUILD-TIME ; #'], "invalid version",
         "--with"),
        (["build", "--with", "node@"], "empty version", "--with"),
        (["build", "--with", "tmpl:a\tb"], "whitespace and control", "--with"),
        (["build", "--with", "tmpl:"], "empty argument", "--with"),
        (["build", "--base", "debian:bookworm-slim\nRUN echo INJECTED"],
         "invalid image reference", "--base"),
        (["up", "--image=silkgate/x:1\nRUN echo INJECTED"], "invalid image reference",
         "--image"),
        (["run", "-v", "nocolon", "--", "true"], "invalid mount", "--mount"),
        (["up", "-v", "a:/b:rx"], "invalid mount", "--mount"),
    ] + [
        (argv, "invalid memory size", "--memory")
        for bad in BAD_SIZES
        for argv in (["run", f"--memory={bad}", "--", "true"], ["up", f"--memory={bad}"])
    ] + [
        (argv, "invalid cpu count", "--cpus")
        for bad in BAD_COUNTS
        for argv in (["run", f"--cpus={bad}", "--", "true"], ["up", f"--cpus={bad}"])
    ]

    ACCEPTED = [
        # (argparse type function, a value it must pass through unchanged)
        (pkg.main._with_arg, "node@22.11.0"),
        (pkg.main._with_arg, "claude"),
        (pkg.main._image_arg, im.BASE_IMAGE),
        *[(pkg.main._memory_arg, size) for size in ("512M", "1G", "8G", "16384M")],
        *[(pkg.main._cpus_arg, count) for count in ("1", "2", "8", "16")],
    ]

    def test_refused(self):
        for argv, needle, flag in self.REFUSED:
            with self.subTest(argv=argv):
                self.refuses_argv(needle, flag, argv)

    def test_accepted(self):
        for parse, value in self.ACCEPTED:
            with self.subTest(parse=parse.__name__, value=value):
                self.assertEqual(parse(value), value)


class TestBaseFlag(CliCase):
    """--base was validated everywhere but honoured only by `build`: run/up called
    ensure_image without it, so a named base silently built the default instead."""

    def test_run_and_up_pass_base_to_ensure_image(self):
        for argv in (["run", "--base", "example.com/alt:9", "--", "true"],
                     ["up", "--name", "bf1", "--base", "example.com/alt:9"]):
            seen = {}

            def spy(profiles, image, *, base=im.BASE_IMAGE):
                seen["base"] = base
                raise SystemExit(42)                        # stop before any proxy/msb work

            with self.subTest(argv[0]), self.no_preflight(), \
                    mock.patch.object(im, "ensure_image", spy), \
                    mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as caught:
                pkg.main.main()
            self.assertEqual(caught.exception.code, 42, argv)
            self.assertEqual(seen["base"], "example.com/alt:9", argv)

    def test_image_beside_a_named_base_is_refused(self):
        # An explicit image means nothing is built, so the base would be ignored — the
        # exact accepted-then-inert behaviour the passthrough above exists to end.
        self.assertEqual(im.ensure_image([], "explicit:1"), "explicit:1")
        self.refuses("--image and --base", im.ensure_image, [], "explicit:1",
                     base="example.com/alt:9")
        with self.no_preflight(), \
                mock.patch.object(sys, "argv", ["silkgate", "run", "--image", "img:1",
                                                "--base", "example.com/alt:9", "--", "true"]):
            self.refuses("--image and --base", pkg.main.main)


class TestImageRef(CliCase):
    """The tag hash must cover everything that shapes the built image, or the cached-image
    lookup in ensure_image serves a stale build after that thing changes."""

    def test_hash_covers_the_base(self):
        self.assertNotEqual(im.image_ref([]), im.image_ref([], base="ubuntu:24.04"))

    def test_hash_covers_the_base_layer_bytes(self):
        before = im.image_ref([])
        with mock.patch.object(im, "_BASE_LAYER", im._BASE_LAYER + "ENV X=1\n"):
            self.assertNotEqual(before, im.image_ref([]))


class TestGuestCaEnv(CliCase):
    """The guest image sets all five CA variables: a TLS stack that reads only
    SSL_CERT_FILE (uv, rustls, Go) fails with UnknownIssuer without it.

    NODE_EXTRA_CA_CERTS adds to the defaults, so it names our CA alone. The rest replace the
    roots, so they name the regenerated system bundle, with the distro's roots and ours. The
    bare CA would break every later layer's setup.sh, which downloads outside the proxy.
    """

    CERT = "/usr/local/share/ca-certificates/egress.crt"
    BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
    CA_VARS = {"NODE_EXTRA_CA_CERTS": CERT,       # additive: the CA on its own
               "REQUESTS_CA_BUNDLE": BUNDLE,      # the rest replace the default roots
               "GIT_SSL_CAINFO": BUNDLE,
               "SSL_CERT_FILE": BUNDLE,
               "PIP_CERT": BUNDLE}

    def test_written_dockerfile_carries_them(self):
        cert = self.tmp / "egress-ca.pem"
        cert.write_text("-----BEGIN CERTIFICATE-----\nnot-a-real-ca\n-----END CERTIFICATE-----\n")
        context = self.tmp / "context"
        context.mkdir()
        with mock.patch.object(mt, "ensure_ca", lambda: cert):
            im.write_build_context(context, [], "debian:bookworm-slim")
        dockerfile = (context / "Dockerfile").read_text()
        self.assertTrue(dockerfile.startswith("FROM debian:bookworm-slim\n"))
        for var, path in self.CA_VARS.items():
            with self.subTest(var):
                self.assertIn(f"{var}={path}", dockerfile)
                if path == self.BUNDLE:
                    self.assertNotIn(f"{var}={self.CERT}", dockerfile,
                                     f"{var} replaces the default roots; aiming it at the "
                                     f"CA alone leaves the build unable to reach the internet")


class TestSessionNames(CliCase):
    """A session name is a path component of session_dir(), and the meta.json found
    there becomes msb argv, git argv, and an rmtree target, so both are validated."""

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(pt, "SESSIONS_DIR", self.tmp / "sessions"))

    def plant(self, directory, meta):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "meta.json").write_text(json.dumps(meta))

    def test_traversing_name_is_refused_before_it_reads_anything(self):
        self.plant(self.tmp / "planted", {"name": "planted", "sandbox": "sg-planted",
                                          "port": 8090})
        pt.SESSIONS_DIR.mkdir()
        self.assertTrue((ss.session_dir("../planted") / "meta.json").is_file())
        for name in ["../planted", "../../etc", "/tmp/planted", "foo/../../planted", "..",
                     ".", "a b", "-x", "", "x" * 33, "sg;id"]:
            with self.subTest(name=name):
                self.refuses("invalid session name", ss.read_meta, name)

    METAS = [
        # (label, directory name, meta.json content, accepted)
        ("agrees with its directory", "good",
         {"name": "good", "sandbox": "sg-good", "port": 8090}, True),
        ("names another session", "liar", {"name": "victim", "sandbox": "sg-victim"}, False),
        ("sandbox is an msb flag", "flag",
         {"name": "flag", "sandbox": "--net-rule=allow@x"}, False),
        ("well-formed branch", "ccc333",
         {"name": "ccc333", "sandbox": "sg-ccc333", "branch": "agent/x", "base": "0" * 40},
         True),
        ("branch is a git flag", "aaa111",
         {"name": "aaa111", "sandbox": "sg-aaa111", "branch": "-evil", "base": "0" * 40},
         False),
        ("base is not a sha", "bbb222",
         {"name": "bbb222", "sandbox": "sg-bbb222", "branch": "fine", "base": "not-a-sha"},
         False),
    ]

    def test_meta_is_untrusted_input(self):
        self.assertIsNone(ss.read_meta("absent"))
        for label, name, meta, accepted in self.METAS:
            with self.subTest(label):
                self.plant(pt.SESSIONS_DIR / name, meta)
                if accepted:
                    self.assertEqual(ss.read_meta(name), meta)
                else:
                    self.refuses("refusing it", ss.read_meta, name)

    def test_list_metas_skips_what_silkgate_did_not_create(self):
        self.plant(pt.SESSIONS_DIR / "good", {"name": "good", "sandbox": "sg-good", "port": 8090})
        self.plant(pt.SESSIONS_DIR / ".tmp-staging", {"name": "staging", "sandbox": "sg-x"})
        self.plant(pt.SESSIONS_DIR / "not a session", {"name": "elsewhere", "sandbox": "sg-y"})
        self.assertEqual([m["name"] for m in ss.list_metas()], ["good"])


class TestMountGuards(CliCase):
    """-v/--mount: the mounts are the only host paths in the guest, so each one is
    validated on both sides before any host process starts — forbidden directories in
    either mode, the .git walk for rw, and the guest-path rules.

    Specs are written against a fixture tree; {t} is its root.
    """

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(pt, "SILK_DIR", self.tmp / "state" / "silkgate"))
        pt.SILK_DIR.mkdir(parents=True)
        for d in ("project", "other",
                  "vendored/clean", "vendored/vendor/dep/.git/hooks",
                  "repo/.git/hooks", "repo/sub/.git", "repo/.silkgate/sandboxes/x",
                  "tree", "trees/wt"):
            (self.tmp / d).mkdir(parents=True)
        (self.tmp / "tree" / ".git").write_text("gitdir: /elsewhere/.git/worktrees/tree\n")
        (self.tmp / "trees" / "wt" / ".git").write_text("gitdir: /elsewhere/.git/worktrees/wt\n")
        self.paths = {"t": self.tmp, "state": pt.SILK_DIR, "home": Path.home(),
                      "checkout": REPO, "root": os.sep}

    def specs(self, specs):
        return [spec.format(**self.paths) for spec in specs]

    RESERVED = ("/silkgate", "/silkgate/base.git", "/root/lfsstore", "/root/lfsstore/objects",
                "/root",                    # above lfsstore and gitdir
                "/root/gitdir",             # a branch session's clone
                "/root/gitdir/objects")

    REFUSED = [
        # (label, specs, allow_git_dir, phrases the refusal carries)
        ("empty spec", [""], False, ("invalid mount",)),
        ("no guest path", ["{t}/project"], False, ("invalid mount",)),
        ("empty guest path", ["{t}/project:"], False, ("invalid mount",)),
        ("empty host path", [":{t}/project"], False, ("invalid mount",)),
        ("unknown mode", ["{t}/project:/x:rx"], False, ("invalid mount",)),
        ("mode is case-sensitive", ["{t}/project:/x:RW"], False, ("invalid mount",)),
        ("a fourth field", ["{t}/project:/x:ro:extra"], False, ("invalid mount",)),
        ("absent host directory", ["{t}/absent:/workspace:rw"], False, ("not a directory",)),
        ("rw over a .git", ["{t}/repo:/workspace:rw"], False, ("refusing to mount",)),
        ("rw over a nested .git, located", ["{t}/vendored:/workspace:rw"], False,
         ("refusing to mount", str(Path("vendor") / "dep"),
          "--allow-git-dir", "worktree", "read-only")),         # every way forward
        ("relative guest path", ["{t}/project:data"], False, ("not absolute",)),
        ("dot-relative guest path", ["{t}/project:./x"], False, ("not absolute",)),
        ("guest root", ["{t}/project:/"], False, ("whole filesystem",)),
        ("guest root through ..", ["{t}/project:/data/.."], False, ("whole filesystem",)),
        *[(f"reserved {dst}", [f"{{t}}/project:{dst}"], False, ("silkgate's own",))
          for dst in RESERVED],
        ("duplicate destination", ["{t}/project:/data", "{t}/other:/data:rw"], False,
         ("duplicate mount destination",)),
        ("duplicate destination, respelled", ["{t}/project:/data", "{t}/other:/data/"],
         False, ("duplicate mount destination",)),
        ("nested destination", ["{t}/project:/data", "{t}/other:/data/sub"], False,
         ("nest",)),
        ("nested destination, either order", ["{t}/project:/data/sub", "{t}/other:/data"],
         False, ("nest",)),
        ("--allow-git-dir without a mount", [], True, ("does nothing",)),
        ("--allow-git-dir beside a default-ro mount", ["{t}/project:/data"], True,
         ("does nothing",)),
        ("--allow-git-dir beside an ro mount", ["{t}/project:/data:ro"], True,
         ("does nothing",)),
    ]

    def test_refused(self):
        for label, specs, allow_git_dir, phrases in self.REFUSED:
            with self.subTest(label):
                message = self.refuses(phrases[0], mnt._mount_args, self.specs(specs),
                                       allow_git_dir=allow_git_dir)
                for phrase in phrases[1:]:
                    self.assertIn(phrase, message)

    FORBIDDEN = [
        # (host directory, a phrase its refusal adds)
        ("{state}", None),                  # silkgate's own state
        ("{state}/..", None),               # a directory containing it
        ("{home}", None),
        ("{checkout}", "silkgate checkout"),    # the checkout this CLI runs from
        ("{root}", None),
    ]

    def test_forbidden_host_directories_are_refused_in_every_mode(self):
        # REPO also anchors the profiles, the addon, and image builds.
        self.assertEqual(pt.REPO, REPO)
        for host, phrase in self.FORBIDDEN:
            for mode, allow_git_dir in (("ro", False), ("rw", False), ("rw", True)):
                with self.subTest(host=host, mode=mode, allow_git_dir=allow_git_dir):
                    (spec,) = self.specs([f"{host}:/data:{mode}"])
                    message = self.refuses("refusing to mount", mnt._mount_args, [spec],
                                           allow_git_dir=allow_git_dir)
                    if phrase:
                        self.assertIn(phrase, message)

    ACCEPTED = [
        # (label, specs, allow_git_dir, the parsed mounts, a phrase stderr must carry)
        ("a plain directory is ro by default", ["{t}/project:/workspace"], False,
         [("{t}/project", "/workspace", "ro")], None),
        ("a plain directory rw", ["{t}/project:/workspace:rw"], False,
         [("{t}/project", "/workspace", "rw")], None),
        ("no mounts", [], False, [], None),
        ("a .git ro", ["{t}/repo:/workspace"], False, [("{t}/repo", "/workspace", "ro")], None),
        ("a worktree pointer ro, said", ["{t}/tree:/workspace:ro"], False,
         [("{t}/tree", "/workspace", "ro")], "worktree"),
        ("a worktree pointer rw, said", ["{t}/tree:/workspace:rw"], False,
         [("{t}/tree", "/workspace", "rw")], "worktree"),
        ("a nested worktree pointer rw", ["{t}/trees:/workspace:rw"], False,
         [("{t}/trees", "/workspace", "rw")], None),
        ("--allow-git-dir over a .git, loudly", ["{t}/repo:/workspace:rw"], True,
         [("{t}/repo", "/workspace", "rw")], "--allow-git-dir"),
        # The repo root above stays refused rw while the derived directory a branch
        # session nests inside it mounts: nesting is what separates the two.
        ("a branch session's derived directory", ["{t}/repo/.silkgate/sandboxes/x:/workspace:rw"],
         False, [("{t}/repo/.silkgate/sandboxes/x", "/workspace", "rw")], None),
        ("a shared prefix is no nest", ["{t}/project:/data", "{t}/other:/database"], False,
         [("{t}/project", "/data", "ro"), ("{t}/other", "/database", "ro")], None),
        ("a sibling of a reserved path", ["{t}/project:/root/caches"], False,
         [("{t}/project", "/root/caches", "ro")], None),
    ]

    def test_accepted(self):
        for label, specs, allow_git_dir, mounts, said in self.ACCEPTED:
            with self.subTest(label):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    got = mnt._mount_args(self.specs(specs), allow_git_dir=allow_git_dir)
                self.assertEqual(got, [(host.format(**self.paths), guest, mode)
                                       for host, guest, mode in mounts])
                if said:
                    self.assertIn(said, err.getvalue())     # said, never silently allowed

    def test_run_and_up_wire_mounts_and_allow_git_dir(self):
        spec = f"{self.tmp / 'project'}:/data:rw"
        for argv in (["run", "-v", spec, "--allow-git-dir", "--", "true"],
                     ["up", "--name", "wire1", "--mount", spec, "--allow-git-dir"]):
            seen = {}

            def spy(specs, *, allow_git_dir=False):
                seen["specs"], seen["flag"] = specs, allow_git_dir
                raise SystemExit(42)                        # stop before any proxy/msb work

            with self.subTest(argv[0]), self.no_preflight(), \
                    mock.patch.object(mnt, "_mount_args", spy), \
                    mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as caught:
                pkg.main.main()
            self.assertEqual(caught.exception.code, 42, argv)
            self.assertEqual(seen["specs"], [spec], argv)
            self.assertTrue(seen["flag"], argv)


class TestImportRule(unittest.TestCase):
    """Package modules import modules, never names, so a test that patches the module
    defining a name reaches every caller. A local named like a module would hide it."""

    MODULES = {p.stem for p in clipkg.PKG_DIR.glob("*.py")} - {"__init__"}

    def trees(self):
        for path in sorted(clipkg.PKG_DIR.glob("*.py")):
            yield path.name, ast.parse(path.read_text())

    def test_relative_imports_bring_in_modules_only(self):
        for name, tree in self.trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level:
                    for alias in node.names:
                        self.assertIn(alias.name, self.MODULES,
                                      f"{name} imports the name {alias.name}, not a module")

    def test_no_local_is_named_like_a_module(self):
        for name, tree in self.trees():
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    continue
                args = fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs
                bound = {a.arg for a in args}
                bound |= {n.id for n in ast.walk(fn)
                          if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
                self.assertFalse(bound & self.MODULES,
                                 f"{name}:{fn.lineno} binds {sorted(bound & self.MODULES)}")


class TestEnvGuard(CliCase):
    """-e pairs reach the guest env, where a proxy variable would route around the proxy."""

    PAIRS = [
        # (pair, the refusal's key phrase, or None when accepted)
        ("FOO=bar", None),
        ("PATH=/x", None),
        ("HTTPS_PROXY=http://x", "-e"),
        ("http_proxy=http://x", "-e"),
        ("NO_PROXY=api.anthropic.com", "-e"),
        ("no_proxy=*", "-e"),
        ("nonsense", "expected NAME=VALUE"),
        ("FOO=a\nb", "newline"),
    ]

    def test_pairs(self):
        for pair, needle in self.PAIRS:
            with self.subTest(pair=pair):
                if needle is None:
                    prof.check_env([pair])
                else:
                    self.refuses(needle, prof.check_env, [pair])


class TestProbeQuarantine(CliCase):
    def test_probe_only_resolves_for_verify(self):
        self.refuses("verify", prof.resolve_profiles, ["probe"])
        self.refuses("verify", prof.resolve_profiles, ["node", "probe"])
        resolved = prof.resolve_profiles(["probe"], allow_verify_only=True)
        self.assertEqual([p.name for p in resolved], ["probe"])

    def test_listing_marks_probe_as_verify_only(self):
        # cmd_profiles builds Profile objects directly, bypassing resolve_profiles' guard,
        # so the truth has to be in the listing itself.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sg.cmd_profiles(None)
        lines = out.getvalue().splitlines()
        probe = next(ln for ln in lines if ln.startswith("probe "))
        self.assertIn("(silkgate verify only — refused with run/up/build/proxy)", probe)
        for ln in lines:
            if ln is not probe:
                self.assertNotIn("verify only", ln)


class TestProfileRequires(CliCase):
    """`requires` in profile.conf is an extension point no shipped profile uses yet. It is
    kept because profiles are user-addable data — a directory, not code — and this is the
    executed path that keeps the enforcement from rotting unseen."""

    CASES = [
        # (specs, the refusal's phrases, or None when they resolve in the order given)
        (["needy"], ("requires helper", "--with")),         # the error names the way out
        (["greedy"], ("requires helper, needy",)),
        (["needy", "helper"], None),
        (["helper", "needy"], None),
        (["helper", "needy", "greedy"], None),
    ]

    def test_requirements(self):
        pdir = self.tmp / "profiles"
        for name, conf in (("needy", "requires = helper\n"),
                           ("greedy", "requires = helper, needy\n"),
                           ("helper", "")):
            (pdir / name).mkdir(parents=True)
            if conf:
                (pdir / name / "profile.conf").write_text(conf)
        self.enterContext(mock.patch.object(pt, "PROFILE_DIR", pdir))
        for specs, phrases in self.CASES:
            with self.subTest(specs=specs):
                if phrases is None:
                    self.assertEqual([p.name for p in prof.resolve_profiles(specs)], specs)
                else:
                    message = self.refuses(phrases[0], prof.resolve_profiles, specs)
                    for phrase in phrases[1:]:
                        self.assertIn(phrase, message)


class ArgProfileCase(CliCase):
    """Shared fixtures for parameterized profiles. The mechanism is exercised on fixture
    profiles under a temp PROFILE_DIR — profiles are user-addable data, so nothing here
    needs (or gets) a real profile in profiles/."""

    TMPL = {"profile.conf": "arg_pattern = [a-z]+/[a-z]+\n",
            "rules.txt": "example.com/{arg}/** GET POST\n"}
    PLAIN = {"rules.txt": "example.com/** GET\n"}

    def profile_dir(self, profiles):
        """Point PROFILE_DIR at a temp tree holding `profiles` ({name: {file: text}})."""
        pdir = self.tmp / "profiles"
        for name, files in profiles.items():
            (pdir / name).mkdir(parents=True)
            for fname, content in files.items():
                (pdir / name / fname).write_text(content)
        self.enterContext(mock.patch.object(pt, "PROFILE_DIR", pdir))
        return pdir


class TestProfileArgSpecs(ArgProfileCase):
    """NAME[@VERSION][:ARG] parsing and the arg contract. An arg lands inside rule
    syntax, so a malformed arg is rule injection: whitespace and control characters are
    refused unconditionally at the spec parser, everything finer by the profile's own
    full-match arg_pattern."""

    SPECS = [
        # (spec, (name, version, arg), or ValueError)
        ("node", ("node", None, None)),
        ("node@22.11.0", ("node", "22.11.0", None)),
        ("tmpl:owner/repo", ("tmpl", None, "owner/repo")),
        ("tmpl@1.2:o/r", ("tmpl", "1.2", "o/r")),
        ("tmpl:a:b", ("tmpl", None, "a:b")),        # the first ':' opens the arg
        ("node@", ValueError),
        ("node@1 2:arg", ValueError),
        *[(f"tmpl:{bad}", ValueError)
          for bad in ("a b", "a\tb", "a\nb", "a\rb", "\x01", "a\x7f", "\x1b[31m", "")],
    ]

    def test_parse_spec(self):
        for spec, expected in self.SPECS:
            with self.subTest(spec=spec):
                if expected is ValueError:
                    with self.assertRaises(ValueError):
                        prof._parse_spec(spec)
                else:
                    self.assertEqual(prof._parse_spec(spec), expected)

    REFUSED = [
        # (spec, the refusal's phrases), against tmpl (arg [a-z]+/[a-z]+) and plain (none)
        ("plain:x/y", ("takes no argument",)),
        ("tmpl", ("requires an argument", "'tmpl'", "[a-z]+/[a-z]+")),
        ("tmpl:UPPER/x", ("does not match", "'tmpl'", "[a-z]+/[a-z]+")),
        ("tmpl:a/b/c", ("does not match",)),        # a full match, not a search
        ("tmpl:a/b!", ("does not match",)),
        ("tmpl:a/b#x", ("does not match",)),        # '#' would comment out the rule's rest
        ("tmpl:**", ("does not match",)),           # '**' would widen the path
        *[(f"tmpl:{evil}", ("whitespace and control",))
          for evil in ("a/b GET\nevil.com/** GET", "a/b evil.com/** GET",
                       "a/b\tPOST", "a/b\rmax_body=1g")],
    ]

    def test_resolve_refuses(self):
        self.profile_dir({"tmpl": self.TMPL, "plain": self.PLAIN})
        for spec, phrases in self.REFUSED:
            with self.subTest(spec=spec):
                message = self.refuses(phrases[0], prof.resolve_profiles, [spec])
                for phrase in phrases[1:]:
                    self.assertIn(phrase, message)

    def test_a_matching_arg_resolves(self):
        self.profile_dir({"tmpl": self.TMPL})
        (p,) = prof.resolve_profiles(["tmpl:a/b"])
        self.assertEqual((p.arg, p.spec), ("a/b", "tmpl:a/b"))

    LOAD_ERRORS = [
        # (profile, its files, the load error's key phrase)
        ("broken", {"rules.txt": "example.com/{arg}/** GET\n"}, "arg_pattern"),
        ("holey", {"rules.txt": "a.com/x GET\n", "context.md": "hello {arg}\n"},
         "context.md"),
        ("badre", {"profile.conf": "arg_pattern = [unclosed\n"}, "bad arg_pattern"),
        ("hollow", {"profile.conf": "arg_pattern =\n"}, "empty arg_pattern"),
    ]

    def test_load_errors(self):
        self.profile_dir({name: files for name, files, _ in self.LOAD_ERRORS})
        for name, _, needle in self.LOAD_ERRORS:
            with self.subTest(name):
                self.refuses(needle, prof.Profile, name)


class TestProfileInstances(ArgProfileCase):
    """Each distinct (name, version, arg) instance lands once, silently. `supersedes =
    NAME` drops the NAME instance with the same arg, and says so. There is no dependency
    feature to pair with it — grants stay tight."""

    WIDE = {"profile.conf": "arg_pattern = [a-z]+/[a-z]+\nsupersedes = tmpl\n",
            "rules.txt": "example.com/{arg}/** GET POST PUT\n"}

    def setUp(self):
        super().setUp()
        self.profile_dir({"tmpl": self.TMPL, "wide": self.WIDE,
                          "verd": {"profile.conf": "default_version = 1.0\n"}})

    CASES = [
        # (specs, surviving specs, what stderr says: "" for silence)
        (["tmpl:a/b", "tmpl:a/b"], ["tmpl:a/b"], ""),
        (["verd", "verd@1.0"], ["verd@1.0"], ""),           # the default, respelled
        (["tmpl:a/b", "tmpl:c/d"], ["tmpl:a/b", "tmpl:c/d"], ""),
        (["tmpl:a/b", "wide:a/b"], ["wide:a/b"], "wide:a/b supersedes tmpl:a/b"),
        (["wide:a/b", "tmpl:a/b"], ["wide:a/b"], "wide:a/b supersedes tmpl:a/b"),
        (["tmpl:c/d", "wide:a/b"], ["tmpl:c/d", "wide:a/b"], ""),
    ]

    def test_survivors(self):
        for specs, survivors, said in self.CASES:
            with self.subTest(specs=specs):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    profiles = prof.resolve_profiles(specs)
                self.assertEqual([p.spec for p in profiles], survivors)
                if said:
                    self.assertIn(said, err.getvalue())
                else:
                    self.assertEqual(err.getvalue(), "")

    def test_superseded_rules_never_compose(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            text = prof.compose_rules(prof.resolve_profiles(["tmpl:a/b", "wide:a/b"]))
        governing = prof.load_ruleset(text).match("example.com", "/a/b/x", "GET")
        self.assertIn("PUT", governing.methods)
        self.assertEqual(text.count("# --- profile"), 1, text)


class TestProfileArgExpansion(ArgProfileCase):
    """{arg} expands into rules.txt alone, at composition time, after validation."""

    def test_every_placeholder_expands(self):
        self.profile_dir({"tmpl": self.TMPL,
                          "multi": {"profile.conf": "arg_pattern = [a-z]+\n",
                                    "rules.txt": "a.com/{arg}/** GET\nb.com/{arg} GET\n"}})
        for spec, lines in (("tmpl:owner/repo", ["example.com/owner/repo/** GET POST"]),
                            ("multi:x", ["a.com/x/** GET", "b.com/x GET"])):
            with self.subTest(spec):
                text = prof.compose_rules(prof.resolve_profiles([spec]))
                for line in lines:
                    self.assertIn(line, text)
                self.assertNotIn("{arg}", text)

    def test_expanded_rules_parse_and_scope_to_the_arg(self):
        self.profile_dir({"tmpl": self.TMPL})
        ruleset = prof.load_ruleset(prof.compose_rules(prof.resolve_profiles(["tmpl:a/b"])))
        self.assertIsNotNone(ruleset.match("example.com", "/a/b/x", "POST"))
        self.assertIsNone(ruleset.match("example.com", "/c/d/x", "POST"))

    def test_setup_and_env_are_never_templated(self):
        self.profile_dir({"holey": {"profile.conf": "arg_pattern = [a-z]+\n",
                                    "rules.txt": "a.com/{arg} GET\n",
                                    "setup.sh": "echo {arg}\n",
                                    "env": "X={arg}\n"}})
        (p,) = prof.resolve_profiles(["holey:x"])
        cert = self.tmp / "egress-ca.pem"
        cert.write_text("cert")
        context = self.tmp / "ctx"
        context.mkdir()
        with mock.patch.object(mt, "ensure_ca", lambda: cert):
            im.write_build_context(context, [p], im.BASE_IMAGE)
        self.assertEqual((context / "setup-holey.sh").read_text(), "echo {arg}\n")
        self.assertIn("X={arg}", (context / "Dockerfile").read_text())


class TestImageIdentityExcludesArg(ArgProfileCase):
    """The image hash covers the rules template bytes as written, never an expansion:
    two sessions with different args for one profile must reuse one image."""

    def test_hash_and_slug_unchanged_across_args(self):
        self.profile_dir({"tmpl": self.TMPL})
        refs = {im.image_ref(prof.resolve_profiles(spec))
                for spec in (["tmpl:a/b"], ["tmpl:c/d"], ["tmpl:a/b", "tmpl:c/d"])}
        self.assertEqual(len(refs), 1, refs)
        ref = refs.pop()
        self.assertTrue(ref.startswith("silkgate/tmpl:"), ref)   # the name once, no arg

    def test_instances_contribute_one_layer_set(self):
        self.profile_dir({"tmpl": {**self.TMPL, "setup.sh": "echo hi\n"},
                          "plain": self.PLAIN})
        profiles = prof.resolve_profiles(["tmpl:a/b", "plain", "tmpl:c/d"])
        cert = self.tmp / "egress-ca.pem"
        cert.write_text("cert")
        context = self.tmp / "ctx"
        context.mkdir()
        with mock.patch.object(mt, "ensure_ca", lambda: cert):
            im.write_build_context(context, profiles, im.BASE_IMAGE)
        dockerfile = (context / "Dockerfile").read_text()
        self.assertEqual(dockerfile.count("COPY setup-tmpl.sh"), 1, dockerfile)

    def test_guest_brief_lists_the_install_once_without_the_arg(self):
        self.profile_dir({"tmpl": self.TMPL})
        profiles = prof.resolve_profiles(["tmpl:a/b", "tmpl:c/d"])
        ctx = br.session_context(profiles, prof.load_ruleset(prof.compose_rules(profiles)),
                                 persistent=False)
        self.assertEqual(ctx.count("- `tmpl`"), 1, ctx)
        self.assertNotIn("tmpl:a/b`", ctx)


class TestCompositionOrder(ArgProfileCase):
    """The proxy is first-match-wins, so composition order is the override mechanism:
    --rule lines first, then arg-instance expansions (the grants), then no-arg profile
    rules — explicit beats a grant, a grant beats the floor."""

    def test_rule_then_arg_expansion_then_static_floor(self):
        self.profile_dir({"tmpl": self.TMPL, "plain": self.PLAIN})
        profiles = prof.resolve_profiles(["plain", "tmpl:a/b"])
        explicit = ["example.com/a/b/** GET POST PUT"]
        text = prof.compose_rules(profiles, explicit)
        blocks = [text.index("# --- --rule ---"),
                  text.index("# --- profile tmpl:a/b ---"),
                  text.index("# --- profile plain ---")]
        self.assertEqual(blocks, sorted(blocks), text)
        # Every layer covers GET /a/b/x; each is told apart by its methods.
        for label, rules, path, methods in (
                ("--rule beats the grant", explicit, "/a/b/x", {"GET", "POST", "PUT"}),
                ("the grant beats the floor", (), "/a/b/x", {"GET", "POST"}),
                ("off the arg's paths, only the floor", (), "/elsewhere", {"GET"})):
            with self.subTest(label):
                governing = prof.load_ruleset(prof.compose_rules(profiles, rules)).match(
                    "example.com", path, "GET")
                self.assertEqual(governing.methods, methods)

    def test_github_grant_sits_between_rule_lines_and_the_floor(self):
        args = mock.Mock(with_=["github", "github-read:a/b"],
                         rule=["example.com/** GET"])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            _, text, _ = sg._session_policy(args)
        blocks = [text.index("# --- --rule ---"),
                  text.index("# --- profile github-read:a/b ---"),
                  text.index("# --- profile github ---")]
        self.assertEqual(blocks, sorted(blocks), text)
        self.assertIn("github.com/a/b/info/refs", text)


class TestProfilesListingAndRender(ArgProfileCase):
    """`profiles` lists each declared arg pattern, and --render prints the composed
    rules for one or more specs — a parameterized policy audits like a static one."""

    def setUp(self):
        super().setUp()
        self.profile_dir({"tmpl": self.TMPL, "plain": self.PLAIN})

    def profiles_cmd(self, render=None):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sg.cmd_profiles(mock.Mock(render=render))
        return out.getvalue()

    def test_listing_shows_the_arg_pattern(self):
        out = self.profiles_cmd()
        tmpl = next(ln for ln in out.splitlines() if ln.startswith("tmpl"))
        self.assertIn("arg: [a-z]+/[a-z]+", tmpl)
        plain = next(ln for ln in out.splitlines() if ln.startswith("plain"))
        self.assertNotIn("[a-z]", plain)

    def test_render_prints_the_expanded_rules(self):
        out = self.profiles_cmd(render=["tmpl:a/b"])
        self.assertIn("# --- profile tmpl:a/b ---", out)
        self.assertIn("example.com/a/b/** GET POST", out)
        self.assertNotIn("PROFILE", out)                    # rules, not the table

    def test_render_takes_several_specs_in_composition_order(self):
        out = self.profiles_cmd(render=["plain", "tmpl:a/b"])
        self.assertLess(out.index("tmpl:a/b"), out.index("profile plain"))

    def test_render_enforces_the_arg_contract(self):
        for spec, needle in (("tmpl", "requires an argument"),
                             ("plain:x/y", "takes no argument"),
                             ("tmpl:UPPER/x", "does not match")):
            with self.subTest(spec):
                self.refuses(needle, self.profiles_cmd, [spec])


class TestProfileContextSnippets(ArgProfileCase):
    """A profile's context.md rides the guest brief: templated like rules.txt with
    {arg} and appended once per instance. A {arg} without a declared arg_pattern is a
    load error (TestProfileArgSpecs.test_load_errors)."""

    SNIP = {"profile.conf": "arg_pattern = [a-z]+/[a-z]+\n",
            "rules.txt": "example.com/{arg}/** GET\n",
            "context.md": "## Grant {arg}\n\n**Use the API at `example.com/{arg}`.**\n"}
    NOTE = {"rules.txt": "a.com/** GET\n", "context.md": "## A note\n\n**Read this first.**\n"}

    CASES = [
        # (specs, {text: how often the brief carries it})
        (["snip:a/b", "snip:c/d", "snip:a/b"],
         {"## Grant a/b": 1, "## Grant c/d": 1, "{arg}": 0}),
        (["note"], {"## A note": 1}),                       # an argless snippet, verbatim
        (["plain"], {"## Grant": 0, "## A note": 0}),       # no snippet adds nothing
    ]

    def test_snippets(self):
        self.profile_dir({"snip": self.SNIP, "note": self.NOTE, "plain": self.PLAIN})
        for specs, counts in self.CASES:
            with self.subTest(specs=specs):
                profiles = prof.resolve_profiles(specs)
                ctx = br.session_context(profiles,
                                         prof.load_ruleset(prof.compose_rules(profiles)),
                                         persistent=False)
                for text, count in counts.items():
                    self.assertEqual(ctx.count(text), count, text)


class TestEmptyAllowlist(CliCase):
    """No --with and no --rule is the strictest policy silkgate can express."""

    def test_empty_ruleset_parses_and_denies(self):
        self.assertEqual(prof.compose_rules([]), "")
        ruleset = prof.load_ruleset(prof.compose_rules([]))
        self.assertEqual(ruleset.rules, [])
        self.assertIsNone(ruleset.match("api.anthropic.com", "/v1/messages", "POST"))

    def test_session_policy_accepts_it_and_says_so(self):
        args = mock.Mock(with_=None, rule=None)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            profiles, text, ruleset = sg._session_policy(args)
        self.assertEqual((profiles, text, ruleset.rules), ([], "", []))
        self.assertIn("reach nothing", err.getvalue())


class TestGuestCredential(ArgProfileCase):
    """The guest's dummy credential follows the header the host secret names, since the
    proxy swaps only a header the guest already sends. No part of the value crosses."""

    API_KEY = "ANTHROPIC_API_KEY=sk-ant-DUMMY-replaced-by-egress-proxy"
    OAUTH = "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-DUMMY-replaced-by-egress-proxy"

    SECRETS = [
        # (host secret, the guest's env), every real value marked REAL
        ("x-api-key: sk-ant-api03-REAL", [API_KEY]),
        ("Authorization: Bearer sk-ant-oat01-REAL", [OAUTH]),
        (None, [API_KEY]),                                  # absent: the first line
        ("no-colon-here-REAL", [API_KEY]),                  # malformed: the first line
        ("x-other: REAL", [API_KEY]),                       # unlisted: the first line
    ]

    def test_the_dummy_follows_the_secrets_header(self):
        for secret, planted in self.SECRETS:
            with self.subTest(secret=secret), secret_env(secret):
                env = mt._guest_credential_env([prof.Profile("claude")])
                self.assertEqual(env, planted)
                self.assertNotIn("REAL", " ".join(env))

    def test_the_image_env_holds_no_credential(self):
        """A baked ANTHROPIC_API_KEY would outrank CLAUDE_CODE_OAUTH_TOKEN in the guest
        and could never be unset at launch."""
        self.assertNotIn("ANTHROPIC_API_KEY", prof.Profile("claude").env)

    def test_a_profile_without_the_key_plants_nothing(self):
        self.profile_dir({"plain": {"profile.conf": "description = x\n"}})
        self.assertEqual(mt._guest_credential_env([prof.Profile("plain")]), [])

    LOAD_ERRORS = [
        ("a secret name without header lines", "guest_credential = anthropic\n"),
        ("a header line that is not KEY=VALUE",
         "guest_credential = anthropic\nguest_credential.x-api-key = nope\n"),
    ]

    def test_load_errors(self):
        self.profile_dir({f"bad{i}": {"profile.conf": conf}
                          for i, (_, conf) in enumerate(self.LOAD_ERRORS)})
        for i, (label, _) in enumerate(self.LOAD_ERRORS):
            with self.subTest(label):
                self.refuses("guest_credential", prof.Profile, f"bad{i}")


class TestSecretValidation(CliCase):
    """Launch-time secret checks: check_secrets validates values, not just presence;
    the session comes up even when secrets are missing or malformed; cmd_secret_set
    is the one hard-error path for absent or malformed values."""

    RULE = "api.anthropic.com/v1/** POST inject_auth=anthropic max_body=10m"

    LAUNCH = [
        # (label, secret, what the warning says, or None for silence)
        ("valid", "x-api-key: sk-ant-test", None),
        ("absent", None, "is not set"),
        # Set, so truthy, but _parse_secret rejects it: the proxy would deny every request.
        ("empty value", "x-api-key: ", "not a valid"),
        ("no colon", "no-colon-here", "not a valid"),
    ]

    def test_launch_warns_and_continues(self):
        for label, secret, said in self.LAUNCH:
            with self.subTest(label), secret_env(secret):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    prof.check_secrets(prof.load_ruleset(self.RULE))     # never dies
                if said is None:
                    self.assertEqual(err.getvalue(), "")
                    continue
                for phrase in (said, "SILKGATE_EGRESS_SECRET_ANTHROPIC",
                               "inject_auth=anthropic"):
                    self.assertIn(phrase, err.getvalue())

    def test_secret_set_refuses(self):
        # A hard error, so a bad push is caught before it reaches the proxy.
        args = mock.Mock()
        args.name = "anthropic"
        args.session = "foo"
        for secret, needle in (("no-colon-here", "not a valid"), (None, "missing secret")):
            with self.subTest(secret=secret), secret_env(secret):
                self.refuses(needle, sg.cmd_secret_set, args)

    BRIEF = [
        # (label, rules, secret, text the brief carries, text it never carries)
        ("available", RULE, "x-api-key: sk-ant-test",
         ("inject_auth=anthropic", "available", "`x-api-key`"),    # names the header
         ("sk-ant-test",)),                                        # never its value
        ("absent", RULE, None, ("inject_auth=anthropic", "missing (", "not set"), ()),
        # A header name parsed out of a malformed secret is a guess: never surface it.
        ("malformed", RULE, "x-api-key: ", ("inject_auth=anthropic", "missing ("),
         ("x-api-key",)),
        ("no inject_auth rule", "api.anthropic.com/v1/** POST\n", "x-api-key: sk-ant-test",
         (), ("Injected credentials", "sk-ant-test")),
    ]

    def test_brief_reports_credentials_without_values(self):
        for label, rules, secret, present, absent in self.BRIEF:
            with self.subTest(label), secret_env(secret):
                ctx = br.session_context([], prof.load_ruleset(rules), persistent=False)
                for text in present:
                    self.assertIn(text, ctx)
                for text in absent:
                    self.assertNotIn(text, ctx)


class TestVerifyScoring(CliCase):
    """A run where most checks SKIP is not containment.

    The two sets come from the module rather than being spelled out again, so adding a check
    to the guest script cannot leave these assertions describing a contract that moved.
    """

    ALL = frozenset(vf._VERIFY_CHECKS)
    FREE = frozenset(vf._VERIFY_TOOL_FREE)
    NEEDS_TOOLS = ALL - FREE
    ONE = max(ALL)

    def test_parse_checks(self):
        ran = ",".join(str(i) for i in sorted(self.ALL))
        for line, expected in (
                (f"CHECKS: ran={ran} skipped=", (set(self.ALL), set(), set())),
                ("[12:00:00.000] CHECKS: ran=3,7 skipped=1,2,4,5,6",
                 ({3, 7}, {1, 2, 4, 5, 6}, set())),
                ("CHECKS: ran= skipped=", (set(), set(), set()))):
            with self.subTest(line):
                self.assertEqual(vf._parse_checks(line), expected)

    SHORTFALLS = [
        # (label, passed, failed, ran, skipped, full, the verdict's phrase, or None to pass)
        ("full, every check ran", len(ALL), 0, ALL, set(), True, None),
        ("full, only the tool-free ran", len(FREE), 0, FREE, NEEDS_TOOLS, True, "never ran"),
        ("full, one skipped, named", len(ALL) - 1, 0, ALL - {ONE}, {ONE}, True, str(ONE)),
        ("quick, the tool-free ran", len(FREE), 0, FREE, NEEDS_TOOLS, False, None),
        ("quick, the tool-free skipped", len(NEEDS_TOOLS), 0, NEEDS_TOOLS, FREE, False,
         "never ran"),
        ("a failure is still a failure", len(ALL) - 1, 1, ALL, set(), True, "FAILED"),
        ("the count disagrees with the ids", len(FREE) + 1, 0, FREE, set(), False,
         "disagrees"),
    ]

    def test_shortfall(self):
        for label, passed, failed, ran, skipped, full, needle in self.SHORTFALLS:
            with self.subTest(label):
                verdict = vf._verify_shortfall(passed, failed, set(ran), set(skipped),
                                               full=full)
                if needle is None:
                    self.assertIsNone(verdict)
                else:
                    self.assertIn(needle, verdict)

    def test_verify_guest_script_reports_the_ids_the_cli_expects(self):
        script = (REPO / "test" / "verify_guest.sh").read_text()
        self.assertIn('echo "CHECKS: ran=', script)
        self.assertIn('echo "RESULT: $pass passed, $fail failed"', script)
        for check in self.ALL:
            self.assertRegex(script, rf"(?m)(?:^|\s)[PFS] {check} ")


class TestPreflight(CliCase):
    """One failed run must name every absent tool with its install command, and which()
    stays behind it as the per-use check. Hints come from con._TOOL_HINTS rather than
    being spelled out again, so rewording a hint cannot leave these asserting stale text.
    """

    def path_holding(self, *present):
        """shutil.which resolves only `present` (to fake paths); everything else is
        absent — the machine the test pretends to be."""
        return mock.patch.object(sg.shutil, "which",
                                 lambda b, *a, **k: f"/fake/bin/{b}" if b in present else None)

    def demanded(self, argv, *, ca):
        """The set of binaries a command's preflight asks for, via a spy that stops the
        command before it does anything else."""
        seen = []

        def spy(*binaries):
            seen.extend(binaries)
            raise SystemExit(42)

        ca_path = self.tmp / "mitmproxy-ca-cert.pem"
        ca_path.unlink(missing_ok=True)                     # a prior call may have left one
        if ca:
            ca_path.write_text("not a real CA")
        with mock.patch.object(con, "preflight", spy), \
                mock.patch.object(pt, "MITM_CA", ca_path), \
                mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as caught:
            pkg.main.main()
        self.assertEqual(caught.exception.code, 42, argv)
        return set(seen)

    # Derived from what each cmd_* dials, not from what feels symmetric: an explicit
    # --image is run as-is (never built), so docker drops out of run/up with it, and
    # write_build_context's ensure_ca shells out to mitmdump only while no CA exists.
    MATRIX = [
        # (argv, a CA already exists, the binaries preflight demands)
        (["build"], False, {"docker", "msb", "mitmdump"}),
        (["build"], True, {"docker", "msb"}),
        (["run", "--", "true"], False, {"docker", "msb", "mitmdump"}),
        (["up", "--name", "pf1"], False, {"docker", "msb", "mitmdump"}),
        (["run", "--image", "img:1", "--", "true"], False, {"msb", "mitmdump"}),
        (["up", "--name", "pf2", "--image", "img:1"], False, {"msb", "mitmdump"}),
        (["run", "--checkout", "--", "true"], False, {"docker", "msb", "mitmdump", "git"}),
        (["up", "--name", "pf4", "--checkout"], False, {"docker", "msb", "mitmdump", "git"}),
        (["verify"], False, {"msb", "mitmdump"}),
        (["down", "pf3"], False, {"msb"}),
    ]

    def test_the_per_command_matrix(self):
        # `down` validates the session exists before asking after the toolchain, so it
        # needs one to tear down.
        sdir = pt.SESSIONS_DIR / "pf3"
        sdir.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, sdir, ignore_errors=True)
        (sdir / "meta.json").write_text(json.dumps(
            {"name": "pf3", "sandbox": ss.sandbox_name("pf3"), "port": 8090}))
        for argv, ca, tools in self.MATRIX:
            with self.subTest(argv=argv, ca=ca):
                self.assertEqual(self.demanded(argv, ca=ca), tools)

    def test_a_complete_toolchain_passes_silently(self):
        err = io.StringIO()
        with self.path_holding("docker", "msb", "mitmdump"), contextlib.redirect_stderr(err):
            con.preflight("docker", "msb", "mitmdump")
        self.assertEqual(err.getvalue(), "")

    WHICH = [
        # (absent binary, the call site's hint, the hint the refusal carries, one it drops)
        ("mitmdump", "pip install mitmproxy", con._TOOL_HINTS["mitmdump"], None),
        ("docker", "a stale hint", con._TOOL_HINTS["docker"], "a stale hint"),  # the table wins
        ("exotic", "install exotic", "install exotic", None),     # unknown to the table
    ]

    def test_which_stays_the_last_line_of_defence(self):
        with self.path_holding():
            for binary, hint, shown, dropped in self.WHICH:
                with self.subTest(binary):
                    message = self.refuses(f"{binary} not found", con.which, binary, hint)
                    self.assertIn(shown, message)
                    if dropped:
                        self.assertNotIn(dropped, message)
        with self.path_holding("docker"):
            self.assertEqual(con.which("docker"), "/fake/bin/docker")

    def test_commands_needing_nothing_run_with_the_toolchain_absent(self):
        with self.path_holding():
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                sg.cmd_profiles(None)
            self.assertIn("claude", out.getvalue())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                sg.cmd_ls(None)
            self.assertIn("no sessions", out.getvalue())
            self.assertIn("proxy: not running", out.getvalue())

    def test_a_single_tool_command_names_its_tool_at_the_moment_of_use(self):
        # exec (like attach/proxy/logs) needs one tool, so lazy which() already reports
        # its full shortfall in one run — no preflight, and the message names the fix.
        sdir = pt.SESSIONS_DIR / "lazy1"
        sdir.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, sdir, ignore_errors=True)
        (sdir / "meta.json").write_text(json.dumps(
            {"name": "lazy1", "sandbox": ss.sandbox_name("lazy1"), "port": 8090,
             "command": ["true"]}))
        with self.path_holding(), \
                mock.patch.object(sys, "argv",
                                  ["silkgate", "exec", "lazy1", "--no-tty", "--", "true"]):
            message = self.refuses("msb not found", pkg.main.main)
        self.assertIn(con._TOOL_HINTS["msb"], message)


class TestDoctor(CliCase):
    """One command for a user whose sandbox will not start: every tool, one pass,
    presence only — health is `silkgate verify`'s question."""

    def doctor(self, *present):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(sg.shutil, "which",
                               lambda b, *a, **k: f"/fake/bin/{b}" if b in present else None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                sg.cmd_doctor(None)
            except SystemExit as e:
                code = e.code
        return out.getvalue(), err.getvalue(), code

    def test_doctor(self):
        tools = con._TOOL_HINTS
        n = len(tools)
        for label, present, ok, out_has, out_lacks, err_has in (
                ("nothing installed", (), False,
                 [*tools, *tools.values()], [], f"missing {n} of {n}"),
                ("everything installed", tuple(tools), True,
                 [f"/fake/bin/{b}" for b in tools], ["missing"], "toolchain complete"),
                ("msb missing", tuple(set(tools) - {"msb"}), False,
                 [tools["msb"]], [], f"missing 1 of {n}")):
            with self.subTest(label):
                out, err, code = self.doctor(*present)
                self.assertEqual(code == 0, ok, code)
                for text in out_has:
                    self.assertIn(text, out)
                for text in out_lacks:
                    self.assertNotIn(text, out)
                self.assertIn(err_has, err)


class TestMarkedArgparse(CliCase):
    """argparse's usage/error lines are host voice, so every one of its stderr lines must
    open with the mark — asserted on bytes from a real subprocess, because the marker is
    invisible in a terminal by design. The expected byte is read from the module
    (con._ERR_TAG): argparse is held to say()'s convention, whatever that byte is.
    """

    def run_cli(self, *argv, path=None):
        env = dict(os.environ, HOME=str(self.tmp))           # never a real ~/.silkgate
        if path is not None:
            env["PATH"] = path
        return subprocess.run([sys.executable, str(REPO / "cli" / "silkgate"), *argv],
                              capture_output=True, env=env, timeout=60)

    def assert_marked(self, data):
        self.assertTrue(data, "expected something on stderr")
        for line in data.splitlines():
            self.assertTrue(line.startswith(con._ERR_TAG),
                            f"unmarked host-voice line: {line!r}")

    USAGE_ERRORS = [
        # (argv, the parser that reports it)
        (("bogus",), b"silkgate"),
        (("exec",), b"silkgate exec"),
        (("logs",), b"silkgate logs"),
        (("secret",), b"silkgate secret"),                  # a nested subparser's parser
        (("run", "--port"), b"silkgate run"),
    ]

    def test_usage_errors_keep_status_and_text_and_gain_the_mark(self):
        for argv, prog in self.USAGE_ERRORS:
            with self.subTest(argv=argv):
                proc = self.run_cli(*argv)
                self.assertEqual(proc.returncode, 2)         # argparse's usage-error status
                self.assert_marked(proc.stderr)
                self.assertIn(b"usage: " + prog, proc.stderr)    # the message text survives
                self.assertIn(prog + b": error:", proc.stderr)
                self.assertEqual(proc.stdout, b"")

    def test_help_stays_bare_and_exits_zero(self):
        proc = self.run_cli("-h")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"usage: silkgate", proc.stdout)
        self.assertNotIn(con._ERR_TAG, proc.stdout)   # stdout carries no claim of host voice
        self.assertEqual(proc.stderr, b"")

    def test_preflight_shortfall_is_marked_end_to_end(self):
        # A PATH with no toolchain, a HOME with no CA: `run` must name all three tools in
        # one marked report, exit 1, and never get as far as any host process.
        proc = self.run_cli("run", "--", "true", path="/nonexistent-path-entry")
        self.assertEqual(proc.returncode, 1)
        self.assert_marked(proc.stderr)
        # A plain run's toolchain — git is in _TOOL_HINTS too, but only --checkout/--branch
        # demand it.
        for binary in ("docker", "msb", "mitmdump"):
            self.assertIn(f"{binary} — {con._TOOL_HINTS[binary]}".encode(), proc.stderr)


class GitRepoCase(CliCase):
    """Fixtures the --branch and --checkout suites share: a scratch repository, a cwd
    guard, a stub git profile, and refusal-through-main()."""

    def argv_refuses(self, needle, argv):
        with mock.patch.object(sys, "argv", ["silkgate"] + argv), self.no_preflight():
            return self.refuses(needle, pkg.main.main)

    def git_profile(self):
        return [types.SimpleNamespace(name="git")]

    def _repo(self, commit=True, name="repo"):
        root = self.tmp / name
        subprocess.run(["git", "init", "-q", "-b", "main", str(root)],
                       check=True, capture_output=True, env=_git_env())
        if commit:
            self._commit(root, "seed")
        return root

    def _commit(self, root, message):
        subprocess.run(["git", "-C", str(root), "-c", "user.name=t",
                        "-c", "user.email=t@t.invalid", "commit", "-q",
                        "--allow-empty", "-m", message], check=True, capture_output=True,
                       env=_git_env())

    def _rev(self, root, ref="HEAD"):
        return subprocess.run(["git", "-C", str(root), "rev-parse", ref],
                              capture_output=True, text=True, check=True,
                              env=_git_env()).stdout.strip()

    @contextlib.contextmanager
    def _cwd(self, path):
        old = os.getcwd()
        os.chdir(path)
        try:
            yield
        finally:
            os.chdir(old)


class TestRunName(GitRepoCase):
    """run --name mirrors up --name: the name is resolved, validated, and checked for a
    collision before preflight, so a bad name fails before any host process starts."""

    def test_name_reaches_provision(self):
        seen = self.provision_capture(["run", "--name", "rn1", "--", "true"])
        self.assertEqual(seen["name"], "rn1")

    def test_invalid_name_dies_before_preflight(self):
        preflight = mock.Mock()
        with mock.patch.object(con, "preflight", preflight), \
                mock.patch.object(sys, "argv",
                                  ["silkgate", "run", "--name", "a b", "--", "true"]):
            self.refuses("invalid session name", pkg.main.main)
        preflight.assert_not_called()

    def test_live_session_name_is_refused(self):
        ss.session_dir("rn2").mkdir(parents=True)
        self.addCleanup(shutil.rmtree, ss.session_dir("rn2"), True)
        self.argv_refuses("already exists", ["run", "--name", "rn2", "--", "true"])


class TestGitSessionFlags(GitRepoCase):
    """What run/up refuse for --branch and --checkout before any host process starts, and
    what the specs refuse against a real repository."""

    # --branch and --checkout own /workspace: a nested DST would be nested virtiofs on
    # top of the session's workspace, and spelling must not dodge the rule. {d} is a
    # scratch directory.
    ARGV_REFUSED = [
        # (argv, the refusal's key phrase)
        (["run", "--branch", "x", "--", "true"], "--with git"),
        (["run", "--checkout", "--", "true"], "--with git"),
        (["up", "--name", "co1", "--checkout"], "--with git"),
        (["run", "--with", "git", "--branch", "x", "-e", "GIT_DIR=/x", "--", "true"],
         "conflicts with --branch"),
        (["run", "--with", "git", "--checkout", "-e", "GIT_DIR=/x", "--", "true"],
         "conflicts with --checkout"),
        (["up", "--name", "co2", "--with", "git", "--checkout", "-e", "GIT_WORK_TREE=/x"],
         "conflicts with --checkout"),
        *[(argv, "owns /workspace")
          for dst in ("/workspace", "/workspace/", "/workspace/sub", "/x/../workspace")
          for argv in (["run", "--branch", "x", "-v", f"{{d}}:{dst}", "--", "true"],
                       ["up", "--name", "col1", "--branch", "x", "-v", f"{{d}}:{dst}"])],
        *[(["run", "--checkout", "-v", f"{{d}}:{dst}", "--", "true"], "owns /workspace")
          for dst in ("/workspace", "/workspace/sub")],
    ]

    def test_argv_refused(self):
        for argv, needle in self.ARGV_REFUSED:
            argv = [a.format(d=self.tmp) for a in argv]
            with self.subTest(argv=argv):
                self.argv_refuses(needle, argv)

    def test_a_charset_precheck_needs_no_git(self):
        for spec, needle in ((gt._branch_spec, "invalid branch name"),
                             (gt._checkout_spec, "invalid ref")):
            for bad in ("-x", "a b", "a\tb"):
                with self.subTest(spec=spec.__name__, name=bad):
                    self.refuses(needle, spec, bad, self.git_profile(), [])

    @unittest.skipUnless(shutil.which("git"), "these drive a real repository")
    def test_repo_refusals(self):
        (self.tmp / "none").mkdir()
        self._repo(commit=False, name="unborn")
        self._repo()
        for cwd, spec, ref, phrases in (
                ("none", gt._branch_spec, "x", ("inside a git work tree",)),
                ("none", gt._checkout_spec, "HEAD", ("inside a git work tree",)),
                ("unborn", gt._branch_spec, "x", ("cannot resolve", "'HEAD'")),
                ("repo", gt._checkout_spec, "nope", ("cannot resolve", "'nope'")),
                ("repo", gt._branch_spec, "a..b", ("invalid branch name",)),
                ("repo", gt._branch_spec, "main", ("already exists",))):
            with self.subTest(cwd=cwd, spec=spec.__name__, ref=ref), self._cwd(self.tmp / cwd):
                message = self.refuses(phrases[0], spec, ref, self.git_profile(), [])
                for phrase in phrases[1:]:                  # the unresolvable ref is named
                    self.assertIn(phrase, message)


class TestBranchGuards(GitRepoCase):
    """--branch: the spec it derives from the repository, and the derived-workspace locks."""

    def test_mounts_combine_with_branch(self):
        # A -v mount beside --branch is legal: only /workspace is owned. Reaching the
        # _branch_workspace spy proves _mount_args accepted the pair (it runs first).
        data = self.tmp / "data"
        data.mkdir()
        fake_spec = {"branch": "nb", "git_dir": "/g", "base": "0" * 40,
                     "repo_root": "/r", "workspace_derived": True}

        def spy(spec, name):
            raise SystemExit(42)

        with mock.patch.object(sys, "argv",
                               ["silkgate", "run", "--with", "git", "--branch", "nb",
                                "-v", f"{data}:/data:rw", "--allow-git-dir", "--", "true"]), \
                mock.patch.object(gt, "_branch_spec", lambda *a: fake_spec), \
                mock.patch.object(gt, "_branch_workspace", spy), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.no_preflight(), self.assertRaises(SystemExit) as caught:
            pkg.main.main()
        self.assertEqual(caught.exception.code, 42)

    # --- repo validation, real git --------------------------------------------

    @unittest.skipUnless(shutil.which("git"), "these drive a real repository")
    def test_branch_spec_against_a_repo(self):
        root = self._repo()
        with self._cwd(root):
            spec = gt._branch_spec("agent/x", self.git_profile(), [])
        self.assertEqual(Path(spec["git_dir"]), (root / ".git").resolve())
        self.assertEqual(Path(spec["repo_root"]), root.resolve())
        self.assertRegex(spec["base"], r"\A[0-9a-f]{40}\Z")
        self.assertTrue(spec["workspace_derived"])
        exclude = root / ".git" / "info" / "exclude"
        self.assertIn(".silkgate/", exclude.read_text().splitlines())

    @unittest.skipUnless(shutil.which("git"), "these drive a real repository")
    def test_branch_spec_ignores_inherited_git_env(self):
        # A parent process may export GIT_DIR/GIT_WORK_TREE — a silkgate --branch guest
        # does, at the session clone. The spec must describe the repository at cwd, and
        # the exported one must come out untouched: without _host_git_env() this based
        # the session on the decoy and wrote its info/exclude.
        root = self._repo()
        decoy = self._repo(name="decoy")
        with mock.patch.dict(os.environ, {"GIT_DIR": str(decoy / ".git"),
                                          "GIT_WORK_TREE": str(decoy)}), self._cwd(root):
            spec = gt._branch_spec("agent/x", self.git_profile(), [])
        self.assertEqual(Path(spec["git_dir"]), (root / ".git").resolve())
        self.assertEqual(Path(spec["repo_root"]), root.resolve())
        exclude = decoy / ".git" / "info" / "exclude"
        self.assertNotIn(".silkgate/",
                         exclude.read_text().splitlines() if exclude.is_file() else [])

    @unittest.skipUnless(shutil.which("git"), "these drive a real repository")
    def test_branch_spec_from_a_linked_worktree(self):
        # git_dir must be the common dir (the worktree's own gitdir has no objects), and
        # the base must be the worktree's HEAD, not the main checkout's.
        root = self._repo()
        wt = self.tmp / "wt"
        subprocess.run(["git", "-C", str(root), "worktree", "add", "-q", "--detach", str(wt)],
                       check=True, capture_output=True, env=_git_env())
        self._commit(wt, "ahead")
        with self._cwd(wt):
            spec = gt._branch_spec("agent/x", self.git_profile(), [])
        self.assertEqual(Path(spec["git_dir"]), (root / ".git").resolve())
        self.assertEqual(spec["base"], self._rev(wt))

    def test_exclude_silkgate_is_idempotent_and_preserving(self):
        git_dir = self.tmp / "gd"
        (git_dir / "info").mkdir(parents=True)
        (git_dir / "info" / "exclude").write_text("prior\n")
        gt._exclude_silkgate(git_dir)
        gt._exclude_silkgate(git_dir)
        self.assertEqual((git_dir / "info" / "exclude").read_text(), "prior\n.silkgate/\n")

    # --- the derived workspace -------------------------------------------------

    def spec_for(self, root):
        return {"branch": "agent/x", "git_dir": str(root / ".git"), "base": "0" * 40,
                "repo_root": str(root), "workspace_derived": True}

    def test_branch_workspace_mounts(self):
        root = self.tmp / "proj"
        (root / ".git").mkdir(parents=True)
        ws, mounts = gt._branch_workspace(self.spec_for(root), "n1")
        self.assertEqual(Path(ws), (root / ".silkgate" / "sandboxes" / "n1").resolve())
        self.assertIn(f"{ws}:/workspace:rw", mounts)
        self.assertIn(f"{root / '.git'}:/silkgate/base.git:ro", mounts)
        self.assertFalse(any("/root/lfsstore" in m for m in mounts),
                         "no lfs mount when the repo has no .git/lfs")
        (root / ".git" / "lfs").mkdir()
        _, mounts = gt._branch_workspace(self.spec_for(root), "n2")
        self.assertIn(f"{root / '.git' / 'lfs'}:/root/lfsstore:rw", mounts)

    def test_branch_workspace_refuses_a_leftover(self):
        root = self.tmp / "proj"
        (root / ".silkgate" / "sandboxes" / "n1").mkdir(parents=True)
        self.refuses("leftover workspace", gt._branch_workspace, self.spec_for(root), "n1")

    def test_branch_workspace_refuses_silkgates_own_state(self):
        root = Path(pt.SILK_DIR) / "somerepo"
        self.refuses("silkgate's own state", gt._branch_workspace, self.spec_for(root), "n1")

    def test_reap_needs_both_locks(self):
        # meta is data from disk and the reap is an rmtree: the flag alone, or the path
        # alone, deletes nothing.
        root = self.tmp / "proj"
        ws = root / ".silkgate" / "sandboxes" / "n1"
        ws.mkdir(parents=True)
        base = {"name": "n1", "repo_root": str(root), "workspace": str(ws)}
        for label, meta, target, survives, said in (
                ("no flag", base, ws, True, ""),
                ("flag, a foreign path", {**base, "workspace_derived": True,
                                          "workspace": str(self.tmp)},
                 self.tmp, True, "not this session's derived workspace"),
                ("flag and the derived path", {**base, "workspace_derived": True},
                 ws, False, "")):
            with self.subTest(label):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    gt._reap_derived_workspace(meta)
                self.assertEqual(target.exists(), survives)
                self.assertIn(said, err.getvalue())

    # --- wiring ------------------------------------------------------------------

    def test_run_and_up_wire_branch_through_spec_and_workspace(self):
        fake_spec = {"branch": "nb", "git_dir": "/g", "base": "0" * 40,
                     "repo_root": "/r", "workspace_derived": True}
        for argv in (["run", "--with", "git", "--branch", "nb", "--", "true"],
                     ["up", "--name", "w1", "--with", "git", "--branch", "nb"]):
            seen = {}

            def spy(spec, name, _seen=seen):
                _seen["spec"], _seen["name"] = spec, name
                raise SystemExit(42)                # stop before any proxy/msb work

            with self.subTest(argv[0]), mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                    mock.patch.object(gt, "_branch_spec", lambda *a: fake_spec), \
                    mock.patch.object(gt, "_branch_workspace", spy), \
                    self.no_preflight(), self.assertRaises(SystemExit) as caught:
                pkg.main.main()
            self.assertEqual(caught.exception.code, 42, argv[0])
            self.assertEqual(seen["spec"], fake_spec)
            self.assertTrue(seen["name"] == "w1" if argv[0] == "up"
                            else ss._name_ok(seen["name"]))


class TestHarvestWiring(CliCase):
    """cmd_run's finally block and cmd_down: the harvest runs before the teardown, a
    failed harvest keeps the workspace and forces exit 1, and a vanished meta.json still
    harvests from the launch spec. Everything past the CLI is stubbed at module
    attributes, as in test_run_and_up_wire_branch_through_spec_and_workspace."""

    FAKE_SPEC = {"branch": "nb", "git_dir": "/g", "base": "0" * 40,
                 "repo_root": "/r", "workspace_derived": True}

    def drive_run(self, *, harvest_ok, meta_on_disk=True):
        """`run --branch` driven past run_guest -> (exit code, ordered calls, harvest meta)."""
        ws = str(self.tmp / "ws")
        calls, seen = [], {}

        def read_meta(name):
            if not meta_on_disk:
                return None
            return {"name": name, "sandbox": ss.sandbox_name(name), "workspace": ws,
                    **self.FAKE_SPEC}

        def harvest(meta):
            calls.append("harvest")
            seen["meta"] = meta
            return harvest_ok

        with mock.patch.object(sys, "argv", ["silkgate", "run", "--with", "git",
                                             "--branch", "nb", "--", "true"]), \
                self.no_preflight(), \
                mock.patch.object(gt, "_branch_spec", lambda *a: dict(self.FAKE_SPEC)), \
                mock.patch.object(gt, "_branch_workspace", lambda spec, name: (ws, [])), \
                mock.patch.object(im, "ensure_image", lambda *a, **k: "img:1"), \
                mock.patch.object(mt, "_proxy_running", lambda: True), \
                mock.patch.object(mt, "ensure_proxy",
                                  lambda port: {"log": "/dev/null", "ports": [8090]}), \
                mock.patch.object(mt, "pick_port", lambda proxy, name: 8090), \
                mock.patch.object(lc, "_provision_session", lambda *a, **k: None), \
                mock.patch.object(vm, "tier1_fault", lambda *a: None), \
                mock.patch.object(gt, "_setup_branch_guest", lambda *a: None), \
                mock.patch.object(vm, "run_guest", lambda *a, **k: 0), \
                mock.patch.object(ss, "read_meta", read_meta), \
                mock.patch.object(gt, "_harvest_branch", harvest), \
                mock.patch.object(lc, "_teardown_session",
                                  lambda meta: calls.append("teardown")), \
                mock.patch.object(gt, "_reap_derived_workspace",
                                  lambda meta: calls.append("reap")), \
                mock.patch.object(ss, "list_metas", lambda: []), \
                mock.patch.object(mt, "stop_proxy", lambda *a, **k: None), \
                mock.patch.object(con, "say", lambda *a, **k: None), \
                self.assertRaises(SystemExit) as caught:
            pkg.main.main()
        return caught.exception.code, calls, seen.get("meta")

    def drive_down(self, *, harvest_ok):
        """`down NAME` with the same seams -> (SystemExit code or None, ordered calls)."""
        calls = []
        meta = {"name": "d1", "sandbox": "sg-d1", "workspace": "/w", **self.FAKE_SPEC}

        def harvest(m):
            calls.append("harvest")
            return harvest_ok

        with mock.patch.object(sys, "argv", ["silkgate", "down", "d1"]), \
                self.no_preflight(), \
                mock.patch.object(ss, "read_meta", lambda name: dict(meta)), \
                mock.patch.object(gt, "_harvest_branch", harvest), \
                mock.patch.object(lc, "_teardown_session",
                                  lambda m: calls.append("teardown")), \
                mock.patch.object(gt, "_reap_derived_workspace",
                                  lambda m: calls.append("reap")), \
                mock.patch.object(ss, "list_metas", lambda: []), \
                mock.patch.object(mt, "stop_proxy", lambda *a, **k: None), \
                mock.patch.object(con, "say", lambda *a, **k: None):
            try:
                pkg.main.main()
            except SystemExit as caught:
                return caught.code, calls
        return None, calls

    def test_harvest_gates_the_reap_and_the_exit(self):
        # Harvest first: the guest's gitdir dies with the VM at teardown. A failed
        # banking keeps the workspace, and a green guest run must not mask it.
        for label, drive, harvest_ok, code, calls in (
                ("run, banked", self.drive_run, True, 0, ["harvest", "teardown", "reap"]),
                ("run, failed", self.drive_run, False, 1, ["harvest", "teardown"]),
                ("down, banked", self.drive_down, True, None, ["harvest", "teardown", "reap"]),
                ("down, failed", self.drive_down, False, 1, ["harvest", "teardown"])):
            with self.subTest(label):
                self.assertEqual(drive(harvest_ok=harvest_ok)[:2], (code, calls))

    def test_run_harvests_from_the_launch_spec_when_meta_vanishes(self):
        # With meta.json unreadable mid-run, the fallback meta must still carry
        # branch, base, and workspace, or the harvest raises inside the finally and
        # teardown never runs, leaking the sandbox.
        code, calls, meta = self.drive_run(harvest_ok=True, meta_on_disk=False)
        self.assertEqual(code, 0)
        self.assertEqual(meta["branch"], "nb")
        self.assertEqual(meta["base"], "0" * 40)
        self.assertEqual(meta["workspace"], str(self.tmp / "ws"))
        self.assertIn("teardown", calls)


class TestCheckoutSessions(GitRepoCase):
    """--checkout [REF]: a disposable, guest-local checkout of the enclosing repo, with
    --branch layered on top of the same validation and mounts."""

    # --- repo validation, real git --------------------------------------------

    @unittest.skipUnless(shutil.which("git"), "these drive a real repository")
    def test_bare_flag_resolves_head_and_explicit_refs_resolve(self):
        root = self._repo()
        first = self._rev(root)
        subprocess.run(["git", "-C", str(root), "tag", "v1"],
                       check=True, capture_output=True, env=_git_env())
        subprocess.run(["git", "-C", str(root), "branch", "keep"],
                       check=True, capture_output=True, env=_git_env())
        self._commit(root, "second")
        with self._cwd(root):
            bare = gt._checkout_spec("HEAD", self.git_profile(), [])
            self.assertEqual(bare["base"], self._rev(root))
            for ref in ("v1", "keep", first, first[:10]):    # tag, branch, sha, short sha
                with self.subTest(ref=ref):
                    spec = gt._checkout_spec(ref, self.git_profile(), [])
                    self.assertEqual(spec["base"], first)
                    self.assertEqual(spec["checkout"], ref)
        self.assertEqual(Path(bare["git_dir"]), (root / ".git").resolve())
        self.assertEqual(Path(bare["repo_root"]), root.resolve())
        self.assertNotIn("branch", bare)
        self.assertNotIn("workspace_derived", bare)

    @unittest.skipUnless(shutil.which("git"), "these drive a real repository")
    def test_checkout_leaves_info_exclude_alone(self):
        # No host directory is created, so no .silkgate/ exclusion either.
        root = self._repo()
        with self._cwd(root):
            gt._checkout_spec("HEAD", self.git_profile(), [])
        exclude = root / ".git" / "info" / "exclude"
        self.assertNotIn(".silkgate/",
                         exclude.read_text().splitlines() if exclude.is_file() else [])

    # --- composition with --branch ---------------------------------------------

    @unittest.skipUnless(shutil.which("git"), "these drive a real repository")
    def test_branch_base_is_the_checkout_ref_or_head(self):
        root = self._repo()
        first = self._rev(root)
        self._commit(root, "second")
        with self._cwd(root):
            based = gt._branch_spec("agent/x", self.git_profile(), [], first)
            plain = gt._branch_spec("agent/y", self.git_profile(), [])
        self.assertEqual(based["base"], first)
        self.assertEqual(plain["base"], self._rev(root))

    def test_run_wires_the_checkout_ref_into_branch_spec(self):
        seen = {}

        def spy(branch, profiles, env, ref="HEAD"):
            seen["branch"], seen["ref"] = branch, ref
            raise SystemExit(42)

        for argv, ref in ((["run", "--with", "git", "--branch", "nb",
                            "--checkout", "abc123", "--", "true"], "abc123"),
                          (["run", "--with", "git", "--branch", "nb", "--", "true"], "HEAD")):
            with self.subTest(ref), mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                    mock.patch.object(gt, "_branch_spec", spy), \
                    self.no_preflight(), self.assertRaises(SystemExit) as caught:
                pkg.main.main()
            self.assertEqual(caught.exception.code, 42, argv)
            self.assertEqual((seen["branch"], seen["ref"]), ("nb", ref), argv)

    # --- mounts and provisioning -------------------------------------------------

    def test_checkout_workspace_mounts(self):
        root = self.tmp / "proj"
        (root / ".git").mkdir(parents=True)
        spec = {"checkout": "HEAD", "git_dir": str(root / ".git"), "base": "0" * 40,
                "repo_root": str(root)}
        mounts = gt._checkout_workspace(spec)
        self.assertEqual(mounts, [f"{root / '.git'}:/silkgate/base.git:ro"])
        self.assertFalse(any("/workspace" in m for m in mounts), "no /workspace mount")
        (root / ".git" / "lfs").mkdir()
        self.assertIn(f"{root / '.git' / 'lfs'}:/root/lfsstore:rw",
                      gt._checkout_workspace(spec))

    def test_checkout_session_provisions_without_workspace(self):
        fake = {"checkout": "v1", "git_dir": "/g/.git", "base": "0" * 40, "repo_root": "/g"}
        with mock.patch.object(gt, "_checkout_spec", lambda *a: fake):
            seen = self.provision_capture(["run", "--with", "git", "--checkout", "v1",
                                           "--", "true"])
        self.assertEqual(seen["mounts"], ["/g/.git:/silkgate/base.git:ro"])
        self.assertIsNone(seen["ws"])
        self.assertEqual(seen["env"], [], "no GIT_DIR/GIT_WORK_TREE pair for a checkout")
        self.assertEqual(seen["meta"]["checkout"], "v1")
        self.assertEqual(seen["meta"]["base"], "0" * 40)
        self.assertNotIn("branch", seen["meta"])
        self.assertNotIn("workspace_derived", seen["meta"])
        self.assertIn("throwaway checkout of the project at `v1`", seen["context"])
        self.assertIn("Put your results in printed output", seen["context"])

    # --- a branchless session at harvest/down -------------------------------------

    def plant_checkout_meta(self, name):
        sdir = pt.SESSIONS_DIR / name
        sdir.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, sdir, ignore_errors=True)
        (sdir / "meta.json").write_text(json.dumps(
            {"name": name, "sandbox": f"sg-{name}", "port": 8090, "checkout": "HEAD",
             "base": "0" * 40, "git_dir": "/nowhere/.git", "repo_root": "/nowhere"}))

    def test_harvest_refuses_a_checkout_session(self):
        self.plant_checkout_meta("co9aa")
        args = mock.Mock()
        args.name = "co9aa"
        with self.no_preflight():
            self.refuses("no --branch", sg.cmd_harvest, args)

    def test_down_on_a_checkout_session_harvests_and_reaps_nothing(self):
        self.plant_checkout_meta("co8bb")
        calls = []
        args = mock.Mock()
        args.name = "co8bb"
        with self.no_preflight(), \
                mock.patch.object(gt, "_harvest_branch",
                                  lambda meta: calls.append("harvest") or True), \
                mock.patch.object(gt, "_reap_derived_workspace",
                                  lambda meta: calls.append("reap")), \
                mock.patch.object(lc, "_teardown_session",
                                  lambda meta: calls.append("teardown")), \
                contextlib.redirect_stderr(io.StringIO()):
            sg.cmd_down(args)
        self.assertEqual(calls, ["teardown"])


class TestGithubProfiles(CliCase):
    """The github floor and the github-read/github-write grant profiles in profiles/:
    the read grant admits nothing a push needs, the write grant admits push and caps
    every body, the grant governs each smart-HTTP leg whatever the --with order, and
    the image-baked credential stubs stay URL-scoped."""

    READ = "github-read:some/repo"
    WRITE = "github-write:some/repo"

    def compose(self, *specs):
        with contextlib.redirect_stderr(io.StringIO()):        # supersedes announcements
            return prof.load_ruleset(prof.compose_rules(prof.resolve_profiles(list(specs))))

    # --- the read grant: no request a push or upload needs ---

    def test_read_grant_admits_nothing_a_push_needs(self):
        # The grant alone, and the whole session shape with the floor beneath it: the
        # invariant is about the composed policy, not one file.
        for specs in ((self.READ,), ("git", "github", self.READ)):
            with self.subTest(specs=specs):
                rs = self.compose(*specs)
                for form in ("some/repo", "some/repo.git"):
                    adv = rs.match("github.com", f"/{form}/info/refs", "GET")
                    self.assertIsNotNone(adv, form)
                    self.assertFalse(adv.query_ok("service", "git-receive-pack"),
                                     "a receive-pack advertisement must be stripped to "
                                     "dumb-http")
                    for method in ("POST", "GET"):
                        self.assertIsNone(
                            rs.match("github.com", f"/{form}/git-receive-pack", method),
                            f"{method} git-receive-pack must match no rule")
                self.assertFalse(any("s3.amazonaws.com" in r.raw for r in rs.rules),
                                 "read grant must hold no S3 upload rule")
                # The lfs.github.com action-href line carries no inject_auth, so it
                # grants nothing credentialed: the batch/action split does not widen read.
                lfs = rs.match("lfs.github.com", "/some/repo/objects/someoid/verify",
                               "POST")
                self.assertIsNone(lfs.inject_auth,
                                  "the lfs action-href line must stay uncredentialed")
                for path in ("/repos/some/repo/contents/x", "/repos/some/repo"):
                    self.assertEqual(rs.match("api.github.com", path, "GET").methods,
                                     {"GET"}, path)
                    for method in ("POST", "PUT", "PATCH", "DELETE"):
                        self.assertIsNone(rs.match("api.github.com", path, method),
                                          f"{method} {path} must stay read-only")

    def test_read_grant_covers_fetch_with_the_credential(self):
        rs = self.compose(self.READ)
        for form in ("some/repo", "some/repo.git"):
            with self.subTest(form):
                adv = rs.match("github.com", f"/{form}/info/refs", "GET")
                self.assertEqual(adv.inject_auth, "github")
                self.assertTrue(adv.query_ok("service", "git-upload-pack"))
                self.assertTrue(adv.header_ok("git-protocol", "version=2"))
                up = rs.match("github.com", f"/{form}/git-upload-pack", "POST")
                self.assertEqual(up.inject_auth, "github")
                self.assertTrue(up.header_ok("content-type",
                                             "application/x-git-upload-pack-request"))
                batch = rs.match("github.com", f"/{form}/info/lfs/objects/batch", "POST")
                self.assertEqual(batch.inject_auth, "github")
                self.assertTrue(batch.header_ok("content-type",
                                                "application/vnd.git-lfs+json; charset=utf-8"))
                self.assertTrue(batch.header_ok("accept", "application/vnd.git-lfs+json"))

    # --- the write grant: push, and its caps ---

    def test_write_grant_admits_push(self):
        rs = self.compose(self.WRITE)
        for form in ("some/repo", "some/repo.git"):
            with self.subTest(form):
                adv = rs.match("github.com", f"/{form}/info/refs", "GET")
                self.assertEqual(adv.inject_auth, "github")
                self.assertTrue(adv.query_ok("service", "git-receive-pack"),
                                "the regex q: form must admit the receive-pack advertisement")
                self.assertTrue(adv.query_ok("service", "git-upload-pack"))
                self.assertFalse(adv.query_ok("service", "git-evil-pack"))
                rp = rs.match("github.com", f"/{form}/git-receive-pack", "POST")
                self.assertEqual(rp.inject_auth, "github")
                self.assertTrue(rp.header_ok("content-type",
                                             "application/x-git-receive-pack-request"))
                self.assertTrue(rp.header_ok("accept",
                                             "application/x-git-receive-pack-result"))
                # push negotiates protocol v0: the pin is deliberately absent
                self.assertFalse(rp.header_ok("git-protocol", "version=2"))
        locks = rs.match("github.com", "/some/repo/info/lfs/locks", "POST")
        self.assertEqual(locks.inject_auth, "github", "info/lfs/** must cover locks")
        api = rs.match("api.github.com", "/repos/some/repo/pulls/1/merge", "PUT")
        self.assertEqual(api.methods, {"GET", "POST", "PUT", "PATCH", "DELETE"})
        self.assertEqual(api.inject_auth, "github")

    # --- the REST API legs ---

    def test_api_repo_root_matches_without_a_trailing_segment(self):
        # repos/{arg}/** compiles to a pattern whose literal slash must be present,
        # so GET api.github.com/repos/OWNER/REPO rides the bare repos/{arg} line.
        for spec, methods in ((self.READ, ("GET",)),
                              (self.WRITE, ("GET", "POST", "PUT", "PATCH", "DELETE"))):
            rs = self.compose(spec)
            for method in methods:
                with self.subTest(spec=spec, method=method):
                    got = rs.match("api.github.com", "/repos/some/repo", method)
                    self.assertIsNotNone(got)
                    self.assertEqual(got.inject_auth, "github")

    def test_api_rules_forward_user_agent_and_accept(self):
        # GitHub REST answers 403 "User-Agent required" without one, and accept
        # selects the API media type; neither is baseline, so the api lines opt in.
        for spec in (self.READ, self.WRITE):
            rs = self.compose(spec)
            for path in ("/repos/some/repo", "/repos/some/repo/contents/x"):
                with self.subTest(spec=spec, path=path):
                    rule = rs.match("api.github.com", path, "GET")
                    self.assertTrue(rule.header_ok("user-agent", "git/2.45.0"))
                    self.assertTrue(rule.header_ok("accept", "application/vnd.github+json"))
                    self.assertFalse(rule.header_ok("user-agent", ""),
                                     "the ~.+ pin wants a non-empty value")
                    self.assertFalse(rule.header_ok("x-exfil", "data"),
                                     "the pins must not widen to h:*")

    def test_every_body_bearing_rule_pins_max_body(self):
        for specs in (("git", "github", self.READ), ("git", "github", self.WRITE)):
            for r in self.compose(*specs).rules:
                if r.methods & {"POST", "PUT", "PATCH", "DELETE"}:
                    with self.subTest(specs=specs, rule=r.raw):
                        self.assertGreater(r.max_body, 0)

    MIB = 1024 * 1024
    BODY_CAPS = [
        # (spec, host, path, method, the documented cap)
        (WRITE, "github.com", "/some/repo/git-upload-pack", "POST", MIB),
        (WRITE, "github.com", "/some/repo/git-receive-pack", "POST", 64 * MIB),
        (WRITE, "github.com", "/some/repo/info/lfs/objects/batch", "POST", MIB),
        (WRITE, "lfs.github.com", "/some/repo/objects/batch", "POST", MIB),
        (WRITE, "api.github.com", "/repos/some/repo/issues", "POST", MIB),
        (WRITE, "github-cloud.s3.amazonaws.com", "/bucket/key", "PUT", 1024 * MIB),
        (READ, "github.com", "/some/repo/git-upload-pack", "POST", MIB),
        (READ, "github.com", "/some/repo/info/lfs/objects/batch", "POST", MIB),
        (READ, "lfs.github.com", "/some/repo/objects/batch", "POST", MIB),
    ]

    def test_body_caps_are_the_documented_sizes(self):
        for spec, host, path, method, cap in self.BODY_CAPS:
            with self.subTest(spec=spec, host=host, path=path):
                self.assertEqual(self.compose(spec).match(host, path, method).max_body, cap)

    # --- storage endpoints authorize themselves ---

    def test_storage_rules_carry_no_credential(self):
        for spec in (self.READ, self.WRITE):
            with self.subTest(spec):
                cdn = self.compose(spec).match("github-cloud.githubusercontent.com",
                                               "/x/y", "GET")
                self.assertIsNotNone(cdn)
                self.assertIsNone(cdn.inject_auth)
                self.assertTrue(cdn.allow_query)
        s3 = self.compose(self.WRITE).match(
            "github-cloud.s3.amazonaws.com", "/bucket/key", "PUT")
        self.assertIsNone(s3.inject_auth, "S3 carries its own SigV4 Authorization")
        self.assertTrue(s3.allow_query)

    def test_s3_upload_rule_forwards_the_sigv4_headers(self):
        # The upload authorizes itself with SigV4 carried in request headers; strip
        # any of them and S3 answers 403 Authorization error. h:* is deliberate.
        s3 = self.compose(self.WRITE).match(
            "github-cloud.s3.amazonaws.com", "/bucket/key", "PUT")
        self.assertTrue(s3.allow_all_headers)
        for name in ("authorization", "x-amz-content-sha256", "x-amz-date",
                     "user-agent", "accept-encoding"):
            self.assertTrue(s3.header_ok(name, "value"), name)
        # The presigned download host stays query-only: no header widening there.
        for spec in (self.READ, self.WRITE):
            with self.subTest(spec):
                cdn = self.compose(spec).match(
                    "github-cloud.githubusercontent.com", "/x/y", "GET")
                self.assertFalse(cdn.allow_all_headers)
                self.assertFalse(cdn.header_ok("authorization", "AWS4-HMAC-SHA256 x"))

    def test_lfs_host_injects_the_batch_and_passes_action_tokens(self):
        # git-lfs sometimes derives lfs.github.com as its batch endpoint, so the
        # batch line keeps the PAT. Every other path there is an action href whose
        # batch-issued Authorization must pass verbatim — injecting the PAT over it
        # makes GitHub answer 403 on upload-verify. First match wins, so the batch
        # line must sit above the no-inject catch-all. lfs.github.com sits behind
        # the same front door as api.github.com — no User-Agent, no service — so
        # both lines forward user-agent.
        for spec in (self.READ, self.WRITE):
            with self.subTest(spec):
                rs = self.compose(spec)
                batch = rs.match("lfs.github.com", "/some/repo/objects/batch", "POST")
                self.assertEqual(batch.inject_auth, "github")
                self.assertTrue(batch.header_ok("user-agent", "git-lfs/3.5.1"))
                verify = rs.match("lfs.github.com", "/some/repo/objects/someoid/verify",
                                  "POST")
                self.assertIsNone(verify.inject_auth, "an action token must pass untouched")
                self.assertTrue(verify.header_ok("authorization", "Basic action-token"))
                self.assertTrue(verify.header_ok("accept", "application/vnd.git-lfs+json"))
                self.assertTrue(verify.header_ok("user-agent", "git-lfs/3.5.1"),
                                "GitHub answers 403 without a User-Agent")
                self.assertFalse(verify.header_ok("x-exfil", "data"),
                                 "the pins must not widen to h:*")

    # --- composition: the grant governs in every --with order ---

    def test_grant_governs_every_smart_http_leg_in_every_with_order(self):
        for grant, legs in ((self.READ, ("git-upload-pack",)),
                            (self.WRITE, ("git-upload-pack", "git-receive-pack"))):
            for order in itertools.permutations(["git", "github", grant]):
                with self.subTest(order=order):
                    rs = self.compose(*order)
                    adv = rs.match("github.com", "/some/repo/info/refs", "GET")
                    self.assertIsNotNone(adv)
                    self.assertEqual(adv.inject_auth, "github")
                    for leg in legs:
                        got = rs.match("github.com", f"/some/repo/{leg}", "POST")
                        self.assertIsNotNone(got, leg)
                        self.assertEqual(got.inject_auth, "github", leg)

    def test_write_supersedes_read_for_the_same_arg_only(self):
        with contextlib.redirect_stderr(io.StringIO()):
            same = prof.resolve_profiles(["github-read:a/b", "github-write:a/b"])
            other = prof.resolve_profiles(["github-read:c/d", "github-write:a/b"])
        self.assertEqual([p.spec for p in same], ["github-write:a/b"])
        self.assertEqual([p.spec for p in other],
                         ["github-read:c/d", "github-write:a/b"])

    # --- the arg contract ---

    def test_arg_pattern_wants_exactly_owner_slash_repo(self):
        for spec, needle in (("github-read", "requires an argument"),
                             ("github-read:noslash", "does not match"),
                             ("github-write:a/b/c", "does not match"),
                             ("github-read:a/b?x=1", "does not match")):
            with self.subTest(spec):
                self.refuses(needle, prof.resolve_profiles, [spec])

    def test_traversal_arg_composes_dead_rules_not_wider_ones(self):
        # '..' passes the charset, but the addon matches normalized paths, in which
        # '..' never survives — so the literal patterns it lands in match nothing.
        rs = self.compose("github-read:../x")
        for host, path in (("github.com", "/x/info/refs"), ("api.github.com", "/repos/x"),
                           ("api.github.com", "/x")):
            with self.subTest(host=host, path=path):
                self.assertIsNone(rs.match(host, path, "GET"))

    # --- the image-baked credential stubs ---

    def grant_setup(self, name):
        return (pt.PROFILE_DIR / name / "setup.sh").read_text()

    def test_grant_setup_scripts_are_byte_identical(self):
        self.assertEqual(self.grant_setup("github-read"), self.grant_setup("github-write"))

    def test_gitconfig_is_one_overwrite_of_url_scoped_stubs(self):
        sh = self.grant_setup("github-read")
        self.assertIn("> /root/.gitconfig", sh)          # overwrite, never append
        out = self.tmp / "gitconfig"
        subprocess.run(["sh", "-c", sh.replace("/root/.gitconfig", str(out))], check=True)
        cfg = out.read_text()
        for host in ("github.com", "lfs.github.com", "api.github.com"):
            self.assertIn(f'[http "https://{host}/"]', cfg)
        self.assertEqual(cfg.count("extraHeader"), 3)
        self.assertNotIn("[http]", cfg, "a bare global section would bleed the stub "
                                        "onto the SigV4 storage hosts")
        self.assertNotIn("s3.amazonaws.com", cfg)
        self.assertNotIn("githubusercontent.com", cfg)

    # --- the guest brief: the grant explains itself ---

    def test_grant_snippets_steer_the_guest_to_the_rest_api(self):
        with contextlib.redirect_stderr(io.StringIO()):
            profiles = prof.resolve_profiles(["github-read:a/b", "github-write:c/d"])
            ctx = br.session_context(profiles,
                                     prof.load_ruleset(prof.compose_rules(profiles)),
                                     persistent=False)
        self.assertIn("## GitHub grant: a/b (read)", ctx)
        self.assertIn("## GitHub grant: c/d (write)", ctx)
        flat = " ".join(ctx.split())                    # the snippets hard-wrap
        self.assertIn("api.github.com/repos/a/b", flat)
        self.assertIn("`gh` is not installed", flat)
        self.assertIn("GraphQL is not reachable", flat)
        self.assertIn("Mutations need the github-write grant", flat)
        # The brief also reports the credential the grants ride, whatever its status.
        self.assertIn("`inject_auth=github`:", ctx)

    # --- render sanity ---

    def test_render_prints_the_expanded_grant(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            sg.cmd_profiles(mock.Mock(render=["github-read:octocat/Hello-World"]))
        text = out.getvalue()
        self.assertIn("# --- profile github-read:octocat/Hello-World ---", text)
        self.assertIn("github.com/octocat/Hello-World/info/refs", text)
        self.assertNotIn("{arg}", text)


class TestMountProvisioning(CliCase):
    """What run/up hand _provision_session for -v mounts: the :MODE suffix in the msb
    list is the whole enforcement, and the meta `mounts` list is what ls and the guest
    brief stand on — so both are proven through main(), not by calling _mount_args."""

    def test_mounts_reach_msb_meta_and_brief(self):
        project = self.tmp / "project"
        project.mkdir()
        expected = [f"{project}:/data:ro", f"{project}:/workspace:rw"]
        for argv in (["run", "-v", f"{project}:/data", "-v", f"{project}:/workspace:rw",
                      "--", "true"],
                     ["up", "--name", "prov1", "-v", f"{project}:/data",
                      "-v", f"{project}:/workspace:rw"]):
            with self.subTest(argv[0]):
                seen = self.provision_capture(argv)
                self.assertEqual(seen["mounts"], expected)
                self.assertEqual(seen["meta"]["mounts"], expected)
                self.assertIsNone(seen["ws"])
                self.assertIn("What you leave in `/workspace` is the deliverable",
                              seen["context"])
                self.assertIn("`/data`: read-only", seen["context"])

    def test_no_mounts_records_no_mounts_key(self):
        seen = self.provision_capture(["run", "--", "true"])
        self.assertEqual(seen["mounts"], [])
        self.assertNotIn("mounts", seen["meta"])
        self.assertIn("No host directory is mounted", seen["context"])


class TestGuestSizeFlags(CliCase):
    """--memory and --cpus size the guest microVM. Each must land in the msb create argv,
    as -m SIZE and -c COUNT: nothing ever recreates a sandbox from session metadata, so
    that argv is the flags' whole effect. Malformed values die at parse time
    (TestParseTimeRefusals)."""

    def create_argv(self, argv):
        """The exact msb create argv a run/up composes, captured at the call and the
        run stopped there — before any msb process."""
        seen = {}
        real = vm.msb_create_argv

        def spy(*a, **kw):
            seen["argv"] = real(*a, **kw)
            raise SystemExit(42)

        with self.no_preflight(), \
                mock.patch.object(vm, "_msb", lambda: "msb"), \
                mock.patch.object(im, "ensure_image", lambda *a, **k: "img:1"), \
                mock.patch.object(mt, "_proxy_running", lambda: True), \
                mock.patch.object(mt, "ensure_proxy",
                                  lambda port: {"log": "/dev/null", "ports": [8090]}), \
                mock.patch.object(mt, "pick_port", lambda proxy, name: 8090), \
                mock.patch.object(vm, "msb_create_argv", spy), \
                mock.patch.object(lc, "_remove_sandbox", lambda *a, **k: True), \
                mock.patch.object(mt, "_release_port", lambda *a, **k: None), \
                mock.patch.object(mt, "stop_proxy", lambda *a, **k: None), \
                mock.patch.object(sys, "argv", ["silkgate"] + argv), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as caught:
            pkg.main.main()
        self.assertEqual(caught.exception.code, 42, argv)
        return seen["argv"]

    def test_the_flags_land_in_msb_create(self):
        # The CLI's own default formula, recomputed here so the pin holds on any host.
        cpus = str(max(1, (os.cpu_count() or 2) // 2))
        other = str(int(cpus) + 1)                  # any count the default is not
        for flags, present, absent in (
                ([], [("-m", "1G"), ("-c", cpus)], []),
                (["--memory", "512M"], [("-m", "512M")], [("-m", "1G")]),
                (["--memory", "2G"], [("-m", "2G")], [("-m", "1G")]),
                (["--cpus", other], [("-c", other)], [("-c", cpus)]),
                (["--memory", "512M", "--cpus", "2"], [("-m", "512M"), ("-c", "2")], [])):
            for argv in (["run", *flags, "--", "true"], ["up", *flags]):
                with self.subTest(argv=argv):
                    created = pairs(self.create_argv(argv))
                    for pair in present:
                        self.assertIn(pair, created)
                    for pair in absent:
                        self.assertNotIn(pair, created)


class TestGuestBrief(CliCase):
    """session_context: the /workspace sentence follows the session's mode (branch,
    checkout, or the /workspace mount's mode), every other mount is listed with its
    mode, and the egress half explains the allowlist, the 500, and the report channel."""

    INJECTED = "api.anthropic.com/v1/** POST inject_auth=anthropic\n"

    CASES = [
        # (label, session_context arguments, text it carries, text it never carries)
        ("workspace rw", {"mounts": [("/h/p", "/workspace", "rw")]},
         ["What you leave in `/workspace` is the deliverable"], []),
        ("workspace ro", {"mounts": [("/h/p", "/workspace", "ro")]},
         ["`/workspace` is host code, read-only", "Put your results in printed output"], []),
        ("no mounts", {}, ["Nothing you write survives this machine"], []),
        ("other mounts, with modes", {"mounts": [("/h/a", "/data", "ro"),
                                                 ("/h/b", "/out", "rw")]},
         ["No host directory is mounted there", "`/data`: read-only", "`/out`: read-write"],
         []),
        ("branch, other mounts listed", {"mounts": [("/h/a", "/data", "ro")],
                                         "branch": "agent/x"},
         ["Commit to branch `agent/x` as you go", "Commits are the deliverable",
          "`/data`: read-only"], []),
        ("checkout", {"checkout": "v1.2"},
         ["throwaway checkout of the project at `v1.2`", "Put your results in printed output",
          "No remote accepts a push", "`git fetch origin` work"], []),
        # --branch --checkout REF: REF is the base, the session is still a branch one.
        ("branch on a checkout base", {"branch": "agent/x", "checkout": "v1.2"},
         ["Commit to branch `agent/x` as you go"], ["throwaway checkout"]),
        ("an injected rule", {"rules": INJECTED},
         ["- `api.anthropic.com/v1/**`: POST, injects `anthropic`", "Only these",
          "`*` matches one segment", "an empty path included",              # glob legend
          "Report it, don't retry", "the proxy failed internally",           # the 500
          "Your printed output is the only channel to whoever set the task"],
         ["The allowlist is empty"]),
        ("a plain rule", {"rules": "api.anthropic.com/v1/** POST\n"},
         ["Only these", "`api.anthropic.com/v1/**`"], ["injects"]),
        # No rules, no patterns: a legend under an empty list would explain nothing.
        ("an empty allowlist", {"rules": ""},
         ["The allowlist is empty"], ["Only these", "DNS label"]),
    ]

    def test_brief(self):
        for label, kwargs, present, absent in self.CASES:
            kwargs = dict(kwargs)
            with self.subTest(label):
                ctx = br.session_context([], prof.load_ruleset(kwargs.pop("rules", "")),
                                         persistent=False, **kwargs)
                for text in present:
                    self.assertIn(text, ctx)
                for text in absent:
                    self.assertNotIn(text, ctx)


if __name__ == "__main__":
    unittest.main()
