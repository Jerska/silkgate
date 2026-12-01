#!/usr/bin/env python3
"""Host-side ingest tests for --branch: real repositories, real bundles, no guest.

    python3 test/test_cli_branch_ingest.py [-v]

The guest seam (_bundle_in_guest) is one subprocess into msb, so tests that need it stub it;
everything below — the fetch under fsck, the ancestry rule, the compare-and-swap promote,
staging-ref hygiene, meta idempotence — runs against real git repositories in a scratch tree.
The one rule under test: a branch only ever fast-forwards, and refused commits stay reachable
at the session's staging ref.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import clipkg

REPO = Path(__file__).resolve().parent.parent

if shutil.which("git") is None:
    raise unittest.SkipTest("git is not installed — the ingest tests drive real repositories")


# Everything the CLI would write lives under one scratch home for the whole run.
_SCRATCH = Path(tempfile.mkdtemp(prefix="silkgate-ingest-tests-"))
pkg = clipkg.load("sg_cli_branch_ingest", home=_SCRATCH)
sg = pkg.commands
gt = pkg.git
pt = pkg.paths


def tearDownModule():
    shutil.rmtree(_SCRATCH, ignore_errors=True)


def _git_env():
    """os.environ with every GIT_* override dropped (git honors far more than GIT_DIR —
    GIT_OBJECT_DIRECTORY, GIT_COMMON_DIR, GIT_CEILING_DIRECTORIES, ...) and config pinned
    to nothing, so fixture git sees only its own temp repos and the -c flags below.
    GIT_EXEC_PATH stays: some installs need it to find git's subcommands at all."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("GIT_") or k == "GIT_EXEC_PATH"}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _git(*argv, cwd=None):
    proc = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.invalid",
                           "-c", "init.defaultBranch=main", *argv],
                          capture_output=True, text=True, cwd=cwd, env=_git_env())
    if proc.returncode:
        raise AssertionError(f"fixture git {argv} failed: {proc.stderr}")
    return proc.stdout.strip()


class IngestCase(unittest.TestCase):
    """One host repo and one 'guest' clone per test (or per table row, through
    fresh_repos), plus the meta a branch session writes."""

    NAME = "abc123"
    BRANCH = "agent/feature"

    def setUp(self):
        self.fresh_repos()

    def fresh_repos(self):
        self.tmp = Path(tempfile.mkdtemp(dir=_SCRATCH)).resolve()
        self.host = self.tmp / "host"
        _git("init", "-q", str(self.host))
        (self.host / "seed.txt").write_text("seed\n")
        _git("add", "seed.txt", cwd=self.host)
        _git("commit", "-qm", "seed", cwd=self.host)
        self.base = _git("rev-parse", "HEAD", cwd=self.host)
        self.git_dir = str((self.host / ".git").resolve())
        # The 'guest': a clone working the branch, standing in for /silkgate/gitdir.
        self.guest = self.tmp / "guest"
        _git("clone", "-q", str(self.host), str(self.guest))
        _git("checkout", "-qb", self.BRANCH, self.base, cwd=self.guest)
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        self.harvested = None

    def meta(self, **extra):
        return {"name": self.NAME, "sandbox": f"sg-{self.NAME}", "branch": self.BRANCH,
                "git_dir": self.git_dir, "base": self.base,
                "repo_root": str(self.host.resolve()), "workspace": str(self.ws),
                "workspace_derived": True, **extra}

    def commit(self, msg, exe=False):
        path = self.guest / f"{msg}.txt"
        path.write_text(msg + "\n")
        if exe:
            path.chmod(0o755)
        _git("add", path.name, cwd=self.guest)
        _git("commit", "-qm", msg, cwd=self.guest)
        return _git("rev-parse", "HEAD", cwd=self.guest)

    def bundle(self):
        out = self.ws / ".silkgate.bundle"
        out.unlink(missing_ok=True)
        _git("bundle", "create", "--quiet", str(out),
             f"{self.base}..refs/heads/{self.BRANCH}", cwd=self.guest)
        return out, _git("rev-parse", f"refs/heads/{self.BRANCH}", cwd=self.guest)

    def ingest(self, meta, bundle, tip):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok = gt._ingest_bundle(meta, bundle, tip)
        return ok, err.getvalue()

    def host_ref(self, ref):
        proc = subprocess.run(["git", "--git-dir", self.git_dir, "rev-parse", "--verify",
                               ref], capture_output=True, text=True, env=_git_env())
        return proc.stdout.strip() if proc.returncode == 0 else None

    def branch(self):
        return self.host_ref(f"refs/heads/{self.BRANCH}")

    def staging(self):
        return self.host_ref(f"refs/silkgate/{self.NAME}/{self.BRANCH}")

    def first_harvest(self):
        """One commit harvested -> the meta the next harvest reads."""
        self.harvested = self.commit("one")
        bundle, tip = self.bundle()
        ok, err = self.ingest(self.meta(), bundle, tip)
        self.assertTrue(ok, err)
        return self.meta(branch_ingested=self.harvested)


class TestIngest(IngestCase):
    """The one rule: a branch only ever fast-forwards, and refused commits stay reachable
    at the session's staging ref."""

    # Arrangements: each builds the guest's work and returns (meta, bundle, the tip the
    # guest reports) for one ingest.

    def two_commits(self):
        self.commit("one")
        self.commit("two")
        return (self.meta(), *self.bundle())

    def later_commit(self):
        meta = self.first_harvest()
        self.commit("two")
        return (meta, *self.bundle())

    def stale_staging(self):
        # A crashed prior run leaves a staging ref behind; the + refspec overwrites it.
        self.commit("junk")
        subprocess.run(["git", "--git-dir", self.git_dir, "fetch", "-q", str(self.guest),
                        f"+refs/heads/{self.BRANCH}:refs/silkgate/{self.NAME}/{self.BRANCH}"],
                       check=True, capture_output=True, env=_git_env())
        self.commit("real")
        return (self.meta(), *self.bundle())

    def linked_worktree(self):
        # The ingest lands in the common gitdir, visible from every worktree.
        _git("worktree", "add", "-q", "--detach", str(self.tmp / "wt"), cwd=self.host)
        self.commit("one")
        return (self.meta(), *self.bundle())

    def existing_branch(self):
        _git("branch", self.BRANCH, self.base, cwd=self.host)
        self.commit("one")
        return (self.meta(), *self.bundle())

    def disjoint_history(self):
        _git("checkout", "-q", "--orphan", "rewrite", cwd=self.guest)
        (self.guest / "alien.txt").write_text("alien\n")
        _git("add", "-A", cwd=self.guest)
        _git("commit", "-qm", "alien", cwd=self.guest)
        _git("branch", "-Df", self.BRANCH, cwd=self.guest)
        _git("branch", self.BRANCH, cwd=self.guest)
        return (self.meta(), *self.bundle())

    def corrupt_bundle(self):
        self.commit("one")
        bundle, tip = self.bundle()
        bundle.write_bytes(b"# v2 git bundle\ngarbage\n")
        return self.meta(), bundle, tip

    def wrong_tip(self):
        self.commit("one")
        bundle, _ = self.bundle()
        return self.meta(), bundle, self.base

    def missing_bundle(self):
        return self.meta(), self.ws / ".silkgate.bundle", self.base

    def rewritten_history(self):
        # The rewritten tip still descends from the base and still matches the CAS old
        # value: only the ancestry-against-last-harvest rule catches it.
        meta = self.first_harvest()
        _git("commit", "-q", "--amend", "-m", "one, rewritten", cwd=self.guest)
        return (meta, *self.bundle())

    def branch_moved(self):
        meta = self.first_harvest()
        _git("update-ref", f"refs/heads/{self.BRANCH}", self.base, cwd=self.host)
        self.commit("two")
        return (meta, *self.bundle())

    # label, arrangement, commits since the base. The branch moves to the tip, and the
    # staging ref is deleted after the promote.
    ACCEPTS = [
        ("first harvest creates the branch", two_commits, 2),
        ("a later harvest fast-forwards", later_commit, 2),
        ("a stale staging ref self-heals", stale_staging, 2),
        ("a host repo with a linked worktree", linked_worktree, 1),
    ]

    # label, arrangement, stderr needle, where the branch stays ("base", "harvested", or
    # None: absent), whether the guest's commits are kept at the staging ref.
    REFUSALS = [
        ("the branch already exists", existing_branch,
         "moved since the last harvest", "base", True),
        ("history disjoint from the base", disjoint_history,
         "descend from the base commit", None, True),
        ("a corrupt bundle", corrupt_bundle, "does not verify", None, False),
        ("a reported tip that is not the bundled one", wrong_tip,
         "not what the guest bundled", None, True),
        ("a bundle that never landed", missing_bundle, "never landed", None, False),
        ("rewritten harvested history", rewritten_history,
         "fast-forward the last harvested tip", "harvested", True),
        ("the host branch moved by someone else", branch_moved,
         "moved since the last harvest", "base", True),
    ]

    def test_fast_forward_is_promoted(self):
        for label, arrange, commits in self.ACCEPTS:
            with self.subTest(label):
                self.fresh_repos()
                meta, bundle, tip = arrange(self)
                ok, err = self.ingest(meta, bundle, tip)
                self.assertTrue(ok, err)
                self.assertEqual(self.branch(), tip)
                self.assertIsNone(self.staging(), "the staging ref is deleted after a promote")
                self.assertIn(f"{commits} commit(s)", err)

    def test_anything_else_is_refused_and_kept(self):
        for label, arrange, needle, branch, kept in self.REFUSALS:
            with self.subTest(label):
                self.fresh_repos()
                meta, bundle, tip = arrange(self)
                guest_tip = _git("rev-parse", f"refs/heads/{self.BRANCH}", cwd=self.guest)
                ok, err = self.ingest(meta, bundle, tip)
                self.assertFalse(ok)
                self.assertIn(needle, err)
                self.assertEqual(self.branch(),
                                 {"base": self.base, "harvested": self.harvested,
                                  None: None}[branch])
                self.assertEqual(self.staging(), guest_tip if kept else None)

    def test_exec_bit_survives_the_bundle(self):
        self.commit("tool", exe=True)
        bundle, tip = self.bundle()
        ok, _ = self.ingest(self.meta(), bundle, tip)
        self.assertTrue(ok)
        mode = _git("ls-tree", tip, "tool.txt", cwd=self.host).split()[0]
        self.assertEqual(mode, "100755", "the mode rides in the tree")

    def test_meta_records_the_ingested_tip(self):
        """branch_ingested is the old value of the next harvest's compare-and-swap."""
        sdir = pt.SESSIONS_DIR / self.NAME
        sdir.mkdir(parents=True)
        (sdir / "meta.json").write_text(json.dumps(self.meta()))
        self.addCleanup(shutil.rmtree, sdir, ignore_errors=True)
        self.commit("one")
        bundle, tip = self.bundle()
        meta = self.meta()
        ok, _ = self.ingest(meta, bundle, tip)
        self.assertTrue(ok)
        self.assertEqual(json.loads((sdir / "meta.json").read_text())["branch_ingested"], tip)
        self.assertEqual(meta["branch_ingested"], tip, "the in-memory meta learns it too")


# label, guest token, its detail, whether a harvest already banked commits, the verdict
# (True: the workspace holds nothing durable), the stderr needle. No token but BUNDLED
# touches the host branch.
DISPATCH = [
    ("no commits since the base", "SILKGATE_NO_COMMITS", "", False, True,
     "since the base commit"),
    ("nothing new since the last harvest", "SILKGATE_NO_COMMITS", "", True, True,
     "since the last harvest"),
    ("the guest deleted the branch", "SILKGATE_NO_BRANCH", "", False, True,
     "deleted branch"),
    ("unreachable guest", "SILKGATE_ERROR", "timed out", False, False, "could not harvest"),
    ("unreachable guest after a harvest", "SILKGATE_ERROR", "timed out", True, False,
     "last harvested state"),
]


class TestHarvestDispatch(IngestCase):
    """_harvest_branch's token protocol, with the guest seam stubbed."""

    def dispatch(self, token, detail="", **meta_extra):
        meta = self.meta(**meta_extra)
        err = io.StringIO()
        with mock.patch.object(gt, "_bundle_in_guest", lambda m: (token, detail)), \
                contextlib.redirect_stderr(err):
            ok = gt._harvest_branch(meta)
        return ok, err.getvalue()

    def test_tokens(self):
        for label, token, detail, harvested, verdict, needle in DISPATCH:
            with self.subTest(label):
                extra = {"branch_ingested": self.base} if harvested else {}
                ok, err = self.dispatch(token, detail, **extra)
                self.assertEqual(ok, verdict)
                self.assertIn(needle, err)
                self.assertIsNone(self.branch())

    def test_bundled_token_routes_into_ingest(self):
        tip = self.commit("one")
        self.bundle()
        ok, err = self.dispatch("SILKGATE_BUNDLED", tip)
        self.assertTrue(ok, err)
        self.assertEqual(self.branch(), tip)


if __name__ == "__main__":
    unittest.main()
