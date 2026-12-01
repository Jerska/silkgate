"""The host tools silkgate needs, and the checks that name a missing one with its remedy."""
import shutil

from . import console, paths


# Every binary the toolchain can need, with its install hint. preflight() and which() both
# read this table, so they can't name different remedies. A hint passed to which() loses
# to the table for a binary the table knows.
_TOOL_HINTS = {
    "docker": "images are built with docker, then loaded into msb",
    "msb": "curl -fsSL https://install.microsandbox.dev | sh",
    "mitmdump": "pip install mitmproxy",
    "git": "--checkout/--branch drive the host repository with it",
}


def which(binary, hint=None):
    """Resolve one binary or die naming the remedy — the last line of defence, at the
    moment of use, for a tool that vanished after preflight() let the command start."""
    path = shutil.which(binary)
    if path is None:
        console.die(f"{binary} not found — {_TOOL_HINTS.get(binary, hint)}")
    return path


def preflight(*binaries):
    """Die naming every absent tool at once, before a command does any work.

    which() checks one tool when it's needed, so a user missing several would learn them
    one failed run at a time. This reports them together, for one PATH lookup each.
    Whether containment holds is `silkgate verify`'s question.
    """
    missing = [b for b in dict.fromkeys(binaries) if shutil.which(b) is None]
    if not missing:
        return
    lines = "\n".join(f"  {b} — {_TOOL_HINTS[b]}" for b in missing)
    console.die(f"missing {len(missing)} of the tools this command needs:\n{lines}")


def _build_tools():
    """What building an image dials: docker and msb (build_image), plus mitmdump while
    the mitmproxy CA does not exist yet — write_build_context runs ensure_ca, which
    shells out to mitmdump only to generate that CA."""
    return ("docker", "msb") + (() if paths.MITM_CA.is_file() else ("mitmdump",))
