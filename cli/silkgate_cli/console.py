"""How silkgate speaks on the host: its own lines, marked so no guest can forge one."""
import sys
from typing import NoReturn


_ERR_TAG = b"\x1e"          # RS: a stderr line, and the mark on silkgate's own voice (say)
_OUT_TAG = b"\x1f"          # US: a stdout line


def die(msg, code=1) -> NoReturn:
    say(msg)
    sys.exit(code)


def say(msg):
    # RS opens every line silkgate speaks as itself: it's the one byte relayed guest output
    # can't carry (_relay spends a leading one on routing, _plain strips the rest). So a
    # `silkgate:` line without it is a guest's imitation. Terminals draw nothing for RS.
    # Under --tty the guest writes to the screen directly, and no mark holds.
    mark = _ERR_TAG.decode()
    try:
        print(mark + f"silkgate: {msg}".replace("\n", "\n" + mark), file=sys.stderr)
    except (OSError, ValueError):
        # stderr can be a closed pipe or a vanished terminal by the time a teardown
        # speaks; losing the line is fine, losing the rest of the cleanup is not.
        pass
