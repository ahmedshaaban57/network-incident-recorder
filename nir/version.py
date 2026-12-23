"""Which version is running: the release number, and the git commit when nir runs from a clone.

Read from the files in .git, so git itself is not needed. The page shows it, so that a copy on a laptop
can be compared with the newest commit on GitHub at a glance.
"""
from __future__ import annotations

import os
import re

from . import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts) -> str:
    try:
        with open(os.path.join(*parts), encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError):
        return ""


def commit(root: str = ROOT) -> str:
    """The first 7 characters of the commit that is checked out, or "" outside a git clone."""
    git = os.path.join(root, ".git")
    head = _read(git, "HEAD").strip()
    if head.startswith("ref: "):
        ref = head[5:]
        head = _read(git, *ref.split("/")).strip()
        if not head:
            head = next((line.split()[0] for line in _read(git, "packed-refs").splitlines()
                         if line.endswith(" " + ref)), "")
    return head[:7] if re.fullmatch(r"[0-9a-f]{40,64}", head) else ""


# Read once: a running program keeps its old code even after a sync, and must keep saying so.
COMMIT = commit()
LABEL = __version__ + (f" ({COMMIT})" if COMMIT else "")
