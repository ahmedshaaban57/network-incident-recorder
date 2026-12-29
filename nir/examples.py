"""The ready examples of the viewer (made-up data, built by tools/make_examples.py)."""
from __future__ import annotations

import os

from . import ui
from .i18n import tr

FOLDER = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "examples")
BRANCH = "example"

# key -> (step it is about, what the reader would notice, what is behind it)
EXAMPLES = {
    "slow-server": ("app", "The page opens after 3 seconds", "The server thinks for a long time."),
    "slow-dns": ("dns", "The first page is slow, the next ones are fine", "Finding the server's address takes long."),
    "far-away": ("tcp", "Everything on one site is a bit slow", "The way to the server is long."),
    "slow-download": ("transfer", "The page starts at once and then crawls", "The answer is large, or the line is thin."),
    "wrong-name": ("dns", "\"This site can't be reached\"", "The name does not exist: a typing mistake."),
    "dns-silent": ("dns", "No site opens at all", "The DNS server does not answer."),
    "refused": ("tcp", "The program says \"connection refused\"", "Nothing is listening on that port."),
    "no-way": ("tcp", "It works at home and not at work", "A firewall on the way says no."),
    "blocked-https": ("tls", "One site never opens, others do", "The connection is cut while it is being secured."),
    "cut": ("app", "After 30 seconds the page shows an error", "The server ends the connection without a word."),
    "still-waiting": ("app", "The page keeps loading", "The recording stopped before the answer came."),
    "proxy": ("app", "Slow only inside the company", "The company proxy waits for the site."),
    "error-page": ("app", "An error page comes quickly", "The server answers, but with an error."),
    "database": ("app", "The program hangs, and it is not a web page", "A database question: only a clue is possible."),
}


def available() -> list:
    """The examples that are really here: they come with the project folder, not with an installed package."""
    return [k for k in EXAMPLES if os.path.isfile(os.path.join(FOLDER, k + ".jsonl"))]


def path(key: str) -> str | None:
    return os.path.join(FOLDER, key + ".jsonl") if key in available() else None


def cards(token: str) -> str:
    """One button per example, as a small form; "" when none is here."""
    out = []
    for key in available():
        step, notice, behind = EXAMPLES[key]
        out.append(f"<button class='card p-{step}' name='name' value='{key}'><span class='ti'>{ui.icon(step)}</span>"
                   f"<b>{ui.esc(tr(notice))}</b><small>{ui.esc(tr(behind))}</small></button>")
    return (f"<form method='post' action='/example' class='cards'><input type='hidden' name='token' value='{ui.esc(token)}'>"
            + "".join(out) + "</form>") if out else ""


def page(token: str) -> str:
    body = cards(token) or f"<p>{tr('The example files are only in the project folder.')}</p>"
    return (f"<section><h2>{tr('Ready examples')}</h2><p>{tr('Which one sounds like your problem? Press it to see what the answer looks like.')}</p>"
            f"<p class='muted'>{tr('The recordings are made up, so the right answer is known. You can delete them later in Saved data.')}</p>{body}</section>")
