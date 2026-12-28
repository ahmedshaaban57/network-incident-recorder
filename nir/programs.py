"""Words for "which program made this request": the name the evidence gives, or why it is unknown.

The evidence comes from adapters/pcap_programs.py (Wireshark 5 recordings) and adapters/sysmon.py.
Each reason has a "how to get it next time", like the hints for the steps in hints.py.
"""
from __future__ import annotations

import re

from .i18n import tr

_AGAIN = ("Record again with Wireshark 5 or newer and save the file as pcapng: it writes the names down by itself. If they are "
          "still missing, open Capture, Options, Output in Wireshark and choose \"Record process IDs and names\". Names cannot "
          "be added to an old recording.")

REASONS = {   # program_note of the event -> (why it is unknown, how to get it next time)
    "not recorded": ("This recording does not say which program sent each packet.", _AGAIN),
    "missed": ("The recording names programs, but none for this connection. Wireshark can only see the name while the "
               "connection is open, so very short ones can be missed. It also cannot name a program on another computer.",
               "Repeat the slow action while recording on the computer that makes the request."),
    "old tshark": ("The Wireshark on this computer is older than version 5, so it cannot read program names.",
                   "Install Wireshark 5 or newer, then record again."),
    "one end": ("Both ends of this connection are on the same computer and only one program was seen, so it could be the one "
                "that asked or the one that answered.",
                "Record again: a longer connection gives Wireshark time to see both programs."),
    "server": ("This looks like a recording made on the server: {program} answered here. The program that made the request is on "
               "the other computer.",
               "Record on the computer that makes the request."),
    "older version": ("This recording was added before {name} could read program names.",
                      "Start with an empty database, then add the recording again."),
    "other file": ("This kind of file does not name the program. A HAR or curl file comes from the program that wrote it.",
                   "Add a Wireshark 5 recording (pcapng) of the same request."),
}


def of(events: list) -> tuple:
    """(program or None, note) of one request."""
    named = dict.fromkeys(e.program for e in events if e.program)
    if named:
        return ", ".join(named), ""
    note = next((e.program_note for e in events if e.program_note), None)
    if note is None:
        note = "older version" if any(e.observer.startswith("pcap") for e in events) else "other file"
    return None, note


def why(note: str) -> tuple:
    """(reason, how to get it next time) in the reader's language."""
    from .brand import NAME
    kind, _, program = note.partition(": ")
    reason, hint = REASONS.get(kind, REASONS["not recorded"])
    values = {k: v for k, v in (("program", program), ("name", NAME)) if "{" + k + "}" in reason}
    return tr(reason, **values), tr(hint)


def short(program: str) -> str:
    """The names without the process IDs: "chrome.exe"."""
    return ", ".join(dict.fromkeys(re.sub(r" \(PID \d+\)$", "", p) for p in program.split(", ")))


def sentence(t) -> str:
    """One line for the reports."""
    return t.program or "unknown. {} How to get this next time: {}".format(*why(t.program_note))
