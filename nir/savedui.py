"""The "Saved data" page of the viewer: what is stored on this computer, and deleting it."""
from __future__ import annotations

from urllib.parse import urlencode

from . import saved, ui
from .i18n import tr

esc = ui.esc


def _size(n: int) -> str:
    return f"<bdi>{esc(saved.human(n))}</bdi>"


def page(conn, db: str, token: str) -> str:
    rows = saved.incidents(conn, db)
    folders, extra = saved.leftovers(conn, db)
    head = (f"<section><h2>{tr('Saved data')}</h2><p>{tr('Everything you add is copied to this computer, so every number can be checked later. A recording can hold private pages and passwords: delete what you no longer need.')}</p>"
            f"<p class='muted'>{tr('The database is {size}. The copies of your files are in {folder}', size=_size(saved.database_bytes(db)), folder=f'<code>{esc(saved.root(db))}</code>')}</p></section>")
    if not rows:
        body = f"<section><p>{tr('Nothing is saved yet.')}</p><p><a class='btn' href='/'>{tr('Add a file')}</a></p></section>"
    else:
        cells = []
        for r in rows:
            qs = esc(urlencode({"branch": r.branch, "service": r.service}))
            cells.append(f"<tr><td><a href='/?{qs}'><bdi>{esc(r.branch)}</bdi> / <bdi>{esc(r.service)}</bdi></a></td><td>{esc(r.first[:16].replace('T', ' '))}</td>"
                         f"<td>{r.events:,}</td><td>{_size(r.bytes)}</td><td>"
                         + (_ask(token, r.branch, r.service) if token else "") + "</td></tr>")
        body = ("<section><div class='tablewrap'><table><tr>" + "".join(f"<th>{tr(x)}</th>" for x in (
            "Incident (place / service)", "First event (UTC)", "Events", "Copies of files")) + f"<th></th></tr>{''.join(cells)}</table></div></section>")
    if folders:
        body += (f"<section><h3>{tr('Copies that no incident uses')}</h3><p>{tr('{n} folder(s), {size}. They stay when a file could not be read, or when the same file was added twice.', n=len(folders), size=_size(extra))}</p>"
                 + (_form(token, {"leftovers": "1", "sure": "1"}, tr("Delete these copies"), "quiet") if token else "") + "</section>")
    return head + body


def _form(token: str, fields: dict, label: str, kind: str) -> str:
    hidden = "".join(f"<input type='hidden' name='{esc(k)}' value='{esc(v)}'>" for k, v in {"token": token, **fields}.items())
    return f"<form method='post' action='/delete' class='inline'>{hidden}<button class='btn {kind}'>{label}</button></form>"


def _ask(token: str, branch: str, service: str) -> str:
    return _form(token, {"branch": branch, "service": service}, tr("Delete"), "quiet")


def confirm(conn, db: str, token: str, branch: str, service: str) -> str:
    """The question before anything is deleted; "" when there is no such incident."""
    r = next((x for x in saved.incidents(conn, db) if (x.branch, x.service) == (branch, service)), None)
    if r is None:
        return ""
    return (f"<section class='danger'><h2>{tr('Delete {scope} for good?', scope=f'<bdi>{esc(branch)} / {esc(service)}</bdi>')}</h2>"
            f"<p>{tr('This deletes {n} events and {size} of copied files from this computer. It cannot be undone. The original files you added stay where they are.', n=f'{r.events:,}', size=_size(r.bytes))}</p><p class='choice'>"
            + _form(token, {"branch": branch, "service": service, "sure": "1"}, tr("Yes, delete it"), "bad")
            + f" <a class='btn quiet' href='/data'>{tr('No, keep it')}</a></p></section>")


def result(left: list) -> str:
    """After a delete; `left` are folders that could not be deleted."""
    if left:
        return (f"<section><h2>{tr('Some files could not be deleted')}</h2><p>{tr('Another program may have them open. Close it, then delete these folders yourself:')}</p><ul>"
                + "".join(f"<li><code>{esc(p)}</code></li>" for p in left) + "</ul></section>")
    return f"<section class='done'><p><b>{tr('Deleted.')}</b></p></section>"
