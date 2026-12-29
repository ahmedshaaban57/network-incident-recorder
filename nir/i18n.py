"""The viewer's language. English is the source text; nir/arabic.py holds the Egyptian Arabic for it.

tr("English text with {names}", names=...) returns the text in the language of the current page. The
language is a context variable that only the viewer sets (each HTTP request runs in its own thread),
so the command line, the reports and the JSON stay English. Text without a translation is shown in
English, never dropped; tests/test_i18n.py fails when one is missing.
"""
from __future__ import annotations

from contextvars import ContextVar
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlencode

from .arabic import ARABIC

LANGUAGES = {"en": "English", "ar": "العربية"}   # each in its own language, as the switch shows it
_language: ContextVar[str] = ContextVar("nir_language", default="en")
_page: ContextVar[tuple] = ContextVar("nir_page", default=("/", {}))


def current() -> str:
    return _language.get()


def direction() -> str:
    return "rtl" if current() == "ar" else "ltr"


def use(language: str, path: str = "/", query: dict | None = None) -> None:
    """Set the language of this request, and the page the language switch returns to."""
    _language.set(language if language in LANGUAGES else "en")
    _page.set((path, dict(query or {})))


def switch_url(language: str) -> str:
    path, query = _page.get()
    return path + "?" + urlencode({**query, "lang": language})


def choose(cookie: str | None, accept_language: str | None) -> str:
    """The saved choice, else Arabic for a browser whose first language is Arabic, else English."""
    try:
        saved = SimpleCookie(cookie or "").get("nir_lang")
    except CookieError:
        saved = None
    if saved is not None and saved.value in LANGUAGES:
        return saved.value
    return "ar" if (accept_language or "").strip().lower().startswith("ar") else "en"


def tr(text: str, /, **values) -> str:
    if current() == "ar":
        text = ARABIC.get(text, text)
        # Isolate each value (U+2068..U+2069), so "3,200 ms" or a host name keeps its own direction.
        values = {k: f"\u2068{v}\u2069" for k, v in values.items()}
    return text.format(**values) if values else text
