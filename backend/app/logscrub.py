"""Last-line scrubber so a credential cannot land in a log line.

The broker's own code never logs a token or a private key. This is the net under
that: pytest's caplog, httpx debug, and a future `log.exception` all format a
record in `Logger.handle`, so scrubbing there covers handlers that do not exist
yet. It only rewrites a record whose rendered text actually contains a secret
shape, and it never logs itself.
"""
from __future__ import annotations

import logging
import re
import traceback

# PEM blocks, GitHub tokens (installation, PAT, OAuth, refresh), and compact JWTs.
# The JWT shape is what a GitHub App assertion looks like; it can mint tokens.
_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_GITHUB = re.compile(r"\b(?:github_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9_]{8,})\b")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{8,}")

_PRIVATE_KEY = "«redacted-private-key»"
_GITHUB_TOKEN = "«redacted-github-token»"
_JWT_TOKEN = "«redacted-jwt»"
_BEARER_TOKEN = "Bearer «redacted»"


def scrub(text: str) -> str:
    """Replace secret-shaped substrings. Non-strings pass through."""
    if not isinstance(text, str) or not text:
        return text
    text = _PEM.sub(_PRIVATE_KEY, text)
    text = _GITHUB.sub(_GITHUB_TOKEN, text)
    text = _JWT.sub(_JWT_TOKEN, text)
    text = _BEARER.sub(_BEARER_TOKEN, text)
    return text


def scrub_obj(value):
    """Walk an audit detail. Strings are scrubbed; everything else is copied."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, dict):
        return {k: scrub_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_obj(v) for v in value]
    return value


class SecretLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, "_palivane_scrubbed", False):
            return True
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = None
        if isinstance(rendered, str):
            cleaned = scrub(rendered)
            if cleaned != rendered:
                record.msg = cleaned
                record.args = ()
        if record.exc_info:
            try:
                text = "".join(traceback.format_exception(*record.exc_info))
            except Exception:
                text = ""
            cleaned = scrub(text)
            if cleaned != text:
                record.exc_info = None
                record.exc_text = cleaned
        record._palivane_scrubbed = True
        return True


def install() -> None:
    """Scrub every log record before any handler, including ones attached later."""
    if getattr(logging.Logger.handle, "_palivane_scrub", False):
        return
    original = logging.Logger.handle
    filt = SecretLogFilter()

    def handle(self, record):
        filt.filter(record)
        return original(self, record)

    handle._palivane_scrub = True
    logging.Logger.handle = handle
