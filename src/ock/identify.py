"""Identify which hashcat modes a hash string could belong to.

The pipeline for one input line:

1. Normalise: strip surrounding whitespace.
2. Match: test the hash against every signature (full regex match, then the
   signature's validator if it has one). Signatures with a unique prefix such
   as ``$6$`` only ever match their own format, so they come out as the only
   candidate without needing a separate stage.
3. Rank: score each match (see ``ranking.py``) and sort, best first.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ock.ranking import Candidate, check_context, score, sort_key
from ock.signatures import SignatureDB, default_signatures

__all__ = ["Candidate", "Result", "identify"]


@dataclass
class Result:
    raw: str  # the line as given
    hash: str  # after normalisation
    username: str | None = None  # set once user:hash parsing exists (v0.2)
    candidates: list[Candidate] = field(default_factory=list)


def identify(
    raw: str,
    context: str | None = None,
    extended: bool = False,
    db: SignatureDB | None = None,
) -> Result:
    """Return every signature ``raw`` matches, most likely first.

    ``context`` is an optional hint (one of ``KNOWN_CONTEXTS``) that re-ranks
    candidates. ``extended`` includes rare formats that are hidden by default.
    ``db`` replaces the bundled signature database, mainly for tests.
    """
    check_context(context)
    db = db or default_signatures()
    h = raw.strip()
    if not h:
        return Result(raw=raw, hash=h)

    candidates = [
        score(sig, h, context)
        for sig in db.signatures
        if (extended or not sig.extended) and sig.matches(h)
    ]
    candidates.sort(key=sort_key)
    return Result(raw=raw, hash=h, candidates=candidates)
