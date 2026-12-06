"""Score how likely a matching signature is to be the right one.

    score = prior * fit * context_weight

- ``prior``: how common the format is in practice (from the signature file).
- ``fit``: 1.0 for a clean match, lower when the hash looks unusual for the
  format (for example, hex that mixes upper and lower case).
- ``context_weight``: 1.0 unless a context hint is given; then formats common
  in that context go up and formats tied to other contexts go down.

Scores are only meaningful relative to each other, for ordering candidates.
They are not probabilities and can exceed 1.0 when a context boosts them.
"""

from __future__ import annotations

import string
from dataclasses import dataclass

from ock.signatures import KNOWN_CONTEXTS, Signature

CONTEXT_BOOST = 1.5  # format is common in the given context
CONTEXT_PENALTY = 0.75  # format is tied to other contexts only
MIXED_CASE_FIT = 0.5  # real hex digests use one case throughout

HIGH = 0.75
MEDIUM = 0.4

_HEX = frozenset(string.hexdigits)


@dataclass(frozen=True)
class Candidate:
    signature: Signature
    score: float
    reasons: tuple[str, ...]

    @property
    def confidence(self) -> str:
        return confidence(self.score)


def confidence(score: float) -> str:
    """Map a score to the label shown in table output."""
    if score >= HIGH:
        return "high"
    if score >= MEDIUM:
        return "medium"
    return "low"


def check_context(context: str | None) -> None:
    if context is not None and context not in KNOWN_CONTEXTS:
        known = ", ".join(sorted(KNOWN_CONTEXTS))
        raise ValueError(f"unknown context {context!r} (known: {known})")


def score(sig: Signature, h: str, context: str | None = None) -> Candidate:
    """Score a signature that is already known to match ``h``."""
    reasons = [f"matches {sig.name} format", f"base likelihood {sig.prior:.2f}"]

    fit = 1.0
    if _is_mixed_case_hex(h):
        fit = MIXED_CASE_FIT
        reasons.append(f"mixed-case hex is unusual (x{MIXED_CASE_FIT})")

    weight = 1.0
    if context is not None:
        if context in sig.contexts:
            weight = CONTEXT_BOOST
            reasons.append(f"common in {context} context (x{CONTEXT_BOOST})")
        elif sig.contexts:
            weight = CONTEXT_PENALTY
            reasons.append(f"not typical of {context} context (x{CONTEXT_PENALTY})")

    return Candidate(signature=sig, score=sig.prior * fit * weight, reasons=tuple(reasons))


def sort_key(c: Candidate) -> tuple[float, float, int]:
    """Highest score first; ties go to the more common format, then the lower mode."""
    return (-c.score, -c.signature.prior, c.signature.mode)


def _is_mixed_case_hex(h: str) -> bool:
    digits = h.removeprefix("*")
    if not digits or not set(digits) <= _HEX:
        return False
    return any(ch.isupper() for ch in digits) and any(ch.islower() for ch in digits)
