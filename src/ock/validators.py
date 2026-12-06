"""Per-format checks that a regex cannot express.

A validator takes the full hash string (already known to match the
signature's regex) and returns True if the hash is plausible. Signatures
refer to validators by name, through the ``VALIDATORS`` registry.
"""

from __future__ import annotations

from collections.abc import Callable

Validator = Callable[[str], bool]


def bcrypt_cost(h: str) -> bool:
    """bcrypt's cost factor (``$2a$NN$``) must be between 4 and 31."""
    try:
        cost = int(h.split("$")[2])
    except (IndexError, ValueError):
        return False
    return 4 <= cost <= 31


VALIDATORS: dict[str, Validator] = {
    "bcrypt_cost": bcrypt_cost,
}
