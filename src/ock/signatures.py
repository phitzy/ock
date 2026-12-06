"""Load and check the hash signature database.

Signatures live in ``data/signatures.yaml``. Each one maps a regex to a
hashcat mode. The loader checks every entry thoroughly when it loads, so a
mistake in the YAML fails immediately with a message that names the entry,
instead of producing wrong matches later.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml

from ock.validators import VALIDATORS, Validator

KNOWN_CONTEXTS: frozenset[str] = frozenset({"windows", "linux", "web", "db", "network"})

_REQUIRED = {"name", "mode", "regex", "prior", "example"}
_OPTIONAL = {"contexts", "validate", "extended"}


class SignatureError(ValueError):
    """The signature database is malformed."""


@dataclass(frozen=True)
class Signature:
    name: str
    mode: int
    pattern: re.Pattern[str]
    prior: float
    example: str
    contexts: frozenset[str] = frozenset()
    validator: Validator | None = field(default=None, compare=False)
    extended: bool = False

    def matches(self, h: str) -> bool:
        """True if ``h`` matches this signature in full and passes its validator."""
        if self.pattern.fullmatch(h) is None:
            return False
        return self.validator is None or self.validator(h)


@dataclass(frozen=True)
class SignatureDB:
    hashcat_version: str
    signatures: tuple[Signature, ...]

    def by_mode(self, mode: int) -> tuple[Signature, ...]:
        return tuple(s for s in self.signatures if s.mode == mode)


def load_signatures(path: str | Path | None = None) -> SignatureDB:
    """Load a signature database from ``path``, or the bundled one if omitted."""
    if path is None:
        text = files("ock").joinpath("data/signatures.yaml").read_text(encoding="utf-8")
        source = "bundled signatures.yaml"
    else:
        text = Path(path).read_text(encoding="utf-8")
        source = str(path)

    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise SignatureError(f"{source}: invalid YAML: {e}") from e

    if not isinstance(doc, dict):
        raise SignatureError(f"{source}: top level must be a mapping")
    if "hashcat_version" not in doc:
        raise SignatureError(f"{source}: missing 'hashcat_version'")
    entries = doc.get("signatures")
    if not isinstance(entries, list):
        raise SignatureError(f"{source}: 'signatures' must be a list")

    sigs: list[Signature] = []
    seen: set[str] = set()
    for i, entry in enumerate(entries, start=1):
        sig = _parse_entry(entry, f"{source}: entry #{i}")
        if sig.name in seen:
            raise SignatureError(f"{source}: entry #{i}: duplicate signature name {sig.name!r}")
        seen.add(sig.name)
        sigs.append(sig)

    return SignatureDB(hashcat_version=str(doc["hashcat_version"]), signatures=tuple(sigs))


@cache
def default_signatures() -> SignatureDB:
    """The bundled database, loaded once per process."""
    return load_signatures()


def _parse_entry(entry: Any, where: str) -> Signature:
    if not isinstance(entry, dict):
        raise SignatureError(f"{where}: must be a mapping, got {type(entry).__name__}")
    if isinstance(entry.get("name"), str):
        where = f"{where} ({entry['name']!r})"

    for key in sorted(_REQUIRED - entry.keys()):
        raise SignatureError(f"{where}: missing required field {key!r}")
    for key in sorted(entry.keys() - _REQUIRED - _OPTIONAL):
        raise SignatureError(f"{where}: unknown field {key!r}")

    name, mode, prior, example = entry["name"], entry["mode"], entry["prior"], entry["example"]
    if not isinstance(name, str) or not name:
        raise SignatureError(f"{where}: 'name' must be a non-empty string")
    if not isinstance(mode, int) or isinstance(mode, bool) or mode < 0:
        raise SignatureError(f"{where}: 'mode' must be a non-negative integer, got {mode!r}")
    if not isinstance(prior, (int, float)) or isinstance(prior, bool) or not 0 <= prior <= 1:
        raise SignatureError(f"{where}: 'prior' must be a number from 0 to 1, got {prior!r}")
    if not isinstance(example, str) or not example:
        raise SignatureError(f"{where}: 'example' must be a non-empty string")

    try:
        pattern = re.compile(entry["regex"])
    except (re.error, TypeError) as e:
        raise SignatureError(f"{where}: invalid regex: {e}") from e

    contexts = entry.get("contexts", [])
    if not isinstance(contexts, list):
        raise SignatureError(f"{where}: 'contexts' must be a list")
    for ctx in contexts:
        if ctx not in KNOWN_CONTEXTS:
            raise SignatureError(
                f"{where}: unknown context {ctx!r} (known: {', '.join(sorted(KNOWN_CONTEXTS))})"
            )

    validator = None
    if "validate" in entry:
        validator = VALIDATORS.get(entry["validate"])
        if validator is None:
            raise SignatureError(f"{where}: unknown validator {entry['validate']!r}")

    extended = entry.get("extended", False)
    if not isinstance(extended, bool):
        raise SignatureError(f"{where}: 'extended' must be true or false")

    sig = Signature(
        name=name,
        mode=mode,
        pattern=pattern,
        prior=float(prior),
        example=example,
        contexts=frozenset(contexts),
        validator=validator,
        extended=extended,
    )
    if not sig.matches(example):
        raise SignatureError(f"{where}: example does not match its own regex/validator")
    return sig
