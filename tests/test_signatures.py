import textwrap

import pytest

from ock.signatures import (
    KNOWN_CONTEXTS,
    Signature,
    SignatureDB,
    SignatureError,
    default_signatures,
    load_signatures,
)
from ock.validators import bcrypt_cost

DB = default_signatures()


# --- bundled database -------------------------------------------------------


def test_default_db_loads():
    assert isinstance(DB, SignatureDB)
    assert DB.hashcat_version == "7.0.0"
    assert len(DB.signatures) == 27


def test_default_db_is_cached():
    assert default_signatures() is DB


@pytest.mark.parametrize("sig", DB.signatures, ids=lambda s: f"{s.mode}-{s.name}")
def test_every_example_matches_its_own_signature(sig: Signature):
    assert sig.matches(sig.example)


@pytest.mark.parametrize("sig", DB.signatures, ids=lambda s: f"{s.mode}-{s.name}")
def test_contexts_are_known(sig: Signature):
    assert sig.contexts <= KNOWN_CONTEXTS


def test_by_mode_lookup():
    assert [s.name for s in DB.by_mode(1000)] == ["NTLM"]
    assert DB.by_mode(999999) == ()


# --- Signature.matches ------------------------------------------------------


def test_matches_requires_full_string():
    md5 = DB.by_mode(0)[0]
    assert md5.matches("8743b52063cd84097a65d1633f5c74f5")
    assert not md5.matches("x8743b52063cd84097a65d1633f5c74f5")
    assert not md5.matches("8743b52063cd84097a65d1633f5c74f5x")


def test_matches_runs_validator():
    bcrypt = DB.by_mode(3200)[0]
    good = bcrypt.example
    bad_cost = good[:4] + "03" + good[6:]  # cost below bcrypt's minimum of 4
    assert bcrypt.matches(good)
    assert not bcrypt.matches(bad_cost)


# --- validators -------------------------------------------------------------


@pytest.mark.parametrize(
    "cost, ok", [("03", False), ("04", True), ("10", True), ("31", True), ("32", False)]
)
def test_bcrypt_cost(cost, ok):
    h = f"$2a${cost}$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou"
    assert bcrypt_cost(h) is ok


# --- loader error handling --------------------------------------------------

VALID_ENTRY = """\
  - name: MD5
    mode: 0
    regex: '[a-f0-9]{32}'
    prior: 0.9
    example: '8743b52063cd84097a65d1633f5c74f5'
"""


def write_db(tmp_path, body: str, header: str = "hashcat_version: '7.0.0'\nsignatures:\n"):
    p = tmp_path / "sigs.yaml"
    p.write_text(header + textwrap.dedent(body) if body else header, encoding="utf-8")
    return p


def test_load_from_path(tmp_path):
    db = load_signatures(write_db(tmp_path, VALID_ENTRY))
    assert [s.mode for s in db.signatures] == [0]
    assert db.signatures[0].contexts == frozenset()
    assert db.signatures[0].validator is None
    assert db.signatures[0].extended is False


@pytest.mark.parametrize(
    "body, message",
    [
        (VALID_ENTRY.replace("    mode: 0\n", ""), "missing required field 'mode'"),
        (VALID_ENTRY.replace("mode: 0", "mode: zero"), "'mode' must be"),
        (VALID_ENTRY.replace("mode: 0", "mode: -1"), "'mode' must be"),
        (VALID_ENTRY.replace("prior: 0.9", "prior: 1.5"), "'prior' must be"),
        (VALID_ENTRY.replace("'[a-f0-9]{32}'", "'[a-f'"), "invalid regex"),
        (VALID_ENTRY + "    validate: nope\n", "unknown validator 'nope'"),
        (VALID_ENTRY + "    contexts: [mars]\n", "unknown context 'mars'"),
        (VALID_ENTRY + "    colour: red\n", "unknown field 'colour'"),
        (VALID_ENTRY + "    extended: maybe\n", "'extended' must be"),
        (VALID_ENTRY.replace("8743b5", "zzzzzz"), "example does not match"),
        (VALID_ENTRY + VALID_ENTRY, "duplicate signature name 'MD5'"),
    ],
)
def test_invalid_entries_raise(tmp_path, body, message):
    with pytest.raises(SignatureError, match=message):
        load_signatures(write_db(tmp_path, body))


def test_error_names_the_entry(tmp_path):
    body = VALID_ENTRY + VALID_ENTRY.replace("MD5", "Broken").replace("prior: 0.9", "prior: 2")
    with pytest.raises(SignatureError, match=r"entry #2 \('Broken'\)"):
        load_signatures(write_db(tmp_path, body))


@pytest.mark.parametrize(
    "text, message",
    [
        ("- just a list\n", "top level must be a mapping"),
        ("signatures: []\n", "missing 'hashcat_version'"),
        ("hashcat_version: '7.0.0'\n", "'signatures' must be a list"),
        ("hashcat_version: '7.0.0'\nsignatures: [1]\n", "must be a mapping"),
        ("hashcat_version: '7.0.0'\nsignatures: [\n", "invalid YAML"),
    ],
)
def test_invalid_file_structure_raises(tmp_path, text, message):
    p = tmp_path / "sigs.yaml"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(SignatureError, match=message):
        load_signatures(p)
