import textwrap

import pytest

from ock.identify import Candidate, Result, identify
from ock.ranking import confidence
from ock.signatures import default_signatures, load_signatures

DB = default_signatures()
MD5 = "8743b52063cd84097a65d1633f5c74f5"
SHA1 = "b89eaac7e61417341b710b727768294d0e6a277b"


def modes(result: Result) -> list[int]:
    return [c.signature.mode for c in result.candidates]


# --- basic behaviour --------------------------------------------------------


def test_returns_result_with_candidates():
    r = identify(MD5)
    assert isinstance(r, Result)
    assert r.raw == MD5 and r.hash == MD5 and r.username is None
    assert all(isinstance(c, Candidate) for c in r.candidates)


def test_whitespace_is_stripped_but_raw_kept():
    r = identify(f"  {MD5}\t\n")
    assert r.raw == f"  {MD5}\t\n"
    assert r.hash == MD5
    assert modes(r)[0] == 0


@pytest.mark.parametrize("junk", ["", "   ", "hello world", "zz" * 16, MD5[:-1]])
def test_no_match(junk):
    assert identify(junk).candidates == []


def test_every_candidate_explains_itself():
    for c in identify(MD5).candidates:
        assert c.reasons


# --- definitive formats -----------------------------------------------------

DEFINITIVE = [2100, 5500, 5600, 13100, 18200, 500, 7400, 1800, 3200, 400, 10900, 10000, 22000]


@pytest.mark.parametrize("mode", DEFINITIVE)
def test_definitive_formats_have_one_candidate(mode):
    sig = DB.by_mode(mode)[0]
    r = identify(sig.example)
    assert modes(r) == [mode]
    assert r.candidates[0].confidence == "high"


@pytest.mark.parametrize("sig", DB.signatures, ids=lambda s: f"{s.mode}-{s.name}")
def test_every_example_is_among_its_candidates(sig):
    assert sig.mode in modes(identify(sig.example))


# --- ranking ambiguous hex --------------------------------------------------


def test_32_hex_default_order():
    assert modes(identify(MD5)) == [0, 1000, 900]


def test_32_hex_windows_context_puts_ntlm_first():
    assert modes(identify(MD5, context="windows"))[:2] == [1000, 0]


def test_32_hex_linux_context_keeps_md5_first():
    assert modes(identify(MD5, context="linux"))[0] == 0


def test_40_hex_order():
    assert modes(identify(SHA1)) == [100, 300, 6000]


def test_40_hex_with_star_is_mysql_only():
    assert modes(identify("*" + SHA1.upper())) == [300]


def test_db_context_promotes_mysql_over_ripemd():
    m = modes(identify(SHA1, context="db"))
    assert m.index(300) < m.index(6000)


def test_scores_are_descending():
    scores = [c.score for c in identify(MD5, context="windows").candidates]
    assert scores == sorted(scores, reverse=True)


def test_mixed_case_hex_is_penalised():
    clean = identify(MD5).candidates[0]
    mixed = identify(MD5[:8].upper() + MD5[8:]).candidates[0]
    assert mixed.signature.mode == clean.signature.mode
    assert mixed.score < clean.score
    assert any("mixed-case" in reason for reason in mixed.reasons)


def test_uniform_uppercase_hex_is_not_penalised():
    assert identify(MD5.upper()).candidates[0].score == identify(MD5).candidates[0].score


def test_unknown_context_raises():
    with pytest.raises(ValueError, match="unknown context 'mars'"):
        identify(MD5, context="mars")


# --- confidence labels ------------------------------------------------------


@pytest.mark.parametrize(
    "score, label",
    [(1.2, "high"), (0.75, "high"), (0.74, "medium"), (0.4, "medium"), (0.39, "low"), (0, "low")],
)
def test_confidence_labels(score, label):
    assert confidence(score) == label


# --- database-driven behaviour ----------------------------------------------


def custom_db(tmp_path, body):
    p = tmp_path / "sigs.yaml"
    p.write_text("hashcat_version: '7.0.0'\nsignatures:\n" + textwrap.dedent(body), "utf-8")
    return load_signatures(p)


def test_extended_signatures_hidden_unless_requested(tmp_path):
    db = custom_db(
        tmp_path,
        """\
          - name: Common
            mode: 1
            regex: 'a+'
            prior: 0.5
            example: 'aaa'
          - name: Rare
            mode: 2
            regex: 'a+'
            prior: 0.5
            example: 'aaa'
            extended: true
        """,
    )
    assert modes(identify("aaa", db=db)) == [1]
    assert modes(identify("aaa", db=db, extended=True)) == [1, 2]


def test_ties_break_by_mode_number(tmp_path):
    db = custom_db(
        tmp_path,
        """\
          - name: Later
            mode: 20
            regex: 'a+'
            prior: 0.5
            example: 'aaa'
          - name: Earlier
            mode: 10
            regex: 'a+'
            prior: 0.5
            example: 'aaa'
        """,
    )
    assert modes(identify("aaa", db=db)) == [10, 20]
