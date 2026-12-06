# ock — Hash Identifier for Hashcat

> **Status:** Design / technical outline. Nothing below is implemented yet.

`ock` is a Python command-line tool that takes one or more hash strings, works out which algorithms they could be, and prints the matching **hashcat mode (`-m`) numbers**, ranked by likelihood. The goal is to go from "I have a hash" to a working `hashcat` command quickly.

```
$ ock '$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'

  #  Mode   Name                     Confidence
  1  3200   bcrypt $2*$, Blowfish    high

  hashcat -m 3200 -a 0 hash.txt wordlist.txt
```

---

## 1. Goals and non-goals

**Goals**
- Identify common hash formats from the string alone, offline, with no dependency on hashcat being installed.
- Map every candidate to its hashcat mode number and name.
- Rank ambiguous results (for example, 32 hex characters could be MD5, NTLM, MD4 and others) instead of returning a flat, unordered list.
- Process single hashes, files of hashes and stdin, and group mixed input by type.
- Produce output that is readable by people (table) and by scripts (JSON, bare mode numbers).

**Non-goals**
- Cracking or verifying hashes. `ock` only identifies them.
- Telling apart formats that are indistinguishable by structure (MD5 and NTLM are both 32 hex characters). `ock` ranks these and explains the ambiguity; it does not guess with false certainty.

### How this differs from `hashcat --identify`

Hashcat (6.2+) can identify hashes itself, but only with hashcat installed, and it returns every matching mode without ranking or context. `ock` adds ranking, hints from context, grouping of mixed files, and a ready-to-run command line.

---

## 2. CLI design

```
ock [OPTIONS] [HASH ...]
```

| Input | Example |
|---|---|
| Positional hash(es) | `ock 5f4dcc3b5aa765d61d8327deb882cf99` |
| File (one hash per line) | `ock -f hashes.txt` |
| Stdin | `cat dump.txt \| ock -` |

| Option | Purpose |
|---|---|
| `-f, --file PATH` | Read hashes from a file |
| `-o, --output {table,json,modes}` | Output format. `modes` prints only mode numbers, for piping |
| `-n, --top N` | Show the N most likely candidates (default 5) |
| `-a, --all` | Show every candidate, including unlikely ones |
| `--context {windows,linux,web,db,network}` | Hint at where the hash came from, to re-rank candidates |
| `--cmd` | Print a suggested `hashcat` command line for the top candidate |
| `--group` | For file input, group lines by detected type and write `<mode>.txt` files ready for hashcat |
| `--extended` | Include rare and salted-raw formats (for example `md5($salt.$pass)`) |
| `-q, --quiet` | Print only the top mode number |
| `--list` | List every signature `ock` knows |
| `-v, --verbose` | Explain why each candidate matched |

**Exit codes:** `0` at least one match, `1` no match, `2` usage or input error.

---

## 3. How identification works

Detection runs as a pipeline. Each stage narrows or re-scores the candidate set.

```
input line
   │
   ▼
1. Normalise      strip whitespace, split "user:hash" (pwdump, shadow, etc.)
   │
   ▼
2. Prefix match   unambiguous markers: $2y$, $6$, $krb5tgs$, $argon2id$ …
   │                └─ hit → high confidence, usually done
   ▼
3. Structure      length, character set (hex / base64 / crypt64), separators,
   │              field count (e.g. NetNTLMv2 has 6 colon-separated fields)
   ▼
4. Validation     per-format checks: bcrypt cost in range, valid base64
   │              padding, iteration counts that are numbers, etc.
   ▼
5. Ranking        prior popularity × structural fit × --context weighting
   │
   ▼
ranked candidates
```

### Signal types

| Signal | Example | Strength |
|---|---|---|
| Unique prefix | `$6$` → sha512crypt (1800) | Definitive |
| Field layout | `user::domain:challenge:ntproofstr:blob` → NetNTLMv2 (5600) | Definitive |
| Length + charset | 64 hex → SHA2-256, SHA3-256, Keccak-256, BLAKE2s… | Ambiguous |
| Encoding | 28 base64 characters ending in `=` → base64 SHA-1 digest | Moderate |
| Context hint | `--context windows` + 32 hex → NTLM ranked above MD5 | Re-ranks only |

### Ranking

Each signature carries a `prior` (0–1): how common the format is in practice. Final score:

```
score = prior × fit × context_weight
```

- `fit` is 1.0 for a clean match, and 0.5 for hex that mixes upper and lower case (real digests use one case throughout).
- `context_weight` is 1.0 by default. With `--context`, formats common in that context get ×1.5, and formats tied only to other contexts get ×0.75. Formats with no listed contexts stay at 1.0.

Ties go to the higher `prior`, then the lower mode number, so output order is deterministic.

Scores rank candidates against each other; they are not probabilities, and a context boost can push one above 1.0. They map to the labels `high` (≥ 0.75), `medium` (≥ 0.4) and `low` in table output, and are given as raw numbers in JSON. All constants live in `ranking.py`.

Example (`8743b52063cd84097a65d1633f5c74f5`):

| Mode | No context | `--context windows` |
|---|---|---|
| 0 MD5 | 0.90 high | 0.675 medium |
| 1000 NTLM | 0.80 high | **1.20 high** (first) |
| 900 MD4 | 0.20 low | 0.20 low |

---

## 4. Signature database

Signatures are **data, not code**: a YAML file that can be extended without touching Python.

```yaml
hashcat_version: '7.0.0'      # version the modes and examples were checked against

signatures:
  - name: 'bcrypt $2*$, Blowfish (Unix)'
    mode: 3200
    regex: '\$2[abxy]?\$\d{2}\$[./0-9A-Za-z]{53}'
    prior: 0.95
    contexts: [web, linux]
    example: '$2a$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou'
    validate: bcrypt_cost     # optional Python hook in validators.py

  - name: 'NTLM'
    mode: 1000
    regex: '[a-fA-F0-9]{32}'
    prior: 0.8
    contexts: [windows]
    example: 'b4b9b02e6f09a9bd760f388b67351e2b'
```

The loader (`signatures.py`) checks every entry when it loads: required fields, types, regex compilation, known contexts and validators, no unknown keys, no duplicate names, and that each `example` matches its own signature. A bad entry fails immediately with an error that names it.

Fields:

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Hashcat's name for the mode (unique) |
| `mode` | yes | Hashcat `-m` number |
| `regex` | yes | Pattern for the whole hash string (applied with `re.fullmatch`, so no anchors needed) |
| `prior` | yes | Base likelihood, 0–1 |
| `contexts` | no | Contexts where this format is common |
| `example` | yes | A known-good hash, used by the tests |
| `validate` | no | Name of a Python function for checks a regex cannot express |
| `extended` | no | `true` hides the format unless `--extended` is set |

### Initial coverage (v0.1)

The first release targets the formats people meet most often. Every mode number, name and example below was taken from `hashcat --example-hashes` (hashcat v7.0.0).

| Category | Formats (mode) |
|---|---|
| Raw digests | MD5 (0), SHA1 (100), SHA2-224 (1300), SHA2-256 (1400), SHA2-384 (10800), SHA2-512 (1700), MD4 (900), RIPEMD-160 (6000), SHA3-256 (17400) |
| Windows | LM (3000), NTLM (1000), DCC/mscash (1100), DCC2/mscash2 (2100), NetNTLMv1 (5500), NetNTLMv2 (5600) |
| Kerberos | TGS-REP etype 23 (13100), AS-REP etype 23 (18200) |
| Unix crypt | descrypt (1500), md5crypt (500), sha256crypt (7400), sha512crypt (1800), bcrypt (3200) |
| Web / DB | phpass (400), MySQL 4.1+ (300), PBKDF2-HMAC-SHA256 (10900), Django PBKDF2-SHA256 (10000) |
| Wireless | WPA-PBKDF2-PMKID+EAPOL (22000) |

---

## 5. Project layout

```
ock/
├── README.md
├── pyproject.toml            # packaging, console_scripts entry point "ock"
├── src/
│   └── ock/
│       ├── __init__.py
│       ├── __main__.py       # python -m ock
│       ├── cli.py            # argparse, I/O, exit codes
│       ├── normalize.py      # whitespace, user:hash splitting, input formats
│       ├── identify.py       # pipeline: prefix → structure → validate → rank
│       ├── signatures.py     # loads and compiles the YAML database
│       ├── validators.py     # per-format checks beyond regex
│       ├── ranking.py        # scoring and context weighting
│       ├── output.py         # table / json / modes / hashcat command
│       └── data/
│           └── signatures.yaml
└── tests/
    ├── test_signatures.py    # every signature's example matches itself
    ├── test_identify.py      # ambiguity and ranking cases
    ├── test_cli.py           # end-to-end CLI runs
    └── fixtures/
        └── mixed_hashes.txt
```

### Core data types

```python
@dataclass(frozen=True)
class Signature:
    name: str
    mode: int
    pattern: re.Pattern[str]
    prior: float
    example: str
    contexts: frozenset[str]
    validator: Callable[[str], bool] | None
    extended: bool

    def matches(self, h: str) -> bool: ...   # fullmatch + validator

@dataclass(frozen=True)
class SignatureDB:
    hashcat_version: str
    signatures: tuple[Signature, ...]

    def by_mode(self, mode: int) -> tuple[Signature, ...]: ...

@dataclass(frozen=True)
class Candidate:
    signature: Signature
    score: float
    reasons: list[str]        # shown with --verbose

@dataclass
class Result:
    raw: str                  # the line as given
    hash: str                 # after normalisation
    username: str | None
    candidates: list[Candidate]
```

`identify(hash: str, context: str | None = None, extended: bool = False) -> Result` is the public library function. The CLI is a thin wrapper around it.

---

## 6. Dependencies

- **Python 3.10+**
- `PyYAML`: loads the signature database
- `rich` (optional): coloured table output; falls back to plain text without it
- Standard library for everything else (`argparse`, `re`, `json`, `base64`)

Dev: `pytest`, `ruff`.

---

## 7. Testing strategy

1. **Self-test of signatures:** every signature's `example` must be identified, with that signature among the candidates. This catches broken regexes as soon as a signature is added.
2. **Cross-check against hashcat (optional):** if hashcat is installed, a script parses `hashcat --example-hashes` and checks that `ock` returns the right mode for each example it claims to support.
3. **Ambiguity cases:** fixed inputs with expected ranking orders (32 hex + `--context windows` → NTLM first).
4. **Negative cases:** random strings, truncated hashes and wrong charsets must produce no match, not a false positive.
5. **CLI tests:** stdin, file input, `--group` output files, JSON schema, exit codes.

---

## 8. Output formats

**Table (default):** shown at the top of this file.

**JSON (`-o json`):**
```json
[
  {
    "input": "admin:8846f7eaee8fb117ad06bdd830b7586c",
    "hash": "8846f7eaee8fb117ad06bdd830b7586c",
    "username": "admin",
    "candidates": [
      {"mode": 1000, "name": "NTLM", "score": 0.72},
      {"mode": 0,    "name": "MD5",  "score": 0.65},
      {"mode": 900,  "name": "MD4",  "score": 0.20}
    ]
  }
]
```

**Modes (`-o modes`):** one mode per line, so you can write:
```
hashcat -m "$(ock -q "$HASH")" hash.txt rockyou.txt
```

---

## 9. Roadmap

| Version | Scope |
|---|---|
| **0.1** | Core pipeline, YAML signatures, v0.1 coverage table, table/JSON/modes output, tests |
| **0.2** | `--context` ranking, `--group` for mixed files, `user:hash` and pwdump/shadow parsing |
| **0.3** | `--extended` salted-raw formats, base64-encoded digest detection, `--cmd` with attack-mode suggestions |
| **0.4** | Generate signatures from `hashcat --example-hashes`, broad coverage, PyPI release |

---

## 10. Known limitations

- **Structural collisions cannot be avoided.** Many algorithms produce output of the same length in the same charset. Ranking reduces the problem but cannot remove it; when you are unsure, try the top two or three modes.
- **Salted raw hashes** (`hash:salt`) look the same for many modes (10, 20, 110, 120, 1410, …). `ock` can say "salted raw, digest looks like MD5" but cannot tell which order the salt was used in.
- **Mode numbers change between hashcat releases** now and then, and new modes are added. The signature file records which hashcat version it was checked against.

---

## Legal

Use only on hashes you own or are authorised to test.
