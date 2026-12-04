# cryptoscan

Before a team can plan a move to post-quantum cryptography, it has to know what it uses today and where. cryptoscan reads a source tree, lists the cryptography it finds, and helps decide which quantum-vulnerable uses to move first, using numbers that you supply.

It only reads files. It needs Python 3.9 or newer and has no dependencies.

## Install and run

```bash
pip install git+https://github.com/0xM44k/cryptoscan

cryptoscan path/to/repo                                    # grouped text report
cryptoscan path/to/repo --min-confidence normal            # hide lines that only declare
cryptoscan path/to/repo --format json --fail-on broken     # CI gate
cryptoscan path/to/repo --format cbom -o cbom.json         # CycloneDX 1.6 CBOM
cryptoscan path/to/repo --format sarif -o cryptoscan.sarif # code-scanning viewers
```

To try it on the bundled example:

```bash
git clone https://github.com/0xM44k/cryptoscan && cd cryptoscan/examples/demo-repo
cryptoscan .
```

Part of the output:

```text
BROKEN  MD5  x1 in 1 files  [quantum: reduced]
        Collisions are practical. Acceptable only for non-security checksums.
WEAK    RSA  x1 in 1 files  [quantum: vulnerable]
        Broken by Shor's algorithm on a large quantum computer. Key size below 2048 is also weak classically.

Quantum migration priority (from your config)
  start-now services/payments/crypto_util.py:9 RSA: data lifetime 10 + migration 4 > horizon 12 (usage unclear: treated as confidentiality)
```

## Deciding what to migrate first

Add a `.cryptoscan.json` to the directory you run cryptoscan from, usually the project root, or point to one with `--config`. [`examples/demo-repo/.cryptoscan.json`](examples/demo-repo/.cryptoscan.json) is a working example.

```json
{
  "quantum_horizon_years": 12,
  "migration_years": 4,
  "signature_validity_years": 2,
  "paths": [{"glob": "services/payments/*", "data_lifetime_years": 10}],
  "ignore": ["tests/*"]
}
```

For each RSA, elliptic-curve or finite-field DH/DSA hit, cryptoscan applies Mosca's inequality: if the years the data must stay secret plus the years needed to migrate exceed the years until a capable quantum computer, the hit is marked `start-now`, otherwise `plan`. Without your numbers it says `unassessed`.

The values above are placeholders, not a forecast. There is deliberately no default horizon, because choosing it is a judgement only you can make. [docs/RESEARCH.md](docs/RESEARCH.md) lists the sources, including NIST IR 8547, which was still a draft at the time of that research.

## Using an algorithm, or only naming it

A table of cipher suite names and a call to `md5()` look alike to a pattern match. For Python, Java, JavaScript, TypeScript, Go, C, C++, C#, Rust and Kotlin, cryptoscan therefore marks a hit as low confidence when its line only declares something:

- an import or re-export;
- a docstring or comment;
- an enum member;
- a constant whose value is a literal or a table of literals;
- a TypeScript interface or string-union type;
- in C and C++, `#include`, `#if`-style preprocessor lines, and `#define` of a flag or a literal;
- in C#, Rust and Kotlin, `const` and `static` items with literal values, and in Rust attributes such as `#[cfg(feature = "md5")]`.

Anything that calls something, and anything it is unsure about, stays at normal confidence. A call that shares a line with an import is still a call. Low-confidence hits are shown and tagged by default. `--min-confidence normal` hides them, says how many it hid, and makes `--fail-on` follow what is shown. Private keys with key data, and certificates, are never marked down.

Python is parsed with the standard `ast` module, which also lets it follow renamed imports:

```python
from hashlib import md5 as checksum
digest = checksum(data)      # reported as MD5, context "alias of hashlib.md5"
```

Renamed imports are followed in JavaScript, TypeScript, Go, Rust, Kotlin and C# as well (`import { md5 as hash }`, `const sum = require("md5")`, Go `import m "crypto/md5"`, Rust `use sha1::Sha1 as H`, Kotlin `import x.MD5 as U`, C# `using H = System.Security.Cryptography.MD5`). Java has no import renaming, so there is nothing to follow there. A name that is also declared, assigned or used as a parameter anywhere in the file is left alone, because guessing wrong would name the wrong algorithm.

The other languages are read by a small tokenizer, not a full parser. If a file cannot be tokenized cleanly, every hit in it stays at normal confidence. The same applies to comment lines in files with JSX markup or a cgo preamble, where something that looks like a comment may be shown on screen or compiled.

### How far to trust it

Version 0.5.0 was run over the security-related sources of JDK 21, Go 1.26's `crypto` tree, 14 npm packages and the Python 3.13 standard library. Version 0.6.0 added five languages and was run over one repository for each.

| Language | Hits | Marked low |
| --- | --- | --- |
| Java | 9,356 | 2,195 |
| Go | 5,818 | 461 |
| TypeScript | 1,574 | 307 |
| JavaScript | 3,292 | 187 |
| Python | 123 | 22 |

The newly hidden lines outside comments were searched for anything shaped like a call. Four matched: two Java array constants, and two lines of a Go test program stored inside a string constant. Random samples from each category were read as well. An earlier run showed C code in a cgo preamble being treated as a comment; that is fixed and covered by a test. This was a review of samples and call-shaped lines, not of every hit.

It still misses some declarations. On Python's `ssl.py`, 3 of 13 hits stay at normal confidence: a `getattr` lookup, a version comparison and a certificate header.

| Language (0.6.0) | Repository | Hits | Marked low |
| --- | --- | --- | --- |
| C | OpenSSL | 38,507 | 4,405 |
| C# | Bouncy Castle for .NET | 21,240 | 1,446 |
| Rust | rustls, RustCrypto `RSA` and `hashes` | 4,744 | 561 |
| Kotlin | OkHttp | 865 | 10 |

Each was scanned with 0.5.0 and with 0.6.0 and compared. Apart from the rule change described under the sample below, no hit disappeared; the only differences are the confidence labels and three extra hits from a renamed Rust import (`use sha1_checked::Sha1 as Sha1Checked`). The lines newly marked low were searched for anything shaped like a call. What matched was harmless: parenthesised numbers in OpenSSL macros such as `(1 << 2)`, Rust enum variants that carry types such as `Ok(Output<Sha1>)`, and Kotlin enum entries such as `TLS_1_1("TLSv1.1")`. Random samples of every category were read too. This was a review of samples, not of every hit.

## What it detects

MD5, SHA-1, DES, 3DES, RC4, ECB mode, RSA (flagging keys under 2048 bits when the size is visible within four lines), elliptic-curve algorithms and weak curves, finite-field DH and DSA, old SSL and TLS versions, AES, ChaCha20, SHA-2 and SHA-3, key derivation functions, post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, Kyber, Dilithium, SPHINCS+, Falcon), weak random generators near words such as key or token, committed private keys and certificates. Key contents are never printed.

Parsers and tests often quote a `BEGIN ... PRIVATE KEY` line with no key behind it. In source files, a quoted header with no key data on that line or the eight below is reported as `CS-KEY-MARKER` with status `ok`. A key assembled at run time from separate pieces would look the same, so check those entries. In every other file type a header counts as a key.

## Detection on real code

The detection rules were measured with version 0.4.0 and have changed once since (the OpenSSL constant fix described under "Precision"). Reference call sites came from a separate, narrower finder (Python's `ast`, and a short list of well-known calls for Go, Java, JavaScript and C). "Found" means the expected algorithm was reported on that line.

| Set | Reference call sites | 0.3.2 | 0.4.0 |
| --- | --- | --- | --- |
| Used while improving the rules: Go's `crypto`, PyCryptodome, paramiko, Django, node-forge, ssh2, Apache MINA SSHD, Commons Codec, jjwt, libssh2 and others | 2,079 | 1,605 | 2,075 |
| Held back until the rules were written: asyncssh, passlib, python-jose, tlslite-ng, openpgp, elliptic, sshpk, golang.org/x/crypto, curl, sshj, java-jwt and others | 250 | 220 | 247 |

The first row says little about general accuracy, since the rules were tuned on it. The second is the fairer figure. Three more gaps that it exposed were fixed afterwards, giving 249 of 250. The finder covers common calls only, so neither row measures recall for all cryptography, and precision was checked by sampling.

## Precision

This was measured on 200 reported lines at normal confidence and 47 at low confidence, drawn at random from ten repositories: OpenSSL (C), Bouncy Castle for .NET (C#), rustls and RustCrypto `hashes` (Rust), OkHttp (Kotlin), Commons Codec (Java), jsonwebtoken and jose (JavaScript and TypeScript), paramiko (Python) and Go's `crypto`. Twenty normal-confidence lines and up to five low-confidence lines came from each. Each line was read, with the lines around it when needed, and given one label:

- **U**, the line runs or configures the algorithm: a call, a constructor, a value handed to a library, a key size.
- **R**, the line names the algorithm without using it: a definition, a table, a `switch` case, a type, a test title, an error message, a test vector.
- **F**, the line is not about that algorithm.

| Normal confidence | Lines | Share |
| --- | --- | --- |
| U, a use | 93 | 46.5% (95% interval 39.7% to 53.4%) |
| R, a mention | 104 | 52.0% |
| F, wrong | 3 | 1.5% |

So about half of what is reported at normal confidence is a real use, and nearly all the rest is the algorithm's name in a table, test or message. The share of U ranged from 20% (jose, which is full of test tables) to 75% (Commons Codec). Of the low-confidence lines, all 47 were declarations; five were wrong for the same reason as the three false ones.

The five wrong lines all came from one pattern in OpenSSL: constants such as `SSL3_AL_FATAL`, `TLS1_RT_CRYPTO_KEY` or `TLS1_TXT_…` were taken for the obsolete protocol versions. The rule now skips `TLS1_` and `SSL3_` names followed by `RT`, `AD`, `AL`, `MT`, `TXT`, `CK`, `RFC` or `PRF`, and still reports `TLS1_VERSION`, `SSL3_VERSION` and `SSLv3_method`. That removed 2,921 hits from the OpenSSL scan, and all of them were names in those families. The fix was made after the sample was drawn, so the figures above are for the code before it.

What this does not show. I did the labelling myself, once, and nobody has checked it; the labels, with the repository, commit, file and line, are in `tests/labelled/sample.csv` so that anyone can re-label them, and `python tools/precision.py` totals them. Twenty lines per repository is a small sample, so per-repository figures are rough. It measures precision only. How many real uses are missed was not measured here.

## Limits

- Matching is textual, one line at a time, with no data flow. Expect false positives and misses.
- An algorithm chosen by configuration, a constant or a dependency is not seen. Renamed imports are followed in Python only.
- A mention counts: type names, string contents and test-vector labels can be reported next to real calls. Large projects produce thousands of hits, so start with the grouped summary.
- Code kept inside a constant string, such as an embedded script, counts as a declaration.
- Other languages (Swift, Scala, PHP, Ruby, Objective-C and so on) have no declaration check or renamed-import tracking.
- C and C++ macros are read only as far as `#define NAME literal`; a macro that expands to a call stays at normal confidence. A `.h` file is read as C or C++ without telling which. Kotlin and Rust nested comments, C# interpolated strings and C++ raw strings are tokenized; anything the tokenizer cannot read leaves the whole file at normal confidence.
- Renamed imports are matched by name within a file. A name that is declared or used as a parameter anywhere in the file is skipped, so some real aliases are missed. Re-exports through another module are not followed.
- Lines that start with a comment marker, and import lines, are skipped. In C-family files `#` lines are read, because `#define` is code.
- Whether a use is for confidentiality or signatures is guessed from nearby words.
- The algorithm status labels summarise common positions. Check them against your own standards.
- The tool has not been independently reviewed.

## Still to do

- Have someone other than the author label the precision sample.
- Measure how many real uses are missed (recall) on a labelled set.
- Declaration checks for Swift, Scala and PHP.

## Development

```bash
pip install pytest jsonschema     # test-only dependencies
python -m pytest tests/
```

There are 82 tests. One validates the CBOM output for every asset type against the official CycloneDX 1.6 schema, which is stored under `tests/` so the check runs offline.

## Licence

MIT. Written by Maak ([0xM44k](https://github.com/0xM44k)).
