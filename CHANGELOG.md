# Changelog

## 0.6.0 — 2026-12
- The declaration-versus-use check now covers C, C++, C#, Rust and Kotlin: includes and preprocessor lines, `#define` of a literal, `const` and `static` items, enum members, Rust attributes, comments (nested ones in Rust and Kotlin) and imports are tagged `confidence: low`.
- Renamed imports are followed in JavaScript, TypeScript, Go, Rust, Kotlin and C#, as Python already was. Java has no import renaming.
- Fixed: OpenSSL-style constants such as `SSL3_AL_FATAL`, `TLS1_RT_CRYPTO_KEY` and `TLS1_TXT_…` were reported as obsolete protocol versions. `TLS1_VERSION`, `SSL3_VERSION` and `SSLv3_method` are still reported.
- A precision sample of 247 hand-labelled lines from ten repositories is in `tests/labelled/`, with `tools/precision.py` to total it. See the README for what it shows and what it does not.
- 22 new tests (82 total).

## 0.5.0 — 2026-11
- The declaration-versus-use check now covers Java, JavaScript, TypeScript and Go as well as Python: imports, comments, enum members, literal constants and TypeScript type declarations are tagged `confidence: low`.
- Python: renamed imports are followed (`from hashlib import md5 as checksum`), and classes turned into enums by `@_simple_enum` or `@global_enum` are recognised.
- Fixed: a use sharing a line with an import, such as `import hashlib; hashlib.md5(x)`, was marked as a declaration, so `--min-confidence normal` hid it. The same happened to a call in a one-line function header.
- Fixed: a form feed or Unicode line separator in a file shifted the reported line numbers.
- Files are parsed for context only when they have hits.

19 new tests (60 total).

## 0.4.0 — 2026-11
Detection checked against real libraries, not only hand-written examples.

- Now found: elliptic-curve API calls in Python, Go, C, Java and JavaScript (for example `ec.generate_private_key`, `X25519PrivateKey`, `elliptic.P256`, `EC_KEY_new`, `createECDH`, `getInstance("EC")`), PyCryptodome `DES3`, Commons Codec `md5Hex`/`sha1Hex`, `HmacSHA1`/`HmacMD5` names, Java `getInstance("DH")`, and Java `getInstance("AES")`, which defaults to ECB.
- False alarms removed: "ECB" inside hexadecimal constants, `OpenSSL 3` read as SSL 3, flags that disable old protocols (`OP_NO_SSLv3`), `PROTOCOL_SSLv23`, `3des-cbc` reported as single DES, Go's `config.rand()` reported as a weak generator, and `sntrup761x25519` hybrids reported as classical elliptic curve (now post-quantum).
- A quoted PEM header in source code with no key data on its line or the eight lines below is now reported as `CS-KEY-MARKER` ("header text", status `ok`) instead of a committed private key. It is left out of the CBOM and does not trip `--fail-on`. Key files, config files and any header followed by key data are reported as before.
- Piping the output into a command that stops reading early, such as `head`, ended in a Python traceback. On Linux and macOS it now exits quietly with status 141.
- Packaging uses the current licence format (building from source needs setuptools 77 or newer). Tests now also run on Python 3.14.

9 new tests (41 total).

## 0.3.2 — 2026-11
Fixes for findings that were missed or wrong:

- Private keys and settings in `id_rsa`-style files, `.env` files and other extensionless files that begin with a key or certificate header were not scanned; PGP private key blocks were not recognised.
- Code was skipped when it followed an import on the same line, sat in a method called `from` or began with `#` (JavaScript private methods), or used a C# `using` declaration or block.
- `md5sum`, `sha1sum` and `openssl genrsa` are now detected, and RSA sizes are read from `genrsa`, `ssh-keygen -b` and `rsa:1024`.
- The Falcon web framework was reported as a post-quantum algorithm, and ML-DSA, SLH-DSA and FN-DSA were also reported as classical DSA.

4 new tests (32 total).

## 0.3.1 — 2026-11
- CBOM output was schema-invalid when a project contained TLS settings, a private key or a certificate; these are now `protocol`, `related-crypto-material` and `certificate` assets, and the test validates every asset type.
- Detects `SHA1withRSA`-style Java names, .NET class names such as `SHA1Managed`, `createHash` calls on a `require(...)` line, `#define` lines in C, and C lines starting with a pointer `*`.
- A mistyped config (`"ignore": "tests/*"`) silently scanned nothing; bad `ignore` or `paths` values are now errors. Unwritable output no longer prints a traceback.
- CI installs pytest; it had been failing for that reason.
- 3 new tests (28 total).

## 0.3.0 — 2026-11
- Python declaration-versus-use pass (`ast`): hits in docstrings, imports, Enum members and UPPER_CASE constant tables are tagged `confidence: low`; new `--min-confidence normal` hides them and reports the count.
- `confidence` and `context` fields added to JSON hits; private keys and certificates are never downgraded.
- Scanning Python files no longer risks leaking `SyntaxWarning` noise to stderr.
- 9 new tests (26 total).

## 0.2.0 — 2026-10
Added `--format sarif`, so findings can go straight into GitHub code scanning or another SARIF viewer.

## 0.1.0 — 2026-10
Initial release. See the README for features and limits.
