# Research record (2026-10-26)

Method: web searches plus page fetches. Search result pages gave titles only; claims below come from fetched pages. In the 2026-10-28 pass the CycloneDX 1.6 documentation and the official JSON schema were fetched; the schema is vendored at tests/bom-1.6.schema.json and the CBOM output is validated against it in the test suite.

## Observed

- Search surfaced several existing CBOM and PQC-discovery tools (for example a PyPI package "quantumshield-pqc", a .NET CBOM CLI, and a vendor code-scanning feature). My fetch of one of them failed, so I do not know what they detect or how they prioritise. This area is crowded; cryptoscan makes no claim to be first.
- [Wikipedia, Cryptographic bill of materials](https://en.wikipedia.org/wiki/Cryptographic_bill_of_materials) (fetched): a CycloneDX CBOM entry is a component with `"type": "cryptographic-asset"`, a `bom-ref` and `cryptoProperties`, with `assetType` (example values `algorithm`, `certificate`) and `algorithmProperties` (`primitive`, `mode`, `parameterSetIdentifier`, `cryptoFunctions`). The page does not list the full enumeration of primitives. cryptoscan 0.3.1 emits `algorithm`, `protocol`, `certificate` and `related-crypto-material` assets; the values are checked by validating output against the vendored schema.
- [postquantum.com on NIST IR 8547](https://postquantum.com/security-pqc/nist-ir-8547-ipd/) (fetched, 2026-10-26): IR 8547 is still an **initial public draft**. It proposes deprecating roughly 112-bit-strength RSA and ECC (for example RSA-2048) after 2030, and disallowing the remaining quantum-vulnerable RSA/ECC by 2035. The page gives no DH dates.
- [postquantum.com on Mosca's theorem](https://postquantum.com/post-quantum/moscas-theorem/) (fetched): X + Y > Q, where X is how long the data must stay secret, Y the time to migrate, Q the time until quantum attackers break current encryption. Q is a forecast. The page notes the inequality is a simplified heuristic and does not model data already being collected.

## Gap targeted and design

Most inventory output is a flat list. Teams need to know *which* quantum-vulnerable uses to migrate first, and that depends on facts only they know: how long the data in that service must stay secret and how long migration will take. cryptoscan lets you state those per path in `.cryptoscan.json` and applies Mosca's inequality, labelling each occurrence `start-now`, `plan` or `unassessed`. It deliberately ships **no default for Q**: choosing it is your judgement, and a default would look like a prediction.

Signatures are treated differently (the exposure is forged signatures after a break, bounded by signature validity, not stored ciphertext), using a usage heuristic from nearby words (sign/verify vs encrypt/key exchange). The heuristic is weak and falls back to treating unknown usage as confidentiality, which errs toward earlier migration.

## Sanity check run

I ran it on Python's own `ssl.py` and `hashlib.py`. It flagged 15 "obsolete SSL/TLS" occurrences in `ssl.py`: those are the library *defining* legacy constants, not using them. This is the main false-positive class: the tool cannot distinguish defining or listing an algorithm from using it.

## Real-library check (0.4.0)

The reference finder, the two library sets and the results are in the README. What reading the changed results showed, before the fixes: elliptic-curve calls were the largest gap; "ECB" matched inside hexadecimal constants; `OpenSSL 3` matched as SSL 3; a one-word header constant in a parser was reported as a committed private key; and `3des-cbc` was reported as single DES. During this work two faults introduced by the fixes themselves were caught by re-running the comparison and are now covered by tests: a single-line private key being treated as header text, and TLS 1.0 names no longer matching.

## Context check on real code (0.5.0)

Corpus: the `security`, `crypto`, `ssl`, `x509` and `jar` Java sources from the Ubuntu `openjdk-21-source` package (21.0.13); `/usr/lib/go-1.26/src/crypto`; the npm packages node-forge, jsonwebtoken, crypto-js, elliptic, jose, jsrsasign, sshpk, node-rsa, react-native-keychain, react-native-aes-crypto, react-native-rsa-native, react-native-quick-crypto, react-native-biometrics and react-native-ssl-pinning; and the Python 3.13.18 standard library. Hits from 0.4.0 and 0.5.0 were compared line by line. No hit was added or lost; only confidence labels changed (the corpus contains no renamed Python import that mattered). Results and how they were reviewed are in the README.

## Not verified

- Precision is not measured: changed results were sampled and read, not every hit. Recall is measured only against a short list of common calls.
- Algorithm status judgements (broken/weak/legacy) are my summary of widely held positions, not a citation per algorithm.
- Detection is textual in every language; parsing and tokenizing only decide whether a line is a declaration, so indirect use (algorithm names from config or constants) is missed.

## Context check on C, C#, Rust and Kotlin, and the precision sample (0.6.0)

Corpus (shallow clones, 2026-12-02): openssl/openssl 78cbc7a, bcgit/bc-csharp 0d0c612, rustls/rustls f789a3f, RustCrypto/RSA 90fb187, RustCrypto/hashes 13ef791, square/okhttp 35ede65. Each was scanned with 0.5.0 and 0.6.0 and the hit lists compared. No hit was lost except the OpenSSL `SSL3_*` / `TLS1_*` constants described below; the lines newly marked low were searched for call-shaped text and sampled by hand.

Precision sample: 20 normal-confidence and up to 5 low-confidence hits drawn at random (seed 2026) from each of ten repositories, listed with commits in `tests/labelled/sample.csv`. The labelling rules are in `tools/precision.py`. The author labelled every line once; there was no second reader.

What the work found: the old-TLS rule matched OpenSSL's `SSL3_AL_FATAL`, `TLS1_RT_*`, `TLS1_TXT_*` and similar constants (3 of 200 normal lines and 5 of 47 low lines in the sample). The rule was narrowed and 2,921 OpenSSL hits went away; every one was a name in the excluded families, apart from `ssl2.h` constants, which were kept after the first version of the fix dropped them by mistake.

## Not verified (0.6.0)

- Recall. The sample measures precision only.
- The labels have one reader.
- The tokenizers were tested on these six repositories and the unit tests, not on a conformance suite for each language. C preprocessor conditionals are marked as declarations without evaluating them.
- Which other macros or attribute forms in these languages hold executable code that this check would hide was looked for in the corpus (call-shaped text on newly low lines), not proved absent.
