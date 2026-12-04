"""Detection rules. Each rule is a case-insensitive regex over one source line.

status: broken | weak | legacy | ok | pqc
quantum: vulnerable (Shor) | reduced (Grover) | safe | n/a
Detection is textual and approximate: expect false positives (names in
comments, strings, variable names) and false negatives (indirect use).
"""
from __future__ import annotations

import re

def R(p):
    """Compile case-insensitively; \\b becomes a letters-only boundary so snake_case names (use_rsa, rsa_sign) match."""
    p = re.sub(r"(^|\||\()\\b", r"\1(?<![a-z])", p)
    p = p.replace("\\b", "(?![a-z])")
    return re.compile(p, re.I)

RULES = [
    # id, algorithm, primitive, status, quantum, regex, note
    ("CS-HASH-MD5", "MD5", "hash", "broken", "reduced", R(r"\bmd5\b|\bmd5[_(.]|[\"']md5[\"']|md5with|md5(cng|cryptoserviceprovider)|\bmd5sum\b|hmac[-_]?md5(?![0-9])|\bmd5(hex|digest|hash|crypt)\b"), "Collisions are practical. Acceptable only for non-security checksums."),
    ("CS-HASH-SHA1", "SHA-1", "hash", "weak", "reduced", R(r"\bsha-?1\b(?!\d)|[\"']sha-?1[\"']|sha-?1with|sha1(managed|cng|cryptoserviceprovider)|\bsha1sum\b|hmac[-_]?sha-?1(?!\d)|\bsha-?1(hex|digest|hash)\b"), "Chosen-prefix collisions are practical; do not use for signatures or integrity against an attacker."),
    ("CS-CIPHER-DES", "DES", "block-cipher", "broken", "reduced", R(r"(?<![a-z0-9_])des(?![a-z0-9_])(?!ede)(?!-ede)|(?<![a-z0-9])des-cbc\b|(?<![a-z0-9])des_(ecb|cbc|encrypt|set_key|crypt)\b|(?<![a-z])descryptoserviceprovider"), "56-bit key; brute-forceable."),
    ("CS-CIPHER-3DES", "3DES", "block-cipher", "legacy", "reduced", R(r"\b3des\b|tripledes|desede|des-ede3|des_ede3|(?<![a-z0-9])des3(?![a-z0-9])|3des[_-]?(cbc|ecb|ctr|ede|key)"), "64-bit blocks make Sweet32 attacks feasible on long sessions."),
    ("CS-CIPHER-RC4", "RC4", "stream-cipher", "broken", "reduced", R(r"\brc4\b|\barc4\b|\barcfour\b"), "Biased keystream; prohibited in TLS."),
    ("CS-MODE-ECB", "ECB mode", "block-cipher", "weak", "n/a", R(r"(?<![a-z0-9])ecb(?![a-z0-9])|(?<![a-z0-9])aes_?(128|192|256)?_?ecb|mode_ecb|(?<![a-z])cipher\.getinstance\(\s*[\"'](aes|des|desede|tripledes|blowfish|rc2)[\"']\s*[,)]"), "Identical blocks encrypt identically and leak structure."),
    ("CS-PKE-RSA", "RSA", "pke", "ok", "vulnerable", R(r"\brsa\b|\bgenrsa\b|rsa/|rsaes|rsassa|rsa(public|private)?key|[\"']rsa[\"']|with_?rsa|rsa(cng|cryptoserviceprovider)"), "Broken by Shor's algorithm on a large quantum computer. Key size below 2048 is also weak classically."),
    ("CS-KEX-ECC", "Elliptic-curve (ECDSA/ECDH/EdDSA)", "key-agree", "ok", "vulnerable", R(r"\becdsa\b|\becdh\b|(?<![a-z0-9])(ed25519|ed448|x25519|x448)(?![a-z0-9])|(?<![a-z0-9])(ed25519|ed448|x25519|x448)(private|public)key|secp\d{3}[rk]1|prime256v1|\bp-?(256|384|521)\b|curve25519|brainpool|with_?ecdsa|ecdsacng|ecdiffiehellman|elliptic\.(p224|p256|p384|p521|generatekey|marshal|unmarshal)|createecdh|(?<![a-z])ec\.(generate_private_key|derive_private_key|ellipticcurve|ecdsa|ecdh|secp)|ellipticcurve(public|private)|(?<![a-z])ec_(key|point|group)_|(?<![a-z])evp_pkey_(ec|ed25519|ed448|x25519|x448)(?![a-z0-9])|(?<![a-z])getinstance\(\s*[\"'](ec|eddsa|xdh)[\"']|(?<![a-z])ec(private|public)key|(?<![a-z])ecgenparameterspec|(?<![a-z])ecc\.(generate|import_?key|construct)|publickey\.ecc\b|publickey\s+import\s+(\w+,\s*)*ecc\b|generatekeypair(sync)?\(\s*[\"']ec[\"']"), "Broken by Shor's algorithm on a large quantum computer."),
    ("CS-KEX-ECC-WEAK", "Elliptic curve under 224 bits", "key-agree", "weak", "vulnerable", R(r"secp1(28|60|92)[rk]1|\bp-?192\b|prime192v1"), "Below modern classical strength."),
    ("CS-KEX-DH", "Diffie-Hellman / DSA (finite field)", "key-agree", "ok", "vulnerable", R(r"diffie[-_ ]?hellman|\bdhe\b|\bffdhe|\bDH_|(?<!ml-)(?<!ml_)(?<!slh-)(?<!slh_)(?<!fn-)(?<!fn_)(?<![a-z])dsa\b|\bdh\.(generate|params)|with_?dsa|dsacryptoserviceprovider|(?<![a-z])getinstance\(\s*[\"']dh[\"']"), "Broken by Shor's algorithm. Parameters under 2048 bits are weak classically."),
    ("CS-PROTO-OLD-TLS", "Obsolete SSL/TLS version", "protocol", "broken", "n/a", R(r"(?<!open)(?<!libre)(?<!boring)(?<!wolf)(?<!lib)(?<![^a-z]o)(?<!^o)(?<!no_)(?<!no-)sslv?(?:2|3(?!_(?:rt|ad|al|mt|txt|ck|rfc|prf)\b))(?![0-9])|versionssl30|(?<!no_)(?<![a-z])tlsv?1(\.0|_0)?\b(?![._]?[23])(?!_(?:rt|ad|al|mt|txt|ck|rfc|prf)\b)|(?<!no_)tlsv1[._]1|tls ?1\.[01]\b|(?<!no_)protocol_tlsv1(?![._]?[23])|protocol_sslv(?!23)"), "TLS 1.0/1.1 and SSL are deprecated."),
    ("CS-SYM-AES", "AES", "block-cipher", "ok", "reduced", R(r"\baes[-_]?(128|192|256)?\b|aes[-_]?(gcm|cbc|ctr)"), "Sound. Grover's algorithm halves effective key strength, so AES-256 is the conservative choice for long-lived data."),
    ("CS-SYM-CHACHA", "ChaCha20-Poly1305", "ae", "ok", "reduced", R(r"chacha20"), "Sound."),
    ("CS-HASH-SHA2", "SHA-2 / SHA-3", "hash", "ok", "reduced", R(r"\bsha-?(224|256|384|512)\b|\bsha3[-_]?(224|256|384|512)\b|\bsha2\b|sha(224|256|384|512)(with|managed|cng|cryptoserviceprovider)"), "Sound."),
    ("CS-KDF", "Password/key derivation (PBKDF2/scrypt/argon2/bcrypt)", "kdf", "ok", "reduced", R(r"pbkdf2|\bscrypt\b|argon2|\bbcrypt\b|\bhkdf\b"), "Sound if parameters are current; this tool does not judge cost factors."),
    ("CS-PQC", "Post-quantum algorithm (ML-KEM/ML-DSA/SLH-DSA/Kyber/Dilithium/SPHINCS+/Falcon)", "kem", "pqc", "safe", R(r"ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|\bkyber\b|dilithium|sphincs\+?|\bfalcon[-_]?(padded[-_]?)?(512|1024)|fn[-_]?dsa|x25519mlkem|x25519kyber|sntrup(761|857|953|1013|1277)"), "Post-quantum or hybrid construction."),
]

RNG = ("CS-RNG-WEAK", "Non-cryptographic random number generator near key/secret handling", "drbg", "weak", "n/a",
       R(r"math\.random\(|\brandom\.(random|randint|choice|randrange)\(|(?<![\w.>])rand\(\s*\)|\bmt_rand\(|\bjava\.util\.random\b|\bnew random\("),
       "General-purpose generators are predictable. Use the platform's CSPRNG for keys, tokens and nonces.")
RNG_CONTEXT = R(r"key|secret|token|nonce|\biv\b|salt|password|session|otp")

# Used to pick up key files whatever they are called.
KEY_HEADER = re.compile(rb"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK|CERTIFICATE)-----")

# Source code that reads or writes keys holds the header line as a constant. It is
# set apart only when all of these hold; any other header counts as a key.
CODE_EXTS = (".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".m", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
             ".java", ".kt", ".go", ".rs", ".rb", ".php", ".swift", ".scala")
HEADER_LITERAL = re.compile(r"""-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?:\\[rn])*["'`]\s*[;,)\]}]*\s*(?:(?://|/\*|\#).*)?$""")
BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}")
BLOCK_MARK = re.compile(r"-----(?:BEGIN|END) ")
KEY_WINDOW = 8


def has_key_data(text):
    return any(re.search(r"[0-9+/]", run) for run in BASE64_RUN.findall(text))


def header_only(lines, index, name):
    """True for a quoted header in source code with no key data in the lines below it."""
    if not name.lower().endswith(CODE_EXTS) or not HEADER_LITERAL.search(lines[index]):
        return False
    if "-----END " in lines[index] or has_key_data(lines[index]):
        return False
    for line in lines[index + 1:index + 1 + KEY_WINDOW]:
        parts = BLOCK_MARK.split(line, maxsplit=1)
        if has_key_data(parts[0]):
            return False
        if len(parts) > 1:                      # the next block or the footer: nothing in between
            break
    return True


KEY_MATERIAL = [
    ("CS-KEY-PRIVATE", R(r"-----BEGIN ((RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"), "Private key committed to the repository"),
    ("CS-CERT", R(r"-----BEGIN CERTIFICATE-----"), "Certificate in the repository (inventoried, not parsed)"),
]

SIZE_RE = R(r"(?:key_?size|key_?length|bits|modulus_?length|keysize)\D{0,4}(\d{3,5})|generate(?:_private_key|key)?\(\D{0,40}?(\d{3,5})\)|(?:rsa|dh|dsa)[-_ :]?(\d{3,5})\b|initialize\((\d{3,5})")
# Sizes given on a command line; searched on that line only.
COMMAND_SIZE_RE = re.compile(r"\bgenrsa\b[^|;&>\n]*?\s(\d{3,5})(?=\s*(?:$|[|;&>\"')]))|\bssh-keygen\b[^|;&\n]*?\s-b\s*(\d{3,5})", re.I)
COMMENT_START = re.compile(r"^\s*(#|//|/\*|\*(?=\s|/|$)|--(?=\s)|-----|;|<!--)")
# In C-family files "#" starts a preprocessor line, not a comment.
C_COMMENT_START = re.compile(r"^\s*(//|/\*|\*(?=\s|/|$))")
C_EXTS = (".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".m")
# A line that only imports. `require(...)` counts only when nothing is called on it.
IMPORT_LINE = re.compile(r"^\s*(?:(?:import|from|use|#include|package)(?=\s|[\"'{<*])|using\s+(?:static\s+)?[\w.]+\s*;|using\s+\w+\s*=\s*[\w.]+\s*;|(?:(?:const|let|var)\s+[^=]+=\s*)?require\s*\(?\s*['\"][^'\"]*['\"]\s*\)?\s*;?\s*$)")
CONFIDENTIALITY = R(r"encrypt|decrypt|wrap|unwrap|key[_ ]?(exchange|agree|encapsulat)|ecdh|\bdh\b|diffie|oaep|kem|tls|ssl|cipher|handshake")
AUTHENTICITY = R(r"\bsign|verify|signature|certificate|x509|jwt|jws|firmware|attest")
