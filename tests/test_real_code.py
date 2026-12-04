"""Calls and look-alikes taken from running cryptoscan on real libraries (0.4.0).

Each line has the shape of one found in Go's standard library, PyCryptodome,
paramiko, libssh2, Apache Commons Codec, Apache MINA SSHD, ssh2 or ecdsa.
"""
import json, os, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from cryptoscan.cli import analyse
from cryptoscan.output import to_cbom
from cryptoscan.scan import scan_text

HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
FOOTER = "-----END " + "RSA PRIVATE KEY-----"
BODY = "MIIEow" + "IBAAKCAQEA7" * 3                               # made up


def rules(line, name):
    return {h["rule"] for h in scan_text(line + "\n", name)}


class Found(unittest.TestCase):
    CASES = {
        "CS-KEX-ECC": [("x.go", "curve := elliptic.P224()"), ("x.go", "k, _ := elliptic.GenerateKey(c, r)"),
                       ("x.py", "key = ec.generate_private_key(curve)"), ("x.py", "k = X25519PrivateKey.generate()"),
                       ("x.py", "Ed25519PublicKey.from_public_bytes(b)"), ("x.py", "ECC.generate(curve='p256')"),
                       ("x.c", "EC_KEY *k = EC_KEY_new_by_curve_name(curve);"),
                       ("x.c", "ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);"),
                       ("x.js", "const dh = createECDH(this.curveName);"),
                       ("x.java", 'KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");')],
        "CS-CIPHER-3DES": [("x.py", "cipher = DES3.new(key, DES3.MODE_CBC, iv)"), ("x.c", "open(&ctx.hAlg3DES_CBC)")],
        "CS-PQC": [("x.java", 'N = "sntrup761x25519-sha512";'), ("x.py", 'name = "mlkem768x25519-sha256"')],
        "CS-HASH-MD5": [("x.java", 'assertEquals(x, DigestUtils.md5Hex("a"));')],
        "CS-MODE-ECB": [("x.java", 'Cipher c = Cipher.getInstance("AES");'), ("x.java", 'Cipher.getInstance("DESede", p)'),
                        ("x.js", "modes.ecb.prototype.pad = f;"), ("x.c", "BCryptCloseAlgorithmProvider(ctx.hAlgAES_ECB, 0);"),
                        ("x.js", "registerAlgorithm('AES-ECB', forge.cipher.modes.ecb);")],
        "CS-PROTO-OLD-TLS": [("x.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv3)"), ("x.c", "SSLv3_method();"),
                             ("x.go", "min = flag.Int(\"min-version\", VersionSSL30, \"\")"),
                             ("x.py", "data = self._decryptSSL2(data, pad)"), ("x.py", "class TestFinishedInSSL3(Base):"),
                             ("x.go", 'run(t, template, "TLSv10", "-tls1")'), ("x.js", "var prf = prf_TLS1;"), ("x.conf", "ssl_protocols TLSv1 TLSv1.1;"),
                             ("x.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);"), ("x.c", "if (version == SSL3_VERSION) {")],
        "CS-HASH-SHA1": [("x.java", "String s = DigestUtils.sha1Hex(data);"), ("x.java", 'Mac m = Mac.getInstance("HmacSHA1");')],
        "CS-KEX-DH": [("x.java", 'KeyAgreement.getInstance("DH", provider);')],
        "CS-RNG-WEAK": [("x.c", "key[i] = rand() % 256;"), ("x.php", "$token = rand();")],
    }

    def test_calls_are_found(self):
        for rule, cases in self.CASES.items():
            for name, line in cases:
                self.assertIn(rule, rules(line, name), line)


class NotFound(unittest.TestCase):
    CASES = {
        "CS-MODE-ECB": [("x.h", "{ 0x271ecb8, 0x1c2cbd3, 0x2fc643c },"), ("x.go", 'Gx: bigFromHex("9e3ecb662395b4429c"),'),
                        ("x.java", 'Cipher.getInstance("AES/GCM/NoPadding")')],
        "CS-KEX-ECC": [("x.h", "{ 0x1ed4489, 0x2ed25519a },"), ("x.java", 'N = "sntrup761x25519-sha512";')],
        "CS-RNG-WEAK": [("x.go", "keyShare, err = generate(config.rand(), id)"), ("x.go", "io.ReadFull(c.rand(), iv)")],
        "CS-PROTO-OLD-TLS": [("x.yml", "OPENSSL3_SHA256: 603f"), ("x.yml", "- name: py3.10 with ossl3.0"),
                             ("x.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_SSLv23)"),
                             ("x.c", "#ifdef HAVE_OPENSSL3"), ("x.yml", "apt-get install libssl3"),
                             ("x.py", "ctx.options |= ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1_1"), ("x.c", "#ifndef OPENSSL_NO_SSL3"),
                             ("x.c", "return SSL3_AL_FATAL;"), ("x.h", "#define TLS1_RT_CRYPTO_KEY (TLS1_RT_CRYPTO | 0x6)"),
                             ("x.h", '#define TLS1_TXT_RSA_WITH_AES_128_SHA "AES128-SHA"'), ("x.c", "ADD_TEST(test_kdf_tls1_prf);")],
        "CS-CIPHER-DES": [("x.py", '"3des-cbc": {'), ("x.c", "open(&ctx.hAlg3DES_CBC)")],
    }

    def test_look_alikes_are_not_reported(self):
        for rule, cases in self.CASES.items():
            for name, line in cases:
                self.assertNotIn(rule, rules(line, name), line)


class HeaderText(unittest.TestCase):
    def only(self, text, name):
        return sorted(h["rule"] for h in scan_text(text, name) if h["rule"].startswith("CS-KEY"))

    def test_constants_in_parsers_are_not_keys(self):
        c = f'#define PEM_RSA_HEADER "{HEADER}"\n#define PEM_RSA_FOOTER "{FOOTER}"\n'
        self.assertEqual(self.only(c, "crypto.h"), ["CS-KEY-MARKER"])
        self.assertEqual(self.only(f"    marker = b'{HEADER}\\n'  # start line\n", "pem.py"), ["CS-KEY-MARKER"])

    def test_keys_split_across_string_pieces_are_keys(self):
        text = f'const k = "{HEADER}\\n" +\n  "{BODY}\\n" +\n  "{FOOTER}";\n'
        self.assertEqual(self.only(text, "k.js"), ["CS-KEY-PRIVATE"])

    def test_anything_outside_source_code_counts_as_a_key(self):
        for name in ("id_rsa", "deploy_key", "server.pem", ".env", "notes.yml", "app.conf"):
            self.assertEqual(self.only(f'K="{HEADER}"\n', name), ["CS-KEY-PRIVATE"], name)

    def test_inline_data_counts_as_a_key(self):
        self.assertEqual(self.only(f'KEY = "{HEADER}\\n{BODY}"\n', "f.py"), ["CS-KEY-PRIVATE"])

    def test_one_line_keys_are_keys(self):
        for text in (f'k = b"{HEADER}\\n{BODY}\\n{FOOTER}"\n', f'k = "{HEADER}\\n\\xff\\n{FOOTER}"\n',
                     f'a("{BODY}", "{HEADER}")\n'):
            self.assertEqual(self.only(text, "f.py"), ["CS-KEY-PRIVATE"], text[:40])

    def test_header_text_is_left_out_of_the_cbom_and_the_gate(self):
        folder = tempfile.mkdtemp()
        with open(os.path.join(folder, "p.c"), "w") as fh:
            fh.write(f'static const char *h = "{HEADER}";\n')
        result = analyse(folder, {})
        self.assertEqual([h["status"] for h in result["hits"] if h["rule"] == "CS-KEY-MARKER"], ["ok"])
        self.assertNotIn("private-key", json.dumps(json.loads(to_cbom(result))))


if __name__ == "__main__":
    unittest.main()
