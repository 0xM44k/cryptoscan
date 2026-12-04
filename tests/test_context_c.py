"""Declaration-or-use context for Java, JavaScript, TypeScript, Go and (see test_context_more) C, C++, C#, Rust and Kotlin, and renamed Python imports.

"low" must only ever mean a line that declares. The "stays_normal" cases matter
most: marking a real use as a declaration would hide it.
"""
import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from cryptoscan.cctx import definition_lines
from cryptoscan.scan import scan_text


def low(src, name):
    return sorted(definition_lines(src, name))


class Declarations(unittest.TestCase):
    def test_java(self):
        src = ('import java.security.MessageDigest;\n'                       # 1
               'import static x.Algorithms.MD5;\n'                           # 2
               '/* Old notes\n'                                              # 3
               '   md5 was used here\n'                                      # 4
               '*/\n'                                                        # 5
               'public enum Hash {\n'                                        # 6
               '    MD5("MD5"),\n'                                           # 7
               '    SHA1("SHA-1");\n'                                        # 8
               '    public byte[] run(byte[] d) { return MessageDigest.getInstance("MD5").digest(d); }\n'   # 9
               '}\n'                                                         # 10
               'class C {\n'                                                 # 11
               '    private static final String DEFAULT_MAC = "HmacSHA1";\n' # 12
               '    public static final String[] WEAK_NAMES = {\n'           # 13
               '        "MD5", "DES",\n'                                     # 14
               '    };\n'                                                    # 15
               '    static final List<String> OLD = new String[] {"RC4"};\n' # 16
               '}\n')
        self.assertEqual(low(src, "C.java"), [1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16])

    def test_java_stays_normal(self):
        for src in ('static final Cipher C = Cipher.getInstance("DES");\n',
                    'static final String name = "MD5";\n',                    # not an upper-case constant
                    'final String DEFAULT = "MD5";\n',                        # not static
                    'String ALG = "MD5";\n',
                    'enum E {\n  A(MessageDigest.getInstance("MD5"));\n}\n',
                    'enum E {\n  A { void go() { md5(); } };\n}\n',
                    'import a.B; class C { Object d = md5(x); }\n',
                    'static final String[] N = {pick("MD5")};\n',
                    'static final int RSA_BITS = size(1024);\n'):
            lines = low(src, "C.java")
            line = 2 if src.startswith("enum") else 1
            self.assertNotIn(line, lines, src)

    def test_javascript_and_typescript(self):
        src = ('import {\n  createHash as md5ish,\n} from "node:crypto";\n'   # 1-3
               'export * from "./sha1";\n'                                    # 4
               "const { createCipheriv } = require('crypto');\n"             # 5
               "export const WEAK_ALGORITHMS = ['md5', 'sha1', 'rc4'] as const;\n"  # 6
               'const LEGACY = {\n  des: "DES-CBC",\n  rsa: 1024,\n};\n'      # 7-10
               'type Digest = "md5" | "sha1";\n'                              # 11
               'interface RsaOptions {\n  modulusLength: number;\n}\n'        # 12-14
               'export enum Algo {\n  Md5 = "md5",\n  Rsa,\n}\n'              # 15-18
               'class K {\n  static readonly DEFAULT = "RSA-OAEP";\n}\n')     # 20
        self.assertEqual(low(src, "a.ts"), list(range(1, 19)) + [20])

    def test_javascript_stays_normal(self):
        for src in ("const HASH = createHash('md5');\n",
                    "const algorithm = 'md5';\n",
                    "const OPTIONS = { run: () => md5(x) };\n",
                    "const NAME = `md5-${ createHash('sha1') }`;\n",
                    "const NAME = 'md5' + pick();\n",
                    "const NAME = 'md5'\n  .concat(pick())\n",
                    "const TABLE = ['md5']\n  [index]\n",
                    "import x from 'y'; createHash('md5');\n",
                    "const h = require('crypto').createHash('md5');\n",
                    "const md = await import('md5');\n",
                    "if (a) { const ALG = 'md5'; use(ALG); }\n",
                    "export const a = md5(b);\n",
                    "run({ type: 'md5' });\n",
                    "const x = /['\"]/; createHash('md5'); // '\n",
                    "const el = <p title={t}/>; createHash('md5');\n"):
            self.assertNotIn(1, low(src, "a.tsx" if "<p" in src else "a.js"), src)

    def test_go(self):
        src = ('package p\n\n'
               'import (\n\t"crypto/md5"\n\tr "crypto/rsa"\n)\n'              # 3-6
               'import "crypto/sha1"\n'                                       # 7
               'const (\n\tAlgoMD5 Algo = iota\n\tAlgoRSA\n)\n'               # 8-11
               'const defaultCipher = "des-ede3-cbc"\n'                       # 12
               'func f() {\n\tconst name = "md5"\n\tmd5.New()\n}\n'
               'var h = md5.New()\n'
               '/*\n sha1 notes\n*/\n')                                       # 18-20
        self.assertEqual(low(src, "a.go"), [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 18, 19, 20])

    def test_go_stays_normal(self):
        for src in ('const x = len("md5")\n', 'var weak = []string{"md5"}\n', 'import "a"; var h = md5.New()\n',
                    'const (\n\tA = pick("md5")\n)\n'):
            self.assertNotIn(2 if src.startswith("const (") else 1, low(src, "a.go"), src)

    def test_markup_text_is_never_taken_for_a_comment(self):
        src = 'const view = (\n  <p>\n    // {createHash("md5")}\n    /* {createHash("sha1")}\n    */\n  </p>\n);\n'
        for name in ("a.js", "a.tsx"):
            self.assertEqual(low(src, name), [], name)

    def test_a_cgo_preamble_is_code(self):
        src = 'package p\n/*\nstatic void f(void) { MD5_Init(0); }\n*/\nimport "C"\nconst x = "md5"\n'
        self.assertEqual(low(src, "a.go"), [5, 6])

    def test_regex_after_a_block_is_not_a_comment_opener(self):
        src = 'if (a) { b() }\n/[/*]/.test(s)\ncreateHash("md5")\n/* later */\n'
        self.assertEqual(low(src, "a.js"), [4])

    def test_nothing_is_claimed_when_the_text_cannot_be_read(self):
        for src, name in (('import x from "y";\n/* never closed\nmd5()\n', "a.js"),
                          ('import x from "y";\nconst a = `never closed\n', "a.js"),
                          ('import x from "y";\n<p>don\'t</p>\n', "a.jsx"),
                          ('import x from "y";\n}\n', "a.js")):
            self.assertEqual(low(src, name), [], src)

    def test_other_languages_are_left_alone(self):
        self.assertEqual(low('import md5\n', "a.rb"), [])
        self.assertEqual(low('const MD5 = "md5";\n', "a.swift"), [])
        self.assertEqual(low('const MD5 = "md5";\n', "a.php"), [])

    def test_hits_carry_the_confidence_and_private_keys_are_never_downgraded(self):
        key = "-----BEGIN " + "RSA PRIVATE KEY-----"
        src = f'const WEAK = "md5";\nconst KEY = `{key}\nMIIEowIBAAKCAQEA7MIIEowIBAAKCAQEA7\n`;\ncreateHash("md5");\n'
        hits = scan_text(src, "a.js")
        by_line = {(h["rule"], h["line"]): h["confidence"] for h in hits}
        self.assertEqual(by_line[("CS-HASH-MD5", 1)], "low")
        self.assertEqual(by_line[("CS-HASH-MD5", 5)], "normal")
        self.assertEqual(by_line[("CS-KEY-PRIVATE", 2)], "normal")

    def test_line_numbers_ignore_form_feeds(self):
        hits = scan_text('x = 1\x0c\ny = "\u2028"\ndigest = hashlib.md5(y)\n', "a.py")
        self.assertEqual([(h["line"], h["confidence"]) for h in hits], [(3, "normal")])


class Python(unittest.TestCase):
    def found(self, src):
        return {(h["rule"], h["line"]): (h["confidence"], h["context"]) for h in scan_text(src, "a.py")}

    def test_a_line_shared_with_other_code_is_not_a_declaration(self):
        for src in ("import hashlib; d = hashlib.md5(data)\n", 'def f(k=hashlib.md5()): """doc"""\n',
                    '"""notes"""; hashlib.md5(x)\n'):
            self.assertEqual(self.found(src)[("CS-HASH-MD5", 1)][0], "normal", src)

    def test_renamed_imports_are_followed(self):
        src = ("from hashlib import md5 as checksum\n"
               "from Crypto.Cipher import ARC4 as stream\n"
               "import random as r\n"
               "d = checksum(data)\n"
               "c = stream.new(key)\n"
               "token = r.randint(0, 9)\n")
        found = self.found(src)
        self.assertEqual(found[("CS-HASH-MD5", 4)], ("normal", "alias of hashlib.md5"))
        self.assertEqual(found[("CS-CIPHER-RC4", 5)], ("normal", "alias of Crypto.Cipher.ARC4"))
        self.assertEqual(found[("CS-RNG-WEAK", 6)], ("normal", "alias of random"))

    def test_non_ascii_text_before_an_alias(self):
        found = self.found('from hashlib import sha1 as h\nx = "ü€" + h(b"a").hexdigest()\n')
        self.assertIn(("CS-HASH-SHA1", 2), found)

    def test_rebound_or_ambiguous_aliases_are_left_alone(self):
        for src in ("from hashlib import md5 as h\nh = other\nh(x)\n",
                    "from hashlib import md5 as h\ndef f(h):\n    return h(x)\n",
                    "from hashlib import md5 as h\nfrom hashlib import sha256 as h\nh(x)\n",
                    "from hashlib import md5 as h\ndef h(x):\n    pass\nh(x)\n",
                    "from hashlib import md5 as h\ntry:\n    pass\nexcept Exception as h:\n    h(x)\n",
                    "from hashlib import md5 as h\nmatch v:\n    case {**h}:\n        h(x)\n",
                    "import h\nfrom hashlib import md5 as h\nh(x)\n"):
            self.assertFalse([k for k, v in self.found(src).items() if v[1].startswith("alias")], src)

    def test_no_second_hit_when_the_line_already_names_it(self):
        hits = scan_text("from hashlib import md5 as old_md5\nold_md5(x)\n", "a.py")
        self.assertEqual(len([h for h in hits if h["line"] == 2]), 1)

    def test_decorator_made_enums_are_declarations(self):
        src = ("@_simple_enum(_IntEnum)\nclass TLSVersion:\n    SSLv3 = _ssl.PROTO_SSLv3\n    TLSv1 = _ssl.PROTO_TLSv1\n"
               "    def go(self):\n        return ssl.PROTOCOL_SSLv3\n"
               "@enum.global_enum\nclass O:\n    OP_RC4 = 'rc4'\n")
        found = self.found(src)
        self.assertEqual(found[("CS-PROTO-OLD-TLS", 3)], ("low", "enum member"))
        self.assertEqual(found[("CS-PROTO-OLD-TLS", 6)][0], "normal")
        self.assertEqual(found[("CS-CIPHER-RC4", 9)], ("low", "enum member"))


if __name__ == "__main__":
    unittest.main()
