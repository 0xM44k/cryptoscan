"""Declaration-or-use context for C, C++, C#, Rust and Kotlin, and renamed imports in JavaScript,
TypeScript, Go, Rust, Kotlin and C#.

As in test_context_c, the "stays normal" cases matter most: a real use marked as a declaration is hidden
by --min-confidence normal.
"""
import os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from cryptoscan.cctx import alias_lines, definition_lines
from cryptoscan.scan import scan_text


def low(src, name):
    return sorted(definition_lines(src, name))


class C(unittest.TestCase):
    def test_declarations(self):
        src = ('#include <openssl/md5.h>\n'                                   # 1
               '#define MD5_NAME "md5"\n'                                     # 2
               '#define SN_md5 "MD5"\n'                                       # 3
               '#define USE_MD5\n'                                            # 4
               '#define MD5_BLOCK (64)\n'                                      # 5
               '#if defined(OPENSSL_NO_MD5)\n#endif\n'                        # 6-7
               'enum { ALG_MD5, ALG_SHA1 = 2 };\n'                            # 8
               'typedef enum {\n  HASH_MD5 = 1,\n  HASH_SHA1,\n} hash_t;\n'   # 9-12
               'static const char *WEAK_NAMES[] = {"md5", "des", NULL};\n'    # 13
               'const int RSA_BITS = 1024;\n'                                 # 14
               '/* old md5\n   notes */\n')                                   # 15-16
        self.assertEqual(low(src, "a.c"), list(range(1, 17)))

    def test_stays_normal(self):
        for src in ('#define MD5(x) md5_f(x)\n', '#define HASH md5_init()\n', '#define BIG md5_sum\n',
                    'enum { A = md5_size() };\n', 'const EVP_MD *md5_md = EVP_md5();\n',
                    'const char *name = "md5";\n', 'static const int RSA_BITS = bits(1024);\n',
                    'void f(void) { const char *DES_NAME = "des"; md5_init(&c); }\n',
                    'int x = md5_init(&c); /* md5 */\n',
                    '#define LONG md5_init(); \\\n  md5_update()\n', '#error md5 is not supported\n'):
            self.assertNotIn(1, low(src, "a.c"), src)

    def test_cpp_raw_strings_and_digit_separators(self):
        src = 'const auto SQL = R"x(md5 ) " )x";\nint n = 1\'000;\nMD5_Init(&c);\n'
        self.assertEqual(low(src, "a.cpp"), [1])
        self.assertEqual(low("#error don't do this\nMD5_Init(&c);\n", "a.c"), [])

    def test_nothing_is_claimed_when_the_text_cannot_be_read(self):
        self.assertEqual(low('#include <a.h>\n/* never closed\nMD5_Init(&c);\n', "a.c"), [])
        self.assertEqual(low('#include <a.h>\nchar *s = "never closed;\n', "a.c"), [])


class CSharp(unittest.TestCase):
    def test_declarations(self):
        src = ('using System.Security.Cryptography;\n'                        # 1
               'using MD = System.Security.Cryptography.MD5;\n'               # 2
               'using static X.Md5;\n'                                        # 3
               'enum Hash : int { Md5 = 1, Sha1, }\n'                         # 4
               'enum Flags2 {\n  [Obsolete] Md5 = 1,\n  Des,\n}\n'            # 5-8
               'class C {\n'
               '    public const string Md5Name = "MD5";\n'                   # 10
               '    static readonly string[] Weak = { "md5", "des" };\n'      # 11
               '}\n')
        self.assertEqual(low(src, "a.cs"), [1, 2, 3, 4, 5, 6, 7, 8, 10, 11])

    def test_stays_normal(self):
        for src in ('using var h = MD5.Create();\n', 'using (var m = MD5.Create()) { }\n',
                    'static readonly HashAlgorithm H = MD5.Create();\n', 'const string a = "md5"; MD5.Create();\n',
                    'enum E { A = Md5.Size() }\n', 'string s = $"x {Foo("md5")} y"; MD5.Create();\n',
                    'public string Name = "MD5";\n'):
            self.assertNotIn(1, low(src, "a.cs"), src)

    def test_verbatim_and_interpolated_strings(self):
        src = 'string v = @"C:\\md5\\"; var a = $"{x}"; MD5.Create();\n'
        self.assertEqual(low(src, "a.cs"), [])
        self.assertEqual(low('var s = $"a {f("b")} c";\nusing X;\n', "a.cs"), [2])


class Rust(unittest.TestCase):
    def test_declarations(self):
        src = ("use sha1::Sha1;\n"                                              # 1
               "use std::{fmt, md5 as m};\n"                                    # 2
               "pub(crate) use a::md5;\n"                                       # 3
               "#[derive(Debug)]\n"                                             # 4
               '#[cfg(feature = "md5")]\n'                                      # 5
               "pub enum Hash { Md5, Sha1 = 2, Other(u8), Wrap { inner: Box<Hash> } }\n"   # 6
               'pub const WEAK: &[&str] = &["md5", "sha1"];\n'                  # 7
               'const NAME: &str = "md5";\n'                                    # 8
               "static mut X: u32 = 5;\n"                                       # 9
               "/* a /* nested md5 */ still a comment md5 */\n"                 # 10
               "impl T {\n    const ALG: &'static str = \"des\";\n}\n")        # 11-13
        self.assertEqual(low(src, "a.rs"), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12])

    def test_stays_normal(self):
        for src in ('const fn md5_len() -> usize { 16 }\n', 'const BAD: &str = concat!("md", "5");\n',
                    "fn f<'a>(x: &'a str) -> char { let c = 'x'; md5::compute(x); c }\n",
                    'let name = "md5";\n', 'static H: Lazy<Md5> = Lazy::new(Md5::new);\n',
                    'use a::b; md5::compute(x);\n', 'println!("md5");\n', 'const X: u32 = md5_len();\n'):
            self.assertNotIn(1, low(src, "a.rs"), src)

    def test_lifetimes_chars_and_raw_strings(self):
        src = "fn f<'a>(x: &'a str) -> char { 'x' }\nlet s = r#\"md5 \" md5\"#;\nmd5::compute(s);\nconst Q: char = '\\'';\n"
        self.assertEqual(low(src, "a.rs"), [4])


class Kotlin(unittest.TestCase):
    def test_declarations(self):
        src = ('import java.security.MessageDigest\n'                          # 1
               'import java.security.MessageDigest as MD\n'                    # 2
               'const val MD5_NAME = "MD5"\n'                                  # 3
               'private const val Weak: String = "des"\n'                      # 4
               'enum class Hash(val id: String) {\n'                           # 5
               '    MD5("md5"),\n'                                             # 6
               '    SHA1(id = "sha1"),\n'                                      # 7
               '}\n'                                                           # 8
               '/* a /* nested md5 */ comment md5 */\n')                       # 9
        self.assertEqual(low(src, "a.kt"), list(range(1, 10)))

    def test_stays_normal(self):
        for src in ('val H = MessageDigest.getInstance("MD5")\n', 'val NAME = "md5"\n',
                    'enum class E(val x: String) {\n    DES("des") { override fun f() = md5() };\n}\n',
                    'enum class E {\n    A;\n    fun go() = MessageDigest.getInstance("MD5")\n}\n',
                    'const val X = md5Size()\n', 'val s = "a ${f("md5")}"\n', 'import a.B; MessageDigest.getInstance("MD5")\n'):
            lines = low(src, "a.kt")
            line = 2 if "DES(" in src else 3 if "go()" in src else 1
            self.assertNotIn(line, lines, src)

    def test_templates_and_raw_strings(self):
        src = 'val s = "a ${f("md5")} b"\nval r = """md5 "quoted" """\nimport x.Y\n'
        self.assertEqual(low(src, "a.kt"), [3])


class RenamedImports(unittest.TestCase):
    def found(self, src, name):
        return {(h["rule"], h["line"]): h["context"] for h in scan_text(src, name)}

    def test_javascript(self):
        src = ('import { createHash as ch, createCipheriv } from "node:crypto";\n'
               'import hasher from "js-md5";\n'
               'import * as tsmd5 from "ts-md5";\n'
               'const { createHash: mk } = require("crypto");\n'
               'const sum = require("md5");\n'
               'const a = hasher(x);\n'                                      # 6
               'const b = tsmd5.hashStr(y);\n'                           # 7
               'const c = sum(z);\n'                                         # 8
               'const o = { hasher: 1 }; x.hasher();\n')                     # 9
        found = self.found(src, "a.ts")
        self.assertEqual(found[("CS-HASH-MD5", 6)], "alias of js-md5")
        self.assertEqual(found[("CS-HASH-MD5", 7)], "alias of ts-md5")
        self.assertEqual(found[("CS-HASH-MD5", 8)], "alias of md5")
        self.assertNotIn(("CS-HASH-MD5", 9), found)

    def test_typescript_import_equals(self):
        found = self.found('import h = require("md5");\nconst a = h(x);\n', "a.ts")
        self.assertEqual(found[("CS-HASH-MD5", 2)], "alias of md5")

    def test_go(self):
        src = 'import (\n\tm "crypto/md5"\n\ts "crypto/sha1"\n\t"crypto/rsa"\n)\nfunc f() { m.Sum(nil); s.New() }\n'
        found = self.found(src, "a.go")
        self.assertEqual(found[("CS-HASH-MD5", 6)], "alias of crypto/md5, crypto/sha1")
        self.assertIn(("CS-HASH-SHA1", 6), found)

    def test_rust(self):
        src = 'use sha1::Sha1 as Hasher;\nuse std::{fmt, md5::{self, Md5 as Digest}};\nfn f() { let h = Hasher::new(); let d = Digest::new(); }\n'
        found = self.found(src, "a.rs")
        self.assertEqual(found[("CS-HASH-SHA1", 3)], "alias of sha1::Sha1, std::md5::Md5")
        self.assertIn(("CS-HASH-MD5", 3), found)

    def test_kotlin_and_csharp(self):
        self.assertIn(("CS-HASH-MD5", 2), self.found('import x.MD5 as U\nfun f() = U.run()\n', "a.kt"))
        found = self.found('using H = System.Security.Cryptography.MD5;\nclass C { void F() { var h = H.Create(); } }\n', "a.cs")
        self.assertEqual(found[("CS-HASH-MD5", 2)], "alias of System.Security.Cryptography.MD5")

    def test_rebound_or_ambiguous_names_are_left_alone(self):
        for name, src in (("a.js", 'import { md5 as h } from "x";\nfunction f(h) { return h(1); }\n'),
                          ("a.js", 'import { md5 as h } from "x";\nconst h2 = 3; let h = 2;\nh(1);\n'),
                          ("a.js", 'import { md5 as h } from "x";\nfor (const h of list) { h(1); }\n'),
                          ("a.js", 'import { md5 as h } from "x";\nimport { sha1 as h } from "y";\nh(1);\n'),
                          ("a.js", 'import { md5 as h } from "x";\nconst f = (h) => h(1);\n'),
                          ("a.ts", 'import { md5 as h } from "x";\nfunction f(h: Fn) { h(1); }\n'),
                          ("a.go", 'import h "crypto/md5"\nfunc f() { h := other(); h.Sum(nil) }\n'),
                          ("a.go", 'import h "crypto/md5"\nfunc f(h Thing) { h.Sum(nil) }\n'),
                          ("a.rs", 'use a::Md5 as H;\nfn f() { let H = x; H::new(); }\n'),
                          ("a.rs", 'use a::Md5 as H;\nfn f(H: T) { H.go(); }\n'),
                          ("a.kt", 'import x.MD5Util as U\nfun f(U: T) { U.run() }\n'),
                          ("a.cs", 'using H = System.Security.Cryptography.MD5;\nclass C { void F(Thing H) { H.Create(); } }\n')):
            self.assertEqual(alias_lines(src, name), {}, src)

    def test_member_access_and_object_keys_are_not_uses(self):
        self.assertEqual(alias_lines('import { md5 as h } from "x";\nobj.h(1);\nobj?.h(2);\n', "a.js"), {})

    def test_nothing_is_claimed_when_the_text_cannot_be_read(self):
        self.assertEqual(alias_lines('import { md5 as h } from "x";\n/* never closed\nh(1);\n', "a.js"), {})

    def test_no_second_hit_when_the_line_already_names_it(self):
        hits = scan_text('import { md5 as old_md5 } from "x";\nold_md5(x);\n', "a.js")
        self.assertEqual(len([h for h in hits if h["line"] == 2]), 1)


if __name__ == "__main__":
    unittest.main()
