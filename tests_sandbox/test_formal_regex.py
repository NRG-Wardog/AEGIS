import unittest
from formal_regex import parsed, matches


class RegexTests(unittest.TestCase):
    def test_matches(self):
        pattern = r"^[A-Za-z0-9._%+-]+@company\.com$"
        for text, ok in [
            ("alice@company.com", True),
            ("a+b@company.com", True),
            ("alice@companyXcom", False),
            ("alice@company.com\n", False),
            ("alice@company.com.evil", False),
            ("é@company.com", False),
            ("@company.com", False),
        ]:
            self.assertEqual(matches(text, pattern), ok, text)

    def test_unsupported(self):
        for pattern in [r"(a)\1", "(?=a)a", "(?i)a", r"\d+", ".*", "[^a]", "a{65}", r"a\b"]:
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                parsed(pattern)

    def test_symbolic_equivalence(self):
        import itertools
        import z3
        from formal_regex import symbolic

        for pattern in ["a(b|c)*", "[ab]{0,2}", "^a?b+$", "(ab|ba){1,2}"]:
            r = symbolic(pattern)
            for n in range(5):
                for s in itertools.product("abc", repeat=n):
                    value = "".join(s)
                    self.assertEqual(
                        matches(value, pattern),
                        z3.is_true(z3.simplify(z3.InRe(z3.StringVal(value), r))),
                        (pattern, value),
                    )

    def test_policy_and_witnesses(self):
        from generic_policy import load_registry, decide
        from generic_smt import verify, scenarios

        reg = load_registry(
            {
                "mail": {
                    "inputSchema": {
                        "type": "object",
                        "properties": {"recipient": {"type": "string"}},
                        "required": ["recipient"],
                        "additionalProperties": False,
                    }
                }
            }
        )
        rule = {
            "action": "mail",
            "effect": "allow_only",
            "condition": {
                "op": "matches",
                "left": {"field": "arg.recipient"},
                "right": {"value": "[ab]+@company[.]com"},
            },
        }
        self.assertTrue(decide(reg, [("r1", rule)], "mail", {"recipient": "ab@company.com"}, {})[0])
        self.assertFalse(decide(reg, [("r1", rule)], "mail", {"recipient": "ab@evil.com"}, {})[0])
        self.assertFalse(any(x["severity"] == "error" for x in verify(reg, [("r1", rule)])))
        self.assertEqual({e["outcome"] for e in scenarios(reg, [("r1", rule)])}, {"ALLOW", "DENY"})
