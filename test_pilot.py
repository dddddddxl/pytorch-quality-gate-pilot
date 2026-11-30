import unittest
from pilot import evaluate, pr_numbers, RULE, Unverified


class TestPilot(unittest.TestCase):
    def setUp(self):
        self.f = dict(path="x.py", rule_id=RULE, level="advisory")
        self.oid = ("100644", "a" * 40)
        self.src = [("v", None, "baseline"), ("a", {"x.py": self.oid[1]}, "PR A")]

    def check(self, local=None, lookup=None, findings=None, sources=None):
        return evaluate(findings or [self.f], {"x.py": local or self.oid},
                        self.src if sources is None else sources,
                        lookup or (lambda rev, path: self.oid if rev == "a" else None))

    def test_partial_sync(self):
        kept, proven, _ = self.check()
        self.assertEqual((kept, proven[0]["source"]), ([], "PR A"))

    def test_baseline(self):
        self.assertEqual(self.check(lookup=lambda *args: self.oid)[1][0]["source"], "baseline")

    def test_local_edit(self):
        self.assertEqual(self.check(("100644", "b" * 40))[0], [self.f])

    def test_mode_or_symlink(self):
        for mode in ("100755", "120000", "160000"):
            self.assertEqual(self.check((mode, self.oid[1]))[0], [self.f])

    def test_wrong_path_or_unrelated_pr(self):
        self.assertEqual(self.check(sources=[("a", {"y.py": self.oid[1]}, "PR")])[0], [self.f])

    def test_other_rules_untouched(self):
        blocker = dict(self.f, rule_id="LICENSE.UNSUPPORTED_PR_FILE", level="blocker")
        self.assertEqual(self.check(findings=[self.f, blocker])[0], [blocker])

    def test_unavailable(self):
        def unavailable(*_):
            raise Unverified("offline")
        kept, proven, notes = self.check(lookup=unavailable)
        self.assertEqual((kept, proven, notes), ([self.f], [], {"offline"}))

    def test_only_allowlisted_pr_lines(self):
        body = "Upstream-PR: https://github.com/pytorch/pytorch/pull/123\nUpstream-PR: https://github.com/untrusted/pytorch/pull/123\nUpstream-PR: https://github.com/pytorch/pytorch/pull/124"
        self.assertEqual(pr_numbers(body), ["123", "124"])
