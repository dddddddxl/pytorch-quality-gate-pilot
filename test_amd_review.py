import unittest
from amd_review import classify, is_amd


def check(up, head, line):
    return classify(head.encode(), up.encode(), line)[0]


class AMDTests(unittest.TestCase):
    src = "def run():\n    print('AMD backend')\n"

    def test_whole_file(self):
        self.assertEqual(check(self.src, self.src, 2), "inherited")

    def test_other_function(self):
        self.assertEqual(check(self.src, self.src+"\ndef f(): return 3\n", 2), "inherited")

    def test_brand_added_to_message(self):
        self.assertEqual(check(self.src.replace("AMD ", ""), self.src, 2), "introduced")

    def test_duplicate_print(self):
        self.assertEqual(check(self.src, self.src+"    print('AMD backend')\n", 3), "introduced")

    def test_new_output(self):
        self.assertEqual(check("def run():\n    pass\n", self.src, 2), "introduced")

    def test_guard_to_hcu(self):
        old = "def run():\n    if is_amd():\n        print('AMD backend')\n"
        self.assertEqual(check(old, old.replace("is_amd()", "is_hcu()"), 3), "introduced")

    def test_unknown_guard(self):
        old = "def run():\n    if p():\n        print('AMD backend')\n"
        self.assertEqual(check(old, old.replace("p()", "q()"), 3), "review")

    def test_dynamic(self):
        self.assertEqual(check(self.src, "def run():\n    print(f'AMD {driver}')\n", 2), "review")

    def test_not_xgmi(self):
        self.assertFalse(is_amd(dict(rule_id="SENSITIVE_DIFF.HCU_RUNTIME_WORDING",
                                     evidence="print() contains token 'xgmi': AMD")))
