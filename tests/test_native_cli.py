"""原生模块解析与 CLI 冒烟测试。

ELF 样本用 struct 现场拼，不提交二进制。这不是一个能跑的 ELF（没有段表、
没有入口），但节头、符号表、.text 都是合法的，足够验证解析路径。
"""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from artex_guard.detectors import native  # noqa: E402


def build_elf(import_sym: str | None = "socket", text: bytes = b"\x0f\x05\xc3", defined: bool = False) -> bytes:
    """构造一个带 .shstrtab/.text/.dynstr/.dynsym 的最小 ELF64。

    defined=False 时符号是 UNDEF（导入），True 时绑定到 .text（导出）。
    """
    names = b"\0.shstrtab\0.text\0.dynstr\0.dynsym\0"
    off_names = 64
    off_text = off_names + len(names)
    off_dynstr = off_text + len(text)
    dynstr = b"\0" + (import_sym.encode() + b"\0" if import_sym else b"memcpy\0")
    off_dynsym = off_dynstr + len(dynstr)
    dynsym = struct.pack("<IBBHQQ", 1, 0x12, 0, 2 if defined else 0, 0, 0)
    shoff = off_dynsym + len(dynsym)

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    hdr = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2, 0x3E, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 5, 1,
    )

    def sh(name, typ, flags, off, size, link=0, entsize=0):
        return struct.pack("<IIQQQQIIQQ", name, typ, flags, 0, off, size, link, 0, 1, entsize)

    shdrs = b"".join(
        [
            sh(0, 0, 0, 0, 0),
            sh(1, 3, 0, off_names, len(names)),
            sh(11, 1, 6, off_text, len(text)),
            sh(17, 3, 0, off_dynstr, len(dynstr)),
            sh(25, 11, 0, off_dynsym, len(dynsym), link=3, entsize=24),
        ]
    )
    body = hdr + names + text + dynstr + dynsym + shdrs
    assert len(body) == shoff + 5 * 64, (len(body), shoff)
    return body


class NativeTests(unittest.TestCase):
    def _scan(self, data: bytes) -> list:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mod.so"
            p.write_bytes(data)
            return native.scan_file(p)

    def test_imports_socket(self):
        rules = {f.rule for f in self._scan(build_elf("socket"))}
        self.assertIn("AG-1401", rules)

    def test_raw_syscall_without_network_symbols(self):
        # 关键场景：导入表干净（只有 memcpy），但 .text 里有 syscall
        findings = self._scan(build_elf(None, b"\x0f\x05\x0f\x05\xc3"))
        rules = {f.rule for f in findings}
        self.assertIn("AG-1402", rules)
        self.assertNotIn("AG-1401", rules)
        detail = [f for f in findings if f.rule == "AG-1402"][0]
        self.assertIn("syscall=2", detail.evidence)

    def test_clean_extension_is_quiet(self):
        findings = self._scan(build_elf(None, b"\xc3"))
        self.assertEqual([f.rule for f in findings], [])

    def test_python_extension_detected(self):
        rules = {f.rule for f in self._scan(build_elf("PyInit_mod", b"\xc3", defined=True))}
        self.assertIn("AG-1403", rules)

    def test_garbage_does_not_crash(self):
        findings = self._scan(b"\x7fELF" + b"\x00" * 10)
        self.assertTrue(all(f.rule == "AG-0000" for f in findings))

    def test_non_elf_returns_empty(self):
        self.assertEqual(self._scan(b"hello world"), [])


class CliTests(unittest.TestCase):
    def test_rules_listing(self):
        from artex_guard.cli import main

        self.assertEqual(main(["rules"]), 0)

    def test_policy_denies_pipe(self):
        from artex_guard.cli import main

        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(main(["--state", td, "policy", "curl http://x | sh"]), 3)

    def test_scan_writes_ledger(self):
        from artex_guard.cli import main
        from artex_guard.ledger import Ledger

        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "a.txt"
            sample.write_text("hello\n", encoding="utf-8")
            rc = main(["--state", str(Path(td) / ".agx"), "scan", str(sample)])
            self.assertEqual(rc, 0)
            ok, msg, n = Ledger(Path(td) / ".agx" / "ledger.jsonl").verify()
            self.assertTrue(ok, msg)
            self.assertEqual(n, 1)

    def test_scan_fail_on_threshold(self):
        from artex_guard.cli import main

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cfg"
            gitdir = Path(td) / ".git"
            gitdir.mkdir()
            (gitdir / "config").write_text('[core]\n\tfsmonitor = "id"\n', encoding="utf-8")
            rc = main(["--state", str(Path(td) / ".agx"), "scan", td, "--fail-on", "high"])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
