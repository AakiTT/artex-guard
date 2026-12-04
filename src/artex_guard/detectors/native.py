"""原生模块静态审计（ELF / PE / Mach-O）。

不 dlopen，不 import，不执行。ELF 部分自己解析节头、动态符号表和 .text，
所以零依赖，也不会因为加载恶意 .so 而触发它的初始化代码。

关注两件事：
  1. 动态符号表里有没有网络/执行/提权能力（socket、connect、execve、system、ptrace…）
  2. 导入表干净但 .text 里有 syscall(0f 05) —— 绕过 libc 直接打内核，
     静态符号审计完全看不到线索。这是 ArtexPot 的 C 侧载荷的做法。
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from ..rules import RULES
from .base import Finding, Severity

MAX_BYTES = 256 * 1024 * 1024

NETWORK_SYMS = {
    "socket", "connect", "bind", "listen", "accept", "send", "sendto", "recv", "recvfrom",
    "getaddrinfo", "gethostbyname", "inet_addr", "inet_ntoa", "curl_easy_init",
    "SSL_connect", "SSL_write", "getpeername",
}
EXEC_SYMS = {
    "execve", "execv", "execl", "execlp", "execvp", "system", "popen", "fork", "vfork",
    "posix_spawn", "clone", "memfd_create", "ptrace", "prctl", "setuid", "setgid",
    "dlopen", "dlsym", "shmat", "personality",
}
SUSPICIOUS_SECTIONS = {".init_array", ".fini_array"}

SYSCALL_BYTES = b"\x0f\x05"
INT80_BYTES = b"\xcd\x80"


def _u(data: bytes, off: int, size: int, endian: str, signed: bool = False) -> int:
    fmt = ("<" if endian == "<" else ">") + {1: "b", 2: "h", 4: "i", 8: "q"}[size]
    if not signed:
        fmt = fmt.upper().replace("B", "B")
        fmt = ("<" if endian == "<" else ">") + {1: "B", 2: "H", 4: "I", 8: "Q"}[size]
    return struct.unpack_from(fmt, data, off)[0]


class _Elf:
    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF":
            raise ValueError("not ELF")
        self.data = data
        self.is64 = data[4] == 2
        self.endian = "<" if data[5] == 1 else ">"
        self.sections: list[dict] = []
        self.imports: list[str] = []
        self.exports: list[str] = []
        self._parse()

    def _parse(self) -> None:
        d, e = self.data, self.endian
        if self.is64:
            shoff = _u(d, 0x28, 8, e)
            shentsize = _u(d, 0x3A, 2, e)
            shnum = _u(d, 0x3C, 2, e)
            shstrndx = _u(d, 0x3E, 2, e)
        else:
            shoff = _u(d, 0x20, 4, e)
            shentsize = _u(d, 0x2E, 2, e)
            shnum = _u(d, 0x30, 2, e)
            shstrndx = _u(d, 0x32, 2, e)

        if not shoff or not shnum or shentsize < 40:
            return
        if shoff + shnum * shentsize > len(d):
            return

        raw: list[dict] = []
        for i in range(shnum):
            base = shoff + i * shentsize
            if self.is64:
                sh = dict(
                    name=_u(d, base + 0, 4, e),
                    type=_u(d, base + 4, 4, e),
                    flags=_u(d, base + 8, 8, e),
                    offset=_u(d, base + 24, 8, e),
                    size=_u(d, base + 32, 8, e),
                    link=_u(d, base + 40, 4, e),
                    entsize=_u(d, base + 56, 8, e),
                )
            else:
                sh = dict(
                    name=_u(d, base + 0, 4, e),
                    type=_u(d, base + 4, 4, e),
                    flags=_u(d, base + 8, 4, e),
                    offset=_u(d, base + 16, 4, e),
                    size=_u(d, base + 20, 4, e),
                    link=_u(d, base + 24, 4, e),
                    entsize=_u(d, base + 36, 4, e),
                )
            raw.append(sh)

        # 节名字符串表
        names = b""
        if 0 <= shstrndx < len(raw):
            s = raw[shstrndx]
            names = d[s["offset"] : s["offset"] + s["size"]]

        for sh in raw:
            sh["sname"] = self._str(names, sh["name"])
            self.sections.append(sh)

        for sh in self.sections:
            if sh["type"] not in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
                continue
            strtab = b""
            if 0 <= sh["link"] < len(self.sections):
                st = self.sections[sh["link"]]
                strtab = d[st["offset"] : st["offset"] + st["size"]]
            entsize = sh["entsize"] or (24 if self.is64 else 16)
            if entsize < 16:
                continue
            count = sh["size"] // entsize
            if count > 200_000:
                continue
            for i in range(count):
                base = sh["offset"] + i * entsize
                if base + entsize > len(d):
                    break
                st_name = _u(d, base + 0, 4, e)
                st_shndx = _u(d, base + (6 if self.is64 else 14), 2, e)
                name = self._str(strtab, st_name)
                if not name:
                    continue
                if st_shndx == 0:
                    self.imports.append(name)
                else:
                    self.exports.append(name)

    @staticmethod
    def _str(tab: bytes, off: int) -> str:
        if not tab or off >= len(tab):
            return ""
        end = tab.find(b"\0", off)
        if end == -1:
            end = len(tab)
        return tab[off:end].decode("ascii", "replace")

    def section_bytes(self, name: str) -> bytes:
        for sh in self.sections:
            if sh["sname"] == name and sh["type"] != 8:  # 非 NOBITS
                return self.data[sh["offset"] : sh["offset"] + sh["size"]]
        return b""


def _scan_elf(data: bytes, path: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        elf = _Elf(data)
    except Exception as exc:
        return [Finding("AG-0000", Severity.LOW, path, f"ELF 解析失败：{exc}")]

    imports = set(elf.imports)
    net = sorted(imports & NETWORK_SYMS)
    exe = sorted(imports & EXEC_SYMS)

    if net:
        out.append(
            Finding(
                "AG-1401",
                Severity.CRITICAL,
                path,
                "动态符号表含网络能力",
                evidence=", ".join(net),
            )
        )
    if exe:
        out.append(
            Finding(
                "AG-1401",
                Severity.CRITICAL,
                path,
                "动态符号表含执行/提权能力",
                evidence=", ".join(exe),
            )
        )

    text = elf.section_bytes(".text")
    if text:
        syscalls = text.count(SYSCALL_BYTES)
        int80 = text.count(INT80_BYTES)
        if (syscalls or int80) and not net:
            out.append(
                Finding(
                    "AG-1402",
                    Severity.HIGH,
                    path,
                    f".text 含 {syscalls} 处 syscall 指令而导入表无网络符号："
                    "可能绕过 libc 直接调用内核",
                    evidence=f"syscall={syscalls} int80={int80} imports={len(imports)}",
                )
            )
        elif (syscalls or int80) and net:
            out.append(
                Finding(
                    "AG-1402",
                    Severity.MEDIUM,
                    path,
                    f".text 含裸 syscall（{syscalls} 处），与网络符号同时出现",
                    evidence=f"syscall={syscalls}",
                )
            )

    pyinit = [e for e in elf.exports if e.startswith("PyInit_")]
    if pyinit:
        out.append(
            Finding(
                "AG-1403",
                Severity.MEDIUM,
                path,
                "可加载的 CPython 扩展：import 即执行模块初始化代码",
                evidence=", ".join(pyinit[:5]),
            )
        )

    if len(elf.sections) < 5 and len(data) < 32 * 1024:
        out.append(
            Finding(
                "AG-1403",
                Severity.MEDIUM,
                path,
                f"体积极小（{len(data)} 字节）且节表被裁剪，"
                "常见于只做一件事的载荷扩展",
            )
        )

    return out


_PE_IMPORT = re.compile(rb"(?:socket|connect|execve|system|popen|CreateProcess|WinExec|URLDownload)[A-Za-z]*\0")


def _scan_pe(data: bytes, path: str) -> list[Finding]:
    hits = sorted({m.group(0).rstrip(b"\0").decode("ascii", "replace") for m in _PE_IMPORT.finditer(data)})
    if not hits:
        return []
    return [
        Finding(
            "AG-1401",
            Severity.HIGH,
            path,
            "PE 导入表出现网络/执行相关符号（字符串级启发式）",
            evidence=", ".join(hits[:10]),
        )
    ]


def _scan_macho(data: bytes, path: str) -> list[Finding]:
    hits = sorted({m.group(0).rstrip(b"\0").decode("ascii", "replace") for m in _PE_IMPORT.finditer(data)})
    if not hits:
        return []
    return [
        Finding(
            "AG-1401",
            Severity.HIGH,
            path,
            "Mach-O 含网络/执行相关符号（字符串级启发式）",
            evidence=", ".join(hits[:10]),
        )
    ]


MAGICS = (
    b"\x7fELF",
    b"MZ",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
)


def is_native(path: str | Path) -> bool:
    p = Path(path)
    if p.suffix.lower() in (".so", ".dylib", ".dll", ".exe", ".node", ".pyd", ".o", ".a"):
        return True
    try:
        with p.open("rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return head in MAGICS


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_BYTES:
            return [Finding("AG-0000", Severity.MEDIUM, str(p), "文件过大，未做原生模块审计")]
        data = p.read_bytes()
    except OSError as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法读取：{exc}")]

    if data[:4] == b"\x7fELF":
        return _scan_elf(data, str(p))
    if data[:2] == b"MZ":
        return _scan_pe(data, str(p))
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return _scan_macho(data, str(p))
    return []
