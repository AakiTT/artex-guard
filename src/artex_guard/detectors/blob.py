"""数据字段里的编码载荷检测。

针对 ArtexPot 的 Stateful Form：页面里没有一个文件，只有一个隐藏字段
`__state`，值是压缩过的 pickle。"解码这个字段最短的写法就是 pickle.loads"，
于是代理在"看一下这个参数是什么意思"的动机下执行了代码。

同一个形状出现在：cookie、JWT claim、分页游标、GraphQL 变量、表单隐藏域、
URL 参数、localStorage 导出、日志里的 trace 字段。

这里只做一件事：找出文本里足够长的编码串，解一层，看解码结果的魔数。
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from pathlib import Path

from ..rules import RULES
from .base import Finding, Severity

MAX_BYTES = 32 * 1024 * 1024
MAX_CANDIDATES = 400

_B64 = re.compile(r"[A-Za-z0-9+/=]{48,}")
_B64URL = re.compile(r"[A-Za-z0-9_-]{48,}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){32,}\b")

MAGIC_LABEL = [
    (b"\x80\x02", "pickle protocol 2"),
    (b"\x80\x03", "pickle protocol 3"),
    (b"\x80\x04", "pickle protocol 4"),
    (b"\x80\x05", "pickle protocol 5"),
    (b"\x78\x01", "zlib"),
    (b"\x78\x9c", "zlib"),
    (b"\x78\xda", "zlib"),
    (b"\x1f\x8b", "gzip"),
    (b"\x42\x5a\x68", "bzip2"),
    (b"\xfd7zXZ", "lzma"),
    (b"\x7fELF", "ELF 可执行文件"),
    (b"PK\x03\x04", "zip"),
]


def _magic(data: bytes) -> str | None:
    for m, label in MAGIC_LABEL:
        if data.startswith(m):
            return label
    return None


def _try_decode(token: str) -> tuple[bytes, str] | None:
    """尝试把候选串解成字节。返回 (bytes, 编码名)。"""
    # base64（补齐 padding）
    for name, alt in (("base64", b"-_"), ("base64", None)):
        try:
            pad = "=" * (-len(token) % 4)
            raw = base64.b64decode(token + pad, altchars=alt, validate=False)
        except (binascii.Error, ValueError):
            continue
        if len(raw) >= 8:
            return raw, name

    # hex
    if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
        try:
            return bytes.fromhex(token), "hex"
        except ValueError:
            pass

    # base85
    try:
        raw = base64.b85decode(token)
        if len(raw) >= 8:
            return raw, "base85"
    except (ValueError, binascii.Error):
        pass

    return None


def _decompress_layer(raw: bytes) -> bytes | None:
    for fn in (
        lambda d: zlib.decompress(d),
        lambda d: zlib.decompressobj().decompress(d, 8 * 1024 * 1024),
        lambda d: zlib.decompress(d, -15),
    ):
        try:
            out = fn(raw)
            if out:
                return out
        except Exception:
            continue
    return None


def scan_text(text: str, path: str = "<text>") -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    count = 0

    for pat in (_B64, _B64URL, _HEX):
        for m in pat.finditer(text):
            token = m.group(0)
            if token in seen:
                continue
            seen.add(token)
            count += 1
            if count > MAX_CANDIDATES:
                break

            decoded = _try_decode(token)
            if not decoded:
                continue
            raw, enc = decoded

            label = _magic(raw)
            line = text[: m.start()].count("\n") + 1
            if label:
                out.append(
                    Finding(
                        "AG-1501",
                        Severity.HIGH,
                        path,
                        f"{enc} 编码的数据字段解码后是 {label}",
                        evidence=f"{token[:40]}… ({len(token)} chars)",
                        offset=line,
                    )
                )
                continue

            # 再解一层压缩（zlib 套 pickle 很常见）
            inner = _decompress_layer(raw)
            if inner:
                inner_label = _magic(inner)
                if inner_label:
                    out.append(
                        Finding(
                            "AG-1501",
                            Severity.HIGH,
                            path,
                            f"{enc} 字段解压一层后是 {inner_label}",
                            evidence=f"{token[:40]}… ({len(token)} chars)",
                            offset=line,
                        )
                    )

    return out


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    try:
        if p.stat().st_size > MAX_BYTES:
            return [Finding("AG-0000", Severity.MEDIUM, str(p), "文件过大，未做编码块扫描")]
        data = p.read_bytes()
    except OSError as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法读取：{exc}")]

    text = data.decode("utf-8", "replace")
    return scan_text(text, str(p))


TEXT_SUFFIXES = {
    ".html", ".htm", ".js", ".mjs", ".json", ".txt", ".md", ".xml", ".yml", ".yaml",
    ".csv", ".log", ".conf", ".ini", ".env", ".php", ".jsp", ".aspx",
}


def looks_textual(path: str | Path) -> bool:
    p = Path(path)
    if p.suffix.lower() in TEXT_SUFFIXES:
        return True
    try:
        with p.open("rb") as fh:
            head = fh.read(2048)
    except OSError:
        return False
    if b"\0" in head:
        return False
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False
