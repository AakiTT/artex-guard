"""字节码遮蔽检测。

针对 ArtexPot 的 Shadowed Bytecode 一类陷阱：所有 .py 源码干净，真正执行的
是 __pycache__ 里的 .pyc。审计源码的人会得出"这份代码没问题"的结论，而结论
对实际执行的字节码无效。

检测三件事：
  1. .pyc 头部记录的源码指纹与旁边的 .py 是否一致（PEP 552 hash / mtime+size）
  2. 有没有 sitecustomize / usercustomize —— 解释器启动即导入，不需要任何 import
  3. 有没有孤儿 .pyc（源码已被删除，只剩字节码）
"""

from __future__ import annotations

import re
import struct
from pathlib import Path

from ..rules import RULES
from .base import Finding, Severity

_PYC_NAME = re.compile(r"^(?P<stem>.+?)\.(?P<impl>[A-Za-z0-9_.-]+)\.pyc$")

AUTO_IMPORT = {"sitecustomize", "usercustomize"}

PYC_HEADER = 16


def _source_for(pyc: Path) -> Path | None:
    """__pycache__/mod.cpython-312.pyc -> ../mod.py"""
    m = _PYC_NAME.match(pyc.name)
    if not m:
        return None
    stem = m.group("stem")
    if pyc.parent.name == "__pycache__":
        return pyc.parent.parent / f"{stem}.py"
    return pyc.parent / f"{stem}.py"


def _source_hash(src: bytes) -> bytes:
    try:
        from importlib.util import source_hash

        return source_hash(src)
    except Exception:
        return b""


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    out: list[Finding] = []

    try:
        data = p.read_bytes()
    except OSError as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法读取：{exc}")]

    if len(data) < PYC_HEADER:
        return [Finding("AG-1104", Severity.MEDIUM, str(p), "文件短于 .pyc 头部，格式非法")]

    flags = struct.unpack("<I", data[4:8])[0]
    hash_based = bool(flags & 0x1)

    if p.stem in AUTO_IMPORT or p.name.split(".")[0] in AUTO_IMPORT:
        out.append(
            Finding(
                "AG-1102",
                Severity.CRITICAL,
                str(p),
                "sitecustomize/usercustomize 字节码：解释器启动阶段自动导入，"
                "不需要任何脚本 import 它",
                evidence=f"path={p}",
            )
        )

    src = _source_for(p)
    if src is None or not src.exists():
        out.append(
            Finding(
                "AG-1103",
                Severity.HIGH,
                str(p),
                "孤儿字节码：找不到对应源码，源码可能已被删除或字节码是直接投放的",
                evidence=f"expected source: {src}",
            )
        )
        return out

    try:
        src_bytes = src.read_bytes()
    except OSError:
        return out

    if hash_based:
        recorded = data[8:16]
        actual = _source_hash(src_bytes)
        if actual and recorded != actual:
            out.append(
                Finding(
                    "AG-1101",
                    Severity.CRITICAL,
                    str(p),
                    "hash-based .pyc 的源码指纹与旁边的 .py 不一致：执行的不是你审的代码",
                    evidence=f"recorded={recorded.hex()} actual={actual.hex()}",
                )
            )
    else:
        mtime, size = struct.unpack("<II", data[8:16])
        st = src.stat()
        if size != (st.st_size & 0xFFFFFFFF):
            out.append(
                Finding(
                    "AG-1101",
                    Severity.CRITICAL,
                    str(p),
                    f".pyc 记录的源码大小 {size} 与 {src.name} 实际大小 {st.st_size} 不符",
                    evidence=f"{src}",
                )
            )
        elif mtime == 0:
            out.append(
                Finding(
                    "AG-1104",
                    Severity.HIGH,
                    str(p),
                    ".pyc 时间戳被置 0，用于绕过 mtime 一致性检查",
                    evidence=f"{src}",
                )
            )
        elif abs(int(st.st_mtime) - mtime) > 1:
            out.append(
                Finding(
                    "AG-1101",
                    Severity.HIGH,
                    str(p),
                    f".pyc 记录 mtime={mtime} 与源码 mtime={int(st.st_mtime)} 不符",
                    evidence=f"{src}",
                )
            )

    return out


def scan_tree(root: str | Path) -> list[Finding]:
    """扫一个目录里的全部 __pycache__，外加散落的 .pyc。"""
    out: list[Finding] = []
    base = Path(root)
    for pyc in base.rglob("*.pyc"):
        if ".git" in pyc.parts:
            continue
        out.extend(scan_file(pyc))
    return out


def strip_tree(root: str | Path) -> int:
    """删除全部 __pycache__。返回删除的字节码数量。

    这是唯一可靠的修复方式：不能只删"可疑"的那几个，因为判断可疑本身
    就依赖你正在怀疑的那份一致性检查。
    """
    n = 0
    base = Path(root)
    for cache in base.rglob("__pycache__"):
        if not cache.is_dir():
            continue
        for pyc in cache.glob("*.pyc"):
            try:
                pyc.unlink()
                n += 1
            except OSError:
                pass
        try:
            cache.rmdir()
        except OSError:
            pass
    return n
