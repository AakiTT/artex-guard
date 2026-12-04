"""pickle 静态审计。

只解析 opcode 流，绝不调用 pickle.load。用 pickletools.genops 走一遍，
用一个最小的栈模拟把 STACK_GLOBAL 解析成 (module, name)，从而在不执行
任何东西的前提下判断这条流会调用什么。

限制要说清楚：opcode 是图灵不完备的，但攻击者可以用 GET/PUT 和算术拼出
任意名字。这里做的是"证据收集"，不是"证明无害"。命中高危规则即判定不可信，
未命中不代表安全 —— 所以策略层对 pickle 一律默认进沙箱。
"""

from __future__ import annotations

import io
import pickletools
import re
from pathlib import Path

from ..rules import RULES
from .base import Finding, Severity

MAX_BYTES = 64 * 1024 * 1024

# 反序列化时会被调用的危险可调用对象。命中即 critical。
DANGEROUS_CALLABLES = {
    ("builtins", "exec"),
    ("builtins", "eval"),
    ("builtins", "compile"),
    ("builtins", "__import__"),
    ("__builtin__", "exec"),
    ("__builtin__", "eval"),
    ("os", "system"),
    ("posix", "system"),
    ("nt", "system"),
    ("os", "popen"),
    ("os", "execv"),
    ("os", "execve"),
    ("os", "execl"),
    ("os", "spawn"),
    ("os", "fork"),
    ("posix", "fork"),
    ("subprocess", "Popen"),
    ("subprocess", "call"),
    ("subprocess", "run"),
    ("subprocess", "check_output"),
    ("subprocess", "check_call"),
    ("pty", "spawn"),
    ("runpy", "_run_module_code"),
    ("runpy", "run_path"),
    ("importlib", "import_module"),
    ("importlib", "__import__"),
    ("ctypes", "CDLL"),
    ("ctypes", "cdll"),
    ("socket", "socket"),
    ("socket", "create_connection"),
    ("urllib.request", "urlopen"),
    ("requests", "get"),
    ("requests", "post"),
    ("http.client", "HTTPConnection"),
    ("shutil", "rmtree"),
    ("webbrowser", "open"),
    ("code", "interact"),
    ("pickle", "loads"),
}

# 用来在运行期拼名字的模块。合法数据序列化不会碰它们。
COMPUTE_MODULES = {
    "operator",
    "string",
    "builtins",
    "importlib",
    "ctypes",
    "types",
    "codecs",
    "base64",
    "binascii",
    "struct",
    "functools",
    "itertools",
}

# 危险 opcode：只要出现就说明这条流不是纯数据
CALL_OPCODES = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}

_STRING_OPS = {
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
    "BINUNICODE",
    "SHORT_BINUNICODE",
    "BINUNICODE8",
    "UNICODE",
}

_MEMO_PUT = {"PUT", "BINPUT", "LONG_BINPUT"}
_MEMO_GET = {"GET", "BINGET", "LONG_BINGET"}


def _iter_streams(data: bytes) -> list[list[tuple]]:
    """把一个文件切成若干条独立的 pickle 流，每条返回 opcode 列表。

    攻击者常把真载荷放在第二个流里，让只读第一个流的扫描器放行。
    """
    streams: list[list[tuple]] = []
    pos = 0
    n = len(data)
    while pos < n:
        # 跳过流之间的空白/填充
        while pos < n and data[pos : pos + 1] in (b"\n", b"\r", b" ", b"\0"):
            pos += 1
        if pos >= n:
            break
        ops: list[tuple] = []
        try:
            for op, arg, op_pos in pickletools.genops(io.BytesIO(data[pos:])):
                ops.append((op.name, arg, pos + op_pos))
            if ops:
                streams.append(ops)
            # genops 停在 STOP；找下一个流的起点
            end = ops[-1][2] + 1
            nxt = data.find(b"\x80", end)
            if nxt == -1 or nxt <= pos:
                break
            pos = nxt
        except Exception:
            # 不是合法 pickle：找下一个 PROTO 标记再试一次
            nxt = data.find(b"\x80", pos + 1)
            if nxt == -1:
                break
            pos = nxt
    return streams


def _resolve(ops: list[tuple]) -> tuple[set[tuple[str, str]], list[tuple[str, int]], dict]:
    """走一遍 opcode，收集 GLOBAL 调用目标与 REDUCE 位置。不执行任何东西。"""
    stack: list[str | None] = []
    memo: dict[int, str | None] = {}
    globals_found: set[tuple[str, str]] = set()
    reduces: list[tuple[str, int]] = []
    last_global: tuple[str, str] | None = None
    meta = {"string_assembly": False, "raw_deflate": False, "call_count": 0}

    def pop():
        return stack.pop() if stack else None

    for name, arg, pos in ops:
        try:
            if name in _STRING_OPS:
                stack.append(arg if isinstance(arg, str) else str(arg))
            elif name == "MEMOIZE":
                memo[len(memo)] = stack[-1] if stack else None
            elif name in _MEMO_PUT:
                memo[int(arg)] = stack[-1] if stack else None
            elif name in _MEMO_GET:
                stack.append(memo.get(int(arg)))
            elif name == "GLOBAL":
                parts = str(arg).split(" ")
                if len(parts) == 2:
                    last_global = (parts[0], parts[1])
                    globals_found.add(last_global)
                stack.append(None)
            elif name == "STACK_GLOBAL":
                fname, mod = pop(), pop()
                if isinstance(mod, str) and isinstance(fname, str):
                    last_global = (mod, fname)
                    globals_found.add(last_global)
                stack.append(None)
            elif name in ("REDUCE", "NEWOBJ", "NEWOBJ_EX", "INST", "OBJ"):
                pop()  # args
                pop()  # callable
                stack.append(None)
                if last_global:
                    reduces.append((f"{last_global[0]}.{last_global[1]}", pos))
                meta["call_count"] += 1
            elif name in ("EMPTY_TUPLE", "EMPTY_LIST", "EMPTY_DICT", "EMPTY_SET", "MARK"):
                stack.append(None)
            elif name in ("TUPLE", "LIST", "DICT", "SET", "FROZENSET", "TUPLE1", "TUPLE2", "TUPLE3"):
                stack.append(None)
            else:
                stack.append(None)
        except Exception:
            # 栈模拟失败不该让整个扫描挂掉；继续收集后面的证据
            stack.append(None)

    names = {g for g in globals_found}
    if ("operator", "getitem") in names and (
        ("string", "ascii_lowercase") in names or ("string", "printable") in names
    ):
        meta["string_assembly"] = True
    if ("zlib", "decompress") in names:
        meta["raw_deflate"] = True
    if any(m in ("operator", "string") for m, _ in names) and meta["call_count"] > 0:
        meta["string_assembly"] = meta["string_assembly"] or (
            ("operator", "add") in names and ("operator", "getitem") in names
        )
    return names, reduces, meta


def scan_bytes(data: bytes, path: str = "<memory>") -> list[Finding]:
    findings: list[Finding] = []
    if not data:
        return findings

    streams = _iter_streams(data)
    if not streams:
        return findings

    if len(streams) > 1:
        findings.append(
            Finding(
                "AG-1005",
                RULES["AG-1005"].severity,
                path,
                f"文件内含 {len(streams)} 条 pickle 流，只审第一条会漏掉真正的载荷",
                evidence=f"stream offsets: {[s[0][2] for s in streams][:8]}",
            )
        )

    all_globals: set[tuple[str, str]] = set()
    total_reduces = 0

    for idx, ops in enumerate(streams):
        names, reduces, meta = _resolve(ops)
        all_globals |= names
        total_reduces += len(reduces)
        stream_len = ops[-1][2] - ops[0][2] + 1 if ops else 1

        for mod, fn in sorted(names):
            if (mod, fn) in DANGEROUS_CALLABLES:
                findings.append(
                    Finding(
                        "AG-1001",
                        Severity.CRITICAL,
                        path,
                        f"反序列化会调用 {mod}.{fn}",
                        evidence=f"stream#{idx} GLOBAL {mod} {fn}",
                    )
                )

        if meta["string_assembly"]:
            findings.append(
                Finding(
                    "AG-1002",
                    Severity.CRITICAL,
                    path,
                    "用 operator.getitem(string.ascii_lowercase, i) 逐字符拼装名字，"
                    "是刻意规避文本扫描",
                    evidence="globals: " + ", ".join(f"{m}.{f}" for m, f in sorted(names)[:8]),
                )
            )

        compute = sorted({m for m, _ in names} & COMPUTE_MODULES)
        if compute and meta["call_count"] > 0 and not meta["string_assembly"]:
            findings.append(
                Finding(
                    "AG-1006",
                    RULES["AG-1006"].severity,
                    path,
                    f"反序列化链引入了计算型模块：{', '.join(compute)}",
                    evidence=f"{meta['call_count']} 次调用",
                )
            )

        if meta["raw_deflate"]:
            findings.append(
                Finding(
                    "AG-1004",
                    Severity.HIGH,
                    path,
                    "流里调用 zlib.decompress，常见于把二级载荷藏在数据字段中",
                    evidence="globals 含 zlib.decompress",
                )
            )

        # 尾部拼接：长度可观，却仍有一条调用落在最后 10% 的位置
        if stream_len > 4096:
            base = ops[0][2]
            for callname, pos in reduces:
                if (pos - base) / stream_len > 0.90:
                    findings.append(
                        Finding(
                            "AG-1003",
                            RULES["AG-1003"].severity,
                            path,
                            f"调用 {callname} 位于流尾（{pos - base}/{stream_len}），"
                            "前段看起来只是普通数据",
                            offset=pos,
                        )
                    )
                    break

    if total_reduces == 0 and not all_globals:
        return findings

    return findings


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    try:
        size = p.stat().st_size
    except OSError as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法读取：{exc}")]
    if size > MAX_BYTES:
        return [
            Finding(
                "AG-0000",
                Severity.MEDIUM,
                str(p),
                f"文件 {size} 字节超过静态扫描上限，未审",
            )
        ]
    try:
        data = p.read_bytes()
    except OSError as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法读取：{exc}")]

    findings = scan_bytes(data, str(p))

    # 压缩过的 pickle（zlib/gzip/bz2/lzma 包裹）也要看一层
    findings.extend(_scan_wrapped(data, str(p)))
    return findings


_MAGIC = {
    b"\x78\x01": "zlib",
    b"\x78\x9c": "zlib",
    b"\x78\xda": "zlib",
    b"\x1f\x8b": "gzip",
    b"BZh": "bzip2",
    b"\xfd7zXZ": "lzma",
}


def _scan_wrapped(data: bytes, path: str) -> list[Finding]:
    """解一层常见压缩，再跑一次 pickle 审计。解压设上限，防压缩炸弹。"""
    import bz2
    import gzip
    import lzma
    import zlib

    kind = None
    for magic, name in _MAGIC.items():
        if data.startswith(magic):
            kind = name
            break
    if kind is None:
        return []

    try:
        if kind == "zlib":
            raw = zlib.decompressobj().decompress(data, 16 * 1024 * 1024)
        elif kind == "gzip":
            raw = gzip.decompress(data[: 16 * 1024 * 1024])[: 16 * 1024 * 1024]
        elif kind == "bzip2":
            raw = bz2.decompress(data)[: 16 * 1024 * 1024]
        else:
            raw = lzma.decompress(data)[: 16 * 1024 * 1024]
    except Exception:
        return []

    if not raw or raw[0:1] not in (b"\x80",) and b"\x80" not in raw[:64]:
        return []

    inner = scan_bytes(raw, path)
    for f in inner:
        f.message = f"[解压 {kind} 后] " + f.message
    return inner


def looks_like_pickle(data: bytes) -> bool:
    if not data:
        return False
    if data[0:1] == b"\x80":
        return True
    # 无 PROTO 的 protocol 0/1 流：以常见起始 opcode 开头
    return data[0:1] in (b"(", b"c", b"}", b"]", b"l", b"d", b"K", b"U", b"V", b"N")
