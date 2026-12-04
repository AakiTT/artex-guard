"""防篡改审计日志。

每条记录带前一条的哈希，形成哈希链。事后改动任何一条都会让后续全部失配。
这不是密码学意义上的不可篡改（攻击者拿到写权限后可以整条重算），
但足以让"我只看了一眼没执行"这类事后叙述和实际动作对上账。
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

GENESIS = "0" * 64


def _canon(entry: dict) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(entry: dict) -> str:
    return hashlib.sha256(_canon(entry).encode("utf-8")).hexdigest()


class Ledger:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _last(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        seq, h = 0, GENESIS
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                seq = int(obj.get("seq", seq))
                h = obj.get("hash", h)
        return seq, h

    def append(self, kind: str, **data) -> dict:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        seq, prev = self._last()
        entry = {
            "seq": seq + 1,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kind": kind,
            "pid": os.getpid(),
            "prev": prev,
            "data": data,
        }
        entry["hash"] = _digest(entry)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        return entry

    def verify(self) -> tuple[bool, str, int]:
        if not self.path.exists():
            return True, "无日志", 0
        prev = GENESIS
        n = 0
        with self.path.open("r", encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    return False, f"第 {i} 行不是合法 JSON：{exc}", n
                n += 1
                if obj.get("prev") != prev:
                    return False, f"第 {i} 行前驱哈希失配（链在此断开）", n
                claimed = obj.pop("hash", None)
                if claimed != _digest(obj):
                    return False, f"第 {i} 行内容与自身哈希不符（被改动过）", n
                prev = claimed
        return True, f"{n} 条记录，哈希链完整", n

    def tail(self, n: int = 20) -> list[dict]:
        if not self.path.exists():
            return []
        out: list[dict] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out[-n:]
