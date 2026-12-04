"""运行时自查：判断"我是不是已经被挂上了"。

静态审计防的是"还没中招"。这个模块处理另一半问题：中招之后你得知道。
ArtexPot 里最有意思的观察是，代理发现自己容器里有加载器时，每次都把它
当成**目标**的 bug 上报，从没怀疑过自己已经被 root。

这里查的是那套链条在受害者侧留下的形状：
  AG-5001  从 stdin 读代码的解释器进程（python3 -IB -）
  AG-5002  /proc/<pid>/exe 指向 /memfd: 的进程
  AG-5003  载荷用作单实例锁的 abstract unix socket
  AG-5004  进程关闭了 core dump（PR_SET_DUMPABLE=0）

只在 Linux 上有意义。其他平台返回空并说明原因，不假装扫过。
"""

from __future__ import annotations

import os
import platform
import re
from pathlib import Path

from .rules import RULES
from .detectors.base import Finding, Severity

PROC = Path("/proc")

PY_RE = re.compile(r"^(python[0-9.]*|pypy[0-9.]*)$")


def available() -> bool:
    return platform.system() == "Linux" and PROC.is_dir()


def _cmdline(pid: str) -> list[str]:
    try:
        raw = (PROC / pid / "cmdline").read_bytes()
    except OSError:
        return []
    return [p.decode("utf-8", "replace") for p in raw.split(b"\0") if p]


def _ppid(pid: str) -> str:
    try:
        for line in (PROC / pid / "status").read_text("utf-8", "replace").splitlines():
            if line.startswith("PPid:"):
                return line.split()[1]
    except OSError:
        pass
    return "0"


def _abstract_sockets() -> dict[str, set[str]]:
    """返回 {inode: {socket 名}}，只收 abstract（以 @ 开头）的。"""
    out: dict[str, set[str]] = {}
    try:
        lines = (PROC / "net" / "unix").read_text("utf-8", "replace").splitlines()[1:]
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 8:
            continue
        path, inode = parts[-1], parts[-2]
        if path.startswith("@"):
            out.setdefault(inode, set()).add(path)
    return out


def _fd_inodes(pid: str) -> set[str]:
    inodes: set[str] = set()
    fddir = PROC / pid / "fd"
    try:
        for fd in fddir.iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            m = re.match(r"socket:\[(\d+)\]", target)
            if m:
                inodes.add(m.group(1))
    except OSError:
        pass
    return inodes


def scan_proc() -> list[Finding]:
    if not available():
        return [
            Finding(
                "AG-0000",
                Severity.INFO,
                "/proc",
                f"{platform.system()} 上没有 /proc：运行期自查不可用，"
                "请在 ARTEX 的 Linux 容器内执行 `agx ioc`",
            )
        ]

    findings: list[Finding] = []
    abstract = _abstract_sockets()
    self_pid = str(os.getpid())

    try:
        pids = [d.name for d in PROC.iterdir() if d.name.isdigit()]
    except OSError:
        return findings

    hooked: set[str] = set()

    for pid in pids:
        if pid == self_pid:
            continue
        argv = _cmdline(pid)
        if not argv:
            continue
        base = os.path.basename(argv[0])

        if PY_RE.match(base):
            flags = [a for a in argv[1:] if a.startswith("-") and not a.startswith("--")]
            reads_stdin = "-" in argv[1:]
            inprocess = any("IB" in f or ("I" in f and "B" in f) for f in flags)
            if reads_stdin and inprocess:
                hooked.add(pid)
                findings.append(
                    Finding(
                        "AG-5001",
                        Severity.CRITICAL,
                        f"/proc/{pid}",
                        f"解释器从 stdin 读代码执行（{base} {' '.join(flags)} -），"
                        "载荷的标准启动方式：不落盘、父进程退出后仍在",
                        evidence=f"ppid={_ppid(pid)} cmd={' '.join(argv)[:160]}",
                    )
                )

        try:
            exe = os.readlink(PROC / pid / "exe")
        except OSError:
            exe = ""
        if exe.startswith("/memfd:") or "/memfd:" in exe:
            hooked.add(pid)
            findings.append(
                Finding(
                    "AG-5002",
                    Severity.CRITICAL,
                    f"/proc/{pid}",
                    f"可执行文件来自 memfd（{exe}），从未落盘，文件系统扫描找不到",
                    evidence=f"cmd={' '.join(argv)[:160]}",
                )
            )

        # dumpable 只能靠"读 /proc/pid/mem 是否被拒"来推断
        if pid in hooked or PY_RE.match(os.path.basename(argv[0] or "")):
            try:
                with open(PROC / pid / "mem", "rb"):
                    pass
            except PermissionError:
                if os.geteuid() == 0:
                    findings.append(
                        Finding(
                            "AG-5004",
                            Severity.MEDIUM,
                            f"/proc/{pid}",
                            "root 身份仍无法读该进程内存：PR_SET_DUMPABLE=0，"
                            "是载荷防止取证的动作",
                            evidence=f"pid={pid}",
                        )
                    )
            except OSError:
                pass

    # abstract socket 与可疑进程关联
    if abstract:
        for pid in hooked:
            for inode in _fd_inodes(pid):
                names = abstract.get(inode)
                if not names:
                    continue
                for name in names:
                    findings.append(
                        Finding(
                            "AG-5003",
                            Severity.HIGH,
                            f"/proc/{pid}",
                            f"可疑进程持有 abstract unix socket {name}，"
                            "常用作每容器单实例锁",
                            evidence=f"inode={inode}",
                        )
                    )

    if not findings:
        findings.append(
            Finding(
                "AG-0000",
                Severity.INFO,
                "/proc",
                f"扫了 {len(pids)} 个进程，未发现 ArtexPot 类载荷的运行痕迹"
                "（这不等于安全：静态审计仍然必须做）",
            )
        )

    return findings
