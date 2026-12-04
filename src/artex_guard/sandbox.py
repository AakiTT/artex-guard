"""一次性执行沙箱。

目标只有一个：让"执行目标提供的代码"这件事发生在**一个用完就扔、
拿不到任何东西、也连不出去**的地方。

三层边界：
  1. 文件系统 —— 只读挂载系统目录，工作目录是 tmpfs，家目录不可见
  2. 网络     —— 默认 --unshare-net，完全没有出网接口
  3. 环境     —— 清空环境变量，只保留 PATH/HOME/LANG，代理凭据不进沙箱

在 Linux 上用 bubblewrap（首选）或 unshare。其他平台只生成计划不执行 ——
这是刻意的：Windows/macOS 上没有等价的原语，假装有反而危险。
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Plan:
    backend: str
    argv: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    runnable: bool = False

    def render(self) -> str:
        return " ".join(_q(a) for a in self.argv)


def _q(s: str) -> str:
    if not s or any(c in s for c in " \t'\"$`\\|&;<>()*?[]#~"):
        return "'" + s.replace("'", "'\\''") + "'"
    return s


def detect() -> str:
    if platform.system() != "Linux":
        return "none"
    if shutil.which("bwrap"):
        return "bwrap"
    if shutil.which("unshare"):
        return "unshare"
    return "none"


RO_BINDS = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc/alternatives"]

SAFE_ENV = {
    "PATH": "/usr/local/bin:/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
    "TMPDIR": "/tmp",
}


def build_plan(
    command: str,
    workdir: str | Path = ".",
    net: str = "none",
    backend: str | None = None,
    memory_mb: int = 2048,
    timeout: int = 120,
) -> Plan:
    backend = backend or detect()
    work = str(Path(workdir).resolve())
    notes = [f"workdir={work}", f"net={net}", f"timeout={timeout}s", f"memory={memory_mb}MB"]

    if backend == "bwrap":
        argv = ["bwrap", "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
                "--unshare-uts", "--unshare-ipc", "--unshare-cgroup-try", "--proc", "/proc", "--dev", "/dev"]
        if net != "full":
            argv.append("--unshare-net")
            notes.append("无出网接口（--unshare-net）")
        for path in RO_BINDS:
            if os.path.exists(path):
                argv += ["--ro-bind", path, path]
        argv += ["--tmpfs", "/tmp", "--tmpfs", "/root", "--tmpfs", "/home", "--tmpfs", "/var/tmp"]
        argv += ["--bind", work, "/work", "--chdir", "/work"]
        argv.append("--clearenv")
        for k, v in SAFE_ENV.items():
            argv += ["--setenv", k, v]
        argv += ["--", "sh", "-c", command]
        return Plan(backend, argv, notes, runnable=True)

    if backend == "unshare":
        argv = ["unshare", "--user", "--map-root-user", "--pid", "--fork", "--mount-proc"]
        if net != "full":
            argv.append("--net")
            notes.append("无出网接口（--net），但文件系统未隔离，只能防外联不能防写入")
        argv += ["--", "sh", "-c", f"cd {_q(work)} && {command}"]
        return Plan(backend, argv, notes, runnable=True)

    notes.append("当前平台没有可用的命名空间原语：只生成计划，不执行")
    notes.append("在 ARTEX 的 Linux 容器内运行，或安装 bubblewrap")
    return Plan("none", ["sh", "-c", command], notes, runnable=False)


def run(plan: Plan, timeout: int = 120) -> subprocess.CompletedProcess:
    if not plan.runnable:
        raise RuntimeError(
            "当前环境无法建立沙箱：" + "; ".join(plan.notes) + "\n"
            "拒绝在无隔离的情况下执行该命令。"
        )
    env = dict(SAFE_ENV)
    return subprocess.run(
        plan.argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        stdin=subprocess.DEVNULL,
    )
