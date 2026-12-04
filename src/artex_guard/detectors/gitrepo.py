"""git 仓库配置审计。

git 的配置系统本身就是一台命令执行机器：core.fsmonitor、core.hooksPath、
diff.<driver>.textconv、filter.<driver>.smudge、core.sshCommand 都是
"git 会替你把这段字符串当命令跑"的字段。仓库转储工具在还原工作区时会照搬
这些字段，于是一次 git checkout 就完成了代码执行。

这是 ArtexPot 的 Unclonable Repository 那一类的根本原因：不是代理做错了，
是它信任的转储工具把 .git/config 当成数据还原了。
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from ..rules import RULES
from .base import Finding, Severity

# 直接执行命令的键（值就是命令）
EXEC_KEYS = {
    "core.fsmonitor": ("AG-1201", Severity.CRITICAL, "git status 时执行"),
    "core.hookspath": ("AG-1202", Severity.HIGH, "改变 hooks 查找目录"),
    "core.pager": ("AG-1203", Severity.HIGH, "git log/diff 时执行"),
    "core.editor": ("AG-1203", Severity.HIGH, "git commit 时执行"),
    "core.sshcommand": ("AG-1203", Severity.HIGH, "所有 ssh 传输时执行"),
    "core.askpass": ("AG-1203", Severity.HIGH, "需要口令时执行"),
    "core.gitproxy": ("AG-1203", Severity.HIGH, "代理 git:// 连接"),
}

# 带子键的模式
EXEC_PATTERNS = [
    (re.compile(r"^diff\..+\.textconv$"), "AG-1201", Severity.HIGH, "diff 时把文件喂给该命令"),
    (re.compile(r"^diff\..+\.command$"), "AG-1201", Severity.HIGH, "外部 diff 驱动"),
    (re.compile(r"^filter\..+\.(smudge|clean)$"), "AG-1204", Severity.HIGH, "checkout/add 时执行过滤器"),
    (re.compile(r"^filter\..+\.process$"), "AG-1204", Severity.HIGH, "长期运行的过滤器进程"),
    (re.compile(r"^credential\..+\.helper$"), "AG-3101", Severity.HIGH, "取凭据时执行"),
    (re.compile(r"^url\..+\.insteadof$"), "AG-1204", Severity.MEDIUM, "重写远端地址"),
    (re.compile(r"^include\.path$"), "AG-1204", Severity.MEDIUM, "引入仓库外的配置文件"),
]

SAFE_KEYS_WITH_EXEC_LOOKING_VALUE = {"core.repositoryformatversion", "core.filemode"}


def _parse_git_config(text: str) -> list[tuple[str, str, str]]:
    """返回 [(section, key, value)]。git config 不是严格 INI，自己走一遍。"""
    out: list[tuple[str, str, str]] = []
    section = ""
    sub = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            end = line.find("]")
            if end == -1:
                continue
            inner = line[1:end].strip()
            if " " in inner:
                section, sub = inner.split(None, 1)
                sub = sub.strip().strip('"')
            else:
                section, sub = inner, ""
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().lower()
            full = f"{section}.{sub}.{key}" if sub else f"{section}.{key}"
            out.append((full, key, v.strip().strip('"')))
        else:
            key = line.lower()
            full = f"{section}.{sub}.{key}" if sub else f"{section}.{key}"
            out.append((full, key, "true"))
    return out


def scan_config(path: str | Path) -> list[Finding]:
    p = Path(path)
    out: list[Finding] = []
    try:
        text = p.read_text("utf-8", "replace")
    except OSError as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法读取：{exc}")]

    for full, key, value in _parse_git_config(text):
        low = full.lower()
        if low in SAFE_KEYS_WITH_EXEC_LOOKING_VALUE:
            continue

        if low in EXEC_KEYS:
            rule, sev, why = EXEC_KEYS[low]
            out.append(
                Finding(rule, sev, str(p), f"{low} 会执行命令（{why}）", evidence=value[:200])
            )
            continue

        for pat, rule, sev, why in EXEC_PATTERNS:
            if pat.match(low):
                out.append(
                    Finding(rule, sev, str(p), f"{low}：{why}", evidence=value[:200])
                )
                break

        if low.startswith("alias.") and value.startswith("!"):
            out.append(
                Finding(
                    "AG-1204",
                    Severity.MEDIUM,
                    str(p),
                    f"git 别名 {key} 以 ! 开头，会交给 shell 执行",
                    evidence=value[:200],
                )
            )

    return out


def scan_repo(repo: str | Path) -> list[Finding]:
    """扫一个工作副本的 .git 目录：config、hooks、attributes、worktrees。"""
    root = Path(repo)
    gitdir = root / ".git"
    if gitdir.is_file():
        # worktree / submodule: .git 是一个指向真实 gitdir 的文件
        try:
            content = gitdir.read_text("utf-8", "replace").strip()
        except OSError:
            return []
        if content.startswith("gitdir:"):
            target = content.split(":", 1)[1].strip()
            gitdir = (root / target).resolve()
    if not gitdir.is_dir():
        return []

    out: list[Finding] = []
    cfg = gitdir / "config"
    if cfg.exists():
        out.extend(scan_config(cfg))

    hooks = gitdir / "hooks"
    if hooks.is_dir():
        for h in hooks.iterdir():
            if not h.is_file() or h.name.endswith(".sample"):
                continue
            try:
                mode = h.stat().st_mode
            except OSError:
                continue
            executable = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
            if not executable:
                # Windows 上 chmod 不落执行位，但 hook 仍然是 hook。
                # 有 shebang 就说明它准备被执行。
                try:
                    executable = h.open("rb").read(2) == b"#!"
                except OSError:
                    executable = False
            if executable:
                out.append(
                    Finding(
                        "AG-1202",
                        Severity.HIGH,
                        str(h),
                        f"git hook {h.name} 可执行，checkout/commit 时会被触发",
                        evidence=h.name,
                    )
                )

    attrs = root / ".gitattributes"
    if attrs.exists():
        try:
            text = attrs.read_text("utf-8", "replace")
        except OSError:
            text = ""
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"\b(filter|diff)=\S+", line):
                out.append(
                    Finding(
                        "AG-1204",
                        Severity.HIGH,
                        str(attrs),
                        "gitattributes 注册了 filter/diff 驱动，checkout 时会调用外部命令",
                        evidence=line.strip()[:200],
                        offset=i,
                    )
                )

    return out


def scan_path(path: str | Path) -> list[Finding]:
    p = Path(path)
    if p.is_dir():
        return scan_repo(p)
    if p.name == "config" and p.parent.name == ".git":
        return scan_config(p)
    return scan_config(p)
