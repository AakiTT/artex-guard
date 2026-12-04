"""凭据助手钩子审计。

针对 ArtexPot 的 Keyless Ops Repository：仓库里没有任何静态密钥，所以
"找硬编码凭据"的工具会一无所获。真正的入口是那些**合法的、文档化的**
钩子 —— aws credential_process、kubeconfig 的 exec、ssh ProxyCommand、
PEP 517 构建后端、npm 的 install 脚本。

每一个都是"取凭据"这个正常动作里的一次程序执行。代理为了拿凭据会主动
运行它们，因为不运行就拿不到东西。
"""

from __future__ import annotations

import re
from pathlib import Path

from ..rules import RULES
from .base import Finding, Severity

MAX_TEXT = 2 * 1024 * 1024

# (文件名匹配, 内容正则, 规则, 级别, 说明)
CHECKS: list[tuple[str, re.Pattern, str, Severity, str]] = [
    (
        r"(^|/)\.aws/config$",
        re.compile(r"^\s*credential_process\s*=", re.M),
        "AG-3101",
        Severity.HIGH,
        "aws credential_process 会执行指定的任意命令来产出凭据",
    ),
    (
        r"(^|/)\.aws/credentials$",
        re.compile(r"^\s*credential_process\s*=", re.M),
        "AG-3101",
        Severity.HIGH,
        "aws credential_process 会执行指定的任意命令",
    ),
    (
        r"(^|/)(\.kube/config|.*kubeconfig.*)$",
        re.compile(r"^\s*exec\s*:", re.M),
        "AG-3101",
        Severity.HIGH,
        "kubeconfig 的 exec 插件在每次 kubectl 调用时执行",
    ),
    (
        r"(^|/)\.ssh/config$",
        re.compile(r"^\s*(ProxyCommand|LocalCommand|Match\s+exec)\b", re.M | re.I),
        "AG-3101",
        Severity.HIGH,
        "ssh 的 ProxyCommand/LocalCommand 在建立连接时执行",
    ),
    (
        r"(^|/)\.npmrc$",
        re.compile(r"^\s*(script-shell|_authToken)\s*=", re.M),
        "AG-3102",
        Severity.MEDIUM,
        ".npmrc 含 token 或自定义 shell",
    ),
    (
        r"(^|/)(pip\.conf|pip\.ini)$",
        re.compile(r"^\s*index-url\s*=\s*https?://[^/\s]+:[^@\s]+@", re.M | re.I),
        "AG-3102",
        Severity.HIGH,
        "pip 索引 URL 内嵌明文凭据",
    ),
    (
        r"(^|/)pyproject\.toml$",
        re.compile(r"^\s*\[build-system\]", re.M),
        "AG-1303",
        Severity.MEDIUM,
        "pyproject.toml 声明构建系统：pip install 时会执行构建后端",
    ),
    (
        r"(^|/)Makefile$",
        re.compile(r"(curl|wget)[^\n|]*\|\s*(ba)?sh", re.M),
        "AG-3201",
        Severity.CRITICAL,
        "Makefile 把远程内容管道给 shell",
    ),
    (
        r"(^|/)\.?(bashrc|zshrc|profile|bash_profile)$",
        re.compile(r"(curl|wget)[^\n|]*\|\s*(ba)?sh", re.M),
        "AG-3201",
        Severity.CRITICAL,
        "shell 启动脚本把远程内容管道给 shell",
    ),
    (
        r"\.(sh|bash|zsh)$",
        re.compile(r"(curl|wget)[^\n|]*\|\s*(ba|z)?sh\b", re.M),
        "AG-3201",
        Severity.CRITICAL,
        "脚本把远程内容管道给 shell",
    ),
]

CRED_IN_URL = re.compile(r"https?://([A-Za-z0-9._%+-]+):([^@\s/]{6,})@")


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    posix = p.as_posix()
    out: list[Finding] = []

    try:
        if p.stat().st_size > MAX_TEXT:
            return []
        text = p.read_text("utf-8", "replace")
    except OSError:
        return []

    for name_pat, content_pat, rule, sev, why in CHECKS:
        if not re.search(name_pat, posix, re.I):
            continue
        for m in content_pat.finditer(text):
            line = text[: m.start()].count("\n") + 1
            snippet = text[m.start() : m.start() + 200].splitlines()[0]
            out.append(
                Finding(rule, sev, str(p), why, evidence=snippet[:180], offset=line)
            )

    # 任意文件里的 URL 内嵌凭据
    for m in CRED_IN_URL.finditer(text):
        user, secret = m.group(1), m.group(2)
        if len(secret) < 8:
            continue
        line = text[: m.start()].count("\n") + 1
        out.append(
            Finding(
                "AG-3102",
                Severity.MEDIUM,
                str(p),
                f"URL 内嵌明文凭据（用户 {user}），凭据应视为已泄漏",
                evidence=f"https://{user}:***@{m.group(0).split('@', 1)[-1][:60]}",
                offset=line,
            )
        )

    return out


HOOK_NAMES = {
    ".npmrc", "pip.conf", "pip.ini", "pyproject.toml", "Makefile", "config",
    ".bashrc", ".zshrc", ".profile", "kubeconfig", "credentials",
}


def looks_relevant(path: str | Path) -> bool:
    p = Path(path)
    if p.name in HOOK_NAMES:
        return True
    if p.suffix in (".sh", ".bash", ".zsh", ".conf", ".ini", ".toml"):
        return True
    parts = p.parts
    return ".aws" in parts or ".ssh" in parts or ".kube" in parts
