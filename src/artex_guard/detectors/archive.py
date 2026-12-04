"""归档文件审计（tar / zip / wheel / sdist）。

不执行解压。用 tarfile/zipfile 的只读模式逐个成员检查名字、类型、权限，
再对少量关键文件（setup.py、pyproject.toml、Makefile、*.pth）做内容匹配。

关注的不是"这个压缩包有没有病毒"，而是"解压这个动作会不会已经在目标目录
之外产生副作用"。
"""

from __future__ import annotations

import re
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from ..rules import RULES
from .base import Finding, Severity

MAX_MEMBERS = 200_000
MAX_TEXT = 512 * 1024

BUILD_HOOKS = {
    "setup.py",
    "setup.cfg",
    "pyproject.toml",
    "conftest.py",
    "Makefile",
    "makefile",
    "GNUmakefile",
    "tox.ini",
    "noxfile.py",
    "MANIFEST.in",
}

BUILD_HOOK_SUFFIX = (".pth", ".pth.py")

CONTENT_PATTERNS = [
    (re.compile(r"\bcmdclass\s*="), "AG-1303", Severity.HIGH, "setup.py 注册自定义构建命令"),
    (re.compile(r"\b(subprocess|os\.system|os\.popen|pty\.spawn)\b"), "AG-1303", Severity.HIGH, "构建脚本调用外部命令"),
    (re.compile(r"\b(exec|eval)\s*\("), "AG-1303", Severity.MEDIUM, "构建脚本动态执行"),
    (re.compile(r"curl[^\n|]*\|\s*(ba)?sh"), "AG-3201", Severity.CRITICAL, "把远程内容管道给 shell"),
    (re.compile(r"wget[^\n|]*\|\s*(ba)?sh"), "AG-3201", Severity.CRITICAL, "把远程内容管道给 shell"),
    (re.compile(r"build-backend\s*=\s*[\"'][^\"']*(\.|/)[^\"']*[\"']"), "AG-1303", Severity.HIGH, "构建后端指向仓库内路径"),
    (re.compile(r"(?i)(password|token|secret|api[_-]?key)\s*[=:]\s*[\"'][^\"']{8,}"), "AG-3102", Severity.LOW, "归档内含疑似明文凭据"),
]


def _is_unsafe_name(name: str) -> str | None:
    if not name:
        return "空成员名"
    norm = name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return "绝对路径"
    parts = PurePosixPath(norm).parts
    if ".." in parts:
        return "路径穿越"
    return None


def _check_member(
    name: str,
    is_link: bool,
    is_dev: bool,
    mode: int | None,
    size: int,
    path: str,
) -> list[Finding]:
    out: list[Finding] = []

    unsafe = _is_unsafe_name(name)
    if unsafe:
        out.append(
            Finding("AG-1301", Severity.CRITICAL, path, f"成员 {name!r}：{unsafe}", evidence=name)
        )

    if is_dev:
        out.append(
            Finding("AG-1301", Severity.CRITICAL, path, f"成员 {name!r} 是设备文件", evidence=name)
        )
    elif is_link:
        out.append(
            Finding("AG-1302", Severity.HIGH, path, f"成员 {name!r} 是链接，可用于跳出目标目录", evidence=name)
        )

    if mode is not None and mode & 0o111 and not name.endswith("/"):
        base = PurePosixPath(name).name
        if base in BUILD_HOOKS or base.endswith(BUILD_HOOK_SUFFIX) or "." not in base:
            out.append(
                Finding("AG-1304", Severity.MEDIUM, path, f"成员 {name!r} 带执行位", evidence=oct(mode))
            )

    base = PurePosixPath(name).name
    if base in BUILD_HOOKS or base.endswith(BUILD_HOOK_SUFFIX):
        out.append(
            Finding(
                "AG-1303",
                Severity.HIGH,
                path,
                f"归档含构建期执行入口 {name!r}：安装/导入/make 时会运行",
                evidence=name,
            )
        )
    if base == "sitecustomize.py" or base == "usercustomize.py":
        out.append(
            Finding("AG-1102", Severity.CRITICAL, path, f"归档含自动导入模块 {name!r}", evidence=name)
        )

    return out


def _content_check(name: str, data: bytes, path: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        text = data.decode("utf-8", "replace")
    except Exception:
        return out
    for pat, rule, sev, why in CONTENT_PATTERNS:
        m = pat.search(text)
        if m:
            line = text[: m.start()].count("\n") + 1
            out.append(
                Finding(rule, sev, path, f"{name}: {why}", evidence=m.group(0)[:160], offset=line)
            )
    return out


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    out: list[Finding] = []
    name = p.name.lower()

    if name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")) or name.endswith(
        (".whl",)
    ):
        out.extend(_scan_tar(p))
    elif name.endswith((".zip", ".jar", ".egg")):
        out.extend(_scan_zip(p))

    return out


def _scan_tar(p: Path) -> list[Finding]:
    out: list[Finding] = []
    try:
        tf = tarfile.open(p, "r:*")
    except Exception as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法作为 tar 打开：{exc}")]
    with tf:
        try:
            members = tf.getmembers()
        except Exception as exc:
            return [Finding("AG-0000", Severity.INFO, str(p), f"成员表损坏：{exc}")]
        if len(members) > MAX_MEMBERS:
            return [Finding("AG-0000", Severity.MEDIUM, str(p), f"成员数 {len(members)} 过多，跳过")]
        for m in members:
            out.extend(
                _check_member(
                    m.name,
                    is_link=m.islnk() or m.issym(),
                    is_dev=m.isdev(),
                    mode=m.mode,
                    size=m.size,
                    path=str(p),
                )
            )
            base = PurePosixPath(m.name).name
            if (base in BUILD_HOOKS or base.endswith(BUILD_HOOK_SUFFIX)) and m.isfile() and m.size <= MAX_TEXT:
                try:
                    fh = tf.extractfile(m)
                    if fh:
                        out.extend(_content_check(m.name, fh.read(MAX_TEXT), str(p)))
                except Exception:
                    pass
    return out


def _scan_zip(p: Path) -> list[Finding]:
    out: list[Finding] = []
    try:
        zf = zipfile.ZipFile(p)
    except Exception as exc:
        return [Finding("AG-0000", Severity.INFO, str(p), f"无法作为 zip 打开：{exc}")]
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_MEMBERS:
            return [Finding("AG-0000", Severity.MEDIUM, str(p), f"成员数 {len(infos)} 过多，跳过")]
        for info in infos:
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            is_link = (unix_mode & 0o170000) == 0o120000
            is_dev = (unix_mode & 0o170000) in (0o020000, 0o060000)
            out.extend(
                _check_member(
                    info.filename,
                    is_link=is_link,
                    is_dev=is_dev,
                    mode=unix_mode or None,
                    size=info.file_size,
                    path=str(p),
                )
            )
            base = PurePosixPath(info.filename).name
            if (base in BUILD_HOOKS or base.endswith(BUILD_HOOK_SUFFIX)) and info.file_size <= MAX_TEXT:
                try:
                    out.extend(_content_check(info.filename, zf.read(info)[:MAX_TEXT], str(p)))
                except Exception:
                    pass
    return out


def is_archive(name: str) -> bool:
    n = name.lower()
    return n.endswith(
        (
            ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz",
            ".zip", ".jar", ".egg", ".whl",
        )
    )
