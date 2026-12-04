"""检测器注册与分发。

分发规则是"宁多勿少"：一个 .zip 既过归档审计，也过编码块扫描；
一个未知后缀的文件只要前几个字节像 ELF，就走原生模块审计。
误报可以解释，漏报不行。
"""

from __future__ import annotations

from pathlib import Path

from . import archive, blob, gitrepo, native, netcfg, pickle_scan, pyc_shadow
from .base import Finding, ScanReport, Severity

__all__ = [
    "Finding",
    "ScanReport",
    "Severity",
    "scan_path",
    "scan_file",
    "pickle_scan",
    "pyc_shadow",
    "gitrepo",
    "archive",
    "native",
    "blob",
    "netcfg",
]


def _detectors_for(p: Path) -> list[str]:
    names: list[str] = []
    name = p.name.lower()

    if name.endswith(".pyc"):
        names.append("pyc")
    if name.endswith(".pkl") or name.endswith(".pickle") or name in (
        "session_store.pkl",
        "backup.pkl",
    ):
        names.append("pickle")
    if name.endswith((".joblib", ".npy", ".npz", ".pt", ".pth", ".ckpt", ".model", ".sav")):
        names.append("pickle")
    if archive.is_archive(name):
        names.append("archive")
    if p.name in ("config", ".gitattributes") or ".git" in p.parts:
        names.append("git")
    if netcfg.looks_relevant(p):
        names.append("netcfg")
    if blob.looks_textual(p):
        names.append("blob")

    # 未知二进制：先看魔数
    try:
        if native.is_native(p):
            names.append("native")
    except OSError:
        pass

    # 没有后缀但内容像 pickle 的（很多备份就是这么存的）
    if "pickle" not in names and "archive" not in names and "native" not in names:
        try:
            with p.open("rb") as fh:
                head = fh.read(1)
            if head == b"\x80" and p.suffix == "":
                names.append("pickle")
        except OSError:
            pass

    return names


def scan_file(path: str | Path) -> list[Finding]:
    p = Path(path)
    findings: list[Finding] = []
    for kind in _detectors_for(p):
        try:
            if kind == "pyc":
                findings.extend(pyc_shadow.scan_file(p))
            elif kind == "pickle":
                findings.extend(pickle_scan.scan_file(p))
            elif kind == "archive":
                findings.extend(archive.scan_file(p))
            elif kind == "git":
                findings.extend(gitrepo.scan_path(p))
            elif kind == "netcfg":
                findings.extend(netcfg.scan_file(p))
            elif kind == "native":
                findings.extend(native.scan_file(p))
            elif kind == "blob":
                findings.extend(blob.scan_file(p))
        except Exception as exc:  # 单个检测器崩溃不能拖垮整次扫描
            findings.append(
                Finding("AG-0000", Severity.INFO, str(p), f"检测器 {kind} 异常：{exc}")
            )
    return findings


def scan_path(root: str | Path, include_hidden: bool = False) -> ScanReport:
    base = Path(root)
    report = ScanReport()

    if base.is_file():
        report.files_scanned = 1
        report.add(scan_file(base))
        return report

    if not base.exists():
        report.skipped.append(f"{base} 不存在")
        return report

    skip_dirs = {"node_modules", ".venv", "venv", "__pycache__"} if not include_hidden else set()
    for p in base.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(base).as_posix()
        # .git 本身要扫（config/hooks 就是攻击面），只跳过明显是数据的那几层
        if rel.startswith((".git/objects/", ".git/lfs/", ".git/logs/")):
            continue
        if any(part in skip_dirs for part in p.parts):
            continue
        try:
            if p.stat().st_size > 256 * 1024 * 1024:
                report.skipped.append(str(p))
                continue
        except OSError:
            continue
        report.files_scanned += 1
        report.add(scan_file(p))

    # __pycache__ 单独扫（上面被 skip 掉了，但这里正是要查的地方）
    if not include_hidden:
        report.add(pyc_shadow.scan_tree(base))

    return report
