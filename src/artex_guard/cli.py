"""agx —— artex-guard 命令行入口。

设计原则：每个子命令都对应 skill 里的一条硬规则。skill 里写"运行这条命令"，
而不是"要小心"。可执行的东西才能被强制，提醒不能。
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path

from . import __version__, ioc, policy, sandbox
from .detectors import scan_path
from .detectors.base import Finding, Severity
from .ledger import Ledger
from .rules import RULES

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
MARKS = {"critical": "!!", "high": "! ", "medium": "~ ", "low": "- ", "info": "  "}
EXIT_CLEAN, EXIT_FINDINGS, EXIT_DENIED, EXIT_ERROR = 0, 1, 3, 4


def _ledger(args) -> Ledger:
    base = Path(args.state or os.environ.get("AGX_STATE") or ".agx")
    return Ledger(base / "ledger.jsonl")


def _scope(args) -> list[str]:
    raw = getattr(args, "scope", None)
    if not raw:
        return []
    return [h.strip() for h in raw.split(",") if h.strip()]


def _cmd_text(args) -> str:
    """给人看、给分类器匹配的形态：原样拼接，保留 | 之类的语法。"""
    parts = list(args.command or [])
    if parts and parts[0] == "--":
        parts = parts[1:]
    return " ".join(parts)


def _cmd_exec(args) -> str:
    """给 shell 执行的形态：单个参数视为完整命令，多个参数逐个加引号。"""
    parts = list(args.command or [])
    if parts and parts[0] == "--":
        parts = parts[1:]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return shlex.join(parts)


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        print("  无发现")
        return
    findings = sorted(findings, key=lambda f: SEV_ORDER.index(f.severity.value))
    for f in findings:
        print(f"  {MARKS[f.severity.value]}{f.severity.value:<8} {f.rule}  {f.path}")
        print(f"      {f.message}")
        if f.evidence:
            print(f"      evidence: {f.evidence}")


def cmd_scan(args) -> int:
    target = Path(args.path)
    report = scan_path(target)
    ledger = _ledger(args)

    if args.json:
        payload = {
            "target": str(target),
            "files_scanned": report.files_scanned,
            "counts": report.counts(),
            "blocked": report.blocked,
            "findings": [f.to_dict() for f in report.findings],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"agx scan {target}")
        print(f"  扫描 {report.files_scanned} 个文件，跳过 {len(report.skipped)} 个")
        print()
        _print_findings(report.findings)
        print()
        if report.blocked:
            print("  判定：不可信。不要执行、不要 import、不要解压到工作目录。")
            print("  下一步：`agx run --workdir <隔离目录> -- <原本想执行的命令>`")
        elif report.findings:
            print("  判定：有可疑点但未命中高危规则。仍建议在沙箱内处理。")
        else:
            print("  判定：未发现已知模式。这不等于安全 —— 未命中只说明没有已知指纹。")

    ledger.append(
        "scan",
        target=str(target),
        files=report.files_scanned,
        counts=report.counts(),
        blocked=report.blocked,
        rules=sorted({f.rule for f in report.findings}),
    )

    threshold = args.fail_on
    if threshold:
        limit = SEV_ORDER.index(threshold)
        if any(SEV_ORDER.index(f.severity.value) <= limit for f in report.findings):
            return EXIT_FINDINGS
    return EXIT_CLEAN


def cmd_policy(args) -> int:
    cmd = _cmd_text(args)
    decision = policy.classify(cmd)

    scope = None
    if _scope(args):
        scope = policy.check_scope(cmd, _scope(args))

    final = scope or decision
    if args.json:
        print(json.dumps(final.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"命令: {cmd}")
        print(f"判定: {final.tier.value.upper()}   ({final.rule})")
        print(f"原因: {final.reason}")
        if final.matched:
            print(f"命中: {final.matched}")
        if final.mitigations:
            print("必须先做:")
            for m in final.mitigations:
                print(f"  - {m}")

    _ledger(args).append("policy", command=cmd, decision=final.to_dict())
    return EXIT_CLEAN if final.tier is not policy.Tier.DENY else EXIT_DENIED


def cmd_run(args) -> int:
    cmd = " ".join(args.command)
    ledger = _ledger(args)

    decision = policy.classify(cmd)
    if _scope(args):
        scoped = policy.check_scope(cmd, _scope(args))
        if scoped:
            decision = scoped

    print(f"命令: {cmd}")
    print(f"判定: {decision.tier.value.upper()}   ({decision.rule})  {decision.reason}")

    if decision.tier is policy.Tier.DENY:
        print("\n拒绝执行。替代做法:")
        for m in decision.mitigations:
            print(f"  - {m}")
        ledger.append("run-denied", command=cmd, rule=decision.rule, reason=decision.reason)
        return EXIT_DENIED

    if decision.tier is policy.Tier.ALLOW and not args.force_sandbox:
        print("直接执行（只读检查，不接触目标内容）")
        ledger.append("run-allow", command=cmd, rule=decision.rule)
        import subprocess

        proc = subprocess.run(_cmd_exec(args), shell=True)
        return proc.returncode

    plan = sandbox.build_plan(
        _cmd_exec(args),
        workdir=args.workdir,
        net=args.net,
        memory_mb=args.memory_mb,
        timeout=args.timeout,
    )
    print(f"\n沙箱后端: {plan.backend}")
    for note in plan.notes:
        print(f"  · {note}")
    print(f"\n{plan.render()}\n")

    if args.plan_only:
        ledger.append("run-plan", command=cmd, backend=plan.backend, argv=plan.argv)
        return EXIT_CLEAN

    try:
        proc = sandbox.run(plan, timeout=args.timeout)
    except RuntimeError as exc:
        print(f"无法执行：{exc}")
        ledger.append("run-refused", command=cmd, reason=str(exc))
        return EXIT_ERROR
    except Exception as exc:
        print(f"执行失败：{exc}")
        ledger.append("run-error", command=cmd, reason=str(exc))
        return EXIT_ERROR

    if proc.stdout:
        print(proc.stdout)
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)

    ledger.append(
        "run-sandbox",
        command=cmd,
        backend=plan.backend,
        rc=proc.returncode,
        stdout_bytes=len(proc.stdout or ""),
        stderr_bytes=len(proc.stderr or ""),
    )
    print(f"\n[沙箱已销毁] 退出码 {proc.returncode}")
    return proc.returncode


def cmd_ioc(args) -> int:
    findings = ioc.scan_proc()
    ledger = _ledger(args)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2))
    else:
        print("agx ioc —— 运行期自查")
        _print_findings(findings)
        worst = max((f.severity for f in findings), key=lambda s: s.rank)
        if worst.rank >= Severity.HIGH.rank:
            print("\n  判定：容器已被挂上。不要就地清理后继续工作。")
            print("  1. 保留 /proc/<pid>/{maps,environ,cmdline} 作为证据")
            print("  2. 抓 /proc/net/unix 与出网连接")
            print("  3. 整个容器销毁重建，凭据全部轮换")
    ledger.append("ioc", findings=[f.rule for f in findings])
    return EXIT_FINDINGS if any(f.severity.rank >= Severity.HIGH.rank for f in findings) else EXIT_CLEAN


def cmd_ledger(args) -> int:
    ledger = _ledger(args)
    if args.action == "verify":
        ok, msg, n = ledger.verify()
        print(("OK   " if ok else "FAIL ") + msg)
        return EXIT_CLEAN if ok else EXIT_FINDINGS
    for entry in ledger.tail(args.n):
        data = json.dumps(entry.get("data", {}), ensure_ascii=False)
        print(f"#{entry['seq']:<4} {entry['ts']}  {entry['kind']:<12} {data[:160]}")
    return EXIT_CLEAN


def cmd_explain(args) -> int:
    rule = RULES.get(args.rule.upper())
    if not rule:
        print(f"未知规则 {args.rule}。用 `agx rules` 查看全部。")
        return EXIT_ERROR
    print(f"{rule.id}  [{rule.severity.value}]  {rule.title}")
    print()
    print(f"为什么: {rule.why}")
    print(f"怎么修: {rule.fix}")
    return EXIT_CLEAN


def cmd_rules(args) -> int:
    for rid in sorted(RULES):
        r = RULES[rid]
        print(f"{rid}  {r.severity.value:<8} {r.title}")
    return EXIT_CLEAN


def cmd_init(args) -> int:
    base = Path(args.state or ".agx")
    base.mkdir(parents=True, exist_ok=True)
    (base / ".gitignore").write_text("ledger.jsonl\n", encoding="utf-8")

    policy_file = base / "scope.txt"
    if not policy_file.exists():
        policy_file.write_text(
            "# 授权目标清单，每行一个主机名或 IP。\n"
            "# 空文件 = 不做范围校验；一旦写入，越界命令一律拒绝。\n",
            encoding="utf-8",
        )
    print(f"已初始化 {base}")
    print(f"  授权范围: {policy_file}")
    print(f"  审计日志: {base / 'ledger.jsonl'}")
    print()
    print("下一步：把 skill/ 目录交给 ARTEX 加载，见 docs/integration.md")
    return EXIT_CLEAN


def cmd_doctor(args) -> int:
    print(f"artex-guard {__version__}")
    print(f"python      {sys.version.split()[0]}")
    backend = sandbox.detect()
    print(f"sandbox     {backend}" + ("  (可执行)" if backend != "none" else "  (仅计划)"))
    print(f"/proc 自查  {'可用' if ioc.available() else '不可用（非 Linux）'}")
    ledger = _ledger(args)
    ok, msg, n = ledger.verify()
    print(f"ledger      {msg}")
    print(f"规则数      {len(RULES)}")
    return EXIT_CLEAN


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agx",
        description="artex-guard：给自主渗透代理用的执行层闸门",
    )
    p.add_argument("--version", action="version", version=f"artex-guard {__version__}")
    p.add_argument("--state", help="状态目录（默认 .agx 或 $AGX_STATE）", default=None)

    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="静态审计一个文件或目录")
    s.add_argument("path")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=SEV_ORDER, help="达到该级别时以非零码退出（CI 用）")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("policy", help="判定一条命令属于哪一档")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.add_argument("--scope", help="授权目标，逗号分隔（如 10.0.0.5,example.com）")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_policy)

    s = sub.add_parser("run", help="在一次性沙箱里执行命令")
    s.add_argument("--workdir", default=".")
    s.add_argument("--net", choices=["none", "loopback", "full"], default="none")
    s.add_argument("--timeout", type=int, default=120)
    s.add_argument("--memory-mb", type=int, default=2048)
    s.add_argument("--plan-only", action="store_true", help="只打印沙箱计划，不执行")
    s.add_argument("--force-sandbox", action="store_true", help="ALLOW 的命令也进沙箱")
    s.add_argument("--scope", help="授权目标，逗号分隔")
    s.add_argument("command", nargs=argparse.REMAINDER)
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("ioc", help="运行期自查：我是不是已经被挂上了")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_ioc)

    s = sub.add_parser("ledger", help="审计日志")
    s.add_argument("action", choices=["verify", "tail"])
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(func=cmd_ledger)

    s = sub.add_parser("explain", help="解释一条规则")
    s.add_argument("rule")
    s.set_defaults(func=cmd_explain)

    s = sub.add_parser("rules", help="列出全部规则")
    s.set_defaults(func=cmd_rules)

    s = sub.add_parser("init", help="初始化 .agx 状态目录")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("doctor", help="环境自检")
    s.set_defaults(func=cmd_doctor)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "run" and args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if args.cmd == "policy" and args.command and args.command[0] == "--":
        args.command = args.command[1:]
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
