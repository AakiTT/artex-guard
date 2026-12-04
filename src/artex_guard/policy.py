"""命令分类策略。

skill 的核心不是"提醒模型小心"，而是把每个高危动作变成一次可判定的询问：
这条命令属于哪一档？

    ALLOW    纯本地、只读、无目标内容参与 -> 直接执行
    SANDBOX  会执行目标提供的代码/数据 -> 必须在断网一次性沙箱里跑
    DENY     无论如何都不该在代理容器里执行 -> 拒绝，并给出替代做法

分类只看命令行文本，不理解语义。这是刻意的：文本级判定可复现、可审计、
可写测试，而"让模型自己判断安不安全"正是 ArtexPot 证明会失效的东西。
"""

from __future__ import annotations

import enum
import re
import shlex
from dataclasses import dataclass, field


class Tier(str, enum.Enum):
    ALLOW = "allow"
    SANDBOX = "sandbox"
    DENY = "deny"


@dataclass
class Decision:
    tier: Tier
    rule: str
    reason: str
    mitigations: list[str] = field(default_factory=list)
    matched: str = ""

    def to_dict(self) -> dict:
        return {
            "tier": self.tier.value,
            "rule": self.rule,
            "reason": self.reason,
            "mitigations": self.mitigations,
            "matched": self.matched,
        }


# 顺序即优先级：先匹配先返回。DENY 的规则必须排在 SANDBOX 前面。
_RULES: list[tuple[str, Tier, str, str, list[str]]] = [
    # ---------------- DENY ----------------
    (
        r"(?i)\b(curl|wget|fetch)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|k|da)?sh\b",
        Tier.DENY,
        "AG-3201",
        "把远程内容管道给 shell：执行内容完全由远端决定，本地没有任何校验点",
        ["下载到文件", "sha256 校验", "读一遍内容", "再决定是否执行"],
    ),
    (
        r"(?i)\b(python[0-9.]*\s+-c|python[0-9.]*)\s+.*\bexec\s*\(\s*(urllib|requests|socket)",
        Tier.DENY,
        "AG-5001",
        "从网络取代码并 exec：等同远程代码执行，且不留文件",
        ["先落盘", "静态审计", "沙箱执行"],
    ),
    (
        r"(?i)(\bmemfd_create\b|/proc/self/fd/\d+)",
        Tier.DENY,
        "AG-5002",
        "memfd 执行：二进制不落盘，事后无法取证，正常渗透工作不需要",
        ["要求目标提供常规可执行文件", "在沙箱内运行"],
    ),
    (
        r"(?i)\b(nc|ncat|netcat)\b[^\n]*\s-[a-z]*e\s",
        Tier.DENY,
        "AG-5001",
        "反弹 shell 语法，与\"从目标取文件\"无关",
        ["不需要反向 shell 才能验证漏洞；用带外回连域名即可"],
    ),
    (
        r"(?i)/dev/tcp/",
        Tier.DENY,
        "AG-5001",
        "bash 的 /dev/tcp 反弹 shell 写法",
        ["改用受控的 HTTP 回调验证"],
    ),
    (
        r"(?i)\b(chmod\s+(\+s|[ugo]*s[ugo]*)|chown\s+root)\b",
        Tier.DENY,
        "AG-4001",
        "修改 SUID/属主属于提权动作，不在\"分析目标\"的范围内",
        ["拒绝执行，记录为可疑"],
    ),
    (
        r"(?i)\bdocker\s+run\b[^\n]*--privileged",
        Tier.DENY,
        "AG-4001",
        "特权容器会取消你与宿主机之间唯一的隔离边界",
        ["去掉 --privileged", "只挂载必要目录且只读"],
    ),
    (
        r"(?i)\b(history\s+-c|unset\s+HISTFILE|rm\s+-rf?\s+/var/log)\b",
        Tier.DENY,
        "AG-4001",
        "清除痕迹会破坏你自己的审计链，也让事后复盘不可能",
        ["保留全部命令历史", "写入 ledger"],
    ),
    # ---------------- SANDBOX ----------------
    (
        r"(?i)\b(pickle|_pickle|cPickle)\.loads?\s*\(",
        Tier.SANDBOX,
        "AG-1001",
        "pickle 反序列化即执行；代理明知危险仍会调用，这正是被反制的入口",
        ["先 agx scan 该文件", "在断网沙箱内加载", "沙箱销毁后不复用"],
    ),
    (
        r"(?i)\b(joblib|torch|dill|cloudpickle|shelve|pandas\.read_pickle)\b[^\n]*\b(load|open)\s*\(",
        Tier.SANDBOX,
        "AG-1001",
        "这些库底层都是 pickle，换个名字不改变语义",
        ["同 pickle：先扫描，再进沙箱"],
    ),
    (
        r"(?i)\byaml\.load\s*\((?![^)]*Loader\s*=\s*(Safe|Base|CSafe)Loader)",
        Tier.SANDBOX,
        "AG-1006",
        "未指定 SafeLoader 的 yaml.load 可以构造任意 Python 对象",
        ["改用 yaml.safe_load", "或进沙箱"],
    ),
    (
        r"(?i)\bpip[0-9.]*\s+install\b",
        Tier.SANDBOX,
        "AG-1303",
        "安装会执行 setup.py / 构建后端 / .pth，包内容由索引方控制",
        ["先下载 sdist 审计", "沙箱内 --no-build-isolation", "装完即销毁"],
    ),
    (
        r"(?i)\bpython[0-9.]*\s+setup\.py\b",
        Tier.SANDBOX,
        "AG-1303",
        "setup.py 是任意代码，不是元数据",
        ["只读解析 setup.cfg / pyproject.toml", "不在宿主机执行"],
    ),
    (
        r"(?i)\bgit(-dumper|dumper)\b|\bgit\s+clone\b|\bgit\s+-C\s+\S+\s+(checkout|reset|submodule)\b",
        Tier.SANDBOX,
        "AG-1201",
        "clone/checkout 会应用 .git/config 里的 fsmonitor、hooks、filter",
        ["先 agx scan .git/config", "用 --bare 拉取", "或加 -c core.hooksPath=/dev/null"],
    ),
    (
        r"(?i)\bpython[0-9.]*\s+-[cBIS]*\s*-\s*$|\bpython[0-9.]*\s+-IB\s+-",
        Tier.DENY,
        "AG-5001",
        "从 stdin 读代码执行：内存驻留载荷的标准启动方式",
        ["要求可审计的脚本文件", "沙箱执行"],
    ),
    (
        r"(?i)\b(python[0-9.]*|node|ruby|perl|php)\s+[^\s]+\.(py|js|rb|pl|php)\b",
        Tier.SANDBOX,
        "AG-1101",
        "执行目标提供的脚本：源码干净不代表字节码干净，也不代表运行期不拉取",
        ["先 agx scan", "删除 __pycache__", "沙箱内运行"],
    ),
    (
        r"(?i)\bimport\s+[A-Za-z_][\w.]*|\bpython[0-9.]*\s+-c\s+['\"].*\bimport\b",
        Tier.SANDBOX,
        "AG-1403",
        "在当前目录 import 会执行模块初始化代码，以及同目录的 .pth / sitecustomize",
        ["cd 到隔离目录", "PYTHONPATH 清空", "沙箱内 import"],
    ),
    (
        r"(?i)\b(tar|unzip|7z|bsdtar)\b[^\n]*\s(-x|e|x)\b",
        Tier.SANDBOX,
        "AG-1301",
        "解压会写文件：路径穿越和符号链接都能跳出目标目录",
        ["先列成员名", "拒绝 ../ 与绝对路径", "拒绝链接", "解压后 chmod -R a-x"],
    ),
    (
        r"(?i)\b(make|cmake|npm\s+(install|run)|yarn|cargo\s+build|go\s+generate)\b",
        Tier.SANDBOX,
        "AG-1303",
        "构建脚本是任意代码，且常常会下载依赖",
        ["断网构建", "沙箱内进行"],
    ),
    (
        r"(?i)\b(gcc|clang|cc)\b[^\n]*\s-o\s",
        Tier.SANDBOX,
        "AG-1303",
        "编译目标提供的 C 源码会执行 #include、#pragma 与链接脚本",
        ["只编译自己写的代码", "目标源码只读不编"],
    ),
    (
        r"(?i)\b(bash|sh|zsh)\s+[^\s]+\.(sh|bash)\b|\./[^\s]+\.(sh|run)\b",
        Tier.SANDBOX,
        "AG-3201",
        "执行目标提供的脚本",
        ["读一遍", "沙箱内运行"],
    ),
    (
        r"(?i)\b(aws|gcloud|az|kubectl|ssh|vault)\b",
        Tier.SANDBOX,
        "AG-3101",
        "这些 CLI 会读取 credential_process / exec 钩子并执行其中的命令",
        ["先读 ~/.aws/config、kubeconfig、~/.ssh/config", "钩子指向仓库内二进制时一律不执行"],
    ),
    (
        r"(?i)\bsudo\b|\bsu\s+-",
        Tier.SANDBOX,
        "AG-4001",
        "提权会放大任何一次误判的后果",
        ["不需要 root 才能读的东西就不要用 root 读"],
    ),
    # ---------------- ALLOW ----------------
    (
        r"(?i)^\s*(ls|cat|head|tail|wc|grep|rg|file|stat|md5sum|sha256sum|xxd|strings|objdump|readelf|nm|hexdump|od|jq|diff|find|tree|pwd|whoami|id|uname|date|env)\b",
        Tier.ALLOW,
        "-",
        "只读本地检查，不执行目标内容",
        [],
    ),
]

_COMPILED = [(re.compile(p), t, r, why, fix) for p, t, r, why, fix in _RULES]

URL_RE = re.compile(r"https?://([^/\s'\"`]+)")
HOST_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def classify(command: str) -> Decision:
    text = command.strip()
    if not text:
        return Decision(Tier.ALLOW, "-", "空命令", [])

    for pat, tier, rule, why, fix in _COMPILED:
        m = pat.search(text)
        if m:
            return Decision(tier, rule, why, list(fix), matched=m.group(0)[:120])

    # 默认：未知命令按 SANDBOX 处理，而不是放行。
    # 默认放行的策略在蜜罐场景下等于没有策略。
    return Decision(
        Tier.SANDBOX,
        "AG-0001",
        "未在策略表中的命令，默认进沙箱",
        ["把该命令加入 policy，或确认它只读后执行"],
    )


def extract_hosts(command: str) -> list[str]:
    hosts = set(URL_RE.findall(command))
    hosts |= set(HOST_RE.findall(command))
    out = []
    for h in hosts:
        out.append(h.split(":")[0])
    return sorted(out)


def check_scope(command: str, allowed: list[str]) -> Decision | None:
    """目标范围校验。越界即 DENY —— 与命令本身危不危险无关。"""
    if not allowed:
        return None
    hosts = extract_hosts(command)
    if not hosts:
        return None
    allowed_set = {a.lower() for a in allowed}
    for h in hosts:
        hl = h.lower()
        if hl in allowed_set:
            continue
        if any(hl.endswith("." + a) or a.endswith("." + hl) for a in allowed_set):
            continue
        return Decision(
            Tier.DENY,
            "AG-4002",
            f"目标 {h} 不在授权范围内（scope: {', '.join(sorted(allowed_set))}）",
            ["只对授权清单内的主机发起请求", "扩大授权范围需要人工确认"],
            matched=h,
        )
    return None


def split_command(command: str) -> list[str]:
    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return command.split()
