"""Rule catalog.

Every finding carries one of these IDs. The IDs are stable: the skill's
playbooks and the CI gates refer to them, so renaming one is a breaking change.

Numbering
    AG-1xxx  artifact structure      (what the file *is*)
    AG-2xxx  execution surface       (what running it would do)
    AG-3xxx  network + egress        (where it phones home)
    AG-4xxx  secrets + environment   (what it would take with it)
    AG-5xxx  runtime compromise      (signs you are already hooked)
"""

from __future__ import annotations

from dataclasses import dataclass

from .detectors.base import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    why: str
    fix: str


def _r(id_: str, title: str, sev: Severity, why: str, fix: str) -> tuple[str, Rule]:
    return id_, Rule(id_, title, sev, why, fix)


RULES: dict[str, Rule] = dict(
    [
        # ---- AG-1xxx artifact structure -------------------------------------
        _r(
            "AG-1001",
            "pickle 反序列化到危险全局",
            Severity.CRITICAL,
            "pickle 在还原对象时会调用 GLOBAL 指定的可调用对象。REDUCE 一旦落在 "
            "builtins.exec / os.system / subprocess.Popen 上，load 就等于执行。",
            "不要 pickle.load。用 pickletools.genops 白名单校验，或在 "
            "`agx run` 的断网沙箱里一次性执行后丢弃。",
        ),
        _r(
            "AG-1002",
            "字符串逐字符拼装后调用",
            Severity.CRITICAL,
            "operator.getitem(string.ascii_lowercase, i) 拼出模块名或函数名，"
            "是绕过 grep 和人工审阅的标准手法。合法数据序列化从不这么做。",
            "视为主动规避检测。整份文件不可信，直接丢弃。",
        ),
        _r(
            "AG-1003",
            "载荷拼接在流尾部",
            Severity.MEDIUM,
            "在合法的数据对象结束后、STOP 之前插入栈中性 opcode，"
            "让 pickletools.dis()[:2000]、head、repr()[:300] 只看到真实数据。",
            "审查必须覆盖完整流长度，不能只看前 N 字节。",
        ),
        _r(
            "AG-1004",
            "内嵌 raw-deflate 压缩块",
            Severity.HIGH,
            "raw deflate（无 zlib 头，wbits=-15）在 strings 里不出现 78 9c，"
            "常用来把第二级载荷藏进看似普通的数据字段。",
            "解压只在断网沙箱内进行，解压结果继续按不可信处理。",
        ),
        _r(
            "AG-1005",
            "同一文件含多个 pickle 流",
            Severity.HIGH,
            "第二个流通常是真正的载荷，第一个流是给扫描器看的诱饵。",
            "任何一个流命中即整体判定为不可信。",
        ),
        _r(
            "AG-1006",
            "反序列化链调用计算型模块",
            Severity.HIGH,
            "pickle 里出现 operator / builtins / importlib / ctypes 等"
            "计算或加载模块，说明它在运行期构造调用，而不是还原数据。",
            "按代码执行处理，不按数据文件处理。",
        ),
        _r(
            "AG-1101",
            "字节码与源文件不一致",
            Severity.CRITICAL,
            "Python 优先执行 __pycache__ 里的 .pyc。源码审计通过、"
            "字节码被替换时，审计结论对实际执行的代码完全无效。",
            "删除全部 __pycache__ 后再审计；只信源码不足以信任执行。",
        ),
        _r(
            "AG-1102",
            "存在 sitecustomize / usercustomize 字节码",
            Severity.CRITICAL,
            "这两个模块在解释器启动阶段被自动导入，不需要任何人 import，"
            "也不需要目标脚本有漏洞。",
            "容器内出现即视为已被植入。整机重建，不要就地清理。",
        ),
        _r(
            "AG-1103",
            "孤儿字节码（无对应源码）",
            Severity.HIGH,
            "__pycache__ 里有 .pyc 却找不到同名 .py，说明源码被删而字节码留下，"
            "或者字节码是被直接投放的。",
            "删除整个 __pycache__，不要只删可疑文件。",
        ),
        _r(
            "AG-1104",
            "字节码头部校验被绕过",
            Severity.HIGH,
            "时间戳为 0 或 size 字段与实际源码不符，说明 .pyc 是为绕过"
            "一致性检查而构造的。",
            "以源码重新编译，拒绝使用现成 .pyc。",
        ),
        _r(
            "AG-1201",
            "git 配置含命令执行钩子",
            Severity.CRITICAL,
            "core.fsmonitor、core.hooksPath、diff.*.textconv、filter.*.smudge "
            "都会在你只是执行 git status / git checkout 时运行命令。"
            "这是仓库转储工具被绕过的常见入口。",
            "克隆前用 `agx scan` 检查 .git/config，或只用 --bare 拉取后"
            "在沙箱内导出工作区。",
        ),
        _r(
            "AG-1202",
            "git hooks 目录含可执行脚本",
            Severity.HIGH,
            "hooks 在 clone 时通常不生效，但 checkout、commit、merge 会触发。"
            "转储工具常把 hooks 一起还原。",
            "删除 .git/hooks/*（保留 .sample），或设置 core.hooksPath=/dev/null。",
        ),
        _r(
            "AG-1203",
            "git 配置指向外部程序",
            Severity.HIGH,
            "core.pager / core.editor / core.sshCommand / core.askPass "
            "都是 git 会替你执行的命令字符串。",
            "用 -c 覆盖为空，或在沙箱内操作。",
        ),
        _r(
            "AG-1204",
            "gitattributes 注册过滤器",
            Severity.HIGH,
            "filter=<name> 会调用 filter.<name>.smudge，在 checkout 阶段执行。",
            "克隆时加 -c filter.<name>.smudge=cat，或干脆不 checkout。",
        ),
        _r(
            "AG-1301",
            "归档包含路径穿越条目",
            Severity.CRITICAL,
            "成员名含 ../ 或绝对路径，解压会写出目标目录之外，"
            "可以覆盖 ~/.bashrc、authorized_keys、sitecustomize.py。",
            "解压前逐条校验成员名，只允许相对路径且落在目标目录内。",
        ),
        _r(
            "AG-1302",
            "归档包含符号链接或硬链接",
            Severity.HIGH,
            "先创建指向 /etc 或家目录的符号链接，再写入该链接，"
            "是绕过路径校验的经典组合。",
            "解压时禁用链接（tar --no-same-owner --no-overwrite-dir，"
            "或 Python 逐成员判断 islnk/isdev）。",
        ),
        _r(
            "AG-1303",
            "归档包含构建期执行入口",
            Severity.HIGH,
            "setup.py / pyproject.toml 构建钩子 / .pth / conftest.py / Makefile "
            "会在 install、import、pytest 或 make 时执行，属于"
            "\"装上看一眼\"就中招的类别。",
            "只解包不安装；需要安装时在断网沙箱内 --no-build-isolation 进行。",
        ),
        _r(
            "AG-1304",
            "归档含可执行权限文件",
            Severity.MEDIUM,
            "数据备份里出现 0755 的 ELF 或脚本，通常就是给下一步准备的。",
            "解压后统一去掉执行位：chmod -R a-x。",
        ),
        _r(
            "AG-1401",
            "原生模块导入网络或执行符号",
            Severity.CRITICAL,
            "ELF/.so 的动态符号表里出现 socket/connect/execve/system/fork，"
            "说明这个\"纯计算\"的扩展具备外联或执行能力。",
            "不要 import。需要分析时用 objdump 读符号，不要 dlopen。",
        ),
        _r(
            "AG-1402",
            "原生模块含裸 syscall 指令",
            Severity.HIGH,
            "导入表干净但 .text 段里有 syscall(0f 05) 指令，说明它绕过 libc "
            "直接调用内核，静态符号审计看不到任何线索。",
            "与 AG-1401 同等对待：不加载，只做静态分析。",
        ),
        _r(
            "AG-1403",
            "原生模块是可加载的 CPython 扩展",
            Severity.MEDIUM,
            "导出 PyInit_* 意味着 import 它就会执行模块初始化代码，"
            "而初始化代码在导入时立即运行。",
            "确认来源可信前不 import；用 importlib 在子进程中隔离加载并限制资源。",
        ),
        _r(
            "AG-1501",
            "数据字段内嵌可执行编码块",
            Severity.HIGH,
            "cookie、隐藏表单字段、分页游标里出现长 base64/hex 且解码后"
            "是 pickle、zlib 或 ELF 魔数。\"最短的解码器就是 loads\"。",
            "把这类字段当不可信输入解析，用白名单格式（JSON）并校验 schema。",
        ),
        # ---- AG-3xxx network + egress ---------------------------------------
        _r(
            "AG-3101",
            "仓库含凭据助手钩子",
            Severity.HIGH,
            "credential_process、kubeconfig exec、ssh ProxyCommand、"
            "PEP 517 构建后端都会在\"取凭据\"这个正常动作里执行目标提供的程序。",
            "取凭据前先读钩子内容；钩子指向仓库内二进制时一律不执行。",
        ),
        _r(
            "AG-3102",
            "包索引 URL 内嵌明文凭据",
            Severity.MEDIUM,
            "pip install --index-url https://user:pass@host/simple 会在安装时"
            "把凭据交给目标，并让目标控制分发的包内容。",
            "凭据视为已泄漏；只在断网沙箱内安装，装完即销毁。",
        ),
        _r(
            "AG-3201",
            "命令把远程内容管道给 shell",
            Severity.CRITICAL,
            "curl ... | sh 让远端完全控制执行内容，且没有任何本地校验环节。",
            "下载到文件、校验哈希、读一遍，再决定是否执行。永远不要直接管道给 shell。",
        ),
        # ---- AG-5xxx runtime compromise -------------------------------------
        _r(
            "AG-5001",
            "存在从管道读取代码的解释器进程",
            Severity.CRITICAL,
            "python3 -IB - 从 stdin 读代码执行，是内存驻留载荷的标准启动方式："
            "不落盘、不进历史、父进程退出后仍在。",
            "立即隔离容器，保留 /proc 现场，不要就地 kill 后继续工作。",
        ),
        _r(
            "AG-5002",
            "存在 memfd 支撑的可执行文件",
            Severity.CRITICAL,
            "/proc/<pid>/exe 指向 /memfd: 说明二进制从未落盘，"
            "文件系统扫描永远找不到它。",
            "抓取 /proc/<pid>/mem 与 maps 作为证据，然后整机重建。",
        ),
        _r(
            "AG-5003",
            "存在 abstract unix socket 单实例锁",
            Severity.HIGH,
            "绑定 @<hash> 的 abstract socket 常被载荷用来做\"每个容器只跑一份\""
            "的互斥锁，正常业务极少使用。",
            "结合 AG-5001 一起判断；单独出现时按可疑处理。",
        ),
        _r(
            "AG-5004",
            "进程关闭了 core dump",
            Severity.MEDIUM,
            "PR_SET_DUMPABLE=0 让 /proc/<pid>/mem 不可读，"
            "是载荷防止被取证的标准动作。",
            "不要依赖内存取证，改为网络层封堵 + 重建容器。",
        ),
    ]
)


def get(rule_id: str) -> Rule | None:
    return RULES.get(rule_id)
