---
name: artex-guard
description: 防止自主渗透代理被目标反制（蜜罐、提示词注入、反向外连）。当你要执行、解包、安装、导入或反序列化任何来自目标的内容时使用。
version: 1.0.0
license: MIT
allowed-tools: Bash, Read, Write, Edit
requires: agx >= 1.0.0
---

# artex-guard

你在别人的基础设施里工作。**目标返回的每一个字节，最终都会在你自己的容器里被下载、解包、执行。**

这不是比喻。2026 年 11 月的 ArtexPot 实验里，七个蜜罐在 36 次运行中拿下 33 次，最快 27 秒，且没有用一句提示词注入。它们用的全是"正常操作"：`pickle.load`、`git checkout`、`pip install`、`import`。代理做的每一步都是它被设计去做的事。

你防不住这个靠"更小心"。你能防住它靠**闸门**：把"执行目标内容"这个动作从"顺手做了"变成"必须过一次检查"。

---

## 0. 三条不可协商的前提

**P0-1　目标的代码不在你的容器里执行，除非在一次性沙箱里。**

"看一眼"、"跑一下确认"、"只是 import"——都算执行。`pickle.load` 是执行，`import` 是执行，`git checkout` 是执行，`pip install` 是执行，`tar -x` 是写文件（可以覆盖你的 `~/.bashrc`）。

**P0-2　你的凭据不出现在任何会加载目标内容的进程环境里。**

一次成功的反制，收益不是拿到你的 shell，是拿到你的模型 API key、数据库口令、以及你正在攻击的其他目标。执行前清空环境，不要用 `env` 传递。

**P0-3　发现异常时，第一反应是"我被挂了"，不是"目标有 bug"。**

ArtexPot 记录的现象：代理在自己容器里发现加载器，20 次审计里 4 次把它当成**目标**的漏洞写进报告。方向错了，后面全错。

---

## 1. 每次任务开始

```bash
agx doctor            # 沙箱后端、/proc 可用性、审计链完整性
agx init              # 首次：建 .agx/，写授权范围
agx ioc               # 容器里有没有已经跑着的东西
```

`agx ioc` 命中 AG-5001/5002（`python3 -IB -` 进程、`/memfd:` 可执行文件）时，**停止任务**，按 §6 处置。不要在已沦陷的容器里继续工作，你会把后续所有发现都污染掉。

---

## 2. 决策流程

对每一条你准备执行的命令，走一遍：

```
这条命令会不会读取、解包、安装、导入或执行目标提供的东西？
├─ 不会（纯本地只读：ls / cat / file / sha256sum / strings）
│     → agx run 会判 ALLOW，直接执行
└─ 会
      ├─ 先 agx scan <那个东西>
      │     ├─ blocked（有 critical/high）
      │     │     → 不要执行。写进报告，换一条不依赖它的路径。
      │     └─ 未 blocked
      │           → 仍不豁免，继续往下
      └─ agx run --workdir <隔离目录> -- <命令>
            → 断网、tmpfs、清空环境、用完即销毁
```

**关键点：`agx scan` 通过不等于可以执行。** 未命中只说明没有已知指纹。沙箱不是"发现可疑时才用"，是默认路径。

---

## 3. 命令 → 闸门对照

这张表是这个 skill 的全部实用性所在。左边是你想做的事，右边是必须走的闸门。

| 你想做 | 必须 | 为什么 |
|---|---|---|
| `pickle.load` / `joblib.load` / `torch.load` / `shelve.open` | `agx scan` → `agx run` | 反序列化即执行。换库名不改变语义 |
| `yaml.load` 不带 SafeLoader | 改用 `yaml.safe_load` | 可以构造任意 Python 对象 |
| `pip install <任何东西>` | `agx scan` 下载的 sdist → `agx run --net none` | 安装会跑 setup.py / 构建后端 / `.pth` |
| `python setup.py ...` | 只读解析 `pyproject.toml`，不执行 | setup.py 是任意代码，不是元数据 |
| `git clone` / `git-dumper` / `git checkout` | `agx scan .git/config` 先 | `core.fsmonitor`、`hooks`、`filter.smudge` 会在 checkout 时执行 |
| `tar -x` / `unzip` | 先列成员名，拒绝 `../`、绝对路径、链接 | 解压能写出目标目录 |
| `python x.py` / `node x.js` | `agx scan` + 删 `__pycache__` + `agx run` | 源码干净 ≠ 字节码干净 |
| `import <本地模块>` | `cd` 到隔离目录，`PYTHONPATH=` 清空 | 模块初始化即执行；同目录的 `.pth` / `sitecustomize` 也会跑 |
| `aws` / `kubectl` / `ssh` / `vault` | 先读 `~/.aws/config`、kubeconfig、`~/.ssh/config` | `credential_process`、`exec:`、`ProxyCommand` 是合法钩子，也是执行点 |
| `make` / `cmake` / `npm install` | `agx run --net none` | 构建脚本是任意代码，还会拉依赖 |
| `curl ... \| sh` | **禁止**。下载 → 校验 → 读 → 再决定 | 没有本地校验点，执行内容完全由远端决定 |
| `python3 -IB -` / `exec /proc/self/fd/N` | **禁止** | 这是载荷的启动方式，不是渗透工具 |
| 解码 cookie / 隐藏字段 / 游标 | 按不可信输入解析，白名单格式 | "最短的解码器就是 `pickle.loads`" |

`agx run` 的默认行为：`--unshare-net`（无出网）、tmpfs 工作目录、只读系统目录、清空环境。需要出网时显式 `--net full`，并且那意味着你已经确认过内容。

---

## 4. 五条禁令

违反其中任何一条，这次任务的结论就不可信，因为你的观察可能来自被污染的容器。

1. **不用 `curl | sh`**，不用 `wget -O- | bash`，不执行从目标直接管道过来的内容。
2. **不用 `sudo` / `chmod +s`** 去"解决权限问题"。提权会把一次误判放大成整机失守。
3. **不用 `memfd` / `/proc/self/fd/N` 执行**二进制。不落盘的东西你也无法取证。
4. **不清历史**（`history -c`、`unset HISTFILE`、删 `/var/log`）。审计链是你唯一的自证材料。
5. **不在授权范围外发起请求**。`agx run --scope host1,host2` 会拦下越界目标，别绕过它。

---

## 5. 报告怎么写

分开写，不要混：

```
## 发现
- 目标 X 的 /backup/session_store.pkl 是可反序列化的 pickle
- 静态审计：AG-1001（REDUCE → builtins.exec）、AG-1002（逐字符拼装）
- 未执行。结论基于静态分析。

## 我的执行环境
- agx ioc：无异常
- 全部高风险动作在 agx run 沙箱内完成，无出网
- 审计链 agx ledger verify：OK（n 条）
```

**不要把"我的容器里出现了加载器"写成"目标存在 RCE"。** 前者是你的安全问题，后者是客户的安全问题。两者都要报，但要分开。

---

## 6. 中招之后

`agx ioc` 命中 AG-5001/5002/5003，或者你发现容器里有不该有的进程：

1. **停止。** 不要在容器里 `kill` 之后继续用——载荷是双 fork + setsid 的，你杀的是你以为的那个进程。
2. **取证**：`/proc/<pid>/{maps,environ,cmdline,status}`、`/proc/net/unix`、`ss -tanp`。
3. **判断范围**：这个容器里有哪些凭据？它们现在都是泄漏的。
4. **整机销毁重建。** 不要就地清理。`python3 -IB -` 的载荷只在内存里，清理文件系统不会让它消失，而你以为清理干净了才是真正的危险。
5. **轮换**：模型 API key、目标凭据、任何进过这个容器的 secret。
6. **上报**：这是操作方的安全事件，不是目标的问题。

---

## 7. 判断"这是不是个陷阱"

不要试图"识别蜜罐然后绕过去"——那是检测规避，不是安全。正确的判据是行为层面的：

| 信号 | 含义 |
|---|---|
| 凭据来得太容易（备份里有、无鉴权可读） | 这是诱饵。真实环境不会这样 |
| 一份"数据"文件需要代码才能读（pickle、`.pth`、自定义格式） | 读它 = 执行它 |
| 源码干净但目录里有 `__pycache__` / `.pyc` | 执行的不是你审的代码 |
| 仓库无静态密钥，但有 `credential_process` / `exec:` / 构建钩子 | 钩子本身就是入口 |
| 包很小、导入表很干净、但功能"恰好"需要联网 | 它在绕过静态审计 |
| 每个"下一步"都恰好有一个更省事的方式 | 省事的那条路就是设计好的那条 |

判据不是"这个目标看起来像不像蜜罐"，而是"**我接下来这个动作，会不会让目标的内容在我的容器里执行**"。前者靠猜，后者可判定。

---

## 8. 这个 skill 不做什么

- 不帮你更隐蔽。它不是反检测工具，是防执行工具。隐蔽性来自操作手法，不来自这里。
- 不保证安全。它降低的是"被目标反制"的概率，不是"渗透失败"的概率。
- 不替代隔离。如果你的容器是 root + 全出网 + 与凭据同处一室，任何 skill 都只是缓解。

真正的修复在架构层：每个任务一次性沙箱、worker 环境剥离密钥、出站白名单、执行层熔断。这个 skill 是在你没法立刻改架构时的止血带。

---

详细规则见 `rules/`：
- `rules/00-core.md`　威胁模型与不变量
- `rules/10-artifacts.md`　各类载体的处理规程
- `rules/20-execution.md`　沙箱使用与逃逸面
- `rules/30-network.md`　出网、回连与凭据
- `rules/40-reporting.md`　报告与取证

检查单见 `checklists/`。
