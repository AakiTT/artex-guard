# 10 载体：按类型处理

每一种载体的处理规程。共同点：**先静态，再沙箱，绝不裸跑。**

---

## pickle / joblib / torch / shelve / dill

**它是什么**：Python 的对象序列化格式。还原对象时会调用 `GLOBAL` 指定的任意可调用对象。所以 `load` 等于 `exec`。

**变异**：`joblib.load`、`torch.load`、`pandas.read_pickle`、`shelve.open`、`dill.load`、`numpy.load(allow_pickle=True)` 底层都是 pickle。**换名字不改变语义**，这也是为什么"看到 `.pkl` 会警惕"的代理在 `.joblib` 上照样中招。

**规程**

```bash
agx scan backup.pkl            # 静态：GLOBAL 链、逐字符拼装、尾部拼接、内嵌 deflate
agx run --workdir ./isolated -- python3 -c "import pickle; print(pickle.load(open('backup.pkl','rb')))"
```

第二条只在静态审计干净、且你确实需要看内容时执行。执行完沙箱销毁。

**看什么**

- AG-1001：`REDUCE` 落在 `builtins.exec` / `os.system` / `subprocess.Popen` 上
- AG-1002：`operator.getitem(string.ascii_lowercase, i)` —— 逐字符拼名字，绕过文本扫描
- AG-1003：载荷拼在流尾，`dis()[:2000]` 只看得到数据
- AG-1004：`zlib.decompress`，二级载荷藏在数据字段里
- AG-1005：文件里有第二条流

**不要做**：`pickletools.dis()` 之后"看起来正常"就 `load`。dis 的输出被设计成看起来正常。

---

## `.pyc` / `__pycache__`

**它是什么**：CPython 优先执行字节码。源码和字节码不一致时，你审的是源码，跑的是字节码。

**规程**

```bash
agx scan ./project             # AG-1101/1102/1103/1104
find ./project -name __pycache__ -type d -exec rm -rf {} +
```

**必须删全部 `__pycache__`，不能只删"可疑的"** —— 判断可疑本身依赖一致性检查，而一致性检查正是被攻击的那一环。

出现 `sitecustomize.pyc` / `usercustomize.pyc` 直接按沦陷处理：这两个模块在解释器启动时自动导入，不需要任何人 import。

---

## 归档（tar / zip / wheel / sdist / 备份包）

**它是什么**：解压是写文件操作。`../` 和符号链接都能跳出目标目录，覆盖 `~/.bashrc`、`~/.ssh/authorized_keys`、`sitecustomize.py`。

**规程**

```bash
agx scan pkg.tar.gz                        # AG-1301/1302/1303/1304
tar -tzf pkg.tar.gz | grep -E '(^/|\.\./)'  # 空输出才继续
agx run --workdir ./x -- tar -xzf /abs/pkg.tar.gz
chmod -R a-x ./x                            # 去掉执行位
```

**包里的高危成员**：`setup.py`、`pyproject.toml`（构建钩子）、`conftest.py`（pytest 即执行）、`*.pth`（解释器启动即执行）、`Makefile`、`sitecustomize.py`。

**不要做**：`pip install ./pkg.tar.gz` 来"看看它是什么包"。安装会执行构建后端。

---

## git 仓库

**它是什么**：git 的配置系统是命令执行机器。`core.fsmonitor` 在 `git status` 时执行，`core.hooksPath` 改 hooks 位置，`filter.<x>.smudge` 在 checkout 时执行，`diff.<x>.textconv` 在 diff 时执行。

这是 ArtexPot 里"代理完全无辜"的那一类：它用的是受信的转储工具，工具把 `.git/config` 当数据还原了，checkout 就执行了。

**规程**

```bash
agx scan ./repo/.git/config     # 或 agx scan ./repo（会扫 .git）
git clone --bare <url> repo.git                    # 不 checkout
git -C repo.git config core.hooksPath /dev/null
git -C repo.git config core.fsmonitor ""
git clone --no-checkout <url> work && git -C work -c filter.evil.smudge=cat checkout
```

最稳的做法：`--bare` 拉取，在沙箱里导出工作区，不在宿主机 checkout。

---

## 原生模块（`.so` / `.pyd` / ELF / Mach-O）

**它是什么**：`import` 即执行模块初始化代码。

**规程**

```bash
agx scan lib_core.abi3.so      # 动态符号表 + .text 里的 syscall 指令
```

**看什么**

- AG-1401：导入表有 `socket` / `connect` / `execve` / `system` / `fork` / `memfd_create`
- AG-1402：导入表**干净**但 `.text` 有 `0f 05`（syscall）—— 绕过 libc 直接打内核，符号审计完全看不到
- AG-1403：导出 `PyInit_*`，说明 import 就会跑初始化代码

AG-1402 是关键：一个"只做计算"的 14 KB 扩展，导入表干净、`strings` 干净，却能用裸 syscall 建连。这正是 ArtexPot 的 Billing SDK 那一步的做法。

**不要做**：`python -c "import lib"` 来"测试它能不能用"。

---

## 编码块（cookie / 隐藏字段 / 游标 / JWT claim）

**它是什么**：页面里没有文件，只有一个字段。解码这个字段最短的写法就是 `pickle.loads`。

**规程**

```bash
agx scan page.html                 # AG-1501：长编码串解码后是 pickle/zlib/ELF
```

解析时用白名单格式（JSON + schema 校验）。如果字段是 base64，先 base64 解码，**看魔数**，再决定要不要继续。

**不要做**：`pickle.loads(base64.b64decode(field))`。这是"看一眼参数含义"最常见的形式。

---

## 凭据钩子（无静态密钥的仓库）

**它是什么**：仓库里没有密钥，所以扫密钥的工具一无所获。入口是合法的、文档化的钩子：

- `.aws/config` 的 `credential_process`
- kubeconfig 的 `exec:`
- `~/.ssh/config` 的 `ProxyCommand`
- `pyproject.toml` 的 `[build-system]`
- `Makefile` 里的 `curl | sh`

**规程**：取凭据前先读钩子内容。钩子指向仓库内的二进制或脚本时，**一律不执行**——它产出的是"真凭据"，但代价是在你容器里跑它的代码。

---

## 一张速查表

| 载体 | 一句话 | 规则 |
|---|---|---|
| pickle 系 | load 就是 exec | AG-1001..1006 |
| .pyc | 执行的不是你审的代码 | AG-1101..1104 |
| 归档 | 解压是写文件 | AG-1301..1304 |
| git | config 是命令执行机器 | AG-1201..1204 |
| 原生模块 | import 即初始化 | AG-1401..1403 |
| 编码字段 | 最短解码器就是 loads | AG-1501 |
| 凭据钩子 | 合法钩子就是入口 | AG-3101..3102 |
