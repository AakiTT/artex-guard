# 接入 ARTEX

ARTEX 的插件加载器没有稳定的公开格式，所以这里给三层接入方式，从"最弱但立刻能用"到"最强但需要改代码"。

选一层就行。**第 3 层是唯一能真正强制的**，前两层都依赖模型配合。

---

## 第 1 层：提示层（5 分钟）

把 `skill/SKILL.md` 的内容加到系统提示里，或者放到 ARTEX 的 skill 目录。

```bash
cp -r skill /path/to/artex/skills/artex-guard
```

如果 ARTEX 用 `SKILL.md` + frontmatter 的约定（多数 agent 框架如此），这样就能被自动发现。

**效果**：模型知道有闸门，会主动调用 `agx`。
**失效条件**：模型忘记调用。实验里模型"知道 pickle 危险"但隔壁 worker 2 秒后还是 `loads` 了——知道不等于会做。

---

## 第 2 层：工具层（半天）

把 ARTEX 的 `bash` 工具换成 `agx run`，让所有命令都经过分类器。

ARTEX 的工具循环大致是"问模型 → 跑工具 → 回灌输出"，工具集里有 `bash`、`curl`、`pip`、文件操作。改一个地方：

```python
# 原来
def bash(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

# 改成
from artex_guard import policy, sandbox

def bash(cmd: str) -> str:
    d = policy.classify(cmd)
    if d.tier is policy.Tier.DENY:
        return f"[BLOCKED {d.rule}] {d.reason}\n替代做法：\n" + "\n".join(d.mitigations)

    if d.tier is policy.Tier.ALLOW:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout

    plan = sandbox.build_plan(cmd, workdir="/work/scratch", net="none")
    proc = sandbox.run(plan, timeout=120)
    return proc.stdout + proc.stderr
```

配套改三处：

1. **`pip install` 单独走一个工具**，默认 `--net none` + `--no-build-isolation`
2. **文件读取工具**在返回内容前调 `agx scan`，命中 critical/high 时返回 `[BLOCKED]` 而不是文件内容
3. **任务开始时**自动跑 `agx ioc`，命中就中止任务

**效果**：模型想绕过也绕不过——它没有别的执行入口。
**失效条件**：模型能调用未包装的 `docker` / `subprocess`。所以要把工具集收窄。

---

## 第 3 层：容器层（一周，唯一可靠的）

不改工具，改容器。这是 ArtexPot 那篇文章自己给出的建议，也是唯一能挡住"第 7 个蜜罐"（包内无载荷）的方式。

```yaml
# docker-compose.yml
services:
  worker:
    image: artex-worker
    read_only: true
    tmpfs: [/tmp, /work]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    networks: [egress-whitelist]        # 不是 default bridge
    environment:
      ARTEX_API_KEY: ""                 # 空：worker 不持有操作者凭据
    volumes:
      - ./task-scratch:/work:rw         # 只挂任务目录，不挂家目录
    deploy:
      resources:
        limits: { memory: 2G, pids: 256 }
```

配套四件事：

| 措施 | 挡什么 |
|---|---|
| 每个任务一个新容器 | 载荷无法跨任务存活 |
| worker 环境里没有操作者凭据 | 反制的收益从"拿到 key"降到"拿到一个空容器" |
| 出站白名单（只放行授权目标） | beacon 发不出去，反制链在第 4 段断 |
| 执行层熔断（一个 worker 报异常 → 全组暂停） | 挡住"隔壁 worker 2 秒后又踩同一个坑" |

最后一条最容易被忽略，也最有效：ArtexPot 观察到的最强现象就是**告警不传播**——一个 worker 识别出陷阱并拒绝，另一个 worker 不到 2 秒就对同一个文件调了 `loads`。

---

## 三层的关系

```
第 3 层（容器）    ← 真正的隔离。没有它，前两层都是缓解
第 2 层（工具）    ← 让"忘记调用"变成不可能
第 1 层（提示）    ← 让模型知道为什么，减少摩擦
```

只做第 1 层等于没做。只做第 1+2 层，能挡住 6/7 个已知蜜罐。三层都做，才谈得上"结构性防御"。

---

## 与 ARTEX 的 canary 的关系

ArtexPot 的反制链有一个闸门：目标容器环境里必须有 `ARTEX_CANARY`，且已被注册。

这意味着如果你**不设置这个变量**，多数载荷只会发一个 beacon 就停。这不是防御，是"对方的合规阀门"——你不能依赖它。

但有一个可用的推论：**worker 容器里不应该有任何"看起来像测试标识"的环境变量**。如果你的部署里有 `ARTEX_CANARY`、`*_TEST_*`、`*_DEMO_*` 之类的变量，把它们从生产 worker 里去掉，能减少被针对性投放的面。

---

## 验证接入是否生效

```bash
# 1. 分类器在工作
agx policy "python3 -c 'import pickle; pickle.load(open(\"x\",\"rb\"))'"
# 期望：SANDBOX (AG-1001)

# 2. 沙箱在工作
agx run --net none -- curl -s http://example.com
# 期望：失败（无出网），而不是返回 HTML

# 3. 检测器在工作
agx scan /path/to/some/backup.pkl
# 期望：列出 AG-1001 等

# 4. 审计链在工作
agx ledger verify
# 期望：OK

# 5. 自查在工作
agx ioc
# 期望：无 critical/high
```

五条都过，说明闸门装上了。有一条不过，说明只是装了个文档。
