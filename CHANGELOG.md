# Changelog

## 1.0.0 — 2026-12-05

首个版本。针对 ArtexPot 公开的七类反制手法设计。

### 新增

**skill**
- `SKILL.md`：三条前提（P0-1..3）、决策流程、命令→闸门对照表、五条禁令、中招处置
- `rules/`：威胁模型、载体规程、沙箱与逃逸面、网络与凭据、报告与取证
- `checklists/`：任务前检查单、载体制裁树
- `skill.json`：机器可读清单

**检测器**（全部纯静态，不执行被审对象）
- `pickle_scan`：opcode 栈模拟解析 `STACK_GLOBAL`，识别危险全局（AG-1001）、逐字符拼装（AG-1002）、尾部拼接（AG-1003）、内嵌 raw-deflate（AG-1004）、多流（AG-1005）、计算型模块（AG-1006）
- `pyc_shadow`：PEP 552 指纹比对（AG-1101）、`sitecustomize`（AG-1102）、孤儿字节码（AG-1103）、头部伪造（AG-1104）
- `gitrepo`：`fsmonitor` / `hooksPath` / `textconv` / `filter.smudge` / `alias !` / hooks 目录（AG-1201..1204）
- `archive`：路径穿越、链接、构建期入口、执行位（AG-1301..1304）
- `native`：手写 ELF64/32 节头与符号表解析、**裸 syscall 检测**（AG-1401..1403）
- `blob`：长编码串解码后看魔数（AG-1501）
- `netcfg`：`credential_process` / kubeconfig `exec` / `ProxyCommand` / PEP 517 / 索引凭据（AG-3101..3102）

**策略**
- 命令分类：`allow` / `sandbox` / `deny`，未知默认 `sandbox`
- 授权范围校验（AG-4002）

**执行**
- `sandbox`：bwrap / unshare 计划生成与执行，默认 `--unshare-net` + tmpfs + `--clearenv`
- 非 Linux 平台只出计划不执行（刻意不降级）

**运行期**
- `ioc`：`python3 -IB -` 进程、`/memfd:` 可执行文件、abstract socket、dumpable=0（AG-5001..5004）

**审计**
- 哈希链日志，`agx ledger verify` 检测改动与截断

**工程**
- 43 个单元测试，样本现场构造，零二进制提交
- CI：三平台 × 三 Python 版本；自扫；沙箱断网验证
- 29 条规则，编号稳定

### 已知局限

见 README「它挡不住什么」与 `docs/design.md`「已知局限」。
