# 贡献指南

## 最有价值的贡献

1. **新载体格式的检测器**。任何"看起来是数据、实际会执行"的格式都值得一条规则。
2. **规则库的对抗性测试**。构造能绕过现有规则的样本，比增加规则更有价值。
3. **沙箱后端**。目前只有 bwrap / unshare。macOS 的 `sandbox-exec`、Windows 的 AppContainer 都缺。
4. **真实世界的误报反馈**。哪个规则在你日常工作中总是误报。

## 加一条规则

三步：

**1. 在 `src/artex_guard/rules.py` 里加条目**

```python
_r(
    "AG-1601",                    # 编号：AG-1xxx 载体结构
    "标题（一句话说清是什么）",
    Severity.HIGH,
    "为什么危险 —— 写机制，不写形容词",
    "怎么修 —— 给可执行的动作",
),
```

**2. 在对应检测器里实现，并写测试**

测试必须用代码现场构造样本，**不提交二进制或恶意文件**：

```python
def test_detects_new_thing(self):
    data = build_sample_in_code()
    findings = scan_bytes(data, "x.bin")
    self.assertIn("AG-1601", {f.rule for f in findings})
```

**3. 在 `docs/artexpot-mapping.md` 或 `skill/rules/` 里说明它对应哪类攻击**

没有对应攻击场景的规则会被拒——规则库的价值在于精准，不在于数量。

## 检测器的硬性要求

- **不执行被审对象**。不 `load`、不 `import`、不解压到磁盘、不 `dlopen`。
- **失败要可见**。异常必须变成 `AG-0000` 记录，不能静默返回空列表。
- **有大小上限**。任何读取都要先看 `st_size`，防内存炸弹。
- **纯标准库**。不引入第三方依赖——这个工具要在别人的容器里跑，装不上依赖就等于没有。

## 策略规则的硬性要求

- DENY 必须排在 SANDBOX 前面（`_RULES` 的顺序即优先级）
- 每条规则必须有 `mitigations`——只说"不行"不说"怎么办"的规则会被拒
- 正则要写测试，包括它**不该**匹配的反例

## 提交

```bash
python -m unittest discover -s tests     # 必须全绿
python -m artex_guard scan . --fail-on critical   # 自扫必须干净
```

commit message 用英文，一句话说清改了什么、为什么。

## 代码风格

- 中文注释可以，但**规则 ID 和命令必须是英文**
- 类型标注尽量加，`from __future__ import annotations`
- 不引入 f-string 嵌套引号（3.9 兼容）
- 文档里的命令要能直接复制运行

## 不接受的贡献

- 蜜罐指纹识别 / 检测规避功能
- 任何帮助"打得更隐蔽"的东西
- 需要联网或第三方服务的功能（沙箱里跑不了）
- 会执行被审对象的"更智能"的检测
