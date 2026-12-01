# 沙箱过滤规则 · 整数边界教学核验器

一个纯 Python 标准库实现的**教学沙箱策略核验器**：对抽象动作编号和两个短整数
参数上的 `eq / range / mask` 声明做编译、全量枚举核验与独立对拍，专门暴露
补码临界、掩码后比较宽度变化、分支缺失回落最小权限等整数边界问题。
不处理任何真实系统调用；输入是 `sandbox_verifier/scenarios.py` 内的合成编号与整数。

## 运行

```powershell
# 在工作区根目录 D:\...\r1-work 下
python -B sandbox_verifier\run.py
```

或直接：

```powershell
python -B sandbox_verifier/run.py
```

- 控制台打印 9 个合成场景的状态、33 项自检结果与对拍摘要；
- 退出码 `0` = 工具自检与独立对拍全部通过（场景里被植入的策略缺陷是
  **核验器应当发现的 findings**，不导致非零退出）；`1` = 工具自身断言/对拍失败；
- 产物：
  - `out/report.md` —— 中文完整核验报告（范围差异、最早引入规则、稳定代表、
    决策路径、诊断、对拍表、等价性研究、验收清单）；
  - `out/verification_result.json` —— 全量结构化结果（含每个差异 trace、
    归因路径、绑定记录、对拍与枚举研究数据）。

## 目录结构

```
sandbox_verifier/
├─ run.py                     # 入口：跑全部场景 + 独立对拍 + 验收自检 + 写报告
├─ SPEC.md                    # 抽象规格 ASPS-v1（语义唯一依据，中文）
├─ README.md
├─ out/                       # 报告与 JSON 输出
└─ sandbox_verifier/          # 包
   ├─ spec.py                 # 位模式/补码解释/字面量折叠绑定/掩码宽度/区间工具
   ├─ model.py                # 输入 dict -> Policy；10 规则/2 参数/8 位限制
   ├─ compiler.py             # 声明编译为精确模式集、诊断、顺序链求值、期望展开
   ├─ verifier.py             # 全量枚举、差异集合、范围渲染、归因与稳定代表
   ├─ independent_checker.py  # 独立枚举重算（不共享谓词代码）+ 等价性研究 + 4 位 fuzz
   ├─ scenarios.py            # 脚本内合成输入：9 个场景 + 限制反例
   └─ report.py               # Markdown/JSON 渲染
```

## 合成场景（输入即测试）

| 场景 | 位宽/解释 | 教学点 | 预期核验结论 |
|---|---|---|---|
| `S1_tc4_wrap` | p0 4 位补码 | 端点 `-9` 越界折叠为模式 7→+7，区间反转成空 | 发现缺失 `[-8,-2]`（模式 8..14），归因 `D1 / ENDPOINT_CONVERSION_FAULT`，代表 `[8]` |
| `S2a_mask_width_bug` | p0 8 位补码 | `mask=0x0F` 派生 cw=4，`range[0,7]` 选中 nibble 低半区，与期望 bit3 置位互补 | 256 个差异 trace，missing 代表 `[8]`、extra 代表 `[0]`，归因 `M1 / MASK_VIEW_BOUNDARY_MISMATCH` |
| `S2b_mask_width_fixed` | 同上 | 显式 `view_signed="u"` + `[8,15]`（等价 s4 写法 `[-8,-1]`） | 完全符合（128 trace） |
| `S2c_mask4_cross` | p0 4 位补码 | `mask=0x03` 派生 cw=2 的半区误写，4 位对拍 | 8+8 差异，代表 `[2]/[0]`；主/独立检查器完全一致 |
| `S3_missing_branch` | p0 4 位无符号 | 一个允许分支被 `check="skipped"`；另一动作无任何声明 | 两动作允许集均 ∅；分别归因 `F1/BRANCH_SKIPPED` 与 `NO_BRANCH_DEFAULT_DENY` |
| `S4a_priority_shadow` | p0 4 位无符号 | 全量 `stop allow` 在前遮蔽后续 `stop deny` | extra `[8,15]`，归因 `P1/UNEXPECTED_ALLOW_SHADOWING`，`P2` 记 `RULE_SHADOWED` |
| `S4b_priority_fixed` | 同上 | 前条改 `flow="continue"`，后条 `stop deny` 收敛 | 恰好 `[0,7]`，符合 |
| `S5_two_param_baseline` | p0 8 位无符号 + p1 4 位补码 | 双参数、`eq -8` 补码临界、mask 连续区间、continue/stop | 80×15=1200 trace，完全符合 |
| `S6_bad_mask_diagnostic` | p0 4 位无符号 | 掩码 `0x1F` 超出位宽（无法解释转换） | `MASK_OUT_OF_WIDTH`+`RULE_UNCOMPILABLE` 明确报错，其余规则承接后仍符合期望 |

## 独立检查器与对拍口径

- `independent_checker.naive_run` 用独立的位运算原语（`c & (2^w−1)` 折叠、
  位判断补码符号）重算每条策略的逐 trace 判定与逐规则静态命中集；
- 嵌入的 6 个 **≤4 位**场景逐动作比对：允许集、missing/extra 集合、
  稳定代表、规则命中计数全部一致；
- `fuzz_policies(seed=20261202, n=240)` 生成随机 1–2 参数、位宽 1–4、
  1–6 规则（含越界端点、反转区间、稀疏掩码、skipped/continue）的策略，
  共 16504 次 trace 求值、836 个规则计数比对，零分歧；
- `equivalence_study(max_w=4)` 枚举验证：
  - 同位宽重解释的**等式等价**恒成立；
  - **序等价**在两模式符号位不同时失效，翻转对数 `2^(2w−1)`，
    最小稳定见证 `(0, 2^(w−1))`（w=4 即 `(0,8)`：无符号 `0<8`，补码 `0<-8` 假）；
  - 掩码收窄宽度的规范反例 `(w=4,m=0x03,r=2)`：`s2(2)=-2` vs `s4(2)=+2`。

## 作为库使用 / 接入自己的合成输入

```python
from sandbox_verifier.model import parse_policy
from sandbox_verifier.verifier import verify_policy

policy_dict = { ... }          # 结构见 sandbox_verifier/model.py 顶部文档
result = verify_policy(parse_policy(policy_dict))
print(result.status)           # "MATCH" | "MISMATCH"
for a in result.actions:
    for d in a.discrepancies:
        print(d.kind, d.count, d.stable_rep, d.attribution.earliest_rule_id,
              d.attribution.reason_code)
```

注意正式输入受硬限制约束（≤10 规则、≤2 参数、宽度 ≤8）；
4 位对拍生成器与独立检查器只用于 `w ≤ 4` 的公开枚举复核。
