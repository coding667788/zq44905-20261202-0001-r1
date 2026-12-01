# 抽象沙箱策略规格 ASPS-v1（教学版）

本文件是核验器唯一的语义依据。核验器只判断**抽象动作编号**与**两个短整数参数**，
条件只有三种：等值 `eq`、区间 `range`、位掩码 `mask`。不模拟、不调用任何真实系统调用。

实现对应 `sandbox_verifier/spec.py`；独立检查器
（`sandbox_verifier/independent_checker.py`）不共享其代码，按本规格用另一套
位运算从头枚举重算。

## 1. 位宽与公开枚举域

- 每个参数声明位宽 `w`：正式核验 `1 ≤ w ≤ 8`；独立对拍 `1 ≤ w ≤ 4`。
- 参数最多 2 个，规则最多 10 条（`model.parse_policy` 强制，越界抛 `LimitError`）。
- 一个参数的公开输入是全部 `w` 位原始位模式 `r ∈ {0,1,…,2^w−1}`。
  两个参数的 trace 域为笛卡尔积，正式上限 `2^8 × 2^8 = 65536` 个组合。

## 2. 原始位解释

输入逐参数声明 `signedness`：

- `u` 无符号：`V_u(r,w) = r`，域 `[0, 2^w−1]`。
- `s` 二进制补码：若 `r ≥ 2^(w−1)` 则 `V_s(r,w) = r − 2^w`，否则 `r`；
  域 `[−2^(w−1), 2^(w−1)−1]`。

## 3. 字面量绑定（比较与端点转换）

条件里的整数字面量 `c`（允许负数、允许超出位宽）按两步绑定：

1. **折叠**：`p = c mod 2^w`（Python 非负余数；等价于截断到 `w` 位）。
   独立检查器用 `c & (2^w−1)` 实现同一结果。
2. **解释**：`v = V_kind(p, w)`。

若 `c` 不在该解释的可表示域内，记诊断 `LITERAL_WRAP_OVERFLOW`（warn），
但绑定仍然定义明确——**折叠结果参与比较**，核验器不静默丢弃。

推论：

- `eq` 在折叠后就是**模式相等** `r == p`，与 `kind` 无关；
  因此“同位宽重解释”在**等式层**恒等价（两种解释都是模式双射）。
- 跨符号的**序比较**不具备这种等价性，见 §8。

## 4. 区间条件与端点运算

`range` 条件为闭区间 `[lo, hi]`：

- 两个端点分别按 §3 在**比较宽度 `cw`** 与**比较有符号性 `ck`** 下绑定，
  得到已解释整数 `L = bind(lo,cw,ck).value`、`H = bind(hi,cw,ck).value`。
- 谓词为普通整数序：`L ≤ V_ck,cw(view(r)) ≤ H`。
- 若绑定后 `L > H`，区间**为空**（规格规定不做环绕），记 `RANGE_REVERSED`。
  这通常就是端点越过补码边界、折叠后反转的教学事故（场景 S1：`[-9,-2]`
  在 `w=4,s` 下绑定为 `[7,-2]` → 空集）。

## 5. 位掩码条件与掩码后的比较宽度变化

- `mask` 条件：`(r & m) == (e & m)`（期望中未被掩码选中的位忽略，
  若 `e` 含掩码外位记 `MASK_EXPECT_IGNORED_BITS`；`m` 超出参数位宽记
  `MASK_OUT_OF_WIDTH`(error)，该条件恒假、整条规则不可编译）。
- `range` 可带 `mask: m`，表示先取掩码值 `q = r & m` 再做区间比较。
  掩码视图的比较宽度由规格**固定派生**：

  ```
  cw = max(1, m.bit_length())      # 掩码最高置位位的位置 + 1
  ck = 条件.view_signed 或继承参数的 signedness
  ```

  端点在 `(cw, ck)` 下按 §3 绑定；被比较值是 `V_ck(q, cw)`。
  编译时输出 `MASK_WIDTH_VIEW`(info)，给出 `cw/ck` 与满足模式数。

  为什么这是关键边界：掩码把有效比较宽度从 `w` 收窄到 `cw`。当 `cw < w`
  且掩码最高位（第 `cw−1` 位）在 `q` 中置位时，同一 `q` 在窄宽度补码下为负、
  在原宽度补码下为正。规范反例（`w=4, m=0x03, r=2, q=2`）：
  `V_s(2,2) = −2`，而 `V_s(2,4) = +2`。

## 6. 符号扩展

`sext(v, from_w, to_w)`（`to_w ≥ from_w`）把 `from_w` 位补码整数符号扩展：
`v<0` 时减去 `2^to_w − 2^from_w`，否则不变。供独立检查器的宽度实验引用；
主规格的掩码视图直接在派生宽度上解释，不依赖隐式扩展。

## 7. 声明链控制流与优先规则

声明按书写顺序组成决策链（输入 `priority="declaration_order"`）：

- `check="active"`（默认）：检查进入编译链；
  `check="skipped"`：**跳过该检查**——编译期不执行、运行链不产生判定，
  记 `SKIPPED_CHECK`(info)；但其谓词仍被编译并用于静态覆盖归因。
- 每条 active 声明有 `verdict ∈ {allow, deny}` 与 `flow`：
  - `flow="stop"`（默认）：谓词命中即给出最终判定并终止该 trace 的链；
  - `flow="continue"`：命中后把当前判定改写为该声明的 verdict，继续向后，
    后续命中可覆盖（用于分层收敛）。
- 每条 trace 的初始判定固定为 **`deny`**（最小权限默认回落
  `DEFAULT_FALLBACK_DENY`）。链结束时没有任何 active 声明命中改写，
  最终就是 deny；核验器对落到回落的 trace 单独计数并在归因中显式说明。
- 若某条 `stop` 声明的命中集合非空但最终决定集合为空（其 trace 全部被更早的
  stop 首命中冻结），记 `RULE_SHADOWED`(warn)——优先顺序导致的影子规则。

## 8. “同位宽转换等价”的失效边界（独立枚举结论）

对 `w=1..4` 枚举全部模式对（`independent_checker.equivalence_study`）：

- **E1 等式等价成立**：`r1==r2 ⇔ V_u(r1,w)==V_u(r2,w) ⇔ V_s(r1,w)==V_s(r2,w)`；
  同一字面量的折叠模式与解释 kind 无关。
- **E2 序等价失效**：`V_u(x,w) < V_u(y,w)` 与 `V_s(x,w) < V_s(y,w)`
  在且仅在 `x,y` 的符号位不同时结论翻转。翻转对数为
  `2^(w−1)·2^w`（即 `2^(2w−1)` 个有序对），最小稳定见证恒为
  `(x=0, y=2^(w−1))`：例如 w=4 时 `(0,8)`，无符号序 `0<8` 成立，
  补码序 `0 < −8` 不成立。
- **E3 掩码宽度失效**：见 §5 的 `(w,m,r)=(4,0x03,2)` 与区间反例。

## 9. 核验输出与归因口径

- **有效允许集合**：逐动作枚举全部 trace，按 §7 求最终 verdict，
  收集 `verdict=allow` 的原始模式元组集合。
- **期望集合**：输入的矩形并（每矩形每参数为 `[lo,hi]` 或 `*`，
  坐标默认是参数声明解释下的整数值，也可 `coord="raw"`）展开为同一原始模式集合。
- **差异**：`missing = E \\ A`（期望允许、实际拒绝）、`extra = A \\ E`
  （实际允许、期望拒绝）；参数范围用解释坐标与原始模式坐标分别合并为区间。
- **稳定代表**：差异集合中字典序最小的原始模式元组（确定性、可复现）。
- **最早引入规则归因**（按优先级）：
  1. 稳定代表命中 `check="skipped"` 的覆盖声明 → `BRANCH_SKIPPED`；
  2. 覆盖声明含不可解释转换 → `UNCOMPILABLE_BRANCH`；
  3. 源码字面量跨度覆盖代表且编译诊断含折叠/反转 → `ENDPOINT_CONVERSION_FAULT`；
  4. 最早管辖该动作/参数的声明谓词不含代表（掩码视图场景）→
     `MASK_VIEW_BOUNDARY_MISMATCH` / `CONDITION_EXCLUDES_EXPECTED`；
  5. 无任何声明覆盖 → `NO_BRANCH_DEFAULT_DENY`；
  6. 实际误拒 → `WRONG_DENY_DECISION`；实际误放 →
     `UNEXPECTED_ALLOW`，若存在被更早 stop 遮蔽的后续 deny →
     `UNEXPECTED_ALLOW_SHADOWING`（并附 `shadowed_later_rules`）。

## 10. 诊断代码表

| 代码 | 级别 | 含义 |
|---|---|---|
| `LITERAL_WRAP_OVERFLOW` | warn | 字面量超出解释域，已按折叠绑定 |
| `RANGE_REVERSED` | warn | 端点绑定后 L>H，区间为空 |
| `MASK_WIDTH_VIEW` | info | 区间经掩码视图，比较宽度收窄 |
| `MASK_EXPECT_IGNORED_BITS` | info | expect 含掩码未选中位 |
| `MASK_OUT_OF_WIDTH` | error | 掩码/模式超出参数位宽，条件不可解释 |
| `EXPECT_FOLDED` | warn | mask.expect 超位宽已折叠 |
| `RULE_UNCOMPILABLE` | error | 声明含错误条件，不进入决策链 |
| `SKIPPED_CHECK` | info | 声明被跳过检查 |
| `RULE_SHADOWED` | warn | stop 声明被更早终判遮蔽、不可达 |
