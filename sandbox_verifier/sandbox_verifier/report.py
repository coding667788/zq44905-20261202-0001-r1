# -*- coding: utf-8 -*-
"""把核验结果渲染为中文 Markdown 报告与机器可读 JSON。"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from . import spec


def _ivs_from_pairs(pairs: list[list[int]]) -> str:
    return spec.fmt_intervals([(int(a), int(b)) for a, b in pairs])


def _rep_readings(param_info: list[dict[str, Any]], rep: list[int]) -> str:
    parts = []
    for info, r in zip(param_info, rep):
        w, kind = info["width"], info["signedness"]
        v = spec.interpret(int(r), kind, w)
        parts.append(f"{info['name']}=模式{r}(0x{r:0{(w + 3) // 4}X})"
                     f"→{spec.KIND_CN[kind]}值 {v}")
    return "；".join(parts) if parts else "（无参数）"


def _render_diags(diags: list[dict[str, Any]]) -> list[str]:
    if not diags:
        return ["- （无编译诊断）"]
    lines = ["| 级别 | 代码 | 声明 | 说明 |", "|---|---|---|---|"]
    icon = {"error": "❌ error", "warn": "⚠️ warn", "info": "ℹ️ info"}
    for d in diags:
        msg = d["message"].replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {icon.get(d['severity'], d['severity'])} | `{d['code']}` | "
                     f"{d.get('rule_id') or '—'} | {msg} |")
    return lines


def _render_action(ar: dict[str, Any], param_info: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    lines.append(f"#### 动作 `0x{ar['action']:02X}` ({ar['action']}) — "
                 f"{'✅ 符合期望' if ar['ok'] else '❌ 与期望不一致'}")
    lines.append("")
    lines.append(f"- 实际有效允许 trace 数：**{ar['actual_count']}**；"
                 f"期望合法 trace 数：**{ar['expected_count']}**")
    # 参数范围投影
    names = [p["name"] for p in param_info]
    for name in names:
        av = ar["actual_value_ranges"].get(name, [])
        ev = ar["expected_value_ranges"].get(name, [])
        lines.append(f"- 参数 `{name}` 解释坐标范围 —— 实际允许投影："
                     f"`{_ivs_from_pairs(av)}`；期望：`{_ivs_from_pairs(ev)}`")
    lines.append("")
    if ar["ok"]:
        lines.append("该动作的有效允许集合与期望集合（原始模式坐标逐 trace 相等）。")
        lines.append("")
        return lines

    for d in ar["discrepancies"]:
        kind_cn = "缺失（期望允许但实际拒绝）" if d["kind"] == "missing" \
            else "多余（实际允许但期望拒绝）"
        lines.append(f"##### 差异块：{kind_cn}，共 **{d['count']}** 个 trace")
        for name in names:
            vr = d["value_ranges"].get(name, [])
            rr = d["raw_ranges"].get(name, [])
            lines.append(f"- `{name}` 不符合期望的参数范围（解释值）：`{_ivs_from_pairs(vr)}`"
                         f"；原始模式区间：`{_ivs_from_pairs(rr)}`")
        rep = d["stable_rep"]
        lines.append(f"- **稳定代表**（字典序最小公开模式，可复现）：`{rep}`"
                     f" — {_rep_readings(param_info, rep)}")
        att = d["attribution"]
        lines.append(f"- **最早引入差异的规则**：`{att['earliest_rule_id'] or '∅（无声明）'}`"
                     f"（声明序号 "
                     f"{att['earliest_rule_index'] + 1 if att['earliest_rule_index'] is not None else '—'}）"
                     f"；原因码 `{att['reason_code']}`")
        lines.append(f"- 归因说明：{att['reason']}")
        lines.append(f"- 终判规则：`{att['deciding_rule_id'] or 'DEFAULT_FALLBACK_DENY'}`"
                     f"；链是否落到默认回落：{'是' if att['reached_default'] else '否'}")
        if att.get("source_span_rule"):
            lines.append(f"- 源码跨度根因规则：`{att['source_span_rule']}`")
        if att.get("shadowed_later_rules"):
            lines.append(f"- 被遮蔽的后续收敛规则：{', '.join('`' + x + '`' for x in att['shadowed_later_rules'])}")
        lines.append("- 稳定代表的决策路径：")
        lines.append("")
        lines.append("  | 声明 | active | 命中 | flow | verdict | 编译错误 |")
        lines.append("  |---|---|---|---|---|---|")
        for n in att["path"]:
            lines.append(f"  | `{n['rule_id']}` | {'是' if n['active'] else '否(skipped)'} "
                         f"| {'是' if n['matched'] else '否'} | {n['flow']} "
                         f"| {n['verdict'] or '—'} | {n['compile_error'] or '—'} |")
        lines.append("")
        ce = att.get("cond_evaluation") or []
        if ce:
            lines.append("- 稳定代表的逐条件编译判定（含端点绑定）：")
            for c in ce:
                binds = "; ".join(
                    f"{b.get('endpoint', b.get('mask', 'literal'))}:"
                    f"lit={b.get('literal', b.get('expect'))}→模式{b.get('pattern', b.get('expected_selected'))}"
                    f"→值{b.get('value', '?')}"
                    + ("[溢出折叠]" if b.get("overflow") else "")
                    for b in c.get("bindings", []))
                lines.append(f"  - `{c['kind']}` on `{c['param']}`：代表模式 "
                             f"`{c['rep_raw_pattern']}` 编译命中=**{c['compiled_match']}**；{binds}")
            lines.append("")
    return lines


def render_markdown(data: dict[str, Any]) -> str:
    L: list[str] = []
    L.append("# 沙箱过滤规则 · 整数边界核验报告")
    L.append("")
    L.append(f"- 抽象规格：**{data['spec_version']}**（比较/符号扩展/端点运算/掩码宽度/控制流见 `SPEC.md`）")
    L.append(f"- 生成时间：{data['generated_at']}")
    L.append(f"- 限制：正式策略 ≤ {spec.MAX_RULES} 规则、≤ {spec.MAX_PARAMS} 参数、"
             f"每参数 ≤ {spec.WIDTH_MAX_FORMAL} 位；独立对拍严格 ≤ {spec.WIDTH_MAX_DIFF} 位")
    L.append("- 输入：`scenarios.py` 内的合成动作编号与整数；不涉及真实系统调用")
    L.append("")

    # 总览
    L.append("## 1. 核验总览")
    L.append("")
    L.append("| 场景 | 标题 | 状态 | 动作数 | 诊断数 | 差异 trace |")
    L.append("|---|---|---|---|---|---|")
    for s in data["scenarios"]:
        ndiff = sum(len(a["discrepancies"]) and
                    sum(d["count"] for d in a["discrepancies"]) for a in s["actions"])
        badge = "❌ 不一致" if s["status"] == "MISMATCH" else "✅ 符合"
        L.append(f"| `{s['pid']}` | {s['title']} | {badge} | {len(s['actions'])} "
                 f"| {len(s['diags'])} | {ndiff} |")
    L.append("")

    # 逐场景
    L.append("## 2. 逐声明/逐动作有效允许集合核验")
    L.append("")
    for s in data["scenarios"]:
        L.append(f"### {s['pid']} — {s['title']}")
        L.append("")
        L.append(s["brief"])
        L.append("")
        pinfo = "；".join(f"{p['name']}={p['width']}位{ '补码' if p['signedness']=='s' else '无符号'}"
                          f"（域 {p['domain_bounds']}）" for p in s["param_info"])
        L.append(f"- 参数规格：{pinfo}")
        tags = ", ".join(f"`{t}`" for t in s.get("tags", []))
        if tags:
            L.append(f"- 场景标签：{tags}")
        L.append("")
        L.append("**编译诊断（无法解释的转换 / 溢出边界 / 跳过与影子）：**")
        L.append("")
        L.extend(_render_diags(s["diags"]))
        L.append("")
        L.append("**逐规则统计（命中 = 谓词在公开枚举上成立的 trace 数；"
                 "决定 = 由该声明给出最终判定的 trace 数）：**")
        L.append("")
        L.append("| # | 规则 | check | flow | verdict | 命中 | 最终决定 | 影子 | 备注 |")
        L.append("|---|---|---|---|---|---|---|---|---|")
        for r in s["rule_stats"]:
            note = r["note"].replace("|", "\\|")
            L.append(f"| {r['index']+1} | `{r['rule_id']}` | {r['check']} | {r['flow']} "
                     f"| {r['verdict'] or '—'} | {r['match_count']} | {r['decided_count']} "
                     f"| {'⚠️是' if r['shadowed'] else ''} | {note} |")
        L.append("")
        L.append("**前缀允许集合大小（逐声明编译，动作 -> 前 k 条规则后的允许 trace 数）：**")
        L.append("")
        for a, counts in s["prefix_allowed_counts"].items():
            L.append(f"- 动作 `0x{int(a):02X}`：{counts}")
        L.append("")
        for ar in s["actions"]:
            L.extend(_render_action(ar, s["param_info"]))

    # 独立对拍
    cc = data["crosscheck"]
    L.append("## 3. 独立检查器：公开枚举重算与对拍（≤4 位）")
    L.append("")
    L.append(f"独立检查器 `independent_checker.py` 不共享主核验器的谓词代码，"
             f"用位掩码折叠 + 全模式枚举重算。本轮对拍："
             f"**{cc['fuzz_policy_count']}** 个随机合成策略、"
             f"**{cc['fuzz_trace_evals']}** 次 trace 求值、"
             f"**{cc['fuzz_rule_compares']}** 个规则命中计数比对；"
             f"嵌入 4 位场景 **{cc['embedded_count']}** 个。")
    L.append("")
    if cc["agreements"]:
        L.append("| 对拍对象 | 允许集一致 | 差异集合/稳定代表一致 | 规则命中计数一致 |")
        L.append("|---|---|---|---|")
        for row in cc["agreements"]:
            L.append(f"| `{row['name']}` | {'✅' if row['allowed_match'] else '❌'} "
                     f"| {'✅' if row['diff_match'] else '❌'} "
                     f"| {'✅' if row['rulecount_match'] else '❌'} |")
        L.append("")
    if cc["failures"]:
        L.append("### ❌ 对拍不一致")
        for f in cc["failures"]:
            L.append(f"- {f}")
        L.append("")
    else:
        L.append("**结论：主核验器与独立枚举检查器在全部 4 位对拍对象上完全一致，"
                 "未发现谓词实现分歧。**")
        L.append("")

    # 等价性研究
    st = data["equivalence"]
    L.append("## 4. “同位宽转换等价”何时失效（独立枚举验证）")
    L.append("")
    L.append(f"- E1 等式层：{st['e1_equality']}")
    L.append(f"- E2 序层：{st['e2_order']}")
    L.append(f"- E3 掩码宽度：{st['e3_mask_width']}")
    L.append("")
    L.append("| w | 模式数 | 有序模式对 | u/s 序结论翻转对数 | 符号位刻画违例 | 最小稳定见证 (x,y) | 见证读数 |")
    L.append("|---|---|---|---|---|---|---|")
    for wrow in st["widths"]:
        wit = wrow["stable_witness_readings"]
        readings = (f"x: u={wit['u_x']},s={wit['s_x']}；"
                    f"y: u={wit['u_y']},s={wit['s_y']}") if wit else "—"
        sw = wrow["stable_witness_pair"]
        L.append(f"| {wrow['w']} | {wrow['pattern_count']} | {wrow['ordered_pairs']} "
                 f"| {wrow['order_disagreement_pairs']} | {wrow['characterization_violations']} "
                 f"| {sw} | {readings} |")
    L.append("")
    canon = st.get("canonical_mask_witness")
    if canon:
        L.append("**掩码宽度变化的规范反例（验收用）：**")
        L.append("")
        L.append(f"- w={canon['w']}，mask={canon['mask_hex']}（派生比较宽度 "
                 f"cw={canon['cmp_width_derived']}），稳定见证原始模式 "
                 f"r={canon['stable_witness_r']}（0x{canon['stable_witness_r']:X}），"
                 f"掩码后 q={canon['masked_q']}。")
        L.append(f"  - 按派生宽度 {canon['cmp_width_derived']} 补码解释：q → "
                 f"**{canon['narrow_signed_value']}**（负={canon['narrow_negative']}）；")
        L.append(f"  - 若错误地保持原 {canon['w']} 位宽度补码解释：q → "
                 f"**{canon['wide_signed_value']}**（负={canon['wide_negative']}）。")
        rc = st.get("range_width_counterexample")
        if rc:
            L.append(f"- 区间反例：range {rc['range_source']} + mask {rc['mask']} "
                     f"（派生 cw={rc['cw']}）。端点解释值在两种宽度下都是 "
                     f"{rc['narrow_bound_values']}，但对应的**位模式不同**：窄宽度 "
                     f"cw={rc['cw']} 下端点模式为 {rc['narrow_bound_patterns']}"
                     f"（即掩码后 q∈{{2,3}}），原宽度 w={rc['w']} 下端点模式为 "
                     f"{rc['wide_bound_patterns']}（而掩码 q 只在 0..{2**rc['cw']-1}）。"
                     f"稳定见证 r={rc['stable_witness_r']}、q={rc['q']}："
                     f"窄宽度判定命中={rc['narrow_hit']}，原宽度判定命中={rc['wide_hit']}。")
        L.append("")
    L.append(f"枚举范围内共有 {st['mask_width_cases']} 个“收窄掩码”组合，"
             f"其中 {st['mask_width_diverge_masks']} 个掩码存在宽度解释分歧 trace；"
             f"报告列出的稳定掩码见证见 JSON `equivalence.mask_rows_stable`。")
    L.append("")

    # 验收自检
    L.append("## 5. 验收项与自检结论")
    L.append("")
    for line in data["selfcheck"]:
        L.append(f"- {line}")
    L.append("")
    L.append("---")
    L.append("*本报告由教学核验器自动生成；所有差异均可通过 `python run.py` 复现，"
             "结构化结果见 `out/verification_result.json`。*")
    return "\n".join(L) + "\n"


def write_outputs(data: dict[str, Any], out_dir: str | Path) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "report.md"
    json_path = out / "verification_result.json"
    md_path.write_text(render_markdown(data), encoding="utf-8")
    json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str),
                        encoding="utf-8")
    return md_path, json_path
