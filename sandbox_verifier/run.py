# -*- coding: utf-8 -*-
"""
教学沙箱策略核验器 —— 入口。

运行:
    python -B sandbox_verifier/run.py
（在工作区根目录执行；脚本目录即外层 sandbox_verifier/，内含同名包。）

流程:
  1. 载入 scenarios.py 中脚本内合成的策略输入（含三个验收场景与对照场景）；
  2. 主核验器编译 + 全量公开枚举 + 差异/归因；
  3. 独立检查器（不共享谓词代码）在 <=4 位上重算差异，并跑随机对拍与
     “同位宽转换等价 / 掩码宽度变化”枚举研究；
  4. 限制反例与植入验收断言自检；
  5. 写出 out/report.md 与 out/verification_result.json，打印摘要。
退出码: 0 = 工具自检与对拍全部通过（场景中的策略不一致是“被发现的 findings”，
不算工具失败）；1 = 工具自身一致性/验收断言失败。
"""
from __future__ import annotations

import sys
import traceback
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from sandbox_verifier import spec  # noqa: E402
from sandbox_verifier.model import parse_policy, LimitError  # noqa: E402
from sandbox_verifier.verifier import verify_policy  # noqa: E402
from sandbox_verifier import independent_checker as ic  # noqa: E402
from sandbox_verifier.scenarios import build_scenarios, limit_violation_policies  # noqa: E402
from sandbox_verifier.report import write_outputs  # noqa: E402

OUT_DIR = HERE / "out"


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------
def _result_of(results, pid: str):
    return next(r for r in results if r.pid == pid)


def _action_result(res, action: int):
    return next(a for a in res.actions if a.action == action)


def _disc(ar, kind: str):
    return next((d for d in ar.discrepancies if d.kind == kind), None)


def _codes(res) -> set[str]:
    return {d["code"] for d in res.diags}


class CheckLog:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.failures: list[str] = []

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        mark = "PASS" if ok else "FAIL"
        self.lines.append(f"[{mark}] {name}" + (f" —— {detail}" if detail and not ok else ""))
        if not ok:
            self.failures.append(f"{name}: {detail}")

    def require(self, name: str, cond: bool, detail: str = "") -> None:
        self.check(name, bool(cond), detail or f"条件不成立: {cond!r}")


# ---------------------------------------------------------------------------
# 独立对拍
# ---------------------------------------------------------------------------
def cross_check_embedded(raw_scenarios: list[dict], results) -> tuple[list[dict], list[str]]:
    rows: list[dict] = []
    failures: list[str] = []
    res_by_id = {r.pid: r for r in results}
    for pd in raw_scenarios:
        max_w = max(int(p["width"]) for p in pd["params"])
        if max_w > spec.WIDTH_MAX_DIFF:
            continue  # 对拍严格限 4 位
        pid = pd["id"]
        res = res_by_id[pid]
        naive = ic.naive_run(pd)
        diffs = ic.recompute_diffs(pd)
        allowed_match = True
        diff_match = True
        rep_match = True
        for ar in res.actions:
            main_allowed = {tuple(t) for t in ar.actual_allowed}
            if main_allowed != naive["allowed"][ar.action]:
                allowed_match = False
                failures.append(f"[对拍] {pid} 动作 {ar.action}: 允许集不一致 "
                                f"main={len(main_allowed)} naive={len(naive['allowed'][ar.action])}")
            main_missing = set()
            main_extra = set()
            rep_missing = rep_extra = None
            for d in ar.discrepancies:
                if d.kind == "missing":
                    main_missing = {tuple(t) for t in d.traces}
                    rep_missing = tuple(d.stable_rep)
                else:
                    main_extra = {tuple(t) for t in d.traces}
                    rep_extra = tuple(d.stable_rep)
            nd = diffs[ar.action]
            if main_missing != {tuple(t) for t in nd["missing"]}:
                diff_match = False
                failures.append(f"[对拍] {pid} 动作 {ar.action}: missing 集合不一致")
            if main_extra != {tuple(t) for t in nd["extra"]}:
                diff_match = False
                failures.append(f"[对拍] {pid} 动作 {ar.action}: extra 集合不一致")
            if (rep_missing is not None and list(rep_missing) != nd["stable_missing"]) or \
               (rep_missing is None and nd["stable_missing"] is not None):
                rep_match = False
                failures.append(f"[对拍] {pid} 动作 {ar.action}: missing 稳定代表不一致")
            if (rep_extra is not None and list(rep_extra) != nd["stable_extra"]) or \
               (rep_extra is None and nd["stable_extra"] is not None):
                rep_match = False
                failures.append(f"[对拍] {pid} 动作 {ar.action}: extra 稳定代表不一致")
        main_counts = {r.rule_id: r.match_count for r in res.rule_stats}
        naive_counts = {rid: len(s) for rid, s in naive["rule_matches"].items()}
        rulecount_match = main_counts == naive_counts
        if not rulecount_match:
            failures.append(f"[对拍] {pid}: 规则命中计数不一致 main={main_counts} naive={naive_counts}")
        rows.append({"name": pid, "allowed_match": allowed_match,
                     "diff_match": diff_match and rep_match,
                     "rulecount_match": rulecount_match})
    return rows, failures


def run_fuzz() -> tuple[list[dict], list[str], int, int, int]:
    policies = ic.fuzz_policies()
    failures: list[str] = []
    trace_evals = 0
    rule_compares = 0
    for pd in policies:
        try:
            pol = parse_policy(pd, differential=True)
            res = verify_policy(pol)
        except Exception as e:  # noqa: BLE001 - 对拍夹具任何异常都算失败
            failures.append(f"[fuzz] {pd['id']} 主引擎异常: {type(e).__name__}: {e}")
            continue
        naive = ic.naive_run(pd)
        trace_evals += naive["domain_size"] * len(pd["actions"])
        for ar in res.actions:
            if {tuple(t) for t in ar.actual_allowed} != naive["allowed"][ar.action]:
                failures.append(f"[fuzz] {pd['id']} 动作 {ar.action}: 允许集不一致")
        main_counts = {r.rule_id: r.match_count for r in res.rule_stats}
        naive_counts = {rid: len(s) for rid, s in naive["rule_matches"].items()}
        rule_compares += len(main_counts)
        if main_counts != naive_counts:
            failures.append(f"[fuzz] {pd['id']}: 规则命中计数不一致")
    rows = [{"name": f"FUZZ-{i:03d}", "allowed_match": not any(f"FUZZ-{i:03d}" in f for f in failures),
             "diff_match": True, "rulecount_match": not any(f"FUZZ-{i:03d}" in f for f in failures)}
            for i in range(len(policies))]
    return rows, failures, len(policies), trace_evals, rule_compares


# ---------------------------------------------------------------------------
# 验收断言（植入的教学问题必须被核验器准确捕获）
# ---------------------------------------------------------------------------
def acceptance_checks(raw_scenarios, results, cross_rows, cross_failures,
                      fuzz_failures, study) -> CheckLog:
    log = CheckLog()

    s1 = _result_of(results, "S1_tc4_wrap")
    a1 = _action_result(s1, 0x21)
    d1 = _disc(a1, "missing")
    log.require("验收A-补码临界: S1 判定 MISMATCH", s1.status == "MISMATCH")
    log.require("验收A-补码临界: 负边界缺失 7 个 trace（模式 8..14 = 值 -8..-2）",
                d1 is not None and d1.count == 7 and a1.actual_count == 7
                and a1.expected_count == 14,
                f"disc={d1.count if d1 else None}, actual={a1.actual_count}")
    log.require("验收A-补码临界: 稳定代表为模式 8（s4 值 -8）",
                d1 is not None and d1.stable_rep == [8], str(d1.stable_rep if d1 else None))
    log.require("验收A-补码临界: 最早引入规则 D1 / ENDPOINT_CONVERSION_FAULT",
                d1 is not None and d1.attribution.earliest_rule_id == "D1"
                and d1.attribution.reason_code == "ENDPOINT_CONVERSION_FAULT",
                str(d1.attribution if d1 else None))
    codes1 = _codes(s1)
    log.require("验收A-补码临界: 明确诊断 LITERAL_WRAP_OVERFLOW + RANGE_REVERSED",
                {"LITERAL_WRAP_OVERFLOW", "RANGE_REVERSED"} <= codes1, str(codes1))

    s2a = _result_of(results, "S2a_mask_width_bug")
    a2 = _action_result(s2a, 0x22)
    dm2, de2 = _disc(a2, "missing"), _disc(a2, "extra")
    log.require("验收B-掩码宽度: S2a 判定 MISMATCH 且两半各 128 trace",
                s2a.status == "MISMATCH" and dm2 is not None and de2 is not None
                and dm2.count == 128 and de2.count == 128)
    log.require("验收B-掩码宽度: missing 稳定代表 r=8（掩码后 q=8 被 s4 解释为 -8）",
                dm2 is not None and dm2.stable_rep == [8], str(dm2.stable_rep if dm2 else None))
    log.require("验收B-掩码宽度: 差异归因到唯一规则 M1",
                dm2 is not None and dm2.attribution.earliest_rule_id == "M1"
                and de2 is not None and de2.attribution.earliest_rule_id == "M1")
    log.require("验收B-掩码宽度: 产生 MASK_WIDTH_VIEW 宽度变化诊断",
                "MASK_WIDTH_VIEW" in _codes(s2a), str(_codes(s2a)))

    s2b = _result_of(results, "S2b_mask_width_fixed")
    a2b = _action_result(s2b, 0x22)
    log.require("验收B-掩码宽度: 显式 u4 视图修正后 S2b 完全符合（128 trace）",
                s2b.status == "MATCH" and a2b.actual_count == 128,
                f"status={s2b.status}, count={a2b.actual_count}")

    s2c = _result_of(results, "S2c_mask4_cross")
    a2c = _action_result(s2c, 0x23)
    dm2c, de2c = _disc(a2c, "missing"), _disc(a2c, "extra")
    log.require("验收B-掩码宽度(4位对拍): S2c 差异 8+8，代表 [2]/[0]，归因 K1",
                s2c.status == "MISMATCH" and dm2c is not None and de2c is not None
                and dm2c.count == 8 and de2c.count == 8
                and dm2c.stable_rep == [2] and de2c.stable_rep == [0]
                and dm2c.attribution.earliest_rule_id == "K1")

    s3 = _result_of(results, "S3_missing_branch")
    a30, a31 = _action_result(s3, 0x30), _action_result(s3, 0x31)
    d30 = _disc(a30, "missing")
    d31 = _disc(a31, "missing")
    log.require("验收C-最小权限: ACT_FORK 实际允许为空（F1 被跳过）",
                a30.actual_count == 0 and d30 is not None and d30.count == 4)
    log.require("验收C-最小权限: 归因 BRANCH_SKIPPED -> F1",
                d30 is not None and d30.attribution.reason_code == "BRANCH_SKIPPED"
                and d30.attribution.earliest_rule_id == "F1",
                str(d30.attribution.reason_code if d30 else None))
    log.require("验收C-最小权限: ACT_BARE 无声明 -> NO_BRANCH_DEFAULT_DENY（规则为空）",
                a31.actual_count == 0 and d31 is not None
                and d31.attribution.reason_code == "NO_BRANCH_DEFAULT_DENY"
                and d31.attribution.earliest_rule_id is None)
    log.require("验收C-最小权限: 明确 SKIPPED_CHECK 诊断",
                "SKIPPED_CHECK" in _codes(s3), str(_codes(s3)))

    s4a = _result_of(results, "S4a_priority_shadow")
    a4 = _action_result(s4a, 0x40)
    de4 = _disc(a4, "extra")
    log.require("优先规则: S4a 全量放行 16，extra=[8,15] 代表 [8]",
                s4a.status == "MISMATCH" and a4.actual_count == 16
                and de4 is not None and de4.count == 8 and de4.stable_rep == [8])
    log.require("优先规则: 最早规则 P1 / UNEXPECTED_ALLOW_SHADOWING，被遮蔽 P2",
                de4 is not None and de4.attribution.earliest_rule_id == "P1"
                and de4.attribution.reason_code == "UNEXPECTED_ALLOW_SHADOWING"
                and de4.attribution.shadowed_later_rules == ["P2"],
                str(de4.attribution if de4 else None))
    log.require("优先规则: 编译器输出 RULE_SHADOWED(P2)",
                any(d["code"] == "RULE_SHADOWED" and d["rule_id"] == "P2" for d in s4a.diags))

    s4b = _result_of(results, "S4b_priority_fixed")
    a4b = _action_result(s4b, 0x40)
    log.require("优先规则: continue+stop 修正后 S4b 符合 [0,7]（8 trace）",
                s4b.status == "MATCH" and a4b.actual_count == 8,
                f"{s4b.status}/{a4b.actual_count}")

    s5 = _result_of(results, "S5_two_param_baseline")
    a5 = _action_result(s5, 0x50)
    log.require("双参数基线: S5 完全符合且允许 80×15=1200 trace",
                s5.status == "MATCH" and a5.actual_count == 1200,
                f"{s5.status}/{a5.actual_count}")

    s6 = _result_of(results, "S6_bad_mask_diagnostic")
    log.require("不可解释转换: S6 含 MASK_OUT_OF_WIDTH + RULE_UNCOMPILABLE 且仍符合期望",
                s6.status == "MATCH"
                and {"MASK_OUT_OF_WIDTH", "RULE_UNCOMPILABLE"} <= _codes(s6),
                str(_codes(s6)))

    # 硬限制
    limit_ok = True
    limit_detail = []
    for item in limit_violation_policies():
        try:
            parse_policy(item["policy"])
            limit_ok = False
            limit_detail.append(f"{item['name']} 未被拒绝")
        except LimitError:
            pass
    try:
        bad4 = {"id": "LIM_DIFFW",
                "params": [{"name": "p0", "width": 5, "signedness": "u"}],
                "actions": [0x70],
                "rules": [{"id": "R1", "action": 0x70, "verdict": "allow",
                           "conds": [{"kind": "eq", "param": "p0", "value": 1}]}],
                "expected": []}
        parse_policy(bad4, differential=True)
        limit_ok = False
        limit_detail.append("对拍位宽 5 未被拒绝")
    except LimitError:
        pass
    log.require("硬限制: 11 规则/3 参数/9 位正式、5 位对拍均被 LimitError 拒绝",
                limit_ok, "; ".join(limit_detail))

    # 独立对拍一致性
    log.require("独立对拍: 嵌入 4 位场景全部 允许集/差异/代表/规则计数 一致",
                all(r["allowed_match"] and r["diff_match"] and r["rulecount_match"]
                    for r in cross_rows) and not cross_failures,
                "; ".join(cross_failures[:5]))
    log.require("独立对拍: 240 个随机 4 位策略主引擎与独立枚举完全一致",
                not fuzz_failures, "; ".join(fuzz_failures[:5]))

    # 等价性研究结论
    wrows = study["widths"]
    log.require("等价研究 E1: w=1..4 等式同位宽等价全部成立且无刻画违例",
                all(w["equality_equivalence_holds"] and w["characterization_violations"] == 0
                    for w in wrows))
    log.require("等价研究 E2: 每个位宽都存在跨符号序翻转对，最小见证为 (0,2^(w-1))",
                all(w["order_disagreement_pairs"] > 0
                    and w["stable_witness_pair"] == [0, 1 << (w["w"] - 1)]
                    for w in wrows))
    canon = study.get("canonical_mask_witness")
    rc = study.get("range_width_counterexample")
    log.require("等价研究 E3: w4/mask0x03/r=2 掩码宽度反例成立（s2(q)=-2 vs s4(q)=+2）",
                canon is not None and canon["stable_witness_r"] == 2
                and canon["narrow_signed_value"] == -2 and canon["wide_signed_value"] == 2
                and rc is not None and rc["narrow_hit"] is True and rc["wide_hit"] is False)
    log.require("等价研究 E3: 枚举发现多个收窄掩码存在宽度分歧",
                study["mask_width_diverge_masks"] > 0,
                f"diverge={study['mask_width_diverge_masks']}")
    return log


# ---------------------------------------------------------------------------
# 控制台摘要
# ---------------------------------------------------------------------------
def print_console(results, cross_rows, fuzz_n, fuzz_traces, fuzz_rules,
                  log: CheckLog, md_path: Path, json_path: Path) -> None:
    print("=" * 78)
    print("沙箱过滤规则整数边界核验器  (ASPS-v1, stdlib only)")
    print("=" * 78)
    for r in results:
        ndiff = sum(d.count for a in r.actions for d in a.discrepancies)
        print(f"  [{r.status:7s}] {r.pid:28s} 诊断 {len(r.diags):2d}  "
              f"差异 trace {ndiff:5d}  {r.title}")
    print("-" * 78)
    print(f"独立对拍: 嵌入4位场景 {len(cross_rows)} 个全部比对；"
          f"随机4位策略 {fuzz_n} 个 / trace 求值 {fuzz_traces} / 规则计数 {fuzz_rules}")
    print("-" * 78)
    for line in log.lines:
        print("  " + line)
    print("-" * 78)
    print(f"报告: {md_path}")
    print(f"JSON: {json_path}")
    print("=" * 78)
    if log.failures:
        print(f"SELF-CHECK FAILED: {len(log.failures)} 项")
        for f in log.failures:
            print("  - " + f)
    else:
        print("SELF-CHECK PASS: 全部验收断言与独立对拍一致")
    print("=" * 78)


def main() -> int:
    raw_scenarios = build_scenarios()
    results = []
    for pd in raw_scenarios:
        pol = parse_policy(pd)  # 正式模式：位宽上限 8、规则上限 10
        results.append(verify_policy(pol))

    cross_rows, cross_failures = cross_check_embedded(raw_scenarios, results)
    fuzz_rows, fuzz_failures, fuzz_n, fuzz_traces, fuzz_rules = run_fuzz()
    study = ic.equivalence_study()

    log = acceptance_checks(raw_scenarios, results, cross_rows,
                            cross_failures, fuzz_failures, study)

    data = {
        "spec_version": spec.SPEC_VERSION,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "scenarios": [r.to_dict() for r in results],
        "crosscheck": {
            "embedded_count": len(cross_rows),
            "agreements": cross_rows,
            "failures": cross_failures + fuzz_failures,
            "fuzz_policy_count": fuzz_n,
            "fuzz_trace_evals": fuzz_traces,
            "fuzz_rule_compares": fuzz_rules,
            "fuzz_agreements": fuzz_rows,
        },
        "equivalence": study,
        "selfcheck": log.lines,
        "selfcheck_passed": not log.failures,
    }
    md_path, json_path = write_outputs(data, OUT_DIR)
    print_console(results, cross_rows, fuzz_n, fuzz_traces, fuzz_rules,
                  log, md_path, json_path)
    return 0 if not log.failures else 1


if __name__ == "__main__":
    # Windows 旧控制台/重定向场景下保证中文摘要按 UTF-8 输出（报告文件本身始终 UTF-8）
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        sys.exit(2)
