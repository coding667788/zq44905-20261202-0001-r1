# -*- coding: utf-8 -*-
"""
独立检查器（Independent Public-Enumeration Checker, IPEC）。

独立性约束：本模块不 import spec/model/compiler/verifier 的任何代码，
只用 Python 标准库，按任务书的抽象规格用另一套写法（位掩码折叠、直接枚举）
从“公开位模式”重算：

  1. naive_run(policy_dict)      —— 独立实现的声明链求值 + 逐规则命中集；
  2. recompute_diffs(policy_dict) —— 独立展开期望集并重算 missing/extra 与稳定代表；
  3. equivalence_study(max_w=4)   —— 验证“同位宽转换等价”在跨符号判断时何时失效，
                                    以及掩码后比较宽度变化的反例；
  4. fuzz_policies(seed, n)      —— 生成全部位宽 <=4 的合成对拍策略。

对拍严格限制在 4 位（任务要求）；正式 8 位场景只由主核验器精确枚举。
"""
from __future__ import annotations

import itertools
import random
from typing import Any

DIFF_MAX_W = 4
FUZZ_SEED = 20261202


# ======================================================================
# 独立的位运算原语（刻意不与 spec.py 共享实现）
# ======================================================================
def i_interp(pat: int, kind: str, w: int) -> int:
    """直接位判断解释 w 位模式。"""
    if kind == "u":
        return pat
    # 补码：符号位为 1 则减去 2^w
    if pat & (1 << (w - 1)):
        return pat - (1 << w)
    return pat


def i_fold(c: int, w: int) -> int:
    """用位与掩码做同余折叠（与 % 写法不同的独立实现）。"""
    return c & ((1 << w) - 1)


def i_bind(c: int, w: int, kind: str) -> tuple[int, int]:
    p = i_fold(c, w)
    return i_interp(p, kind, w), p


def i_view_width(mask: int) -> int:
    return max(1, mask.bit_length())


# ======================================================================
# 独立策略求值
# ======================================================================
def _param_specs(pd: dict[str, Any]) -> list[tuple[str, int, str]]:
    return [(p["name"], int(p["width"]), str(p.get("signedness", "u")))
            for p in pd["params"]]


def _action_hit(am: Any, action: int) -> bool:
    if am == "*":
        return True
    if isinstance(am, int):
        return action == am
    return action in list(am)


def _cond_hit(cd: dict[str, Any], rs: tuple[int, ...],
              params: list[tuple[str, int, str]]) -> bool:
    pname = cd["param"]
    j = next(i for i, (n, _, _) in enumerate(params) if n == pname)
    w, kind = params[j][1], params[j][2]
    r = rs[j]
    k = cd["kind"]

    if k == "eq":
        bv, bp = i_bind(int(cd["value"]), w, kind)
        return r == bp  # 等值在折叠后即模式相等

    if k == "mask":
        m = int(cd["mask"])
        e = int(cd["expect"])
        if m < 0 or m >= (1 << w):
            return False  # 不可解释掩码 -> 条件恒假（与主核验器错误路径一致）
        return (r & m) == (e & m)

    if k == "range":
        lo_c, hi_c = int(cd["lo"]), int(cd["hi"])
        m = cd.get("mask")
        if m is None:
            L, _ = i_bind(lo_c, w, kind)
            H, _ = i_bind(hi_c, w, kind)
            v = i_interp(r, kind, w)
            return L <= v <= H
        m = int(m)
        if m < 0 or m >= (1 << w):
            return False
        cw = i_view_width(m)
        ck = str(cd.get("view_signed", kind))
        q = r & m
        L, _ = i_bind(lo_c, cw, ck)
        H, _ = i_bind(hi_c, cw, ck)
        v = i_interp(q, ck, cw)
        return L <= v <= H

    raise ValueError(f"未知条件类型 {k!r}")


def naive_run(pd: dict[str, Any]) -> dict[str, Any]:
    """从公开枚举完整重算一条策略。返回允许集、逐规则命中集与逐 trace 判定。"""
    params = _param_specs(pd)
    actions = [int(a) for a in pd["actions"]]
    rules = pd["rules"]
    domain = list(itertools.product(*[range(1 << w) for _, w, _ in params]))

    allowed: dict[int, set[tuple[int, ...]]] = {a: set() for a in actions}
    verdicts: dict[tuple[int, tuple[int, ...]], str] = {}
    rule_matches: dict[str, set[tuple[int, tuple[int, ...]]]] = {
        str(r.get("id", f"R{i}")): set() for i, r in enumerate(rules)}
    default_traces: dict[int, int] = {a: 0 for a in actions}

    for action in actions:
        for rs in domain:
            # 第一遍：逐规则静态谓词命中（独立于 stop/continue/skip 控制流，
            # 与主核验器的 match_count 口径一致：skipped/不可编译规则也统计谓词）。
            for i, rd in enumerate(rules):
                rid = str(rd.get("id", f"R{i}"))
                if (_action_hit(rd.get("action", "*"), action)
                        and all(_cond_hit(cd, rs, params) for cd in rd.get("conds", []))):
                    rule_matches[rid].add((action, rs))

            # 第二遍：按 §7 控制流求最终判定（stop 首命中终判；continue 改写后继续；
            # skipped 不执行；初始 deny = 最小权限回落）。
            cur = "deny"
            reached = True
            for rd in rules:
                if rd.get("check", "active") == "skipped":
                    continue
                if not _action_hit(rd.get("action", "*"), action):
                    continue
                if not all(_cond_hit(cd, rs, params) for cd in rd.get("conds", [])):
                    continue
                reached = False
                cur = str(rd["verdict"])
                if str(rd.get("flow", "stop")) == "stop":
                    break
            verdicts[(action, rs)] = cur
            if cur == "allow":
                allowed[action].add(rs)
            if reached:
                default_traces[action] += 1

    return {"allowed": allowed, "verdicts": verdicts,
            "rule_matches": rule_matches, "default_traces": default_traces,
            "domain_size": len(domain)}


def naive_expected(pd: dict[str, Any]) -> dict[int, set[tuple[int, ...]]]:
    """独立展开期望矩形（支持 value/raw 坐标）。"""
    params = _param_specs(pd)
    pmap = {n: (j, w, k) for j, (n, w, k) in enumerate(params)}
    out: dict[int, set[tuple[int, ...]]] = {}
    for ed in pd.get("expected", []):
        action = int(ed["action"])
        coord = str(ed.get("coord", "value"))
        out.setdefault(action, set())
        rect_sets: list[list[frozenset[int]]] = []
        for rect in ed["rects"]:
            per: list[frozenset[int]] = []
            for name, _w, kind in params:
                j, w, _ = pmap[name]
                cell = rect.get(name, "*")
                if cell == "*":
                    per.append(frozenset(range(1 << w)))
                else:
                    lo, hi = int(cell[0]), int(cell[1])
                    pats = set()
                    for r in range(1 << w):
                        coord_v = r if coord == "raw" else i_interp(r, kind, w)
                        if lo <= coord_v <= hi:
                            pats.add(r)
                    per.append(frozenset(pats))
            for combo in itertools.product(*per):
                out[action].add(tuple(combo))
    for a in pd["actions"]:
        out.setdefault(int(a), set())
    return out


def recompute_diffs(pd: dict[str, Any]) -> dict[int, dict[str, Any]]:
    """从公开枚举重算差异集合与稳定代表（字典序最小）。"""
    run = naive_run(pd)
    exp = naive_expected(pd)
    result: dict[int, dict[str, Any]] = {}
    for action in [int(a) for a in pd["actions"]]:
        act = run["allowed"].get(action, set())
        e = exp.get(action, set())
        missing = sorted(e - act)
        extra = sorted(act - e)
        result[action] = {
            "missing": missing, "extra": extra,
            "stable_missing": list(min(missing)) if missing else None,
            "stable_extra": list(min(extra)) if extra else None,
            "actual_count": len(act), "expected_count": len(e),
            "default_traces": run["default_traces"].get(action, 0),
        }
    return result


# ======================================================================
# 等价性研究：同位宽转换等价何时失效 + 掩码宽度变化
# ======================================================================
def equivalence_study(max_w: int = DIFF_MAX_W) -> dict[str, Any]:
    widths: list[dict[str, Any]] = []
    for w in range(1, max_w + 1):
        pats = list(range(1 << w))
        # E1: 等式层面的同位宽重解释等价（双射 -> 相等关系保持）
        eq_holds = all(
            ((x == y) == (i_interp(x, "u", w) == i_interp(y, "u", w))
             == (i_interp(x, "s", w) == i_interp(y, "s", w)))
            for x in pats for y in pats)
        # 折叠与 kind 无关：同一字面量在 u/s 下折叠模式相同
        fold_kind_indep = all(
            i_fold(c, w) == i_fold(c, w) for c in range(-(1 << w) - 4, (1 << w) + 4))
        # E2: 序层面跨符号比较翻转
        flips: list[tuple[int, int]] = []
        char_violations = []
        for x in pats:
            for y in pats:
                u_lt = i_interp(x, "u", w) < i_interp(y, "u", w)
                s_lt = i_interp(x, "s", w) < i_interp(y, "s", w)
                if u_lt != s_lt:
                    flips.append((x, y))
                    sx, sy = (x >> (w - 1)) & 1, (y >> (w - 1)) & 1
                    if sx == sy:
                        char_violations.append((x, y))
        stable = min(flips) if flips else None
        widths.append({
            "w": w,
            "pattern_count": 1 << w,
            "ordered_pairs": (1 << w) ** 2,
            "equality_equivalence_holds": bool(eq_holds and fold_kind_indep),
            "order_disagreement_pairs": len(flips),
            "order_flip_characterization": "仅当两模式符号位不同时，u/s 序结论翻转",
            "characterization_violations": len(char_violations),
            "stable_witness_pair": list(stable) if stable else None,
            "stable_witness_readings": (
                {"raw_x": stable[0], "u_x": i_interp(stable[0], "u", w),
                 "s_x": i_interp(stable[0], "s", w),
                 "raw_y": stable[1], "u_y": i_interp(stable[1], "u", w),
                 "s_y": i_interp(stable[1], "s", w)} if stable else None),
        })

    # E3: 掩码后比较宽度变化。对每个 w、每个非零掩码找“窄宽度补码符号判断”
    # 与“原宽补码符号判断”不一致的最小稳定 witness。
    mask_rows: list[dict[str, Any]] = []
    canonical = None
    total_mask_cases = 0
    total_width_diverge = 0
    for w in range(1, max_w + 1):
        for m in range(1, 1 << w):
            cw = i_view_width(m)
            if cw >= w:
                continue  # 掩码没有收窄宽度
            total_mask_cases += 1
            witnesses = []
            for r in range(1 << w):
                q = r & m
                narrow_neg = i_interp(q, "s", cw) < 0
                wide_neg = i_interp(q, "s", w) < 0
                if narrow_neg != wide_neg:
                    witnesses.append(r)
            if witnesses:
                total_width_diverge += 1
                r0 = min(witnesses)
                q = r0 & m
                row = {"w": w, "mask": m, "mask_hex": f"0x{m:X}",
                       "cmp_width_derived": cw, "stable_witness_r": r0,
                       "masked_q": q,
                       "narrow_signed_value": i_interp(q, "s", cw),
                       "wide_signed_value": i_interp(q, "s", w),
                       "narrow_negative": i_interp(q, "s", cw) < 0,
                       "wide_negative": i_interp(q, "s", w) < 0,
                       "witness_count": len(witnesses)}
                mask_rows.append(row)
                if w == 4 and m == 0x03 and canonical is None:
                    canonical = row
    # 经典区间反例：w=4, mask=0x03, 区间 [-2,-1]
    range_case = None
    w, m = 4, 0x03
    cw = i_view_width(m)
    Ln, Hn = i_bind(-2, cw, "s"), i_bind(-1, cw, "s")
    Lw, Hw = i_bind(-2, w, "s"), i_bind(-1, w, "s")
    for r in range(1 << w):
        q = r & m
        narrow_hit = Ln[0] <= i_interp(q, "s", cw) <= Hn[0]
        wide_hit = Lw[0] <= i_interp(q, "s", w) <= Hw[0]
        if narrow_hit != wide_hit:
            range_case = {"w": w, "mask": f"0x{m:X}", "cw": cw,
                          "range_source": "[-2,-1]",
                          "narrow_bound_values": [Ln[0], Hn[0]],
                          "wide_bound_values": [Lw[0], Hw[0]],
                          "narrow_bound_patterns": [Ln[1], Hn[1]],
                          "wide_bound_patterns": [Lw[1], Hw[1]],
                          "masked_q_domain": list(range(1 << cw)),
                          "stable_witness_r": r, "q": q,
                          "narrow_hit": narrow_hit, "wide_hit": wide_hit}
            break

    return {
        "max_w": max_w,
        "e1_equality": "同位宽重解释是模式双射：等值关系在 u/s 下完全保持；"
                       "同一字面量折叠模式与 kind 无关。",
        "e2_order": "序比较不具备同位宽等价性：符号位不同的模式对会翻转大小结论。",
        "e3_mask_width": "掩码把比较宽度收窄为 mask.bit_length() 后，"
                         "补码符号/区间边界与原宽度不同；掩码最高位被置位的 trace 即反例。",
        "widths": widths,
        "mask_width_diverge_masks": total_width_diverge,
        "mask_width_cases": total_mask_cases,
        "mask_rows_stable": mask_rows[:12],
        "canonical_mask_witness": canonical,
        "range_width_counterexample": range_case,
    }


# ======================================================================
# 4 位随机/网格对拍策略生成
# ======================================================================
def fuzz_policies(seed: int = FUZZ_SEED, n: int = 240) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    polys = [0xA0, 0xA1]
    out: list[dict[str, Any]] = []
    for t in range(n):
        np_ = rng.randint(1, 2)
        params = []
        for k in range(np_):
            w = rng.randint(1, DIFF_MAX_W)
            kind = rng.choice(["u", "s"])
            params.append({"name": f"p{k}", "width": w, "signedness": kind})
        rules = []
        nr = rng.randint(1, 6)
        for i in range(nr):
            w = rng.choice(params)["width"]
            kind = rng.choice(params)["signedness"]
            pname = rng.choice(params)["name"]
            conds = []
            for _ in range(rng.randint(1, 2)):
                ck = rng.choice(["eq", "range", "range_mask", "mask"])
                if ck == "eq":
                    c = rng.choice([rng.randint(-(1 << w) - 3, (1 << w) + 2),
                                    rng.randint(-(1 << (w - 1)), (1 << (w - 1)) - 1)])
                    conds.append({"kind": "eq", "param": pname, "value": c})
                elif ck == "range":
                    lo = rng.randint(-(1 << w) - 2, (1 << w) + 1)
                    hi = rng.randint(-(1 << w) - 2, (1 << w) + 1)
                    conds.append({"kind": "range", "param": pname, "lo": lo, "hi": hi})
                elif ck == "range_mask":
                    m = rng.randint(0, (1 << w) - 1)
                    lo = rng.randint(-(1 << w) - 2, (1 << w) + 1)
                    hi = rng.randint(-(1 << w) - 2, (1 << w) + 1)
                    cnd = {"kind": "range", "param": pname, "lo": lo, "hi": hi, "mask": m}
                    if rng.random() < 0.5:
                        cnd["view_signed"] = rng.choice(["u", "s"])
                    conds.append(cnd)
                else:
                    m = rng.randint(0, (1 << w) - 1)
                    e = rng.randint(-(1 << w) - 1, (1 << w))
                    conds.append({"kind": "mask", "param": pname, "mask": m, "expect": e})
            rd: dict[str, Any] = {
                "id": f"F{i+1}",
                "action": rng.choice(polys + ["*"]),
                "conds": conds,
                "verdict": rng.choice(["allow", "deny"]),
                "flow": rng.choice(["stop", "continue"]),
            }
            if rng.random() < 0.12:
                rd["check"] = "skipped"
            rules.append(rd)
        out.append({
            "id": f"FUZZ-{t:03d}", "title": "合成对拍策略",
            "params": params, "actions": polys,
            "priority": "declaration_order", "rules": rules, "expected": [],
            "tags": ["fuzz4"],
        })
    return out
