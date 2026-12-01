# -*- coding: utf-8 -*-
"""
主核验器：对编译产物做公开枚举，求每个动作的有效允许集合，
与期望集合做差，输出参数范围差异、最早引入规则与稳定代表及归因路径。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import spec
from .model import Policy
from .compiler import (CompiledPolicy, CompiledRule, compile_policy,
                       evaluate_trace, expand_expected, TraceResult)


# ---- 结果数据结构 -----------------------------------------------------------
@dataclass
class Attribution:
    kind: str                       # missing | extra
    stable_rep: list[int]           # 含 action? 这里只放参数原始模式元组
    expected_verdict: str
    actual_verdict: str
    earliest_rule_id: str | None    # 最早引入差异的声明
    earliest_rule_index: int | None
    reason_code: str
    reason: str
    deciding_rule_id: str | None
    reached_default: bool
    path: list[dict[str, Any]] = field(default_factory=list)
    covering_rules: list[str] = field(default_factory=list)
    source_span_rule: str | None = None
    shadowed_later_rules: list[str] = field(default_factory=list)
    cond_evaluation: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items()}


@dataclass
class Discrepancy:
    kind: str
    action: int
    count: int
    traces: list[list[int]]
    stable_rep: list[int]
    value_ranges: dict[str, list[list[int]]]
    raw_ranges: dict[str, list[list[int]]]
    attribution: Attribution

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "action": self.action, "count": self.count,
            "traces": self.traces, "stable_rep": self.stable_rep,
            "value_ranges": self.value_ranges, "raw_ranges": self.raw_ranges,
            "attribution": self.attribution.to_dict(),
        }


@dataclass
class ActionResult:
    action: int
    actual_allowed: list[list[int]]
    expected_allowed: list[list[int]]
    actual_count: int
    expected_count: int
    actual_value_ranges: dict[str, list[list[int]]]
    expected_value_ranges: dict[str, list[list[int]]]
    actual_raw_ranges: dict[str, list[list[int]]]
    discrepancies: list[Discrepancy]

    @property
    def ok(self) -> bool:
        return not self.discrepancies

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "actual_count": self.actual_count,
            "expected_count": self.expected_count,
            "actual_allowed": self.actual_allowed,
            "expected_allowed": self.expected_allowed,
            "actual_value_ranges": self.actual_value_ranges,
            "expected_value_ranges": self.expected_value_ranges,
            "actual_raw_ranges": self.actual_raw_ranges,
            "discrepancies": [d.to_dict() for d in self.discrepancies],
            "ok": self.ok,
        }


@dataclass
class RuleStat:
    rule_id: str
    index: int
    check: str
    flow: str
    verdict: str | None
    match_count: int
    decided_count: int
    shadowed: bool
    note: str
    decided_traces: list[list[Any]] = field(default_factory=list)  # [action, [raw...]]

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


@dataclass
class ScenarioResult:
    pid: str
    title: str
    brief: str
    spec_version: str
    param_info: list[dict[str, Any]]
    diags: list[dict[str, Any]]
    actions: list[ActionResult]
    rule_stats: list[RuleStat]
    prefix_allowed_counts: dict[int, list[int]]   # action -> 各前缀允许数
    status: str                                    # MATCH | MISMATCH
    tags: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid, "title": self.title, "brief": self.brief,
            "spec_version": self.spec_version,
            "param_info": self.param_info,
            "diags": [d for d in self.diags],
            "actions": [a.to_dict() for a in self.actions],
            "rule_stats": [r.to_dict() for r in self.rule_stats],
            "prefix_allowed_counts": {str(k): v for k, v in self.prefix_allowed_counts.items()},
            "status": self.status, "tags": list(self.tags),
        }


# ---- 辅助 ------------------------------------------------------------------
def _project_ranges(traces: set[tuple[int, ...]] | list[tuple[int, ...]],
                    cp: CompiledPolicy, *, coord: str) -> dict[str, list[list[int]]]:
    out: dict[str, list[list[int]]] = {}
    for j, p in enumerate(cp.policy.params):
        vals: list[int] = []
        for t in traces:
            r = t[j]
            vals.append(r if coord == "raw" else p.interpret(r))
        out[p.name] = [[lo, hi] for lo, hi in spec.merge_intervals(vals)]
    return out


def _source_span_contains(cr: CompiledRule, pname: str, value: int) -> bool:
    """源码字面量坐标下的区间/等值跨度是否覆盖解释值（用于根因归因）。

    只处理不带 mask 的 range 与 eq：它们的端点坐标就是参数声明解释坐标。
    带 mask 的视图坐标宽度不同，不在此猜测，交由 MASK_WIDTH_VIEW 诊断说明。
    """
    for cc in cr.conds:
        if cc.param.name != pname:
            continue
        raw = cc.cond.raw
        if cc.cond.kind == "eq":
            if int(raw["value"]) == value:
                return True
        elif cc.cond.kind == "range" and "mask" not in raw:
            lo, hi = int(raw["lo"]), int(raw["hi"])
            if min(lo, hi) <= value <= max(lo, hi):
                return True
    return False


def _static_covers(cp: CompiledPolicy, cr: CompiledRule, action: int,
                   raw: tuple[int, ...]) -> bool:
    if not cr.action_matches(action):
        return False
    if cr.compile_error is not None:
        return False
    return cr.params_match(raw, cp.pmap)


def _attribute(cp: CompiledPolicy, action: int, raw: tuple[int, ...],
              kind: str, expected_verdict: str, tr: TraceResult) -> Attribution:
    pnames = [p.name for p in cp.policy.params]
    # 该 witness 各参数的声明解释值
    values = {p.name: p.interpret(raw[j]) for j, p in enumerate(cp.policy.params)}

    path_dicts = [{"rule_id": n.rule_id, "active": n.active, "matched": n.matched,
                   "flow": n.flow, "verdict": n.verdict,
                   "compile_error": n.compile_error} for n in tr.path]
    path_ids = {n.rule_id: n for n in tr.path}

    covering = [cr.rule.rid for cr in cp.rules
                if _static_covers(cp, cr, action, raw)]

    shadowed_later: list[str] = []
    if tr.verdict == "allow":
        # 意外放行：若终判来自某条 stop allow，而其后有静态覆盖该 trace 的
        # deny 声明未被执行，则构成优先级遮蔽。
        dec_id = tr.deciding_rule
        if dec_id is not None:
            dec_cr = next(cr for cr in cp.rules if cr.rule.rid == dec_id)
            for cr in cp.rules[dec_cr.rule.index + 1:]:
                if (cr.rule.verdict == "deny" and
                        _static_covers(cp, cr, action, raw)):
                    shadowed_later.append(cr.rule.rid)

    earliest_id: str | None = None
    earliest_idx: int | None = None
    reason_code = ""
    reason = ""
    source_span_rule: str | None = None
    cond_eval: list[dict[str, Any]] = []

    if kind == "missing":  # 期望 allow，实际 deny
        if tr.reached_default:
            # 没有任何 active 声明在运行链上命中
            skipped_cover = None
            error_cover = None
            for rid in covering:
                cr = next(cr for cr in cp.rules if cr.rule.rid == rid)
                if cr.rule.check == "skipped":
                    skipped_cover = cr
                    break
                if cr.compile_error is not None:
                    error_cover = cr
            if skipped_cover is not None:
                earliest_id, earliest_idx = skipped_cover.rule.rid, skipped_cover.rule.index
                reason_code = "BRANCH_SKIPPED"
                reason = (f"唯一覆盖该参数范围的声明 {earliest_id} 被标记 check='skipped'，"
                          f"检查在编译期被跳过，运行链无允许分支，trace 回落默认 deny"
                          f"（最小权限）。")
            elif error_cover is not None:
                earliest_id, earliest_idx = error_cover.rule.rid, error_cover.rule.index
                reason_code = "UNCOMPILABLE_BRANCH"
                reason = (f"覆盖该范围的声明 {earliest_id} 含无法解释的转换"
                          f"（MASK_OUT_OF_WIDTH），整条声明不进入决策链，回落默认 deny。")
            else:
                # 编译后谓词不覆盖：检查源码字面量跨度，定位端点转换故障
                span_hit = None
                for cr in cp.rules:
                    if not cr.action_matches(action):
                        continue
                    for p in cp.policy.params:
                        if _source_span_contains(cr, p.name, values[p.name]):
                            span_hit = cr
                            break
                    if span_hit is not None:
                        break
                if span_hit is not None:
                    source_span_rule = span_hit.rule.rid
                    earliest_id, earliest_idx = span_hit.rule.rid, span_hit.rule.index
                    codes = {d.code for d in cp.diags if d.rule_id == earliest_id}
                    if "RANGE_REVERSED" in codes or "LITERAL_WRAP_OVERFLOW" in codes:
                        reason_code = "ENDPOINT_CONVERSION_FAULT"
                        coord_desc = "，".join(f"{pn}={values[pn]}" for pn in pnames)
                        reason = (f"源码区间跨度包含该代表值（参数解释值：{coord_desc}），"
                                  f"但声明 {earliest_id} 的端点按抽象规格绑定后"
                                  f"发生折叠/越界（诊断 {sorted(codes)}），编译谓词为空或错位，"
                                  f"该允许分支实际未覆盖任何 trace，最终回落默认 deny。")
                    else:
                        reason_code = "PREDICATE_MISMATCH"
                        reason = (f"声明 {earliest_id} 的源码跨度覆盖该值，但编译谓词不覆盖；"
                                  f"需核对条件类型与掩码视图宽度。")
                else:
                    # 最后兜底：寻找最早“管辖该动作且条件涉及代表参数”的声明。
                    # 典型情形是掩码视图：编译谓词按规格成立，但掩码派生的窄宽度
                    # 补码/无符号解释使代表落在期望范围之外（宽度变化误写）。
                    gov = None
                    for cr in cp.rules:
                        if not cr.action_matches(action):
                            continue
                        if any(cc.param.name in values for cc in cr.conds):
                            gov = cr
                            break
                    if gov is not None:
                        earliest_id, earliest_idx = gov.rule.rid, gov.rule.index
                        masked_view = any(c.cond.kind == "range" and "mask" in c.cond.raw
                                          for c in gov.conds)
                        for cc in gov.conds:
                            j = cp.pmap[cc.param.name]
                            cond_eval.append({
                                "kind": cc.cond.kind, "param": cc.param.name,
                                "rep_raw_pattern": raw[j],
                                "compiled_match": raw[j] in cc.patterns,
                                "bindings": cc.binds})
                        codes = sorted({d.code for d in cp.diags
                                        if d.rule_id == earliest_id})
                        if masked_view:
                            reason_code = "MASK_VIEW_BOUNDARY_MISMATCH"
                            reason = (
                                f"最早管辖该动作/参数的声明 {earliest_id} 含掩码视图："
                                f"掩码把比较宽度收窄为 mask.bit_length()，代表 {list(raw)} "
                                f"在窄宽度解释下不满足其区间/等值条件（逐条件判定见 "
                                f"cond_evaluation；相关诊断 {codes}）。这正是“掩码后的比较"
                                f"宽度变化”：按原宽坐标书写的期望集合与窄宽度谓词在掩码最高"
                                f"位附近分叉，详见报告第 4 节等价性研究的稳定反例。")
                        else:
                            reason_code = "CONDITION_EXCLUDES_EXPECTED"
                            reason = (
                                f"最早管辖该动作/参数的声明 {earliest_id} 的编译谓词不包含"
                                f"稳定代表 {list(raw)}（逐条件判定见 cond_evaluation）；"
                                f"其等值/区间边界与期望合法范围不一致，trace 回落默认 deny。")
                    else:
                        reason_code = "NO_BRANCH_DEFAULT_DENY"
                        reason = ("没有任何声明（含跳过/不可编译声明）的谓词或源码跨度覆盖该范围："
                                  "允许分支缺失，链结束后按最小权限回落 DEFAULT_FALLBACK_DENY。")
        else:
            # 有 active 命中但终判 deny
            dec_id = tr.deciding_rule
            dec_cr = next((cr for cr in cp.rules if cr.rule.rid == dec_id), None)
            # 最早的命中 deny 声明
            first_deny = next((n for n in tr.path if n.matched and n.active
                               and n.verdict == "deny"), None)
            if first_deny is not None:
                earliest_id = first_deny.rule_id
                earliest_idx = next(cr.rule.index for cr in cp.rules
                                    if cr.rule.rid == earliest_id)
            else:
                earliest_id = dec_id
                earliest_idx = dec_cr.rule.index if dec_cr else None
            reason_code = "WRONG_DENY_DECISION"
            reason = (f"trace 被声明 {tr.deciding_rule} 终判/改写为 deny，"
                      f"但期望集合要求 allow；优先规则或条件边界导致误拒。")
    else:  # extra：期望 deny，实际 allow
        dec_id = tr.deciding_rule
        earliest_id = dec_id
        earliest_idx = next((cr.rule.index for cr in cp.rules if cr.rule.rid == dec_id), None)
        if shadowed_later:
            reason_code = "UNEXPECTED_ALLOW_SHADOWING"
            later_txt = "、".join(f"`{x}`" for x in shadowed_later)
            reason = (f"最早引入差异的是允许声明 {earliest_id}：它在声明顺序上先于本应收敛"
                      f"该范围的 deny 声明 {later_txt}，且 flow='stop' 首命中终判，"
                      f"使后者成为影子规则；实际放行了期望拒绝的参数范围。")
        else:
            reason_code = "UNEXPECTED_ALLOW"
            reason = (f"声明 {earliest_id} 的条件命中并给出 allow，而期望集合将该参数范围"
                      f"列为非法；请核对等值/区间/掩码边界与解释位宽。")

    return Attribution(
        kind=kind, stable_rep=list(raw), expected_verdict=expected_verdict,
        actual_verdict=tr.verdict, earliest_rule_id=earliest_id,
        earliest_rule_index=earliest_idx, reason_code=reason_code, reason=reason,
        deciding_rule_id=tr.deciding_rule, reached_default=tr.reached_default,
        path=path_dicts, covering_rules=covering, source_span_rule=source_span_rule,
        shadowed_later_rules=shadowed_later, cond_evaluation=cond_eval)


# ---- 主入口 ----------------------------------------------------------------
def verify_policy(policy: Policy) -> ScenarioResult:
    cp = compile_policy(policy)
    domain = cp.domain()
    expected_map = expand_expected(cp)

    action_results: list[ActionResult] = []
    # 规则统计（decided 集合以 (action, raw) 为键，避免多动作同模式折叠）
    match_counts = {cr.rule.rid: 0 for cr in cp.rules}
    decided_sets: dict[str, set[tuple[int, tuple[int, ...]]]] = {
        cr.rule.rid: set() for cr in cp.rules}
    default_set: dict[int, set[tuple[int, ...]]] = {a: set() for a in policy.actions}

    # 每个 action 的全量求值
    actual_map: dict[int, set[tuple[int, ...]]] = {}
    trace_records: dict[tuple[int, tuple[int, ...]], TraceResult] = {}
    for action in policy.actions:
        allowed: set[tuple[int, ...]] = set()
        exp = expected_map.get(action, set())
        for raw in domain:
            tr = evaluate_trace(cp, action, raw)
            trace_records[(action, raw)] = tr
            if tr.verdict == "allow":
                allowed.add(raw)
            if tr.deciding_rule is not None:
                decided_sets[tr.deciding_rule].add((action, raw))
            elif tr.reached_default:
                default_set[action].add(raw)
        actual_map[action] = allowed

    # 精确的规则命中计数（全 action 域；action 不匹配不计）
    for cr in cp.rules:
        cnt = 0
        for action in policy.actions:
            for raw in domain:
                if cr.matches(action, raw, cp.pmap):
                    cnt += 1
        match_counts[cr.rule.rid] = cnt

    # 前缀允许数（逐声明编译的轨迹）
    prefix_counts: dict[int, list[int]] = {}
    for action in policy.actions:
        counts = []
        for k in range(len(cp.rules) + 1):
            allowed = 0
            for raw in domain:
                tr = _evaluate_prefix(cp, action, raw, k)
                if tr.verdict == "allow":
                    allowed += 1
            counts.append(allowed)
        prefix_counts[action] = counts

    # 影子规则诊断 + 统计
    rule_stats: list[RuleStat] = []
    shadowed_ids: set[str] = set()
    for cr in cp.rules:
        rid = cr.rule.rid
        decided = len(decided_sets[rid])
        matched = match_counts[rid]
        is_shadowed = (cr.rule.check == "active" and cr.rule.flow == "stop"
                       and matched > 0 and decided == 0 and cr.compile_error is None)
        if is_shadowed:
            shadowed_ids.add(rid)
    # 影子诊断补充到诊断列表（cp.diags 为编译期 tuple）
    extra_diags = list(cp.diags)
    for cr in cp.rules:
        rid = cr.rule.rid
        if rid in shadowed_ids:
            extra_diags.append({
                "code": "RULE_SHADOWED", "severity": "warn", "rule_id": rid,
                "message": f"声明 {rid} 有 {match_counts[rid]} 个 trace 命中，但没有任何 trace "
                           f"由它终判：更早的 stop 声明已首命中冻结这些 trace，"
                           f"该声明在 declaration_order 优先规则下不可达。",
                "detail": {"match_count": match_counts[rid], "decided_count": 0}})
        rule_stats.append(RuleStat(
            rule_id=rid, index=cr.rule.index, check=cr.rule.check, flow=cr.rule.flow,
            verdict=cr.rule.verdict, match_count=match_counts[rid],
            decided_count=len(decided_sets[rid]), shadowed=rid in shadowed_ids,
            note=cr.rule.note,
            decided_traces=[[a, list(r)] for (a, r) in sorted(decided_sets[rid])]))

    # 逐 action 差异与归因
    any_mismatch = False
    for action in policy.actions:
        actual = actual_map[action]
        expected = expected_map.get(action, set())
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        discs: list[Discrepancy] = []
        for kind, traces_sorted, exp_verdict in (
                ("missing", missing, "allow"), ("extra", extra, "deny")):
            if not traces_sorted:
                continue
            any_mismatch = True
            rep = spec.stable_min(traces_sorted)  # 字典序最小 -> 稳定代表
            tr = trace_records[(action, rep)]
            attr = _attribute(cp, action, rep, kind, exp_verdict, tr)
            discs.append(Discrepancy(
                kind=kind, action=action, count=len(traces_sorted),
                traces=[list(t) for t in traces_sorted], stable_rep=list(rep),
                value_ranges=_project_ranges(traces_sorted, cp, coord="value"),
                raw_ranges=_project_ranges(traces_sorted, cp, coord="raw"),
                attribution=attr))
        ar = ActionResult(
            action=action,
            actual_allowed=[list(t) for t in sorted(actual)],
            expected_allowed=[list(t) for t in sorted(expected)],
            actual_count=len(actual), expected_count=len(expected),
            actual_value_ranges=_project_ranges(actual, cp, coord="value"),
            expected_value_ranges=_project_ranges(expected, cp, coord="value"),
            actual_raw_ranges=_project_ranges(actual, cp, coord="raw"),
            discrepancies=discs)
        action_results.append(ar)

    param_info = [{"name": p.name, "width": p.width, "signedness": p.kind,
                   "interpretation_cn": spec.KIND_CN[p.kind],
                   "domain_bounds": list(spec.domain_bounds(p.kind, p.width)),
                   "pattern_count": p.n_patterns} for p in policy.params]
    diag_dicts = [d.to_dict() if hasattr(d, "to_dict") else d for d in extra_diags]

    return ScenarioResult(
        pid=policy.pid, title=policy.title, brief=policy.brief,
        spec_version=spec.SPEC_VERSION, param_info=param_info,
        diags=diag_dicts, actions=action_results, rule_stats=rule_stats,
        prefix_allowed_counts=prefix_counts,
        status="MISMATCH" if any_mismatch else "MATCH", tags=policy.tags)


def _evaluate_prefix(cp: CompiledPolicy, action: int, raw: tuple[int, ...],
                     k: int) -> TraceResult:
    """只编译/执行前 k 条声明的链（用于前缀轨迹）。"""
    sub = CompiledPolicy(policy=cp.policy, pmap=cp.pmap, rules=cp.rules[:k],
                         diags=cp.diags)
    return evaluate_trace(sub, action, raw)
