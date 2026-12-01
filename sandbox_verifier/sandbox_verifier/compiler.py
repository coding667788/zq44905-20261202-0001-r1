# -*- coding: utf-8 -*-
"""
编译器：把声明按 ASPS-v1 编译为可精确枚举的谓词集合与决策链。

与 independent_checker.py 的区别：本模块是“规格实现”，负责绑定诊断、
掩码视图宽度推导、静态覆盖分析与归因所需的全部编译产物；
独立检查器用另一套直接位运算从头重算，不调用本模块的谓词代码。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import spec
from .model import Policy, ParamSpec, Rule, Condition, ExpectedRect


# ---- 诊断 ------------------------------------------------------------------
@dataclass(frozen=True)
class Diag:
    code: str
    severity: str          # error | warn | info
    rule_id: str | None
    message: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "severity": self.severity,
                "rule_id": self.rule_id, "message": self.message,
                "detail": self.detail}


# ---- 编译产物 --------------------------------------------------------------
@dataclass
class CompiledCond:
    cond: Condition
    param: ParamSpec
    patterns: frozenset[int]          # 该条件在目标参数 w 位原始模式域上的满足集
    binds: list[dict[str, Any]]       # 端点/字面量绑定记录
    diag_codes: list[str]


@dataclass
class CompiledRule:
    rule: Rule
    conds: tuple[CompiledCond, ...]
    match_by_param: dict[str, frozenset[int]]   # 同参数多条件 AND 后的模式集
    compile_error: str | None = None

    def action_matches(self, action: int) -> bool:
        return self.rule.action_match is None or action in self.rule.action_match

    def params_match(self, raw: tuple[int, ...], pmap: dict[str, int]) -> bool:
        """raw 顺序与 policy.params 一致；pmap: 参数名 -> 元组下标。"""
        for c in self.conds:
            idx = pmap[c.param.name]
            if raw[idx] not in c.patterns:
                return False
        return True

    def matches(self, action: int, raw: tuple[int, ...],
                pmap: dict[str, int]) -> bool:
        if self.compile_error is not None:
            return False
        return self.action_matches(action) and self.params_match(raw, pmap)


@dataclass
class CompiledPolicy:
    policy: Policy
    pmap: dict[str, int]
    rules: tuple[CompiledRule, ...]
    diags: tuple[Diag, ...]

    def domain(self) -> list[tuple[int, ...]]:
        """全部参数原始模式组合（正式上限 2^8 * 2^8 = 65536）。"""
        import itertools
        ranges = [range(p.n_patterns) for p in self.policy.params]
        return list(itertools.product(*ranges))


# ---- 条件编译（规格的直接集合语义） -----------------------------------------
def _compile_eq(cd: Condition, p: ParamSpec, diags: list[Diag], rid: str) -> CompiledCond:
    c = int(cd.raw["value"])
    b = spec.bind_literal(c, p.width, p.kind)
    codes = [b.code] if b.overflow else []
    if b.overflow:
        diags.append(Diag("LITERAL_WRAP_OVERFLOW", "warn", rid,
                          f"等值字面量 {c} 不在 {p.name} 的{spec.KIND_CN[p.kind]} "
                          f"{p.width} 位可表示域 [{spec.domain_bounds(p.kind, p.width)[0]},"
                          f"{spec.domain_bounds(p.kind, p.width)[1]}]；按规格折叠为模式 "
                          f"0x{b.pattern:0{ (p.width+3)//4 }X}，解释值 {b.value} 后比较。",
                          {"literal": c, "pattern": b.pattern, "bound_value": b.value,
                           "width": p.width, "kind": p.kind}))
    return CompiledCond(cond=cd, param=p, patterns=frozenset({b.pattern}),
                        binds=[{"literal": c, **b.__dict__}], diag_codes=codes)


def _compile_range(cd: Condition, p: ParamSpec, diags: list[Diag], rid: str) -> CompiledCond:
    lo_c, hi_c = int(cd.raw["lo"]), int(cd.raw["hi"])
    mask = cd.raw.get("mask")
    binds: list[dict[str, Any]] = []
    codes: list[str] = []

    if mask is not None:
        mask = int(mask)
        if mask < 0 or mask >= (1 << p.width):
            diags.append(Diag("MASK_OUT_OF_WIDTH", "error", rid,
                              f"掩码 0x{mask:X} 超出参数 {p.name} 的 {p.width} 位原始位域；"
                              f"该声明无法按规格解释，编译为不匹配。",
                              {"mask": mask, "width": p.width}))
            return CompiledCond(cond=cd, param=p, patterns=frozenset(),
                                binds=binds, diag_codes=["MASK_OUT_OF_WIDTH"])
        cw = spec.mask_view_width(mask)
        ck = str(cd.raw.get("view_signed", p.kind))
        b_lo = spec.bind_literal(lo_c, cw, ck)
        b_hi = spec.bind_literal(hi_c, cw, ck)
        view_note = (f"掩码 0x{mask:X} 派生比较宽度 cw={cw}，比较解释={spec.KIND_CN[ck]}")
        detail_view = {"mask": mask, "cmp_width": cw, "cmp_kind": ck,
                       "raw_width": p.width, "raw_kind": p.kind}
    else:
        cw, ck = p.width, p.kind
        b_lo = spec.bind_literal(lo_c, cw, ck)
        b_hi = spec.bind_literal(hi_c, cw, ck)
        view_note = f"比较宽度 cw={cw}，比较解释={spec.KIND_CN[ck]}（继承参数原始解释）"
        detail_view = {"mask": None, "cmp_width": cw, "cmp_kind": ck,
                       "raw_width": p.width, "raw_kind": p.kind}

    for b, endpoint in ((b_lo, "lo"), (b_hi, "hi")):
        binds.append({"endpoint": endpoint, "literal": b.raw, **b.__dict__})
        if b.overflow:
            codes.append("LITERAL_WRAP_OVERFLOW")
            lo_dom, hi_dom = spec.domain_bounds(ck, cw)
            diags.append(Diag("LITERAL_WRAP_OVERFLOW", "warn", rid,
                              f"区间端点 {endpoint}={b.raw} 超出 {ck}({spec.KIND_CN[ck]}) "
                              f"{cw} 位域 [{lo_dom},{hi_dom}]；折叠为模式 "
                              f"{b.pattern} 后解释为 {b.value}。",
                              {"endpoint": endpoint, "literal": b.raw,
                               "pattern": b.pattern, "bound_value": b.value,
                               **detail_view}))

    L, H = b_lo.value, b_hi.value
    patterns: set[int] = set()
    if L <= H:
        for r in range(p.n_patterns):
            q = (r & mask) if mask is not None else r
            v = spec.interpret(q, ck, cw)
            if L <= v <= H:
                patterns.add(r)
    else:
        codes.append("RANGE_REVERSED")
        diags.append(Diag("RANGE_REVERSED", "warn", rid,
                          f"区间端点按规格绑定后 L={L} > H={H}（源写法 [{lo_c},{hi_c}]；"
                          f"{view_note}）。规格规定闭区间不环绕，该条件为空集——"
                          f"通常意味着端点越过补码/折叠边界。",
                          {"source_lo": lo_c, "source_hi": hi_c,
                           "bound_lo": L, "bound_hi": H, **detail_view}))

    if mask is not None:
        before = p.n_patterns
        diags.append(Diag("MASK_WIDTH_VIEW", "info", rid,
                          f"区间条件经过掩码视图：{view_note}；"
                          f"满足模式 {len(patterns)}/{before}。"
                          f"若沿用原 {p.width} 位{spec.KIND_CN[p.kind]}宽度比较，"
                          f"边界语义可能不同（见等价性研究）。",
                          {"satisfying": len(patterns), "total": before, **detail_view,
                           "bound_lo": L, "bound_hi": H}))
    return CompiledCond(cond=cd, param=p, patterns=frozenset(patterns),
                        binds=binds, diag_codes=codes)


def _compile_mask(cd: Condition, p: ParamSpec, diags: list[Diag], rid: str) -> CompiledCond:
    m = int(cd.raw["mask"])
    e = int(cd.raw["expect"])
    codes: list[str] = []
    if m < 0 or m >= (1 << p.width):
        diags.append(Diag("MASK_OUT_OF_WIDTH", "error", rid,
                          f"位掩码 0x{m:X} 超出参数 {p.name} 的 {p.width} 位域；"
                          f"该声明无法按规格解释，编译为不匹配。",
                          {"mask": m, "width": p.width}))
        return CompiledCond(cond=cd, param=p, patterns=frozenset(),
                            binds=[], diag_codes=["MASK_OUT_OF_WIDTH"])
    if e < 0 or e >= (1 << p.width):
        # expect 也折叠到 w 位（掩码等值只看 m 选中的位），但给出诊断
        e_folded = e % (1 << p.width)
        codes.append("EXPECT_FOLDED")
        diags.append(Diag("LITERAL_WRAP_OVERFLOW", "warn", rid,
                          f"mask.expect={e} 超出 {p.width} 位模式域；折叠为 0x{e_folded:X} "
                          f"后仅比较掩码 0x{m:X} 选中的位。",
                          {"literal": e, "folded": e_folded, "mask": m}))
        e = e_folded
    if e & ~m:
        diags.append(Diag("MASK_EXPECT_IGNORED_BITS", "info", rid,
                          f"mask.expect=0x{e:X} 中存在掩码 0x{m:X} 未选中的位 "
                          f"(0x{(e & ~m):X})；这些位不参与比较，已按 (r&m)==(e&m) 处理。",
                          {"mask": m, "expect": e, "ignored": e & ~m}))
    em = e & m
    patterns = frozenset(r for r in range(p.n_patterns) if (r & m) == em)
    return CompiledCond(cond=cd, param=p, patterns=patterns,
                        binds=[{"mask": m, "expect": e, "expected_selected": em}],
                        diag_codes=codes)


def compile_policy(policy: Policy) -> CompiledPolicy:
    diags: list[Diag] = []
    pmap = {p.name: i for i, p in enumerate(policy.params)}
    compiled_rules: list[CompiledRule] = []

    for rule in policy.rules:
        if rule.check == "skipped":
            diags.append(Diag("SKIPPED_CHECK", "info", rule.rid,
                              f"声明 {rule.rid} 被标记 check='skipped'：编译期跳过该检查，"
                              f"运行链不产生判定；其谓词仍用于静态覆盖分析。",
                              {"flow": rule.flow, "verdict": rule.verdict,
                               "conds": [c.raw for c in rule.conds]}))
        ccs: list[CompiledCond] = []
        error: str | None = None
        for cd in rule.conds:
            p = policy.params[pmap[cd.param]]
            if cd.kind == "eq":
                cc = _compile_eq(cd, p, diags, rule.rid)
            elif cd.kind == "range":
                cc = _compile_range(cd, p, diags, rule.rid)
            else:
                cc = _compile_mask(cd, p, diags, rule.rid)
            ccs.append(cc)
            if "MASK_OUT_OF_WIDTH" in cc.diag_codes:
                error = "MASK_OUT_OF_WIDTH"
        by_param: dict[str, frozenset[int]] = {}
        for cc in ccs:
            cur = by_param.get(cc.param.name, frozenset(range(cc.param.n_patterns)))
            by_param[cc.param.name] = cur & cc.patterns
        if error is not None:
            diags.append(Diag("RULE_UNCOMPILABLE", "error", rule.rid,
                              f"声明 {rule.rid} 含不可解释转换（{error}），整条声明不进入决策链；"
                              f"其覆盖范围按空处理，相关 trace 回落默认 deny。",
                              {"error": error}))
        compiled_rules.append(CompiledRule(rule=rule, conds=tuple(ccs),
                                           match_by_param=by_param, compile_error=error))

    # 影子规则检测：在全量域上求每条 active 规则“在它之前没有被 stop 冻结”时
    # 实际能决定的 trace 集合（由 verifier 的统计回填 decided 集合；这里先给静态提示）。
    return CompiledPolicy(policy=policy, pmap=pmap, rules=tuple(compiled_rules),
                          diags=tuple(diags))


# ---- 单 trace 链求值 --------------------------------------------------------
@dataclass
class PathNode:
    rule_id: str
    active: bool
    matched: bool
    flow: str
    verdict: str | None
    compile_error: str | None


@dataclass
class TraceResult:
    action: int
    raw: tuple[int, ...]
    verdict: str                 # allow | deny
    deciding_rule: str | None    # None 表示 DEFAULT_FALLBACK_DENY
    reached_default: bool
    path: tuple[PathNode, ...]


def evaluate_trace(cp: CompiledPolicy, action: int, raw: tuple[int, ...]) -> TraceResult:
    """按 §7 顺序链语义求值一条具体 trace，返回完整决策路径（用于归因）。"""
    current = "deny"              # 最小权限初始回落
    deciding: str | None = None
    reached_default = True
    path: list[PathNode] = []
    for cr in cp.rules:
        r = cr.rule
        matched = cr.matches(action, raw, cp.pmap)
        node = PathNode(rule_id=r.rid, active=(r.check == "active"),
                        matched=matched, flow=r.flow, verdict=r.verdict,
                        compile_error=cr.compile_error)
        path.append(node)
        if r.check != "active" or cr.compile_error is not None:
            continue
        if matched:
            reached_default = False
            current = r.verdict  # type: ignore[assignment]
            deciding = r.rid
            if r.flow == "stop":
                break
    return TraceResult(action=action, raw=raw, verdict=current,
                       deciding_rule=deciding if not reached_default or deciding else None,
                       reached_default=reached_default, path=tuple(path))


# ---- 期望集合展开 -----------------------------------------------------------
def expand_expected(cp: CompiledPolicy) -> dict[int, set[tuple[int, ...]]]:
    """把 ExpectedRect（解释坐标或原始模式坐标的矩形并）展开为原始模式元组集合。"""
    out: dict[int, set[tuple[int, ...]]] = {a: set() for a in cp.policy.actions}
    for er in cp.policy.expected:
        if er.action not in out:
            out[er.action] = set()
        # 每个参数的允许模式集合
        per_param: list[frozenset[int]] = []
        for p in cp.policy.params:
            cell = er.intervals.get(p.name)
            if cell is None:  # "*"
                per_param.append(frozenset(range(p.n_patterns)))
                continue
            lo, hi = cell
            pats: set[int] = set()
            for r in range(p.n_patterns):
                coord = r if er.coord == "raw" else p.interpret(r)
                if lo <= coord <= hi:
                    pats.add(r)
            per_param.append(frozenset(pats))
        import itertools
        for combo in itertools.product(*per_param):
            out[er.action].add(tuple(combo))
    return out
