# -*- coding: utf-8 -*-
"""
输入模型与硬限制校验。

输入是脚本内的合成声明（见 scenarios.py），结构为普通 dict：

  Policy = {
    "id": str, "title": str, "brief": str,
    "params": [{"name": "p0", "width": 4, "signedness": "s"}, ...],  # 1..2 个
    "actions": [0x21, ...],          # 本次要逐动作核验的抽象动作编号
    "priority": "declaration_order", # 优先规则（目前规格定义的链语义）
    "rules": [Declaration, ...],     # 最多 10 条
    "expected": [ExpectedAction, ...],
  }

  Declaration = {
    "id": "D1",
    "action": 0x21 | "*" | [0x21, 0x22],
    "check": "active" | "skipped",   # 跳过检查的声明
    "flow": "stop" | "continue",      # 继续检查 / 终判
    "verdict": "allow" | "deny",     # active 时必填
    "conds": [Condition, ...],        # AND；只有 eq / range / mask 三种
    "note": "可选说明",
  }

  Condition =
    {"kind": "eq",    "param": "p0", "value": int}
    {"kind": "range", "param": "p0", "lo": int, "hi": int,
                     "mask": int? , "view_signed": "u"|"s"?}
    {"kind": "mask",  "param": "p0", "mask": int, "expect": int}

  ExpectedAction = {"action": int, "rects": [Rect, ...]}
  Rect = {"p0": [lo, hi] | "*", "p1": [lo, hi] | "*"}   # 矩形的并集
         # 区间坐标默认为该参数“声明解释”下的整数值；
         # 可加 "coord": "raw" 表示按原始模式整数给定期望。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import spec


class LimitError(ValueError):
    """超过任务硬限制（规则数/参数数/位宽）。"""


class InputError(ValueError):
    """输入结构本身无法解释（缺字段、未知条件类型等）。"""


@dataclass(frozen=True)
class ParamSpec:
    name: str
    width: int
    kind: str  # "u" | "s"

    @property
    def n_patterns(self) -> int:
        return 1 << self.width

    def interpret(self, r: int) -> int:
        return spec.interpret(r, self.kind, self.width)


@dataclass(frozen=True)
class Condition:
    raw: dict[str, Any]
    kind: str
    param: str


@dataclass(frozen=True)
class Rule:
    index: int
    rid: str
    action_match: frozenset[int] | None   # None 表示 "*"
    check: str                             # active | skipped
    flow: str                              # stop | continue
    verdict: str | None                   # allow | deny | None(skipped)
    conds: tuple[Condition, ...]
    note: str = ""
    raw: dict[str, Any] = field(default_factory=dict, compare=False)


@dataclass(frozen=True)
class ExpectedRect:
    action: int
    coord: str                             # "value" | "raw"
    intervals: dict[str, tuple[int, int] | None]  # param -> [lo,hi] or "*"


@dataclass(frozen=True)
class Policy:
    pid: str
    title: str
    brief: str
    params: tuple[ParamSpec, ...]
    actions: tuple[int, ...]
    priority: str
    rules: tuple[Rule, ...]
    expected: tuple[ExpectedRect, ...]
    tags: tuple[str, ...] = ()


def _as_int(x: Any, what: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int):
        raise InputError(f"{what} 必须是整数，收到 {x!r}")
    return x


def parse_policy(d: dict[str, Any], *, differential: bool = False) -> Policy:
    if not isinstance(d, dict):
        raise InputError("策略输入必须是 dict")
    pid = str(d.get("id", "<unnamed>"))

    # ---- 参数与硬限制 -----------------------------------------------------
    pds = d.get("params")
    if not isinstance(pds, list) or not (1 <= len(pds) <= spec.MAX_PARAMS):
        raise LimitError(f"[{pid}] 参数数量必须为 1..{spec.MAX_PARAMS}，收到 {pds!r}")
    params: list[ParamSpec] = []
    names: set[str] = set()
    for pd in pds:
        name = str(pd["name"])
        if name in names:
            raise InputError(f"[{pid}] 参数名重复: {name}")
        names.add(name)
        w = _as_int(pd.get("width"), f"[{pid}] 参数 {name}.width")
        try:
            spec.check_width(w, differential=differential)
        except spec.SpecError as e:
            raise LimitError(f"[{pid}] {e}") from e
        kind = str(pd.get("signedness", "u"))
        if kind not in spec.KINDS:
            raise InputError(f"[{pid}] 参数 {name}.signedness 只能是 'u'/'s'，收到 {kind!r}")
        params.append(ParamSpec(name=name, width=w, kind=kind))
    pmap = {p.name: p for p in params}

    actions = tuple(_as_int(a, f"[{pid}] action") for a in d.get("actions", []))
    if not actions:
        raise InputError(f"[{pid}] actions 至少需要一个合成动作编号")

    priority = str(d.get("priority", "declaration_order"))
    if priority != "declaration_order":
        raise InputError(f"[{pid}] 本规格只定义 priority='declaration_order'，收到 {priority!r}")

    # ---- 规则 -------------------------------------------------------------
    rds = d.get("rules")
    if not isinstance(rds, list) or not rds:
        raise InputError(f"[{pid}] rules 必须是非空列表")
    if len(rds) > spec.MAX_RULES:
        raise LimitError(f"[{pid}] 规则数 {len(rds)} 超过正式上限 {spec.MAX_RULES}")
    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for i, rd in enumerate(rds):
        rid = str(rd.get("id", f"D{i+1}"))
        if rid in seen_ids:
            raise InputError(f"[{pid}] 规则 id 重复: {rid}")
        seen_ids.add(rid)

        am = rd.get("action", "*")
        if am == "*":
            action_match = None
        elif isinstance(am, int) and not isinstance(am, bool):
            action_match = frozenset({am})
        elif isinstance(am, list) and all(isinstance(x, int) and not isinstance(x, bool) for x in am):
            action_match = frozenset(am)
        else:
            raise InputError(f"[{pid}/{rid}] action 必须是整数、'*' 或整数列表")

        check = str(rd.get("check", "active"))
        if check not in ("active", "skipped"):
            raise InputError(f"[{pid}/{rid}] check 只能是 active/skipped，收到 {check!r}")
        flow = str(rd.get("flow", "stop"))
        if flow not in ("stop", "continue"):
            raise InputError(f"[{pid}/{rid}] flow 只能是 stop/continue，收到 {flow!r}")
        verdict = rd.get("verdict")
        if check == "active":
            if verdict not in ("allow", "deny"):
                raise InputError(f"[{pid}/{rid}] active 声明必须有 verdict=allow/deny")
            verdict = str(verdict)
        else:
            verdict = None

        cds = rd.get("conds", [])
        if not isinstance(cds, list) or not cds:
            raise InputError(f"[{pid}/{rid}] conds 必须是非空列表（只有等值/区间/掩码）")
        conds: list[Condition] = []
        for cd in cds:
            kind = str(cd.get("kind"))
            pname = str(cd.get("param"))
            if pname not in pmap:
                raise InputError(f"[{pid}/{rid}] 条件引用了未声明参数 {pname!r}")
            if kind == "eq":
                _as_int(cd.get("value"), f"[{pid}/{rid}] eq.value")
            elif kind == "range":
                _as_int(cd.get("lo"), f"[{pid}/{rid}] range.lo")
                _as_int(cd.get("hi"), f"[{pid}/{rid}] range.hi")
                if "mask" in cd:
                    _as_int(cd["mask"], f"[{pid}/{rid}] range.mask")
                if "view_signed" in cd and str(cd["view_signed"]) not in spec.KINDS:
                    raise InputError(f"[{pid}/{rid}] view_signed 只能 u/s")
            elif kind == "mask":
                _as_int(cd.get("mask"), f"[{pid}/{rid}] mask.mask")
                _as_int(cd.get("expect"), f"[{pid}/{rid}] mask.expect")
            else:
                raise InputError(
                    f"[{pid}/{rid}] 未知条件类型 {kind!r}；只支持 eq/range/mask")
            conds.append(Condition(raw=dict(cd), kind=kind, param=pname))

        rules.append(Rule(index=i, rid=rid, action_match=action_match,
                          check=check, flow=flow, verdict=verdict,
                          conds=tuple(conds), note=str(rd.get("note", "")),
                          raw=dict(rd)))

    # ---- 期望集合 ---------------------------------------------------------
    eds = d.get("expected", [])
    if not isinstance(eds, list):
        raise InputError(f"[{pid}] expected 必须是列表")
    expected: list[ExpectedRect] = []
    for ed in eds:
        act = _as_int(ed.get("action"), f"[{pid}] expected.action")
        rects = ed.get("rects", [])
        if not isinstance(rects, list) or not rects:
            raise InputError(f"[{pid}] expected[{act}] 需要非空 rects")
        coord = str(ed.get("coord", "value"))
        if coord not in ("value", "raw"):
            raise InputError(f"[{pid}] expected.coord 只能是 value/raw")
        for rect in rects:
            intervals: dict[str, tuple[int, int] | None] = {}
            for p in params:
                cell = rect.get(p.name, "*")
                if cell == "*":
                    intervals[p.name] = None
                elif isinstance(cell, (list, tuple)) and len(cell) == 2:
                    lo, hi = _as_int(cell[0], f"[{pid}] rect {p.name}.lo"), \
                             _as_int(cell[1], f"[{pid}] rect {p.name}.hi")
                    intervals[p.name] = (lo, hi)
                else:
                    raise InputError(f"[{pid}] rect.{p.name} 必须是 [lo,hi] 或 '*'")
            expected.append(ExpectedRect(action=act, coord=coord, intervals=intervals))

    return Policy(pid=pid, title=str(d.get("title", pid)),
                  brief=str(d.get("brief", "")), params=params,
                  actions=actions, priority=priority, rules=tuple(rules),
                  expected=tuple(expected), tags=tuple(d.get("tags", ())))
