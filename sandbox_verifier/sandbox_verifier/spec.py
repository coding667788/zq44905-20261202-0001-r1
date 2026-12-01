# -*- coding: utf-8 -*-
"""
抽象规格核心 (Abstract Sandbox Policy Specification, ASPS v1).

本模块只定义“教学沙箱”的整数语义，不接触任何真实系统调用：

  §1 位宽与原始模式
      每个短整数参数有位宽 w (正式核验 1..8；独立对拍只使用 1..4)。
      公开枚举域是全部 w 位原始位模式 r ∈ [0, 2^w)。

  §2 原始位解释
      kind="u"  无符号:        V_u(r, w) = r
      kind="s"  二进制补码:    V_s(r, w) = r - 2^w  (当 r >= 2^(w-1))，否则 r

  §3 字面量绑定（比较 / 端点转换）
      条件里的整数字面量 c（可以为负、可以超出位宽）按两步绑定：
        (a) 折叠:  p = c mod 2^w  (Python 取模为非负余数，等价截断)
        (b) 解释:  v = V_kind(p, w)
      若 c 不在该解释域 [lo(kind,w), hi(kind,w)] 内，记 LITERAL_WRAP_OVERFLOW，
      但绑定仍然是“可解释”的——规格明确规定按折叠结果参与比较。
      注意：等值条件在折叠后就是模式相等，与 kind 无关。

  §4 区间端点运算
      range 条件给定闭区间 [lo, hi]。两个端点分别按 §3 在“比较宽度 cw”和
      “比较有符号性 ck”下绑定，得到 L, H（已解释的整数）。
      谓词为普通整数序: L <= V_ck,cw(q) <= H。
      若 L > H，区间为空（不做环绕），记 RANGE_REVERSED。

  §5 位掩码与掩码后的比较宽度变化
      mask 条件: (r & m) == (e & m)。
      range 条件可带 mask m，表示先取 q = r & m 再做区间比较。
      掩码视图的比较宽度由规格固定为 cw = max(1, m.bit_length())
      （掩码最高置位位的位置 + 1；稀疏掩码同样成立，因为 m 在 cw 以上没有位）。
      比较有符号性 ck 默认继承参数原始 kind，也可由条件显式 view_signed 覆盖。
      这就是“掩码后的比较宽度变化”：同一组掩码位在 cw 位解释与原 w 位解释下，
      序关系可能不同（见 independent_checker.equivalence_study）。

  §6 符号扩展
      sext(v, from_w, to_w): 把 from_w 位补码值符号扩展到 to_w 位
      (to_w >= from_w)。规格中用于独立检查器与等价性实验。

  §7 控制流（声明链）
      声明按书写顺序组成决策链；每条声明:
        check="active" (默认) | "skipped"  —— 跳过该检查（编译期不执行，
          但其谓词仍参与静态覆盖分析并记 SKIPPED_CHECK）。
        flow="stop" (默认) | "continue"   —— 命中后 stop 立即终判；
          continue 记录本次判定并继续，后续命中可覆盖。
        verdict="allow"|"deny"           —— 仅 active 声明需要。
      每条 trace 的初始判定为 deny（最小权限默认回落 DEFAULT_FALLBACK_DENY）；
      链结束时未被任何 active 命中改写，则最终为 deny。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

SPEC_VERSION = "ASPS-v1.0"

# ---- 任务硬限制 -----------------------------------------------------------
MAX_RULES = 10
MAX_PARAMS = 2
WIDTH_MAX_FORMAL = 8
WIDTH_MAX_DIFF = 4

KINDS = ("u", "s")
KIND_CN = {"u": "无符号", "s": "补码"}


class SpecError(ValueError):
    """抽象规格层面的不可解释输入（位宽/掩码/枚举非法等）。"""


# ---- §1/§2 位模式与解释 ---------------------------------------------------
def width_mask(w: int) -> int:
    return (1 << w) - 1


def check_width(w: int, *, differential: bool = False) -> None:
    cap = WIDTH_MAX_DIFF if differential else WIDTH_MAX_FORMAL
    if not isinstance(w, int) or isinstance(w, bool) or not (1 <= w <= cap):
        raise SpecError(f"位宽必须是 1..{cap} 的整数，收到 {w!r}")


def domain_bounds(kind: str, w: int) -> tuple[int, int]:
    """返回该解释下可表示整数区间 [lo, hi]。"""
    if kind == "u":
        return 0, (1 << w) - 1
    if kind == "s":
        return -(1 << (w - 1)), (1 << (w - 1)) - 1
    raise SpecError(f"未知原始位解释 kind={kind!r}，只支持 'u'/'s'")


def interpret(pattern: int, kind: str, w: int) -> int:
    """§2 把 w 位原始模式解释为整数。pattern 必须在 [0,2^w)。"""
    if not (0 <= pattern < (1 << w)):
        raise SpecError(f"模式 {pattern} 超出 {w} 位域")
    if kind == "u":
        return pattern
    if kind == "s":
        return pattern - (1 << w) if (pattern & (1 << (w - 1))) else pattern
    raise SpecError(f"未知 kind={kind!r}")


def wrap_pattern(c: int, w: int) -> int:
    """§3(a) 字面量折叠为 w 位模式: c mod 2^w（非负余数）。"""
    if not isinstance(c, int) or isinstance(c, bool):
        raise SpecError(f"字面量必须是整数，收到 {c!r}")
    return c % (1 << w)


def sign_extend(v: int, from_w: int, to_w: int) -> int:
    """§6 把 from_w 位补码整数 v 符号扩展到 to_w 位（v 已为解释后的整数）。"""
    if to_w < from_w:
        raise SpecError("符号扩展要求 to_w >= from_w")
    lo, hi = domain_bounds("s", from_w)
    if not (lo <= v <= hi):
        raise SpecError(f"符号扩展输入 {v} 不在 {from_w} 位补码域 [{lo},{hi}]")
    if v < 0:
        return v - ((1 << to_w) - (1 << from_w))
    return v


@dataclass(frozen=True)
class BoundLiteral:
    """一个字面量按 §3 绑定后的结果。"""
    raw: int          # 原始字面量
    width: int        # 绑定使用的比较宽度
    kind: str         # 绑定使用的比较有符号性
    pattern: int      # 折叠后的位模式
    value: int        # 解释后的比较值
    overflow: bool    # 字面量是否落在该解释可表示域之外（发生折叠）

    @property
    def code(self) -> str | None:
        return "LITERAL_WRAP_OVERFLOW" if self.overflow else None


def bind_literal(c: int, w: int, kind: str) -> BoundLiteral:
    """§3 两步绑定。"""
    p = wrap_pattern(c, w)
    v = interpret(p, kind, w)
    lo, hi = domain_bounds(kind, w)
    return BoundLiteral(raw=c, width=w, kind=kind, pattern=p, value=v,
                        overflow=(c < lo or c > hi))


# ---- §5 掩码视图 -----------------------------------------------------------
def mask_view_width(mask: int) -> int:
    """掩码派生比较宽度 cw = max(1, bit_length(mask))。"""
    if not isinstance(mask, int) or isinstance(mask, bool) or mask < 0:
        raise SpecError(f"掩码必须是非负整数，收到 {mask!r}")
    return max(1, mask.bit_length())


def masked_value(r: int, mask: int) -> int:
    return r & mask


# ---- 集合/区间渲染工具 -----------------------------------------------------
def merge_intervals(values: Iterable[int]) -> list[tuple[int, int]]:
    """把整数集合合并为闭区间列表（相邻整数合并），结果按起点排序。"""
    vals = sorted(set(values))
    if not vals:
        return []
    out: list[tuple[int, int]] = []
    lo = hi = vals[0]
    for v in vals[1:]:
        if v == hi + 1:
            hi = v
        else:
            out.append((lo, hi))
            lo = hi = v
    out.append((lo, hi))
    return out


def fmt_intervals(ivs: Sequence[tuple[int, int]]) -> str:
    """区间列表的紧凑中文/数学写法，如 [-8,-2] ∪ [0,6]；空集写 ∅。"""
    if not ivs:
        return "∅"
    parts = []
    for lo, hi in ivs:
        parts.append(f"[{lo},{hi}]" if lo != hi else f"{{{lo}}}")
    return " ∪ ".join(parts)


def fmt_pattern_intervals(patterns: Iterable[int], w: int) -> str:
    ivs = merge_intervals(patterns)
    return fmt_intervals(ivs) + f"（{w}位模式）"


def stable_min(items: Iterable[tuple]) -> tuple | None:
    """稳定代表：字典序最小的元素（确定性，不依赖集合哈希顺序）。"""
    items = list(items)
    return min(items) if items else None
