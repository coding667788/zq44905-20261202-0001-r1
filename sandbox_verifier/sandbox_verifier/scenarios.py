# -*- coding: utf-8 -*-
"""
合成输入（任务要求：输入用脚本内的合成编号和整数）。

每个场景是一份完整策略 dict：参数位宽/原始解释、动作编号、声明链
（active/skipped + stop/continue）、期望允许合法集合（矩形并）与植入的
教学边界问题标签。核验器不读取任何真实系统调用或外部数据。

动作编号为合成抽象编号：
  0x21 ACT_TC4   补码临界（4 位，端点折叠越界）
  0x22 ACT_MASK8 掩码后比较宽度变化（8 位形式场景）
  0x23 ACT_MASK4 掩码宽度变化（4 位，供独立检查器对拍）
  0x30 ACT_FORK  分支声明被跳过
  0x31 ACT_BARE  分支完全缺失
  0x40 ACT_PRIO  优先顺序/影子规则
  0x50 ACT_BASE  双参数正确基线
  0x60 ACT_BADMASK 不可解释掩码
"""
from __future__ import annotations

from sandbox_verifier import spec


# ---------------------------------------------------------------------------
# 期望集合构造辅助：把“按位意图”翻译成声明解释坐标下的区间矩形并
# （仅用于生成合成期望；生成过程透明，报告中同时给出手写意图说明）
# ---------------------------------------------------------------------------
def _rects_for_raw_predicate(param_name: str, w: int, kind: str,
                             pred) -> list[dict[str, object]]:
    """对某个参数枚举解释整数坐标 v∈域，保留 pred(raw_pattern) 为真的值，
    合并相邻整数为闭区间，输出期望 rect 列表。"""
    ivs: list[tuple[int, int]] = []
    lo_v, hi_v = spec.domain_bounds(kind, w)
    cur_lo = None
    prev = None
    for v in range(lo_v, hi_v + 1):
        r = v % (1 << w)          # 解释值 -> 原始模式（与规格同一映射的逆枚举）
        if pred(r):
            if cur_lo is None:
                cur_lo = prev = v
            elif v == prev + 1:
                prev = v
            else:
                ivs.append((cur_lo, prev))
                cur_lo = prev = v
    if cur_lo is not None:
        ivs.append((cur_lo, prev))
    return [{param_name: [lo, hi]} for lo, hi in ivs]


def s2a_expected_rects() -> list[dict[str, object]]:
    """S2a 期望意图：(p0 & 0x0F) 的无符号 4 位 nibble ∈ [8,15]，
    即低 nibble 最高位 bit3 置位（共 128 个 8 位模式）。
    在 p0 的 s8 解释坐标下渲染为 16 个区间。"""
    return _rects_for_raw_predicate(
        "p0", 8, "s", lambda r: (r & 0x0F) & 0x08 != 0)


def build_scenarios() -> list[dict]:
    scenarios: list[dict] = []

    # ===== S1 补码临界 + 端点折叠反转（4 位，植入缺陷） =====================
    scenarios.append({
        "id": "S1_tc4_wrap",
        "title": "S1 补码临界：越界端点 -9 在 4 位补码下折叠反转",
        "brief": (
            "p0 为 4 位二进制补码（域 [-8,7]）。作者想放行 [-8,-2] 与 [0,6]，"
            "却把负区间下端写成 -9。规格绑定：-9 mod 16 = 7，s4(7)=+7，"
            "于是区间绑定为 L=7 > H=-2，按规格区间不环绕 -> D1 条件为空；"
            "期望的 -8..-2（模式 8..14）全部失去允许分支，回落默认 deny。"),
        "tags": ["accept_twos_complement", "planted_endpoint_wrap", "crosscheck4"],
        "params": [{"name": "p0", "width": 4, "signedness": "s"}],
        "actions": [0x21],
        "priority": "declaration_order",
        "rules": [
            {"id": "D1", "action": 0x21, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": -9, "hi": -2}],
             "note": "意图覆盖 [-8,-2]；-9 越过 4 位补码下界 -8，折叠后反转"},
            {"id": "D2", "action": 0x21, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 6}],
             "note": "正确覆盖 [0,6]"},
            {"id": "D3", "action": 0x21, "check": "active", "flow": "stop",
             "verdict": "deny",
             "conds": [{"kind": "eq", "param": "p0", "value": 7}],
             "note": "等值边界 +7（模式 0111）显式拒绝；-1（模式 1111）由默认回落拒绝"},
        ],
        "expected": [
            {"action": 0x21, "coord": "value", "rects": [
                {"p0": [-8, -2]}, {"p0": [0, 6]}]},
        ],
    })

    # ===== S2a 掩码后比较宽度变化（8 位形式场景，植入宽度/端点误写） =========
    scenarios.append({
        "id": "S2a_mask_width_bug",
        "title": "S2a 掩码宽度：0x0F 视图按 4 位补码比较，端点写反了 nibble 半区",
        "brief": (
            "p0 是 8 位补码字节。业务意图是放行低 nibble 无符号值 [8,15]"
            "（bit3 置位）。规则 M1 却写 range[0,7] + mask=0x0F：掩码派生 "
            "cw=4 且继承 s8 的补码解释，q∈0..7 被解释为 +0..+7，"
            "实际放行 bit3 清零的一半模式，与期望集合正好互补；"
            "独立等价性研究给出同宽度跨符号序翻转与掩码宽度反例。"),
        "tags": ["accept_mask_width", "planted_mask_view", "formal8"],
        "params": [{"name": "p0", "width": 8, "signedness": "s"}],
        "actions": [0x22],
        "priority": "declaration_order",
        "rules": [
            {"id": "M1", "action": 0x22, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 7,
                        "mask": 0x0F}],
             "note": "掩码后比较宽度收窄为 4；[0,7] 在 s4 下选中 nibble 低半区"},
        ],
        "expected": [
            {"action": 0x22, "coord": "value", "rects": s2a_expected_rects()},
        ],
    })

    # ===== S2b 同一意图的正确写法（8 位，应完全符合） =======================
    scenarios.append({
        "id": "S2b_mask_width_fixed",
        "title": "S2b 掩码宽度修正：显式按 4 位无符号视图比较 nibble [8,15]",
        "brief": (
            "同一业务意图（低 nibble ∈ 无符号 [8,15]）。显式声明 "
            "view_signed='u'，比较宽度由掩码派生为 4，端点 8/15 在 u4 域内，"
            "编译集合与期望一致。等价的补码写法是端点 [-8,-1]（s4 下 8..15 "
            "恰好表示 -8..-1）。"),
        "tags": ["accept_mask_width", "fixed", "formal8"],
        "params": [{"name": "p0", "width": 8, "signedness": "s"}],
        "actions": [0x22],
        "priority": "declaration_order",
        "rules": [
            {"id": "M1", "action": 0x22, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 8, "hi": 15,
                        "mask": 0x0F, "view_signed": "u"}],
             "note": "掩码视图 cw=4 + 显式无符号；等价 s4 写法 [-8,-1]"},
        ],
        "expected": [
            {"action": 0x22, "coord": "value", "rects": s2a_expected_rects()},
        ],
    })

    # ===== S2c 4 位掩码宽度对拍场景（植入同类差异，供独立检查器重算） =======
    scenarios.append({
        "id": "S2c_mask4_cross",
        "title": "S2c 4 位掩码：mask=0x03 视图 cw=2 的半区差异（对拍）",
        "brief": (
            "p0 为 4 位补码。K1 用 mask=0x03 把比较宽度收窄到 2、继承补码，"
            "range[0,1] 选中 q∈{0,1}（bit1 清零）；期望是 bit1 置位的 "
            "{2,3,6,7,10,11,14,15}，在 s4 坐标写作 "
            "[-6,-5]∪[-2,-1]∪[2,3]∪[6,7]。主核验器与独立枚举检查器必须"
            "重算出完全相同的 missing/extra 与稳定代表。"),
        "tags": ["accept_mask_width", "planted_mask_view", "crosscheck4"],
        "params": [{"name": "p0", "width": 4, "signedness": "s"}],
        "actions": [0x23],
        "priority": "declaration_order",
        "rules": [
            {"id": "K1", "action": 0x23, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 1,
                        "mask": 0x03}],
             "note": "cw=2 补码；[0,1] 对应 q 的 bit1=0"},
        ],
        "expected": [
            {"action": 0x23, "coord": "value", "rects": [
                {"p0": [-6, -5]}, {"p0": [-2, -1]},
                {"p0": [2, 3]}, {"p0": [6, 7]}]},
        ],
    })

    # ===== S3 分支缺失 / 跳过 -> 最小权限回落（4 位） =======================
    scenarios.append({
        "id": "S3_missing_branch",
        "title": "S3 分支缺失：允许声明被 skipped 与动作无任何声明，均回落 deny",
        "brief": (
            "ACT_FORK(0x30) 本应有 p0∈[0,3] 的允许分支，但声明 F1 被标记 "
            "check='skipped'：编译期跳过，运行链不存在允许判定。"
            "ACT_BARE(0x31) 则完全没有任何声明。两个动作的有效允许集合均为 ∅，"
            "链尾按抽象规格回落 DEFAULT_FALLBACK_DENY（最小权限），"
            "核验器分别定位 BRANCH_SKIPPED 与 NO_BRANCH_DEFAULT_DENY。"),
        "tags": ["accept_missing_branch", "default_deny", "crosscheck4"],
        "params": [{"name": "p0", "width": 4, "signedness": "u"}],
        "actions": [0x30, 0x31],
        "priority": "declaration_order",
        "rules": [
            {"id": "F1", "action": 0x30, "check": "skipped", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 3}],
             "note": "分支声明仍在输入中，但检查被跳过（编译期禁用）"},
        ],
        "expected": [
            {"action": 0x30, "coord": "value", "rects": [{"p0": [0, 3]}]},
            {"action": 0x31, "coord": "value", "rects": [{"p0": [4, 7]}]},
        ],
    })

    # ===== S4a 优先顺序错误：allow 在前 stop 遮蔽 deny ======================
    scenarios.append({
        "id": "S4a_priority_shadow",
        "title": "S4a 优先规则：全量 allow 的 stop 声明遮蔽后续 deny 半区",
        "brief": (
            "期望只放行 p0∈[0,7]，[8,15] 应拒绝。P1 是覆盖 [0,15] 的 "
            "stop allow 且排在最前，declaration_order 首命中终判，"
            "P2（[8,15] stop deny）成为影子规则、永不决定。"
            "实际放行全部 16 个模式，额外范围 [8,15]，"
            "最早引入差异的规则是 P1。"),
        "tags": ["priority_shadow", "planted_priority", "crosscheck4"],
        "params": [{"name": "p0", "width": 4, "signedness": "u"}],
        "actions": [0x40],
        "priority": "declaration_order",
        "rules": [
            {"id": "P1", "action": 0x40, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 15}],
             "note": "全量允许且终判，遮蔽 P2"},
            {"id": "P2", "action": 0x40, "check": "active", "flow": "stop",
             "verdict": "deny",
             "conds": [{"kind": "range", "param": "p0", "lo": 8, "hi": 15}],
             "note": "意图收敛高半区，但不可达"},
        ],
        "expected": [
            {"action": 0x40, "coord": "value", "rects": [{"p0": [0, 7]}]},
        ],
    })

    # ===== S4b 修正：P1 改 continue，由 P2 stop deny 收敛 ===================
    scenarios.append({
        "id": "S4b_priority_fixed",
        "title": "S4b 优先规则修正：continue allow 后接 stop deny 收敛",
        "brief": (
            "P1 改为 flow='continue'：命中后记录 allow 但继续检查；"
            "P2 对 [8,15] 命中并 stop deny；[0,7] 无 P2 命中，保留 P1 的 allow。"
            "有效集合恰好 [0,7]，与期望一致；覆盖 continue/stop 协同语义。"),
        "tags": ["priority_fixed", "flow_continue", "crosscheck4"],
        "params": [{"name": "p0", "width": 4, "signedness": "u"}],
        "actions": [0x40],
        "priority": "declaration_order",
        "rules": [
            {"id": "P1", "action": 0x40, "check": "active", "flow": "continue",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 15}],
             "note": "非终判允许票，继续向下检查"},
            {"id": "P2", "action": 0x40, "check": "active", "flow": "stop",
             "verdict": "deny",
             "conds": [{"kind": "range", "param": "p0", "lo": 8, "hi": 15}],
             "note": "终判拒绝高半区"},
        ],
        "expected": [
            {"action": 0x40, "coord": "value", "rects": [{"p0": [0, 7]}]},
        ],
    })

    # ===== S5 双参数正确基线（8 位 p0 无符号 + 4 位 p1 补码） ==============
    scenarios.append({
        "id": "S5_two_param_baseline",
        "title": "S5 双参数基线：补码等值边界 + 掩码连续区间 + continue/stop",
        "brief": (
            "p0 为 8 位无符号，p1 为 4 位补码。B1 对 p1=-8（模式 0x8，"
            "补码临界）stop deny；B2 对 p0 高 nibble=4（mask 0xF0 expect 0x40，"
            "即 [64,79]）continue allow；B3 对 p0∈[0,63] stop allow。"
            "合并有效允许：p1∈[-7,7] 且 p0∈[0,79]，共 80×15=1200 个 trace，"
            "与单一矩形期望完全一致。"),
        "tags": ["baseline_ok", "two_params", "formal8"],
        "params": [
            {"name": "p0", "width": 8, "signedness": "u"},
            {"name": "p1", "width": 4, "signedness": "s"},
        ],
        "actions": [0x50],
        "priority": "declaration_order",
        "rules": [
            {"id": "B1", "action": 0x50, "check": "active", "flow": "stop",
             "verdict": "deny",
             "conds": [{"kind": "eq", "param": "p1", "value": -8}],
             "note": "补码下界 -8（模式 1000）等值拒绝，优先于一切放行"},
            {"id": "B2", "action": 0x50, "check": "active", "flow": "continue",
             "verdict": "allow",
             "conds": [{"kind": "mask", "param": "p0", "mask": 0xF0, "expect": 0x40}],
             "note": "高 nibble 等于 4 -> p0∈[64,79]，非终判"},
            {"id": "B3", "action": 0x50, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 63}],
             "note": "低半字节区间终判放行 [0,63]"},
        ],
        "expected": [
            {"action": 0x50, "coord": "value", "rects": [
                {"p0": [0, 79], "p1": [-7, 7]}]},
        ],
    })

    # ===== S6 不可解释转换：掩码超出位宽，坏声明被拒后其余规则回落 ==========
    scenarios.append({
        "id": "S6_bad_mask_diagnostic",
        "title": "S6 无法解释的转换：掩码 0x1F 超出 4 位域，声明拒绝但策略仍符合期望",
        "brief": (
            "X1 使用 5 位掩码 0x1F 作用于 4 位参数，属于规格无法解释的转换："
            "编译记 MASK_OUT_OF_WIDTH(error) + RULE_UNCOMPILABLE，X1 不进入链；"
            "X2 的 [0,15] allow 覆盖全域，期望 [0,15] 仍满足。"
            "核验器必须把错误明确列出而不是静默猜测。"),
        "tags": ["diagnostic_unexplainable", "crosscheck4"],
        "params": [{"name": "p0", "width": 4, "signedness": "u"}],
        "actions": [0x60],
        "priority": "declaration_order",
        "rules": [
            {"id": "X1", "action": 0x60, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "mask", "param": "p0", "mask": 0x1F, "expect": 0x01}],
             "note": "掩码含第 5 位，超出参数位宽 -> 编译错误"},
            {"id": "X2", "action": 0x60, "check": "active", "flow": "stop",
             "verdict": "allow",
             "conds": [{"kind": "range", "param": "p0", "lo": 0, "hi": 15}],
             "note": "全域放行，承接 X1 失败后的策略"},
        ],
        "expected": [
            {"action": 0x60, "coord": "value", "rects": [{"p0": [0, 15]}]},
        ],
    })

    return scenarios


# 供运行器/自检使用的硬限制反例（脚本内合成）
def limit_violation_policies() -> list[dict]:
    one_rule = lambda i: {  # noqa: E731 - 测试夹具构造
        "id": f"L{i}", "action": 0x70, "check": "active", "flow": "stop",
        "verdict": "allow",
        "conds": [{"kind": "eq", "param": "p0", "value": i}]}
    return [
        {"name": "too_many_rules",
         "policy": {"id": "LIM_RULES",
                     "params": [{"name": "p0", "width": 4, "signedness": "u"}],
                     "actions": [0x70],
                     "rules": [one_rule(i) for i in range(11)],
                     "expected": []}},
        {"name": "too_many_params",
         "policy": {"id": "LIM_PARAMS",
                     "params": [{"name": "p0", "width": 4, "signedness": "u"},
                                {"name": "p1", "width": 4, "signedness": "u"},
                                {"name": "p2", "width": 4, "signedness": "u"}],
                     "actions": [0x70],
                     "rules": [one_rule(0)], "expected": []}},
        {"name": "width_too_large_formal",
         "policy": {"id": "LIM_WIDTH",
                     "params": [{"name": "p0", "width": 9, "signedness": "u"}],
                     "actions": [0x70],
                     "rules": [one_rule(0)], "expected": []}},
    ]
