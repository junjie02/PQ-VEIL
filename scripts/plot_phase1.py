#!/usr/bin/env python3
"""
Zero-dependency publication-quality SVG figure generator for PQ-VEIL Phase 1 benchmarks
(Strict >=128-bit PQ-128 SIS security & apples-to-apples controlled baselines).
"""

import csv
import os

RESULTS_DIR = "bench/results"
FIG_DIR = os.path.join(RESULTS_DIR, "figures")
os.makedirs(FIG_DIR, exist_ok=True)

C_BLUE = "#1d4ed8"
C_GREEN = "#059669"
C_AMBER = "#d97706"
C_RED = "#dc2626"
C_PURPLE = "#7c3aed"
C_SLATE = "#475569"
C_GRID = "#e2e8f0"
C_AXIS = "#334155"
FONT = "-apple-system, BlinkMacSystemFont, 'PingFang SC', 'Helvetica Neue', Arial, sans-serif"


def read_csv(name):
    with open(os.path.join(RESULTS_DIR, name), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def svg_header(w, h, title):
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">',
        f'<rect width="{w}" height="{h}" fill="#ffffff"/>',
        f'<style>text {{ font-family: {FONT}; fill: #0f172a; }} .title {{ font-size: 16px; font-weight: 700; }} .sub {{ font-size: 13px; font-weight: 600; fill: #1e293b; }} .axis {{ font-size: 11px; fill: #475569; }} .val {{ font-size: 10px; font-weight: 600; }} .legend {{ font-size: 11px; fill: #334155; }}</style>',
        f'<text x="{w/2}" y="28" text-anchor="middle" class="title">{title}</text>',
    ]


def draw_axes(out, x0, y0, pw, ph, x_labels, y_max, y_ticks=5, x_title="", y_title="", subtitle=""):
    if subtitle:
        out.append(f'<text x="{x0 + pw/2}" y="{y0 - 12}" text-anchor="middle" class="sub">{subtitle}</text>')
    for i in range(y_ticks + 1):
        frac = i / y_ticks
        y = y0 + ph - frac * ph
        val = frac * y_max
        out.append(f'<line x1="{x0}" y1="{y:.1f}" x2="{x0+pw}" y2="{y:.1f}" stroke="{C_GRID}" stroke-width="1"/>')
        lbl = f"{val:.0f}" if y_max >= 20 else f"{val:.1f}"
        out.append(f'<text x="{x0 - 8}" y="{y + 4:.1f}" text-anchor="end" class="axis">{lbl}</text>')
    out.append(f'<line x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0+ph}" stroke="{C_AXIS}" stroke-width="1.4"/>')
    out.append(f'<line x1="{x0}" y1="{y0+ph}" x2="{x0+pw}" y2="{y0+ph}" stroke="{C_AXIS}" stroke-width="1.4"/>')
    n = len(x_labels)
    for i, lbl in enumerate(x_labels):
        x = x0 + (pw * i / max(1, n - 1)) if n > 1 else x0 + pw / 2
        out.append(f'<text x="{x:.1f}" y="{y0+ph+18}" text-anchor="middle" class="axis">{lbl}</text>')
    if x_title:
        out.append(f'<text x="{x0 + pw/2}" y="{y0+ph+46}" text-anchor="middle" class="axis" font-weight="600">{x_title}</text>')
    if y_title:
        out.append(f'<text x="{x0 - 46}" y="{y0 + ph/2}" text-anchor="middle" class="axis" font-weight="600" transform="rotate(-90 {x0-46} {y0+ph/2})">{y_title}</text>')


def draw_line_series(out, x0, y0, pw, ph, values, y_max, color, dashed=False, marker="circle", show_vals=False):
    n = len(values)
    pts = []
    for i, v in enumerate(values):
        x = x0 + (pw * i / max(1, n - 1))
        y = y0 + ph - (v / y_max) * ph
        pts.append((x, y, v))
    d_attr = ' stroke-dasharray="6,4"' if dashed else ""
    poly = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in pts)
    out.append(f'<polyline fill="none" stroke="{color}" stroke-width="2.2"{d_attr} points="{poly}"/>')
    for x, y, v in pts:
        if marker == "circle":
            out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.6" fill="{color}" stroke="#fff" stroke-width="1"/>')
        elif marker == "square":
            out.append(f'<rect x="{x-3.5:.1f}" y="{y-3.5:.1f}" width="7" height="7" fill="{color}" stroke="#fff" stroke-width="1"/>')
        if show_vals:
            lbl = f"{v:.1f}" if v < 100 else f"{v:.0f}"
            out.append(f'<text x="{x:.1f}" y="{y-8:.1f}" text-anchor="middle" class="val" fill="{color}">{lbl}</text>')


def draw_legend(out, x, y, items):
    for i, (label, color, dashed) in enumerate(items):
        yy = y + i * 18
        d_attr = ' stroke-dasharray="5,3"' if dashed else ""
        out.append(f'<line x1="{x}" y1="{yy-4}" x2="{x+20}" y2="{yy-4}" stroke="{color}" stroke-width="2.4"{d_attr}/>')
        out.append(f'<text x="{x+26}" y="{yy}" class="legend">{label}</text>')


def make_fig1_exp2():
    rows = read_csv("exp2_area_shape_complexity.csv")
    pcts = ["1%", "5%", "10%", "25%", "50%", "100%"]
    pct_nums = ["1", "5", "10", "25", "50", "100"]

    def get_series(shape, op, col):
        m = {r["area_pct"]: float(r[col]) for r in rows if r["shape"] == shape and r["op_name"] == op}
        return [m[p] for p in pct_nums]

    q_cont = get_series("contiguous", "BoxBlur_r2", "recomputed_internal_q")
    q_scat = get_series("scattered", "BoxBlur_r2", "recomputed_internal_q")
    q_eq3 = get_series("contiguous", "BoxBlur_r2", "eq3_upper_bound")
    b_cont = get_series("contiguous", "BoxBlur_r2", "neighborhood_leaves_b")
    b_scat = get_series("scattered", "BoxBlur_r2", "neighborhood_leaves_b")

    w, h = 980, 420
    out = svg_header(w, h, "实验 2：编辑面积比例与空间形状对四叉树内部节点数与邻域叶块的影响 (512×512, b=16)")
    draw_axes(out, 75, 75, 380, 260, pcts, 400, 5, "编辑面积比例", "重算内部节点数 q", "(a) 共享路径重算内部节点数 q 与式(3)上界")
    draw_line_series(out, 75, 75, 380, 260, q_eq3, 400, C_SLATE, dashed=True, marker="square")
    draw_line_series(out, 75, 75, 380, 260, q_scat, 400, C_AMBER, marker="square", show_vals=True)
    draw_line_series(out, 75, 75, 380, 260, q_cont, 400, C_BLUE, marker="circle", show_vals=True)
    draw_legend(out, 90, 92, [
        ("连续矩形区域 (实测 q)", C_BLUE, False),
        ("分散多块区域 (实测 q)", C_AMBER, False),
        ("式(3) 理论上界 (连续)", C_SLATE, True),
    ])

    draw_axes(out, 555, 75, 380, 260, pcts, 850, 5, "编辑面积比例", "只读邻域叶块数 b", "(b) BoxBlur(r=2) 跨界只读邻域叶块数 b 对比")
    draw_line_series(out, 555, 75, 380, 260, b_scat, 850, C_RED, marker="square", show_vals=True)
    draw_line_series(out, 555, 75, 380, 260, b_cont, 850, C_GREEN, marker="circle", show_vals=True)
    draw_legend(out, 570, 92, [
        ("分散多块区域 (只读邻域 b)", C_RED, False),
        ("连续矩形区域 (只读邻域 b)", C_GREEN, False),
    ])
    out.append("</svg>")
    with open(os.path.join(FIG_DIR, "fig1_exp2_shape_complexity.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(out))


def make_fig2_exp3():
    rows = read_csv("exp3_blocksize_resolution_tradeoff.csv")
    bss = ["16", "32", "64"]
    bs_labels = ["16×16", "32×32", "64×64"]

    def get_res_series(res, col):
        m = {r["block_size"]: float(r[col]) for r in rows if r["resolution"] == res}
        return [m[b] for b in bss]

    w, h = 980, 420
    out = svg_header(w, h, "实验 3：图像分辨率与四叉树叶块尺寸的权衡 (正式 128-bit PQ-128, 10% 连续区域)")

    draw_axes(out, 80, 75, 375, 260, bs_labels, 17000, 5, "叶块尺寸 (block_size)", "SanitizeEdit 耗时 (ms)", "(a) 平台格基净化耗时 vs 叶块尺寸")
    draw_line_series(out, 80, 75, 375, 260, get_res_series("1024x1024", "sanitize_median_ms"), 17000, C_RED, marker="square", show_vals=True)
    draw_line_series(out, 80, 75, 375, 260, get_res_series("512x512", "sanitize_median_ms"), 17000, C_BLUE, marker="circle", show_vals=True)
    draw_line_series(out, 80, 75, 375, 260, get_res_series("256x256", "sanitize_median_ms"), 17000, C_GREEN, marker="circle", show_vals=True)
    draw_legend(out, 290, 95, [
        ("1024×1024", C_RED, False),
        ("512×512", C_BLUE, False),
        ("256×256", C_GREEN, False),
    ])

    draw_axes(out, 560, 75, 375, 260, bs_labels, 9500, 5, "叶块尺寸 (block_size)", "LCH 随机量总大小 (KB)", "(b) 授权叶块随机量紧凑二进制体积 vs 叶块尺寸")
    draw_line_series(out, 560, 75, 375, 260, get_res_series("1024x1024", "total_randomness_kb"), 9500, C_RED, marker="square", show_vals=True)
    draw_line_series(out, 560, 75, 375, 260, get_res_series("512x512", "total_randomness_kb"), 9500, C_BLUE, marker="circle", show_vals=True)
    draw_line_series(out, 560, 75, 375, 260, get_res_series("256x256", "total_randomness_kb"), 9500, C_GREEN, marker="circle", show_vals=True)
    draw_legend(out, 770, 95, [
        ("1024×1024", C_RED, False),
        ("512×512", C_BLUE, False),
        ("256×256", C_GREEN, False),
    ])

    out.append("</svg>")
    with open(os.path.join(FIG_DIR, "fig2_exp3_blocksize_tradeoff.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(out))


def make_fig3_exp4():
    rows = read_csv("exp4_consecutive_edits_stability.csv")
    ks = [r["edit_step_k"] for r in rows]
    v_auth = [float(r["verify_r_auth_only_ms"]) for r in rows]
    v_chain = [float(r["verify_full_chain_ms"]) for r in rows]
    norms = [float(r["single_leaf_norm_l2"]) for r in rows]
    betas = [float(r["beta_bound_l2"]) for r in rows]

    w, h = 980, 420
    out = svg_header(w, h, "实验 4：50 次连续编辑稳定性与稳定授权根 O(1) vs 完整证据链 O(k) (正式 PQ-128)")

    draw_axes(out, 75, 75, 380, 260, ks, 100, 5, "连续编辑次数 k", "验证耗时 (ms)", "(a) 仅验稳定根 R_auth [O(1)] vs 完整证据链 [O(k)]")
    draw_line_series(out, 75, 75, 380, 260, v_chain, 100, C_RED, marker="square", show_vals=True)
    draw_line_series(out, 75, 75, 380, 260, v_auth, 100, C_GREEN, marker="circle", show_vals=True)
    draw_legend(out, 90, 95, [
        ("完整证据链验证 O(k) (k=50: 88.6ms, 4372KB)", C_RED, False),
        ("仅验稳定授权根 R_auth O(1) (恒定 6.0ms, 80.5KB)", C_GREEN, False),
    ])

    draw_axes(out, 555, 75, 380, 260, ks, 7000, 5, "连续编辑次数 k", "欧氏范数 ||r'||_2", "(b) 同一叶块连续适配 50 次的随机量范数稳定性")
    draw_line_series(out, 555, 75, 380, 260, betas, 7000, C_RED, dashed=True, marker="none")
    draw_line_series(out, 555, 75, 380, 260, norms, 7000, C_BLUE, marker="circle", show_vals=True)
    draw_legend(out, 570, 280, [
        ("允许范数上界 β = 5884.85 (2β/q = 0.0028)", C_RED, True),
        ("实测 ||r'||_2 (大小恒定 18 KB，零膨胀)", C_BLUE, False),
    ])

    out.append("</svg>")
    with open(os.path.join(FIG_DIR, "fig3_exp4_consecutive_edits.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(out))


def make_fig4_exp5():
    rows = read_csv("exp5_baseline_comparison.csv")
    wanted = [
        "B1_Pure_ML_DSA_65",
        "B2_Classic_P256_Quadtree",
        "B3_Linear_Flat_PQ128",
        "PQ_VEIL_StdSIS_PQ128",
        "PQ_VEIL_ModuleSIS_PQ128",
    ]
    labels = [
        "B1\n纯ML-DSA",
        "B2 (非抗量子)\nP-256四叉树",
        "B3 (128-bit)\n一维StdSIS",
        "PQ-VEIL\nStdSIS",
        "PQ-VEIL\nM-SIS(推荐)",
    ]
    by_name = {r["scheme"]: r for r in rows}
    sign_vals = [float(by_name[k]["sign_auth_ms"]) for k in wanted]
    ver_vals = [float(by_name[k]["verify_ms"]) for k in wanted]
    san_vals = [float(by_name[k]["sanitize_or_resign_ms"]) for k in wanted]

    w, h = 980, 440
    out = svg_header(w, h, "实验 5：严格 ≥128-bit 同安全强度控制变量基线对照 (512×512, b=32, 10% 编辑区域)")

    x0, y0, pw, ph = 75, 75, 390, 255
    draw_axes(out, x0, y0, pw, ph, ["", "", "", "", ""], 200, 5, "对比方案", "耗时 (ms)", "(a) 授权签发 (SignAuth) 与验证 (VerifyAuth) 耗时")
    group_w = pw / len(wanted)
    bar_w = 22
    for i, lbl in enumerate(labels):
        cx = x0 + group_w * (i + 0.5)
        sh = (sign_vals[i] / 200.0) * ph
        out.append(f'<rect x="{cx - bar_w - 2:.1f}" y="{y0 + ph - sh:.1f}" width="{bar_w}" height="{sh:.1f}" fill="{C_BLUE}" rx="3"/>')
        out.append(f'<text x="{cx - bar_w/2 - 2:.1f}" y="{y0 + ph - sh - 5:.1f}" text-anchor="middle" class="val" fill="{C_BLUE}">{sign_vals[i]:.1f}</text>')
        vh = (ver_vals[i] / 200.0) * ph
        out.append(f'<rect x="{cx + 2:.1f}" y="{y0 + ph - vh:.1f}" width="{bar_w}" height="{vh:.1f}" fill="{C_GREEN}" rx="3"/>')
        out.append(f'<text x="{cx + bar_w/2 + 2:.1f}" y="{y0 + ph - vh - 5:.1f}" text-anchor="middle" class="val" fill="{C_GREEN}">{ver_vals[i]:.1f}</text>')
        for li, part in enumerate(lbl.split("\n")):
            out.append(f'<text x="{cx:.1f}" y="{y0 + ph + 16 + li*13}" text-anchor="middle" class="axis">{part}</text>')
    draw_legend(out, 90, 92, [
        ("SignAuth 授权签发 (ms)", C_BLUE, False),
        ("VerifyAuth 完整验证 (ms)", C_GREEN, False),
    ])

    x1, y1, pw2, ph2 = 555, 75, 390, 255
    draw_axes(out, x1, y1, pw2, ph2, ["", "", "", "", ""], 1400, 5, "对比方案", "编辑/净化耗时 (ms)", "(b) 编辑重签 / 平台格基净化耗时 (M-SIS 快 2.7×)")
    bar_colors = [C_SLATE, C_AMBER, C_PURPLE, C_RED, C_GREEN]
    for i, lbl in enumerate(labels):
        cx = x1 + group_w * (i + 0.5)
        bh = (san_vals[i] / 1400.0) * ph2
        out.append(f'<rect x="{cx - 16:.1f}" y="{y1 + ph2 - bh:.1f}" width="32" height="{bh:.1f}" fill="{bar_colors[i]}" rx="3"/>')
        out.append(f'<text x="{cx:.1f}" y="{y1 + ph2 - bh - 5:.1f}" text-anchor="middle" class="val" fill="{bar_colors[i]}">{san_vals[i]:.1f}</text>')
        for li, part in enumerate(lbl.split("\n")):
            out.append(f'<text x="{cx:.1f}" y="{y1 + ph2 + 16 + li*13}" text-anchor="middle" class="axis">{part}</text>')

    out.append("</svg>")
    with open(os.path.join(FIG_DIR, "fig4_exp5_baseline_comparison.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(out))


if __name__ == "__main__":
    make_fig1_exp2()
    make_fig2_exp3()
    make_fig3_exp4()
    make_fig4_exp5()
    print("Regenerated 4 strict PQ-128 SVG figures in", FIG_DIR)
