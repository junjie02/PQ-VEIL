#!/usr/bin/env python3
"""
Zero-dependency publication-grade SVG figure generator for PQ-VEIL Phase 2
(HierFold-PQ Ablations & Cross-Paradigm Benchmarks).
"""

import csv
import math
import os
from collections import defaultdict

IN_DIR = "bench/results/phase2"
OUT_DIR = "bench/results/phase2/figures"
os.makedirs(OUT_DIR, exist_ok=True)


def read_csv(name):
    path = os.path.join(IN_DIR, name)
    with open(path, "r", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def svg_header(w, h, title):
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
  <style>
    .bg {{ fill: #ffffff; }}
    .title {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 16px; font-weight: 700; fill: #111827; }}
    .subtitle {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 12px; fill: #4b5563; }}
    .axis {{ stroke: #374151; stroke-width: 1.2; }}
    .grid {{ stroke: #e5e7eb; stroke-width: 1; stroke-dasharray: 3,3; }}
    .tick {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 11px; fill: #374151; }}
    .label {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 12px; font-weight: 600; fill: #1f2937; }}
    .val {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 10px; font-weight: 600; fill: #111827; }}
    .legend {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; font-size: 11px; fill: #1f2937; }}
  </style>
  <rect class="bg" x="0" y="0" width="{w}" height="{h}"/>
  <text class="title" x="{w/2:.1f}" y="26" text-anchor="middle">{title}</text>
'''


def plot_fig1_hierfold_ablation():
    rows = read_csv("exp_p2_1_hierfold_ablation.csv")
    # Focus on BoxBlur(r=2) and Mosaic(s=8) side-by-side for A0..A4
    w, h = 920, 400
    svg = [svg_header(w, h, "Fig. 1: HierFold-PQ Single-Variable Innovation Ablation (256x256, b=16, 10% Edit, 128-bit PQ)")]
    svg.append('<text class="subtitle" x="460" y="46" text-anchor="middle">Left: Total Prover Time (ms)  |  Right: Decomposed Ring Polynomials (Norm Control Cost)</text>')

    configs = [
        ("A0_FullImg_Single2to1", "A0: FullImg", "#9ca3af"),
        ("A1_Reuse_Single2to1", "A1: Reuse+2to1", "#f59e0b"),
        ("A2_Plus_Quad4to1", "A2: +Quad4to1", "#3b82f6"),
        ("A3_Plus_BHND_LogUp", "A3: +BHND+LogUp", "#8b5cf6"),
        ("A4_HierFoldPQ_Full", "A4: HierFold-PQ", "#10b981"),
    ]
    ops = ["Redact(r=0)", "BoxBlur(r=2)", "Mosaic(s=8)"]
    data = {(r["op"], r["config"]): r for r in rows}

    # Left panel: Prover time (ms)
    px0, py0, pw, ph = 65, 80, 370, 240
    max_t = max(float(r["prove_ms"]) for r in rows) * 1.15
    for i in range(5):
        y = py0 + ph - (ph * i / 4.0)
        val = max_t * i / 4.0
        svg.append(f'<line class="grid" x1="{px0}" y1="{y:.1f}" x2="{px0+pw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{px0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{px0}" y1="{py0}" x2="{px0}" y2="{py0+ph}"/>')
    svg.append(f'<line class="axis" x1="{px0}" y1="{py0+ph}" x2="{px0+pw}" y2="{py0+ph}"/>')
    svg.append(f'<text class="label" x="{px0-45}" y="{py0+ph/2:.1f}" transform="rotate(-90,{px0-45},{py0+ph/2:.1f})" text-anchor="middle">Prover Time (ms)</text>')

    grp_w = pw / len(ops)
    bar_w = (grp_w - 24) / len(configs)
    for oi, op in enumerate(ops):
        gx = px0 + oi * grp_w + 12
        svg.append(f'<text class="tick" x="{gx + (grp_w-24)/2:.1f}" y="{py0+ph+18}" text-anchor="middle">{op}</text>')
        for ci, (ckey, _, color) in enumerate(configs):
            v = float(data[(op, ckey)]["prove_ms"])
            bh = (v / max_t) * ph
            bx = gx + ci * bar_w
            by = py0 + ph - bh
            svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w-2:.1f}" height="{bh:.1f}" fill="{color}" rx="2"/>')
            if ci in (0, 1, 4):
                svg.append(f'<text class="val" x="{bx+(bar_w-2)/2:.1f}" y="{by-4:.1f}" text-anchor="middle">{v:.0f}</text>')

    # Right panel: Decomposed polynomials
    rx0, ry0, rw, rh = 515, 80, 370, 240
    max_d = max(int(r["decomposed_polys"]) for r in rows) * 1.15
    for i in range(5):
        y = ry0 + rh - (rh * i / 4.0)
        val = max_d * i / 4.0
        svg.append(f'<line class="grid" x1="{rx0}" y1="{y:.1f}" x2="{rx0+rw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{rx0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0}" x2="{rx0}" y2="{ry0+rh}"/>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0+rh}" x2="{rx0+rw}" y2="{ry0+rh}"/>')
    svg.append(f'<text class="label" x="{rx0-50}" y="{ry0+rh/2:.1f}" transform="rotate(-90,{rx0-50},{ry0+rh/2:.1f})" text-anchor="middle">Decomposed Ring Polys</text>')

    for oi, op in enumerate(ops):
        gx = rx0 + oi * grp_w + 12
        svg.append(f'<text class="tick" x="{gx + (grp_w-24)/2:.1f}" y="{ry0+rh+18}" text-anchor="middle">{op}</text>')
        for ci, (ckey, _, color) in enumerate(configs):
            v = int(data[(op, ckey)]["decomposed_polys"])
            bh = (v / max_d) * rh if max_d > 0 else 0
            bx = gx + ci * bar_w
            by = ry0 + rh - bh
            svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w-2:.1f}" height="{bh:.1f}" fill="{color}" rx="2"/>')
            if ci in (1, 4):
                svg.append(f'<text class="val" x="{bx+(bar_w-2)/2:.1f}" y="{by-4:.1f}" text-anchor="middle">{v}</text>')

    # Legend
    lx = 110
    ly = 365
    for _, lbl, color in configs:
        svg.append(f'<rect x="{lx}" y="{ly-10}" width="12" height="12" fill="{color}" rx="2"/>')
        svg.append(f'<text class="legend" x="{lx+17}" y="{ly}">{lbl}</text>')
        lx += 145

    svg.append("</svg>")
    with open(os.path.join(OUT_DIR, "fig_p2_1_hierfold_ablation.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def plot_fig2_area_scaling():
    rows = read_csv("exp_p2_2_area_scaling.csv")
    w, h = 920, 390
    svg = [svg_header(w, h, "Fig. 2: Edit Area Scaling & Cross-Paradigm Comparison (BoxBlur r=2, 128-bit PQ)")]
    svg.append('<text class="subtitle" x="460" y="46" text-anchor="middle">Left: Prover Time (ms) vs. Edit Area  |  Right: Proof Size (KB) vs. Edit Area</text>')

    areas = ["1.6%", "6.3%", "14.1%", "25.0%", "50.0%"]
    schemes = [
        ("A1_Single2to1", "A1: Generic Single-Track 2-to-1", "#f59e0b"),
        ("A4_HierFoldPQ", "A4: HierFold-PQ (Ours, Pure Lattice)", "#10b981"),
        ("STARK_PQ128_G4", "Winterfell PQ-128 STARK (Hash-Based G4)", "#3b82f6"),
    ]
    data = {(r["area_pct"], r["scheme"]): r for r in rows}

    def draw_line_panel(x0, y0, pw, ph, metric, ylabel):
        max_v = max(float(r[metric]) for r in rows) * 1.15
        for i in range(5):
            y = y0 + ph - ph * i / 4.0
            val = max_v * i / 4.0
            svg.append(f'<line class="grid" x1="{x0}" y1="{y:.1f}" x2="{x0+pw}" y2="{y:.1f}"/>')
            svg.append(f'<text class="tick" x="{x0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
        svg.append(f'<line class="axis" x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0+ph}"/>')
        svg.append(f'<line class="axis" x1="{x0}" y1="{y0+ph}" x2="{x0+pw}" y2="{y0+ph}"/>')
        svg.append(f'<text class="label" x="{x0-48}" y="{y0+ph/2:.1f}" transform="rotate(-90,{x0-48},{y0+ph/2:.1f})" text-anchor="middle">{ylabel}</text>')

        xs = [x0 + 25 + i * (pw - 50) / (len(areas) - 1) for i in range(len(areas))]
        for x, a in zip(xs, areas):
            svg.append(f'<text class="tick" x="{x:.1f}" y="{y0+ph+18}" text-anchor="middle">{a}</text>')

        for skey, _, color in schemes:
            pts = []
            for x, a in zip(xs, areas):
                v = float(data[(a, skey)][metric])
                y = y0 + ph - (v / max_v) * ph
                pts.append((x, y, v))
            d_str = " ".join(f"{'M' if i==0 else 'L'} {x:.1f} {y:.1f}" for i, (x, y, _) in enumerate(pts))
            svg.append(f'<path d="{d_str}" fill="none" stroke="{color}" stroke-width="2.5"/>')
            for i, (x, y, v) in enumerate(pts):
                svg.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{color}"/>')
                if i in (0, 2, 4):
                    svg.append(f'<text class="val" x="{x:.1f}" y="{y-8:.1f}" text-anchor="middle">{v:.0f}</text>')

    draw_line_panel(70, 78, 365, 235, "prove_ms", "Prover Time (ms)")
    draw_line_panel(520, 78, 365, 235, "proof_kb", "Proof Size (KB)")

    lx = 120
    ly = 360
    for _, lbl, color in schemes:
        svg.append(f'<line x1="{lx}" y1="{ly-4}" x2="{lx+18}" y2="{ly-4}" stroke="{color}" stroke-width="3"/>')
        svg.append(f'<circle cx="{lx+9}" cy="{ly-4}" r="3.5" fill="{color}"/>')
        svg.append(f'<text class="legend" x="{lx+24}" y="{ly}">{lbl}</text>')
        lx += 245

    svg.append("</svg>")
    with open(os.path.join(OUT_DIR, "fig_p2_2_area_scaling.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def plot_fig3_halo_radius():
    rows = read_csv("exp_p2_3_halo_radius.csv")
    w, h = 880, 380
    svg = [svg_header(w, h, "Fig. 3: Innovation 3 (LogUp Read-Only Halo Absorption) Across Operators & Radii")]
    svg.append('<text class="subtitle" x="440" y="46" text-anchor="middle">Duplicated Halo Pixels vs. Homomorphic LogUp Single-Pass Injection (256x256, b=16, 16 Write Leaves)</text>')

    ops = ["Redact(r=0)", "BoxBlur(r=1)", "BoxBlur(r=2)", "BoxBlur(r=4)", "Mosaic(s=4)", "Mosaic(s=8)"]
    data = {(r["op"], r["mode"]): r for r in rows}

    x0, y0, pw, ph = 70, 75, 760, 230
    max_v = max(float(r["prove_ms"]) for r in rows) * 1.18
    for i in range(5):
        y = y0 + ph - ph * i / 4.0
        val = max_v * i / 4.0
        svg.append(f'<line class="grid" x1="{x0}" y1="{y:.1f}" x2="{x0+pw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{x0-8}" y="{y+4:.1f}" text-anchor="end">{val:.1f}</text>')
    svg.append(f'<line class="axis" x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0+ph}"/>')
    svg.append(f'<line class="axis" x1="{x0}" y1="{y0+ph}" x2="{x0+pw}" y2="{y0+ph}"/>')
    svg.append(f'<text class="label" x="{x0-48}" y="{y0+ph/2:.1f}" transform="rotate(-90,{x0-48},{y0+ph/2:.1f})" text-anchor="middle">Prover Time (ms)</text>')

    grp_w = pw / len(ops)
    bw = 36
    for oi, op in enumerate(ops):
        cx = x0 + (oi + 0.5) * grp_w
        svg.append(f'<text class="tick" x="{cx:.1f}" y="{y0+ph+18}" text-anchor="middle">{op}</text>')
        for mi, (mkey, color) in enumerate([("NoLogUp_DupHalo", "#ef4444"), ("WithLogUp_Halo", "#10b981")]):
            v = float(data[(op, mkey)]["prove_ms"])
            dim = data[(op, mkey)]["dim_low"]
            bh = (v / max_v) * ph
            bx = cx - bw - 2 if mi == 0 else cx + 2
            by = y0 + ph - bh
            svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw}" height="{bh:.1f}" fill="{color}" rx="2"/>')
            svg.append(f'<text class="val" x="{bx+bw/2:.1f}" y="{by-4:.1f}" text-anchor="middle">{v:.1f}ms</text>')
            if bh > 18:
                svg.append(f'<text class="val" x="{bx+bw/2:.1f}" y="{by+13:.1f}" text-anchor="middle" style="fill:#fff;font-size:9px;">m={dim}</text>')

    svg.append('<rect x="250" y="344" width="12" height="12" fill="#ef4444" rx="2"/>')
    svg.append('<text class="legend" x="268" y="354">Without LogUp (Duplicated Halo in Write Leaves)</text>')
    svg.append('<rect x="550" y="344" width="12" height="12" fill="#10b981" rx="2"/>')
    svg.append('<text class="legend" x="568" y="354">With LogUp (Homomorphic Single-Pass Halo)</text>')
    svg.append("</svg>")

    with open(os.path.join(OUT_DIR, "fig_p2_3_halo_radius.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def plot_fig4_shape_4group():
    rows = read_csv("exp_p2_4_shape_4group.csv")
    w, h = 900, 390
    svg = [svg_header(w, h, "Fig. 4: Contiguous vs. Scattered Shape — 4-Group STARK Ablation vs. HierFold-PQ (128-bit PQ)")]
    svg.append('<text class="subtitle" x="450" y="46" text-anchor="middle">128x128 Image, b=8, 16 Write Leaves (6.25%), BoxBlur(r=1)  |  Left: Prover Time (ms)  |  Right: Proof Size (KB)</text>')

    schemes = [
        ("G1_FullImage", "G1: STARK FullImg", "#9ca3af"),
        ("G2_IndependentMerkle", "G2: STARK IndepMerkle", "#f59e0b"),
        ("G3_JointTree_Unchunked", "G3: STARK JointTree", "#60a5fa"),
        ("G4_PQVEIL_Chunked", "G4: STARK Chunked", "#2563eb"),
        ("HierFoldPQ_A4", "HierFold-PQ (Ours)", "#10b981"),
    ]
    shapes = ["Contiguous_4x4", "Scattered_16x1"]
    data = {(r["shape"], r["scheme"]): r for r in rows}

    def draw_bars(x0, y0, pw, ph, metric, ylabel):
        max_v = max(float(r[metric]) for r in rows) * 1.18
        for i in range(5):
            y = y0 + ph - ph * i / 4.0
            val = max_v * i / 4.0
            svg.append(f'<line class="grid" x1="{x0}" y1="{y:.1f}" x2="{x0+pw}" y2="{y:.1f}"/>')
            svg.append(f'<text class="tick" x="{x0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
        svg.append(f'<line class="axis" x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0+ph}"/>')
        svg.append(f'<line class="axis" x1="{x0}" y1="{y0+ph}" x2="{x0+pw}" y2="{y0+ph}"/>')
        svg.append(f'<text class="label" x="{x0-48}" y="{y0+ph/2:.1f}" transform="rotate(-90,{x0-48},{y0+ph/2:.1f})" text-anchor="middle">{ylabel}</text>')

        grp_w = pw / len(shapes)
        bar_w = (grp_w - 30) / len(schemes)
        for si, sh in enumerate(shapes):
            gx = x0 + si * grp_w + 15
            svg.append(f'<text class="tick" x="{gx+(grp_w-30)/2:.1f}" y="{y0+ph+18}" text-anchor="middle">{sh}</text>')
            for ci, (skey, _, color) in enumerate(schemes):
                v = float(data[(sh, skey)][metric])
                bh = (v / max_v) * ph
                bx = gx + ci * bar_w
                by = y0 + ph - bh
                svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w-3:.1f}" height="{bh:.1f}" fill="{color}" rx="2"/>')
                svg.append(f'<text class="val" x="{bx+(bar_w-3)/2:.1f}" y="{by-4:.1f}" text-anchor="middle">{v:.0f}</text>')

    draw_bars(70, 78, 360, 235, "prove_ms", "Prover Time (ms)")
    draw_bars(515, 78, 360, 235, "proof_kb", "Proof Size (KB)")

    lx = 60
    ly = 360
    for _, lbl, color in schemes:
        svg.append(f'<rect x="{lx}" y="{ly-10}" width="12" height="12" fill="{color}" rx="2"/>')
        svg.append(f'<text class="legend" x="{lx+16}" y="{ly}">{lbl}</text>')
        lx += 160

    svg.append("</svg>")
    with open(os.path.join(OUT_DIR, "fig_p2_4_shape_4group.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def plot_fig5_1024_hd_ablation():
    rows = read_csv("exp_p2_6_1024_hd_ablation.csv")
    w, h = 920, 400
    svg = [svg_header(w, h, "Fig. 5: 1024x1024 High-Resolution Image Ablation (1M Pixels, b=32, 1024 Leaves, 128-bit PQ)")]
    svg.append('<text class="subtitle" x="460" y="46" text-anchor="middle">Left: 6.3% Edit Prover Time A0..A4 Across 3 Operators (ms)  |  Right: BoxBlur(r=2) Proof Size &amp; Verify Latency vs. STARK</text>')

    configs = [
        ("A0_FullImg_Single2to1", "A0: FullImg", "#9ca3af"),
        ("A1_Reuse_Single2to1", "A1: Reuse+2to1", "#f59e0b"),
        ("A2_Plus_Quad4to1", "A2: +Quad4to1", "#3b82f6"),
        ("A3_Plus_BHND_LogUp", "A3: +BHND+LogUp", "#8b5cf6"),
        ("A4_HierFoldPQ_Full", "A4: HierFold-PQ", "#10b981"),
    ]
    ops = ["Redact(r=0)", "BoxBlur(r=2)", "Mosaic(s=8)"]
    data_6pct = {(r["op"], r["scheme"]): r for r in rows if r["area_pct"] == "6.3%"}

    # Left panel: 6.3% edit prover time (ms)
    px0, py0, pw, ph = 65, 80, 385, 235
    max_t = max(float(data_6pct[(op, c[0])]["prove_ms"]) for op in ops for c in configs) * 1.15
    for i in range(5):
        y = py0 + ph - ph * i / 4.0
        val = max_t * i / 4.0
        svg.append(f'<line class="grid" x1="{px0}" y1="{y:.1f}" x2="{px0+pw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{px0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{px0}" y1="{py0}" x2="{px0}" y2="{py0+ph}"/>')
    svg.append(f'<line class="axis" x1="{px0}" y1="{py0+ph}" x2="{px0+pw}" y2="{py0+ph}"/>')
    svg.append(f'<text class="label" x="{px0-48}" y="{py0+ph/2:.1f}" transform="rotate(-90,{px0-48},{py0+ph/2:.1f})" text-anchor="middle">Prover Time (ms)</text>')

    grp_w = pw / len(ops)
    bar_w = (grp_w - 22) / len(configs)
    for oi, op in enumerate(ops):
        gx = px0 + oi * grp_w + 11
        svg.append(f'<text class="tick" x="{gx+(grp_w-22)/2:.1f}" y="{py0+ph+18}" text-anchor="middle">{op}</text>')
        for ci, (ckey, _, color) in enumerate(configs):
            v = float(data_6pct[(op, ckey)]["prove_ms"])
            bh = (v / max_t) * ph
            bx = gx + ci * bar_w
            by = py0 + ph - bh
            svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w-2:.1f}" height="{bh:.1f}" fill="{color}" rx="2"/>')
            if ci in (0, 1, 4):
                svg.append(f'<text class="val" x="{bx+(bar_w-2)/2:.1f}" y="{by-4:.1f}" text-anchor="middle">{v:.0f}</text>')

    # Right panel: Cross-paradigm proof size (KB) on 1024x1024 BoxBlur(r=2) for 1.6% & 6.3%
    rx0, ry0, rw, rh = 520, 80, 360, 235
    cp_rows = [r for r in rows if r["op"] == "BoxBlur(r=2)" and r["scheme"] in ("A4_HierFoldPQ_Full", "STARK_PQ128_G4")]
    cp_map = {(r["area_pct"], r["scheme"]): r for r in cp_rows}
    max_kb = max(float(r["proof_kb"]) for r in cp_rows) * 1.18
    for i in range(5):
        y = ry0 + rh - rh * i / 4.0
        val = max_kb * i / 4.0
        svg.append(f'<line class="grid" x1="{rx0}" y1="{y:.1f}" x2="{rx0+rw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{rx0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0}" x2="{rx0}" y2="{ry0+rh}"/>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0+rh}" x2="{rx0+rw}" y2="{ry0+rh}"/>')
    svg.append(f'<text class="label" x="{rx0-48}" y="{ry0+rh/2:.1f}" transform="rotate(-90,{rx0-48},{ry0+rh/2:.1f})" text-anchor="middle">Proof Size (KB)</text>')

    areas = ["1.6%", "6.3%"]
    agrp = rw / len(areas)
    bw = 54
    for ai, area in enumerate(areas):
        cx = rx0 + (ai + 0.5) * agrp
        svg.append(f'<text class="tick" x="{cx:.1f}" y="{ry0+rh+18}" text-anchor="middle">1024x1024 ({area} edit)</text>')
        for si, (skey, color) in enumerate([("A4_HierFoldPQ_Full", "#10b981"), ("STARK_PQ128_G4", "#2563eb")]):
            r = cp_map[(area, skey)]
            kb = float(r["proof_kb"])
            ver = float(r["verify_ms"])
            bh = (kb / max_kb) * rh
            bx = cx - bw - 4 if si == 0 else cx + 4
            by = ry0 + rh - bh
            svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw}" height="{bh:.1f}" fill="{color}" rx="2"/>')
            svg.append(f'<text class="val" x="{bx+bw/2:.1f}" y="{by-4:.1f}" text-anchor="middle">{kb:.0f} KB</text>')
            if bh > 22:
                svg.append(f'<text class="val" x="{bx+bw/2:.1f}" y="{by+14:.1f}" text-anchor="middle" style="fill:#fff;font-size:9px;">ver {ver:.1f}ms</text>')

    lx = 60
    ly = 365
    for _, lbl, color in configs:
        svg.append(f'<rect x="{lx}" y="{ly-10}" width="11" height="11" fill="{color}" rx="2"/>')
        svg.append(f'<text class="legend" x="{lx+15}" y="{ly}">{lbl}</text>')
        lx += 130
    svg.append(f'<rect x="{lx}" y="{ly-10}" width="11" height="11" fill="#2563eb" rx="2"/>')
    svg.append(f'<text class="legend" x="{lx+15}" y="{ly}">STARK PQ-128 G4</text>')

    svg.append("</svg>")
    with open(os.path.join(OUT_DIR, "fig_p2_5_1024_hd_ablation.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def plot_fig6_mainstream_comparison():
    """Dedicated head-to-head comparison of HierFold-PQ against mainstream external paradigms
    (all measured on identical hardware, identical 128-bit PQ security, BoxBlur r=2)."""
    rows_256 = read_csv("exp_p2_2_area_scaling.csv")
    rows_1024 = read_csv("exp_p2_6_1024_hd_ablation.csv")

    # Extract 256x256 (50% edit) and 1024x1024 (6.3% edit) BoxBlur(r=2) real measurements:
    m256 = {r["scheme"]: r for r in rows_256 if r["area_pct"] == "50.0%"}
    m1024 = {r["scheme"]: r for r in rows_1024 if r["area_pct"] == "6.3%" and r["op"] == "BoxBlur(r=2)"}

    # 4 Mainstream paradigms compared head-to-head:
    # 1. Full-Image No-Reuse Folding (VIMz-style scan topology on 128-bit lattice: A0 on 1024^2)
    # 2. Generic Lattice Combo (SuperNeo/LF+ + Akita+Whiteout direct combo: A1)
    # 3. Hash-Based Transparent STARK (Winterfell 0.13.1 PQ-128 G4 Continuation)
    # 4. HierFold-PQ (Ours: A4)
    w, h = 920, 410
    svg = [svg_header(w, h, "Fig. 6: Head-to-Head vs. Mainstream Post-Quantum Paradigms (1024x1024 HD, BoxBlur r=2, 128-bit PQ)")]
    svg.append('<text class="subtitle" x="460" y="46" text-anchor="middle">Same Image (1024x1024, 6.3% Edit), Same Operator, Same Apple M2  |  Left: Prover Time (ms)  |  Right: Proof Size (KB) &amp; Verify (ms)</text>')

    paradigms = [
        ("A0_FullImg_Single2to1", "Full-Image Folding\n(VIMz-style Scan)", "#9ca3af"),
        ("A1_Reuse_Single2to1", "Generic Lattice Combo\n(SuperNeo+Akita Style)", "#f59e0b"),
        ("STARK_PQ128_G4", "Hash-Based STARK\n(Winterfell PQ-128)", "#2563eb"),
        ("A4_HierFoldPQ_Full", "HierFold-PQ\n(Ours)", "#10b981"),
    ]

    # Left panel: Prover time (ms)
    x0, y0, pw, ph = 70, 82, 360, 235
    vals_t = [float(m1024[k]["prove_ms"]) for k, _, _ in paradigms]
    max_t = max(vals_t) * 1.15
    for i in range(5):
        y = y0 + ph - ph * i / 4.0
        val = max_t * i / 4.0
        svg.append(f'<line class="grid" x1="{x0}" y1="{y:.1f}" x2="{x0+pw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{x0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0+ph}"/>')
    svg.append(f'<line class="axis" x1="{x0}" y1="{y0+ph}" x2="{x0+pw}" y2="{y0+ph}"/>')
    svg.append(f'<text class="label" x="{x0-50}" y="{y0+ph/2:.1f}" transform="rotate(-90,{x0-50},{y0+ph/2:.1f})" text-anchor="middle">Prover Time (ms)</text>')

    bw = 56
    gap = (pw - bw * len(paradigms)) / (len(paradigms) + 1)
    for idx, (k, lbl, color) in enumerate(paradigms):
        v = float(m1024[k]["prove_ms"])
        bh = (v / max_t) * ph
        bx = x0 + gap * (idx + 1) + bw * idx
        by = y0 + ph - bh
        svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw}" height="{bh:.1f}" fill="{color}" rx="3"/>')
        svg.append(f'<text class="val" x="{bx+bw/2:.1f}" y="{by-5:.1f}" text-anchor="middle">{v:.0f} ms</text>')
        lines = lbl.split("\n")
        svg.append(f'<text class="tick" x="{bx+bw/2:.1f}" y="{y0+ph+16}" text-anchor="middle" style="font-size:10px;">{lines[0]}</text>')
        svg.append(f'<text class="tick" x="{bx+bw/2:.1f}" y="{y0+ph+29}" text-anchor="middle" style="font-size:9px;fill:#6b7280;">{lines[1]}</text>')

    # Right panel: Proof size (KB) + Verify ms annotated inside bar
    rx0, ry0, rw, rh = 520, 82, 360, 235
    vals_kb = [float(m1024[k]["proof_kb"]) for k, _, _ in paradigms]
    max_kb = max(vals_kb) * 1.15
    for i in range(5):
        y = ry0 + rh - rh * i / 4.0
        val = max_kb * i / 4.0
        svg.append(f'<line class="grid" x1="{rx0}" y1="{y:.1f}" x2="{rx0+rw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{rx0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0}" x2="{rx0}" y2="{ry0+rh}"/>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0+rh}" x2="{rx0+rw}" y2="{ry0+rh}"/>')
    svg.append(f'<text class="label" x="{rx0-48}" y="{ry0+rh/2:.1f}" transform="rotate(-90,{rx0-48},{ry0+rh/2:.1f})" text-anchor="middle">Proof Size (KB)</text>')

    for idx, (k, lbl, color) in enumerate(paradigms):
        kb = float(m1024[k]["proof_kb"])
        ver = float(m1024[k]["verify_ms"])
        bh = (kb / max_kb) * rh
        bx = rx0 + gap * (idx + 1) + bw * idx
        by = ry0 + rh - bh
        svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw}" height="{bh:.1f}" fill="{color}" rx="3"/>')
        svg.append(f'<text class="val" x="{bx+bw/2:.1f}" y="{by-5:.1f}" text-anchor="middle">{kb:.0f} KB</text>')
        if bh > 24:
            svg.append(f'<text class="val" x="{bx+bw/2:.1f}" y="{by+16:.1f}" text-anchor="middle" style="fill:#fff;font-size:9px;">ver {ver:.1f}ms</text>')
        lines = lbl.split("\n")
        svg.append(f'<text class="tick" x="{bx+bw/2:.1f}" y="{ry0+rh+16}" text-anchor="middle" style="font-size:10px;">{lines[0]}</text>')
        svg.append(f'<text class="tick" x="{bx+bw/2:.1f}" y="{ry0+rh+29}" text-anchor="middle" style="font-size:9px;fill:#6b7280;">{lines[1]}</text>')

    # Footer note citing 256^2 50% edit as well
    hf_256_kb = float(m256["A4_HierFoldPQ"]["proof_kb"])
    st_256_kb = float(m256["STARK_PQ128_G4"]["proof_kb"])
    svg.append(f'<text class="subtitle" x="460" y="388" text-anchor="middle">256x256 (50% Edit): HierFold-PQ = {hf_256_kb:.1f} KB (O(1)) vs. Winterfell PQ-128 STARK = {st_256_kb:.1f} KB ({st_256_kb/hf_256_kb:.1f}x smaller)</text>')

    svg.append("</svg>")
    with open(os.path.join(OUT_DIR, "fig_p2_6_mainstream_comparison.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def plot_fig7_real_external_libraries():
    """Plot real third-party mainstream ZK libraries benchmarked on Apple M2:
    PhotoProof (ark-groth16), ZK-IMG (halo2_proofs), VIMz (nova-snark), Winterfell STARK, HierFold-PQ."""
    path = os.path.join(IN_DIR, "exp_p2_7_external_mainstream.csv")
    if not os.path.exists(path):
        return
    rows = read_csv("exp_p2_7_external_mainstream.csv")
    w, h = 940, 410
    svg = [svg_header(w, h, "Fig. 7: Real Third-Party Mainstream Libraries Benchmark on Apple M2 (BoxBlur r=2, 10% Edit)")]
    svg.append('<text class="subtitle" x="470" y="46" text-anchor="middle">ark-groth16 (PhotoProof) vs. halo2_proofs (ZK-IMG) vs. nova-snark (VIMz) vs. winterfell (STARK) vs. HierFold-PQ (Ours)</text>')

    schemes = [
        ("PhotoProof", "PhotoProof (ark-groth16)", "#ef4444"),
        ("ZK-IMG", "ZK-IMG (halo2_proofs)", "#f59e0b"),
        ("VIMz", "VIMz (nova-snark)", "#8b5cf6"),
        ("Winterfell-STARK", "Winterfell STARK (PQ-128)", "#2563eb"),
        ("HierFold-PQ", "HierFold-PQ (Ours, PQ-128)", "#10b981"),
    ]
    res_list = ["64x64", "128x128"]
    data = {(r["resolution"], r["scheme"]): r for r in rows}

    # Left panel: Prover time (ms) on 64x64 and 128x128
    x0, y0, pw, ph = 75, 80, 380, 235
    max_t = max(float(r["prove_ms"]) for r in rows) * 1.15
    for i in range(5):
        y = y0 + ph - ph * i / 4.0
        val = max_t * i / 4.0
        svg.append(f'<line class="grid" x1="{x0}" y1="{y:.1f}" x2="{x0+pw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{x0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0+ph}"/>')
    svg.append(f'<line class="axis" x1="{x0}" y1="{y0+ph}" x2="{x0+pw}" y2="{y0+ph}"/>')
    svg.append(f'<text class="label" x="{x0-54}" y="{y0+ph/2:.1f}" transform="rotate(-90,{x0-54},{y0+ph/2:.1f})" text-anchor="middle">Prover Time (ms)</text>')

    grp_w = pw / len(res_list)
    bw = (grp_w - 26) / len(schemes)
    for ri, res in enumerate(res_list):
        gx = x0 + ri * grp_w + 13
        svg.append(f'<text class="tick" x="{gx+(grp_w-26)/2:.1f}" y="{y0+ph+18}" text-anchor="middle">{res} Image (10% BoxBlur)</text>')
        for si, (skey, _, color) in enumerate(schemes):
            v = float(data[(res, skey)]["prove_ms"])
            bh = max(3.0, (v / max_t) * ph)
            bx = gx + si * bw
            by = y0 + ph - bh
            svg.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bw-3:.1f}" height="{bh:.1f}" fill="{color}" rx="2"/>')
            svg.append(f'<text class="val" x="{bx+(bw-3)/2:.1f}" y="{by-4:.1f}" text-anchor="middle">{v:.0f}</text>')

    # Right panel: Setup + Prover Total Cold-Start Time (ms) on 128x128 (highlights trusted/key setup cost!)
    rx0, ry0, rw, rh = 525, 80, 380, 235
    totals_128 = []
    for skey, _, _ in schemes:
        r = data[("128x128", skey)]
        totals_128.append(float(r["setup_ms"]) + float(r["prove_ms"]))
    max_tot = max(totals_128) * 1.15
    for i in range(5):
        y = ry0 + rh - rh * i / 4.0
        val = max_tot * i / 4.0
        svg.append(f'<line class="grid" x1="{rx0}" y1="{y:.1f}" x2="{rx0+rw}" y2="{y:.1f}"/>')
        svg.append(f'<text class="tick" x="{rx0-8}" y="{y+4:.1f}" text-anchor="end">{val:.0f}</text>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0}" x2="{rx0}" y2="{ry0+rh}"/>')
    svg.append(f'<line class="axis" x1="{rx0}" y1="{ry0+rh}" x2="{rx0+rw}" y2="{ry0+rh}"/>')
    svg.append(f'<text class="label" x="{rx0-54}" y="{ry0+rh/2:.1f}" transform="rotate(-90,{rx0-54},{ry0+rh/2:.1f})" text-anchor="middle">128x128 Setup + Prove (ms)</text>')

    sbw = 48
    sgap = (rw - sbw * len(schemes)) / (len(schemes) + 1)
    for si, (skey, _, color) in enumerate(schemes):
        r = data[("128x128", skey)]
        setup_v = float(r["setup_ms"])
        prove_v = float(r["prove_ms"])
        tot_v = setup_v + prove_v
        bh_tot = max(3.0, (tot_v / max_tot) * rh)
        bh_prove = max(2.0, (prove_v / max_tot) * rh)
        bx = rx0 + sgap * (si + 1) + sbw * si
        # Setup part (lighter opacity) + Prove part (solid)
        by_tot = ry0 + rh - bh_tot
        by_prove = ry0 + rh - bh_prove
        svg.append(f'<rect x="{bx:.1f}" y="{by_tot:.1f}" width="{sbw}" height="{bh_tot:.1f}" fill="{color}" fill-opacity="0.35" rx="2"/>')
        svg.append(f'<rect x="{bx:.1f}" y="{by_prove:.1f}" width="{sbw}" height="{bh_prove:.1f}" fill="{color}" rx="2"/>')
        svg.append(f'<text class="val" x="{bx+sbw/2:.1f}" y="{by_tot-4:.1f}" text-anchor="middle">{tot_v:.0f}</text>')
        short_lbl = skey.replace("Winterfell-", "")
        svg.append(f'<text class="tick" x="{bx+sbw/2:.1f}" y="{ry0+rh+16}" text-anchor="middle" style="font-size:10px;">{short_lbl}</text>')

    lx = 35
    ly = 368
    for _, lbl, color in schemes:
        svg.append(f'<rect x="{lx}" y="{ly-10}" width="11" height="11" fill="{color}" rx="2"/>')
        svg.append(f'<text class="legend" x="{lx+15}" y="{ly}">{lbl}</text>')
        lx += 182
    svg.append('<text class="subtitle" x="470" y="395" text-anchor="middle">Right panel: solid bar = Prover time, translucent top = Trusted/Circuit Setup time (0 ms for STARK &amp; HierFold-PQ)</text>')
    svg.append("</svg>")
    with open(os.path.join(OUT_DIR, "fig_p2_7_real_external_libraries.svg"), "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


if __name__ == "__main__":
    plot_fig1_hierfold_ablation()
    plot_fig2_area_scaling()
    plot_fig3_halo_radius()
    plot_fig4_shape_4group()
    plot_fig5_1024_hd_ablation()
    plot_fig6_mainstream_comparison()
    plot_fig7_real_external_libraries()
    print(f"Generated Phase 2 vector SVG figures in {OUT_DIR}/")
