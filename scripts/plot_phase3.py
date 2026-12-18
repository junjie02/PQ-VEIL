#!/usr/bin/env python3
"""Generate publication-grade SVG figures for PQ-VEIL Phase 3 system benchmarks."""

import csv
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_DIR = os.path.join(ROOT, "bench", "results", "phase3")
FIG_DIR = os.path.join(CSV_DIR, "figures")
os.makedirs(FIG_DIR, exist_ok=True)


def load_csv(name):
    with open(os.path.join(CSV_DIR, name), newline="") as f:
        return list(csv.DictReader(f))


def plot_fig_p3_1():
    rows = load_csv("exp_p3_1_resolution_scaling.csv")
    # Focus on 1.56% and 6.25% local edit ratios across all 3 resolutions, plus full speedup bars
    W, H = 920, 440
    left, right, top, bottom = 75, 40, 62, 72
    pw, ph = W - left - right, H - top - bottom

    resolutions = ["256x256", "512x512", "1024x1024"]
    ratios = ["1.56", "6.25", "14.06", "25.00"]
    # Build 12 grouped pairs (3 resolutions x 4 ratios)
    max_y = max(float(r["full_verify_ms"]) for r in rows) * 1.15

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<rect width="100%" height="100%" fill="#0f172a"/>',
        f'<text x="{W/2}" y="28" text-anchor="middle" fill="#f8fafc" font-family="sans-serif" font-size="16" font-weight="bold">'
        'Exp-P3-1: Full vs. CachedIncremental Verification Latency Across Resolutions &amp; Edit Ratios</text>',
        f'<text x="{W/2}" y="47" text-anchor="middle" fill="#94a3b8" font-family="sans-serif" font-size="12">'
        'Block size 16x16 | Standard LCH | Median of 5 runs (Apple M2, Rust --release)</text>',
    ]

    # Grid lines
    for i in range(6):
        yv = max_y * i / 5
        y = top + ph - (yv / max_y) * ph
        svg.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left+pw}" y2="{y:.1f}" stroke="#1e293b" stroke-width="1"/>')
        svg.append(f'<text x="{left-10}" y="{y+4:.1f}" text-anchor="end" fill="#94a3b8" font-family="monospace" font-size="11">{yv:.0f} ms</text>')

    group_w = pw / len(rows)
    bar_w = group_w * 0.34

    for idx, r in enumerate(rows):
        gx = left + idx * group_w
        full_ms = float(r["full_verify_ms"])
        inc_ms = float(r["inc_verify_ms"])
        spd = float(r["speedup"])

        h_full = (full_ms / max_y) * ph
        h_inc = (inc_ms / max_y) * ph

        x1 = gx + group_w * 0.12
        x2 = x1 + bar_w + 3
        y1 = top + ph - h_full
        y2 = top + ph - h_inc

        svg.append(f'<rect x="{x1:.1f}" y="{y1:.1f}" width="{bar_w:.1f}" height="{h_full:.1f}" fill="#3b82f6" rx="3"/>')
        svg.append(f'<rect x="{x2:.1f}" y="{y2:.1f}" width="{bar_w:.1f}" height="{h_inc:.1f}" fill="#10b981" rx="3"/>')
        svg.append(f'<text x="{gx + group_w/2:.1f}" y="{min(y1, y2) - 5:.1f}" text-anchor="middle" fill="#34d399" font-family="monospace" font-size="10" font-weight="bold">{spd:.1f}x</text>')
        svg.append(f'<text x="{gx + group_w/2:.1f}" y="{top + ph + 16}" text-anchor="middle" fill="#cbd5e1" font-family="monospace" font-size="10">{r["edit_ratio_pct"]}%</text>')

        # Resolution group dividers and labels
        if idx % 4 == 0:
            if idx > 0:
                svg.append(f'<line x1="{gx:.1f}" y1="{top}" x2="{gx:.1f}" y2="{top+ph+38}" stroke="#334155" stroke-dasharray="4,3"/>')
            center_x = gx + 2 * group_w
            svg.append(f'<text x="{center_x:.1f}" y="{top + ph + 38}" text-anchor="middle" fill="#f8fafc" font-family="sans-serif" font-size="12" font-weight="bold">{r["resolution"]} ({r["cache_digest_kb"]} KB cache)</text>')

    # Axes & Legend
    svg.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top+ph}" stroke="#475569"/>')
    svg.append(f'<line x1="{left}" y1="{top+ph}" x2="{left+pw}" y2="{top+ph}" stroke="#475569"/>')
    svg.append(f'<rect x="{left+14}" y="{top+8}" width="12" height="12" fill="#3b82f6" rx="2"/>')
    svg.append(f'<text x="{left+32}" y="{top+18}" fill="#e2e8f0" font-family="sans-serif" font-size="12">Full Verify O(n)</text>')
    svg.append(f'<rect x="{left+155}" y="{top+8}" width="12" height="12" fill="#10b981" rx="2"/>')
    svg.append(f'<text x="{left+173}" y="{top+18}" fill="#e2e8f0" font-family="sans-serif" font-size="12">CachedIncremental O(t log4(n/t))</text>')
    svg.append("</svg>")

    out = os.path.join(FIG_DIR, "fig_p3_1_resolution_speedup.svg")
    with open(out, "w") as f:
        f.write("\n".join(svg))
    print("Wrote", out)


def plot_fig_p3_2():
    rows = load_csv("exp_p3_2_consecutive_10edits.csv")
    r512 = [r for r in rows if r["resolution"] == "512x512"]
    r1024 = [r for r in rows if r["resolution"] == "1024x1024"]

    W, H = 920, 440
    left, right, top, bottom = 75, 45, 62, 62
    pw, ph = W - left - right, H - top - bottom
    max_y = max(float(r["full_verify_total_ms"]) for r in rows) * 1.15

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<rect width="100%" height="100%" fill="#0f172a"/>',
        f'<text x="{W/2}" y="28" text-anchor="middle" fill="#f8fafc" font-family="sans-serif" font-size="16" font-weight="bold">'
        'Exp-P3-2: 10-Step Consecutive Editing E2E Verification (Auth + ML-DSA + HierFold-PQ 128-bit ZKP)</text>',
        f'<text x="{W/2}" y="47" text-anchor="middle" fill="#94a3b8" font-family="sans-serif" font-size="12">'
        'Full Verify grows linearly O(k + n) while CachedIncremental stays constant ~6-7 ms (up to 12.18x faster at Step 10)</text>',
    ]

    for i in range(6):
        yv = max_y * i / 5
        y = top + ph - (yv / max_y) * ph
        svg.append(f'<line x1="{left}" y1="{y:.1f}" x2="{left+pw}" y2="{y:.1f}" stroke="#1e293b" stroke-width="1"/>')
        svg.append(f'<text x="{left-10}" y="{y+4:.1f}" text-anchor="end" fill="#94a3b8" font-family="monospace" font-size="11">{yv:.0f} ms</text>')

    def x_of(step):
        return left + ((step - 1) / 9.0) * pw

    def y_of(val):
        return top + ph - (val / max_y) * ph

    for step in range(1, 11):
        x = x_of(step)
        svg.append(f'<text x="{x:.1f}" y="{top+ph+20}" text-anchor="middle" fill="#cbd5e1" font-family="monospace" font-size="11">Step {step}</text>')

    series = [
        (r1024, "full_verify_total_ms", "#f43f5e", "none", "1024x1024 Full Verify (cum 646.1 ms)"),
        (r512,  "full_verify_total_ms", "#3b82f6", "none", "512x512 Full Verify (cum 414.8 ms)"),
        (r1024, "inc_verify_total_ms",  "#10b981", "6,3",  "1024x1024 CachedIncremental (cum 71.0 ms, 9.10x)"),
        (r512,  "inc_verify_total_ms",  "#34d399", "3,3",  "512x512 CachedIncremental (cum 59.1 ms, 7.02x)"),
    ]

    for data, col, color, dash, _label in series:
        pts = " ".join(f"{x_of(int(r['step'])):.1f},{y_of(float(r[col])):.1f}" for r in data)
        dash_attr = f' stroke-dasharray="{dash}"' if dash != "none" else ""
        svg.append(f'<polyline fill="none" stroke="{color}" stroke-width="2.6"{dash_attr} points="{pts}"/>')
        for r in data:
            cx, cy = x_of(int(r["step"])), y_of(float(r[col]))
            svg.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="3.8" fill="{color}"/>')

    # Annotate Step 10 speedup
    y_full10 = y_of(float(r1024[-1]["full_verify_total_ms"]))
    y_inc10 = y_of(float(r1024[-1]["inc_verify_total_ms"]))
    x10 = x_of(10)
    svg.append(f'<text x="{x10-8:.1f}" y="{y_full10-10:.1f}" text-anchor="end" fill="#fda4af" font-family="monospace" font-size="11" font-weight="bold">87.0 ms</text>')
    svg.append(f'<text x="{x10-8:.1f}" y="{y_inc10-10:.1f}" text-anchor="end" fill="#6ee7b7" font-family="monospace" font-size="11" font-weight="bold">7.1 ms (12.18x)</text>')

    # Legend box
    lx, ly = left + 16, top + 10
    svg.append(f'<rect x="{lx-8}" y="{ly-6}" width="375" height="86" fill="#0b1120" fill-opacity="0.88" stroke="#334155" rx="6"/>')
    for idx, (_d, _c, color, dash, label) in enumerate(series):
        row_y = ly + 12 + idx * 19
        dash_attr = f' stroke-dasharray="{dash}"' if dash != "none" else ""
        svg.append(f'<line x1="{lx}" y1="{row_y}" x2="{lx+24}" y2="{row_y}" stroke="{color}" stroke-width="2.6"{dash_attr}/>')
        svg.append(f'<text x="{lx+32}" y="{row_y+4}" fill="#e2e8f0" font-family="sans-serif" font-size="12">{label}</text>')

    svg.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top+ph}" stroke="#475569"/>')
    svg.append(f'<line x1="{left}" y1="{top+ph}" x2="{left+pw}" y2="{top+ph}" stroke="#475569"/>')
    svg.append("</svg>")

    out = os.path.join(FIG_DIR, "fig_p3_2_consecutive_10edits.svg")
    with open(out, "w") as f:
        f.write("\n".join(svg))
    print("Wrote", out)


if __name__ == "__main__":
    plot_fig_p3_1()
    plot_fig_p3_2()
