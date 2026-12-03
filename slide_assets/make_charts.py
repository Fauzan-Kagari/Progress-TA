# -*- coding: utf-8 -*-
"""Generate 300-DPI charts for PPT Bimbingan slides 3-12.
All numbers come from the verified ground-truth (results_m3_v2 / results_m5)."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle
from matplotlib.lines import Line2D
import matplotlib.ticker as mticker

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts")
os.makedirs(OUT, exist_ok=True)

NAVY = "#303870"; SLATE = "#525C91"; CREAM = "#F4EDE2"; SOFT = "#ECE3D3"; SOFT2 = "#F8F4EC"
BRICK = "#C84B31"; AMBER = "#D9822B"; TEAL = "#1D6F63"; GRID = "#E6DDCC"; MUTED = "#8A8FB0"

plt.rcParams.update({
    "font.family": "Arial", "font.size": 14, "text.color": NAVY,
    "axes.edgecolor": NAVY, "axes.labelcolor": NAVY, "xtick.color": NAVY, "ytick.color": NAVY,
    "axes.spines.top": False, "axes.spines.right": False, "savefig.dpi": 300,
    "figure.facecolor": "white", "axes.facecolor": "white",
})

def idn(v, dec=2):
    """Indonesian number format: 1.234,56"""
    s = f"{v:,.{dec}f}"
    return s.replace(",", "X").replace(".", ",").replace("X", ".")

def save(fig, name):
    p = os.path.join(OUT, name)
    fig.savefig(p, dpi=300, facecolor=fig.get_facecolor())
    plt.close(fig)
    print("saved", p)

def clean(ax, left=True):
    ax.spines["left"].set_visible(left)
    ax.tick_params(length=0)

# ---------------------------------------------------------------- Slide 3
def slide3():
    fig = plt.figure(figsize=(9.35, 4.55))
    ax = fig.add_axes([0.235, 0.09, 0.73, 0.86])
    rows = [
        # label, sub, value, color, annotation, tag
        ("CRS Rule 913", "Scanner Detection", 16.67, BRICK, "16,67%  (raw 4,75%)", None),
        ("CRS Anomaly ≥ 5", "Full rule set", 83.87, AMBER, "83,87%  · 2.707 window lolos", None),
        ("Hybrid WAF (RF)", "T = 0,65", 100.0, TEAL, "100%  · 0% FP", None),
        None,
        ("sqlmap · UA diubah", "Rule 913", 0.0, BRICK, "0%  (dari 100% saat UA default)", None),
        ("Nikto · ua_slow", "CRS ≥ 5", 44.44, BRICK, "44,44%", None),
        ("Nikto · slow", "CRS ≥ 5", 45.56, BRICK, "45,56%", None),
        ("ZAP · ua_slow", "CRS ≥ 5", 79.33, AMBER, "79,33%", None),
    ]
    ypos = []
    y = 0
    for r in rows:
        if r is None:
            y += 0.9
            continue
        ypos.append((y, r)); y += 1
    H = 0.62
    for yy, (lab, sub, v, c, ann, _) in ypos:
        ax.barh(yy, 100, height=H, color=SOFT2, zorder=1)
        ax.barh(yy, max(v, 0.6), height=H, color=c, zorder=2)
        inside = v >= 60
        if inside:
            ax.text(v - 1.5, yy, ann, ha="right", va="center", color="white", fontsize=13, fontweight="bold", zorder=3)
        else:
            ax.text(max(v, 0.6) + 1.5, yy, ann, ha="left", va="center", color=c, fontsize=13, fontweight="bold", zorder=3)
        ax.text(-2.5, yy - 0.1, lab, ha="right", va="center", fontsize=13.5, fontweight="bold", color=NAVY)
        ax.text(-2.5, yy + 0.27, sub, ha="right", va="center", fontsize=11, color=SLATE)
    ax.set_ylim(y - 0.4, -1.05)
    ax.set_xlim(0, 100)
    ax.text(-31.5, -0.8, "A · Recall keseluruhan (run-balanced)", fontsize=12.5, fontweight="bold", color=SLATE, ha="left")
    ax.text(-31.5, 3.3, "B · Recall CRS saat UA diubah / laju diperlambat", fontsize=12.5, fontweight="bold", color=SLATE, ha="left")
    ax.set_yticks([])
    ax.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}%"))
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.tick_params(axis="x", labelsize=11, colors=SLATE, length=0)
    for s in ["left", "top", "right"]:
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="x", color=GRID, lw=0.8, zorder=0)
    ax.set_axisbelow(True)
    save(fig, "s03_crs_gap.png")

# ---------------------------------------------------------------- Slide 6
def slide6():
    fig = plt.figure(figsize=(9.45, 5.45))
    # Normal personas
    ax1 = fig.add_axes([0.24, 0.60, 0.70, 0.31])
    pers = [("guest", "10 run", 500, NAVY), ("student", "10 run", 606, NAVY),
            ("fast_crawler", "5 run", 350, TEAL), ("link_checker", "5 run", 350, TEAL),
            ("uptime_monitor", "5 run", 225, TEAL)]
    for i, (n, s, v, c) in enumerate(pers):
        ax1.barh(i, v, height=0.6, color=c)
        ax1.text(v + 10, i, f"{idn(v, 0)}  ·  {s}", va="center", fontsize=11.5, fontweight="bold", color=c)
        ax1.text(-14, i, n, ha="right", va="center", fontsize=12, fontweight="bold")
    ax1.set_xlim(0, 700); ax1.set_ylim(4.6, -0.6)
    ax1.legend([Rectangle((0, 0), 1, 1, color=NAVY), Rectangle((0, 0), 1, 1, color=TEAL)],
               ["pengguna manusia", "hard negative (bot sah)"], loc="lower right", frameon=False, fontsize=10,
               handlelength=1.1, bbox_to_anchor=(1.0, 0.0))
    ax1.set_yticks([]); ax1.tick_params(axis="x", labelsize=10, colors=SLATE, length=0)
    ax1.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 0)))
    for s in ["left"]: ax1.spines[s].set_visible(False)
    ax1.spines["bottom"].set_color(GRID); ax1.grid(axis="x", color=GRID, lw=0.7); ax1.set_axisbelow(True)
    fig.text(0.015, 0.955, "Trafik Normal  ·  35 run  ·  2.031 request  ·  263 window", fontsize=13, fontweight="bold", color=NAVY)
    fig.text(0.015, 0.918, "skala 0–700 request", fontsize=9.5, color=SLATE)

    # Scanning stacked
    ax2 = fig.add_axes([0.24, 0.12, 0.70, 0.30])
    vars_ = ["default", "ua", "slow", "ua_slow"]
    vcol = ["#8E2F1E", BRICK, AMBER, "#EDBB82"]
    tools = [("Nikto 2.6.1", "40 run · CLI asli", [27919, 27942, 566, 566]),
             ("sqlmap 1.6.4", "40 run · CLI asli", [2190, 2190, 1475, 1477]),
             ("OWASP ZAP", "40 run · simulasi", [3504, 3491, 1021, 1015])]
    for i, (n, s, vals) in enumerate(tools):
        left = 0
        for j, v in enumerate(vals):
            ax2.barh(i, v, left=left, height=0.62, color=vcol[j], edgecolor="white", lw=0.8)
            if v > 9000:
                ax2.text(left + v / 2, i, idn(v, 0), ha="center", va="center", color="white", fontsize=11, fontweight="bold")
            left += v
        detail = "  ·  ".join(f"{vars_[k]} {idn(vals[k],0)}" for k in range(4)) if left < 20000 else f"slow {idn(vals[2],0)} · ua_slow {idn(vals[3],0)}"
        ax2.text(left + 600, i - 0.12, idn(left, 0), va="center", fontsize=12, fontweight="bold", color=BRICK)
        ax2.text(left + 600, i + 0.24, detail, va="center", fontsize=9, color=SLATE)
        ax2.text(-900, i - 0.08, n, ha="right", va="center", fontsize=12, fontweight="bold")
        ax2.text(-900, i + 0.3, s, ha="right", va="center", fontsize=9.5, color=SLATE)
    ax2.set_xlim(0, 70000); ax2.set_ylim(2.6, -0.6)
    ax2.set_xticks([0, 10000, 20000, 30000, 40000, 50000, 60000])
    ax2.set_yticks([]); ax2.tick_params(axis="x", labelsize=10, colors=SLATE, length=0)
    ax2.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 0)))
    ax2.spines["left"].set_visible(False)
    ax2.spines["bottom"].set_color(GRID); ax2.grid(axis="x", color=GRID, lw=0.7); ax2.set_axisbelow(True)
    fig.text(0.015, 0.495, "Trafik Scanning  ·  120 run  ·  73.356 request  ·  14.384 window", fontsize=13, fontweight="bold", color=NAVY)
    fig.text(0.015, 0.458, "3 tool × 4 variasi × 10 run  ·  skala 0–60.000 request", fontsize=9.5, color=SLATE)
    handles = [Rectangle((0, 0), 1, 1, color=c) for c in vcol]
    fig.legend(handles, vars_, loc="lower center", ncol=4, frameon=False, fontsize=10.5,
               bbox_to_anchor=(0.59, -0.005), handlelength=1.2, columnspacing=1.6)
    save(fig, "s06_dataset.png")

# ---------------------------------------------------------------- Slide 8
def slide8a():
    fig = plt.figure(figsize=(9.1, 6.55))
    ax = fig.add_axes([0.09, 0.22, 0.89, 0.66])
    models = ["CRS Rule 913", "CRS Anomaly ≥ 5", "RF 14 Hybrid\nNested CV", "RF 14 Hybrid\nT = 0,65 (OOF)"]
    rec = [16.67, 83.87, 100.0, 100.0]
    f1 = [28.57, 91.23, 99.61, 100.0]
    cols = [BRICK, AMBER, "#4E9A8E", TEAL]
    foot = ["FPR 0,00%\nFN 13.701 window", "FPR 0,00%\nFN 2.707 window", "FPR 0,78%\n3 FP window (1 run)", "FPR 0,00%\n0/35 run normal FP"]
    w = 0.36
    for i in range(4):
        ax.bar(i - w / 2 - 0.02, rec[i], width=w, color=cols[i], zorder=2)
        ax.bar(i + w / 2 + 0.02, f1[i], width=w, color=cols[i], alpha=0.38, zorder=2, edgecolor=cols[i], lw=1.4)
        ax.text(i - w / 2 - 0.02, rec[i] + 1.6, idn(rec[i]).replace(",00", "") + "%", ha="center", va="bottom",
                fontsize=12.5, fontweight="bold", color=cols[i])
        ax.text(i + w / 2 + 0.02, f1[i] + 1.6, idn(f1[i]).replace(",00", "") + "%", ha="center", va="bottom",
                fontsize=12.5, fontweight="bold", color=NAVY)
        ax.text(i, -17, foot[i], ha="center", va="top", fontsize=11, color=SLATE, linespacing=1.35)
    ax.set_xticks(range(4)); ax.set_xticklabels(models, fontsize=13, fontweight="bold")
    ax.set_ylim(0, 117); ax.set_yticks([0, 25, 50, 75, 100])
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}%"))
    ax.tick_params(axis="y", labelsize=11, colors=SLATE, length=0); ax.tick_params(axis="x", length=0, pad=8)
    ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="y", color=GRID, lw=0.8, zorder=0); ax.set_axisbelow(True)
    ax.axvspan(1.5, 3.5, color=TEAL, alpha=0.05, zorder=0)
    handles = [Rectangle((0, 0), 1, 1, color=NAVY), Rectangle((0, 0), 1, 1, facecolor=NAVY, alpha=0.38, edgecolor=NAVY)]
    ax.legend(handles, ["Recall", "F1-score"], loc="upper left", bbox_to_anchor=(0.0, 1.16), ncol=2, frameon=False, fontsize=12)
    ax.text(2.5, 111.5, "Solusi Hybrid WAF", ha="center", fontsize=12, fontweight="bold", color=TEAL)
    save(fig, "s08_model_compare.png")

def slide8b():
    T = [0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90]
    FP = [3, 3, 3, 3, 3, 3, 3, 0, 0, 0, 0, 0, 0]
    FN = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]
    fig = plt.figure(figsize=(6.6, 3.35))
    ax = fig.add_axes([0.1, 0.2, 0.87, 0.62])
    ax.axvspan(0.625, 0.825, color=TEAL, alpha=0.12, zorder=0)
    ax.plot(T, FP, color=BRICK, lw=2.6, marker="o", ms=6, label="FP window (normal)", zorder=3)
    ax.plot(T, FN, color=AMBER, lw=2.6, marker="s", ms=5.5, label="FN window (scan)", zorder=3)
    ax.axvline(0.65, color=TEAL, lw=2, ls="--", zorder=2)
    ax.text(0.74, 2.0, "Zona optimal\n0 FP · 0 FN\nF1 100%", ha="center", va="center", fontsize=10.5, fontweight="bold", color=TEAL)
    ax.text(0.45, 3.75, "T = 0,30–0,60  ·  3 FP  ·  F1 99,61%", ha="center", va="center", fontsize=10.5, color=BRICK, fontweight="bold")
    ax.text(0.645, 4.25, "T = 0,65", fontsize=10.5, fontweight="bold", color=TEAL, ha="right", va="center")
    ax.set_xlim(0.28, 0.92); ax.set_ylim(-0.4, 4.6)
    ax.set_xticks([0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9])
    ax.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 1)))
    ax.set_yticks([0, 1, 2, 3])
    ax.tick_params(labelsize=10.5, colors=SLATE, length=0)
    ax.set_xlabel("Threshold probabilitas RF", fontsize=10.5, color=SLATE)
    ax.set_ylabel("jumlah window", fontsize=10.5, color=SLATE)
    ax.spines["left"].set_color(GRID); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="y", color=GRID, lw=0.7); ax.set_axisbelow(True)
    ax.legend(loc="upper left", bbox_to_anchor=(-0.02, 1.3), ncol=2, frameon=False, fontsize=10.5)
    save(fig, "s08_threshold_sweep.png")

# ---------------------------------------------------------------- Slide 9
G_COL = {"G1": NAVY, "G2": TEAL, "G3": SLATE}

def slide9a():
    feats = [("max_anomaly_score", "G3", 18.9), ("mean_crs_rule_count", "G3", 17.2), ("error_total_ratio", "G2", 13.7),
             ("mean_num_params", "G1", 13.2), ("error_404_ratio", "G2", 10.7), ("mean_payload_len", "G1", 9.0)]
    fig = plt.figure(figsize=(5.1, 5.35))
    ax = fig.add_axes([0.05, 0.13, 0.9, 0.84])
    for i, (f, g, v) in enumerate(feats):
        ax.barh(i, v, height=0.36, color=G_COL[g])
        ax.text(0, i - 0.38, f, fontsize=12, fontweight="bold", color=NAVY, family="Consolas", va="center")
        ax.text(v + 0.4, i, idn(v, 1) + "%", va="center", fontsize=12.5, fontweight="bold", color=G_COL[g])
    ax.set_xlim(0, 23.5); ax.set_ylim(5.55, -0.85)
    ax.set_yticks([]); ax.set_xticks([])
    for s in ["left", "bottom"]: ax.spines[s].set_visible(False)
    handles = [Rectangle((0, 0), 1, 1, color=G_COL[k]) for k in ["G1", "G2", "G3"]]
    fig.legend(handles, ["Request", "Temporal", "CRS"], loc="lower center", ncol=3, frameon=False, fontsize=11,
               bbox_to_anchor=(0.5, 0.0), handlelength=1.1, columnspacing=1.2)
    save(fig, "s09_feature_importance.png")

def slide9b():
    fig = plt.figure(figsize=(5.1, 5.35))
    ax = fig.add_axes([0.13, 0.19, 0.85, 0.72])
    labels = ["sqlmap", "ZAP", "Nikto", "Nikto\n10 fitur"]
    vals = [100.0, 98.38, 72.14, 65.58]
    cols = [TEAL, TEAL, AMBER, BRICK]
    # ghost raw recall bar for Nikto
    ax.bar(2, 98.42 - 72.14, bottom=72.14, width=0.62, color="#FBEBD9", edgecolor=AMBER, lw=1.6, ls=(0, (4, 3)), zorder=1)
    ax.text(2, 86, "raw\n98,42%", ha="center", va="center", fontsize=10.5, color=AMBER, fontweight="bold", zorder=3)
    for i, (v, c) in enumerate(zip(vals, cols)):
        ax.bar(i, v, width=0.62, color=c, zorder=2)
        ax.text(i, v - 3, idn(v).replace(",00", "") + "%", ha="center", va="top", color="white", fontsize=12, fontweight="bold", zorder=3)
    ax.text(1, 100.5, "T*=0,40", ha="center", va="bottom", fontsize=9.5, color=SLATE)
    ax.text(2, 100.5, "T*=0,30", ha="center", va="bottom", fontsize=9.5, color=SLATE)
    ax.set_xticks(range(4)); ax.set_xticklabels(labels, fontsize=12, fontweight="bold")
    ax.set_ylim(0, 118); ax.set_yticks([0, 25, 50, 75, 100])
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}%"))
    ax.tick_params(axis="y", labelsize=10, colors=SLATE, length=0); ax.tick_params(axis="x", length=0)
    ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="y", color=GRID, lw=0.7, zorder=0); ax.set_axisbelow(True)
    fig.text(0.13, 0.035, "Bal-Recall pada tool yang tidak pernah dilatih\n(RF 14 fitur kecuali ditandai)", fontsize=10, color=SLATE)
    save(fig, "s09_loto.png")

def slide9c():
    W = [5, 10, 15, 20, 30]
    f1 = [99.49, 99.64, 99.61, 99.43, 100.0]
    fpr = [0.80, 0.71, 0.78, 1.14, 0.00]
    fig = plt.figure(figsize=(5.1, 5.35))
    ax = fig.add_axes([0.15, 0.2, 0.7, 0.68])
    x = range(len(W))
    ax.axvspan(1.6, 2.4, color=TEAL, alpha=0.13, zorder=0)
    ax2 = ax.twinx()
    ax2.bar(x, fpr, width=0.5, color=BRICK, alpha=0.28, zorder=1)
    for i, v in enumerate(fpr):
        ax2.text(i, v + 0.04, idn(v) + "%", ha="center", va="bottom", fontsize=9.5, color=BRICK, fontweight="bold")
    ax2.set_ylim(0, 4.2); ax2.set_yticks([0, 0.5, 1.0])
    ax2.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 1) + "%"))
    ax2.tick_params(labelsize=9.5, colors=BRICK, length=0)
    ax2.spines["right"].set_visible(True); ax2.spines["right"].set_color(GRID); ax2.spines["top"].set_visible(False)
    ax2.spines["left"].set_visible(False); ax2.spines["bottom"].set_visible(False)
    ax.set_zorder(ax2.get_zorder() + 1); ax.patch.set_visible(False)
    ax.plot(x, f1, color=NAVY, lw=2.6, marker="o", ms=7, zorder=3)
    ax.plot([2], [f1[2]], marker="o", ms=15, color=TEAL, zorder=4)
    for i, v in enumerate(f1):
        below = i == 3
        ax.text(i, v - 0.08 if below else v + 0.07, (idn(v) if v < 100 else "100") + "%", ha="center",
                va="top" if below else "bottom", fontsize=10, fontweight="bold", color=TEAL if i == 2 else NAVY)
    ax.set_ylim(98.6, 100.25)
    ax.set_yticks([99.0, 99.5, 100.0])
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 1) + "%"))
    ax.set_xticks(list(x)); ax.set_xticklabels([f"W={w}" for w in W], fontsize=11.5, fontweight="bold")
    ax.get_xticklabels()[2].set_color(TEAL)
    ax.tick_params(axis="y", labelsize=9.5, colors=NAVY, length=0); ax.tick_params(axis="x", length=0)
    ax.spines["left"].set_color(GRID); ax.spines["bottom"].set_color(GRID)
    ax.text(2, 98.72, "DIPILIH", ha="center", fontsize=10, fontweight="bold", color=TEAL)
    ax.text(4, 98.72, "2× request\nsblm deteksi", ha="center", fontsize=8.5, color=SLATE)
    handles = [Line2D([0], [0], color=NAVY, lw=2.6, marker="o"), Rectangle((0, 0), 1, 1, color=BRICK, alpha=0.28)]
    fig.legend(handles, ["Bal-F1 (kiri)", "Bal-FPR (kanan)"], loc="upper center", ncol=2, frameon=False, fontsize=10.5,
               bbox_to_anchor=(0.5, 1.0))
    fig.text(0.15, 0.035, "RF 14 fitur · T = 0,50 · FPR W=15 → 0% di T = 0,65", fontsize=9.5, color=SLATE)
    save(fig, "s09_window.png")

# ---------------------------------------------------------------- Slide 11
def slide11():
    fig = plt.figure(figsize=(11.5, 3.05))
    ax = fig.add_axes([0.235, 0.2, 0.74, 0.76])
    rows = [("Default sqlmap", "Layer 1 · CRS", 0.0044, None, NAVY, "1 request  ·  0,0044 s"),
            ("Evasive ua_slow", "Layer 2 · RF (×3)", 5.34, 5.44, TEAL, "15 request  ·  5,34–5,44 s  ·  prob 0,98"),
            ("Real Nikto slow", "Layer 2 · RF  (-Pause 1)", 15.50, None, TEAL, "15 request  ·  15,50 s  ·  prob 0,9916")]
    for i, (n, s, t, t2, c, ann) in enumerate(rows):
        ax.plot([0, 17], [i, i], color=SOFT, lw=10, solid_capstyle="round", zorder=1)
        ax.plot([0, t], [i, i], color=c, lw=10, solid_capstyle="round", zorder=2, alpha=0.9)
        if t2:
            ax.plot([t, t2], [i, i], color=c, lw=10, zorder=2)
        end = t2 or t
        ax.scatter([end], [i], s=260, color="white", edgecolor=c, lw=3, zorder=3)
        ax.scatter([end], [i], s=60, color=c, zorder=4)
        ha = "left"
        ax.text(end + 0.45, i - 0.02, ann, va="center", ha=ha, fontsize=12.5, fontweight="bold", color=c) if end < 10 else \
            ax.text(end - 0.45, i - 0.36, ann, va="center", ha="right", fontsize=12.5, fontweight="bold", color=c)
        ax.text(-0.5, i - 0.1, n, ha="right", va="center", fontsize=13, fontweight="bold", color=NAVY)
        ax.text(-0.5, i + 0.28, s, ha="right", va="center", fontsize=10.5, color=SLATE)
    ax.set_xlim(-0.2, 17.2); ax.set_ylim(2.6, -0.6)
    ax.set_yticks([]); ax.set_xticks([0, 2.5, 5, 7.5, 10, 12.5, 15])
    ax.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 1).replace(",0", "") + " s"))
    ax.tick_params(axis="x", labelsize=10.5, colors=SLATE, length=0)
    for s in ["left"]: ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(GRID); ax.grid(axis="x", color=GRID, lw=0.7, zorder=0); ax.set_axisbelow(True)
    save(fig, "s11_ttd.png")

# ---------------------------------------------------------------- Slide 12
def slide12():
    C = ["C = 1", "C = 5", "C = 10"]
    lat = {"Tanpa WAF": [21.65, 49.92, 82.80], "CRS Saja": [23.54, 48.59, 91.66], "Hybrid WAF": [23.70, 49.66, 92.80]}
    rps = {"Tanpa WAF": [46.02, 97.37, 114.15], "CRS Saja": [42.35, 100.47, 103.24], "Hybrid WAF": [42.06, 98.11, 102.49]}
    cols = {"Tanpa WAF": "#B8AF9E", "CRS Saja": SLATE, "Hybrid WAF": TEAL}
    fig = plt.figure(figsize=(10.5, 6.75))
    axes = [fig.add_axes([0.07, 0.13, 0.41, 0.72]), fig.add_axes([0.575, 0.13, 0.41, 0.72])]
    for ax, data, title, unit, top in [(axes[0], lat, "Mean Latency (ms)  ↓ lebih baik", "ms", 112),
                                       (axes[1], rps, "Throughput (RPS)  ↑ lebih baik", "", 135)]:
        w = 0.26
        for k, (name, vals) in enumerate(data.items()):
            xs = [i + (k - 1) * (w + 0.02) for i in range(3)]
            ax.bar(xs, vals, width=w, color=cols[name], zorder=2, label=name)
            for xx, v in zip(xs, vals):
                ax.text(xx, v + top * 0.012, idn(v), ha="center", va="bottom", fontsize=9.5, rotation=90,
                        color=cols[name] if name != "Tanpa WAF" else "#7D7565", fontweight="bold")
        ax.set_xticks(range(3)); ax.set_xticklabels(C, fontsize=13, fontweight="bold")
        ax.set_ylim(0, top)
        ax.tick_params(axis="y", labelsize=10.5, colors=SLATE, length=0); ax.tick_params(axis="x", length=0, pad=6)
        ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
        ax.grid(axis="y", color=GRID, lw=0.7, zorder=0); ax.set_axisbelow(True)
        ax.set_title(title, fontsize=14, fontweight="bold", color=NAVY, loc="left", pad=12)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, frameon=False, fontsize=12, bbox_to_anchor=(0.5, 0.0))
    save(fig, "s12_benchmark.png")

if __name__ == "__main__":
    slide3(); slide6(); slide8a(); slide8b(); slide9a(); slide9b(); slide9c(); slide11(); slide12()
