# -*- coding: utf-8 -*-
"""Simplified, easy-to-read 300-DPI charts for PPT Bimbingan (slides 3, 6, 8, 9, 11, 12).
100% verified ground-truth numbers, plain Indonesian labels."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle
import matplotlib.ticker as mticker

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "charts_v2")
os.makedirs(OUT, exist_ok=True)

NAVY = "#303870"; SLATE = "#525C91"; CREAM = "#F4EDE2"; SOFT = "#ECE3D3"; SOFT2 = "#F8F4EC"
BRICK = "#C84B31"; AMBER = "#D9822B"; TEAL = "#1D6F63"; GRID = "#E6DDCC"

plt.rcParams.update({
    "font.family": "Arial", "font.size": 14, "text.color": NAVY,
    "axes.edgecolor": NAVY, "axes.labelcolor": NAVY, "xtick.color": NAVY, "ytick.color": NAVY,
    "axes.spines.top": False, "axes.spines.right": False, "savefig.dpi": 300,
    "figure.facecolor": "white", "axes.facecolor": "white",
})

def idn(v, dec=2):
    s = f"{v:,.{dec}f}"
    return s.replace(",", "X").replace(".", ",").replace("X", ".")

def save(fig, name):
    p = os.path.join(OUT, name)
    fig.savefig(p, dpi=300, facecolor=fig.get_facecolor())
    plt.close(fig)
    print("saved", p)

# ---------------------------------------------------------------- Slide 3 (Simplified)
def slide3():
    fig = plt.figure(figsize=(9.3, 3.35))
    ax = fig.add_axes([0.31, 0.14, 0.65, 0.80])
    rows = [
        ("WAF Standar\n(Cek Nama Scanner)", 16.67, BRICK, "16,67%  ·  83% lolos!"),
        ("WAF Standar\n(Semua Aturan CRS)", 83.87, AMBER, "83,87%  ·  2.707 lolos"),
        ("Hybrid WAF Usulan\n(CRS + AI Random Forest)", 100.0, TEAL, "100% tertangkap · 0 salah blokir"),
    ]
    for i, (lab, v, c, ann) in enumerate(rows):
        ax.barh(i, 100, height=0.58, color=SOFT2, zorder=1)
        ax.barh(i, v, height=0.58, color=c, zorder=2)
        if v >= 75:
            ax.text(v - 2.0, i, ann, ha="right", va="center", color="white", fontsize=12.5, fontweight="bold", zorder=3)
        else:
            ax.text(v + 2.0, i, ann, ha="left", va="center", color=c, fontsize=12.5, fontweight="bold", zorder=3)
        ax.text(-3.0, i, lab, ha="right", va="center", fontsize=12.5, fontweight="bold", color=NAVY)
    ax.set_ylim(2.55, -0.55); ax.set_xlim(0, 100)
    ax.set_yticks([]); ax.set_xticks([0, 25, 50, 75, 100])
    ax.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}%"))
    ax.tick_params(axis="x", labelsize=11, colors=SLATE, length=0)
    ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="x", color=GRID, lw=0.8, zorder=0); ax.set_axisbelow(True)
    save(fig, "s03_simple.png")

# ---------------------------------------------------------------- Slide 6 (Simplified)
def slide6():
    fig = plt.figure(figsize=(9.3, 4.4))
    # Top: Normal (2 groups)
    ax1 = fig.add_axes([0.29, 0.62, 0.65, 0.27])
    norm = [
        ("Pengguna Manusia\n(guest & student · 20 run)", 1106, NAVY, "1.106 req"),
        ("Bot Sah / Hard Negative\n(crawler, checker, uptime · 15 run)", 925, TEAL, "925 req"),
    ]
    for i, (lab, v, c, ann) in enumerate(norm):
        ax1.barh(i, v, height=0.58, color=c, zorder=2)
        ax1.text(v + 20, i, ann, va="center", fontsize=12.5, fontweight="bold", color=c)
        ax1.text(-25, i, lab, ha="right", va="center", fontsize=11, fontweight="bold", color=NAVY)
    ax1.set_xlim(0, 1400); ax1.set_ylim(1.55, -0.55)
    ax1.set_yticks([]); ax1.set_xticks([0, 500, 1000])
    ax1.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 0)))
    ax1.tick_params(axis="x", labelsize=10, colors=SLATE, length=0)
    ax1.spines["left"].set_visible(False); ax1.spines["bottom"].set_color(GRID)
    ax1.grid(axis="x", color=GRID, lw=0.7); ax1.set_axisbelow(True)
    fig.text(0.02, 0.93, "Trafik Normal  ·  35 Skenario (2.031 Request)", fontsize=13.5, fontweight="bold", color=NAVY)

    # Bottom: Scanning (3 tools)
    ax2 = fig.add_axes([0.29, 0.11, 0.65, 0.34])
    scan = [
        ("Nikto 2.6.1\n(40 run · CLI asli)", 56993, BRICK, "56.993 req"),
        ("OWASP ZAP\n(40 run · simulasi)", 9031, AMBER, "9.031 req"),
        ("sqlmap 1.6.4\n(40 run · CLI asli)", 7332, "#B85D3B", "7.332 req"),
    ]
    for i, (lab, v, c, ann) in enumerate(scan):
        ax2.barh(i, v, height=0.58, color=c, zorder=2)
        ax2.text(v + 1100, i, ann, va="center", fontsize=12.5, fontweight="bold", color=c)
        ax2.text(-1300, i, lab, ha="right", va="center", fontsize=11, fontweight="bold", color=NAVY)
    ax2.set_xlim(0, 72000); ax2.set_ylim(2.55, -0.55)
    ax2.set_yticks([]); ax2.set_xticks([0, 20000, 40000, 60000])
    ax2.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 0)))
    ax2.tick_params(axis="x", labelsize=10, colors=SLATE, length=0)
    ax2.spines["left"].set_visible(False); ax2.spines["bottom"].set_color(GRID)
    ax2.grid(axis="x", color=GRID, lw=0.7); ax2.set_axisbelow(True)
    fig.text(0.02, 0.49, "Trafik Serangan Scanning  ·  120 Skenario (73.356 Request)", fontsize=13.5, fontweight="bold", color=BRICK)
    save(fig, "s06_simple.png")

# ---------------------------------------------------------------- Slide 8 (Simplified)
def slide8a():
    fig = plt.figure(figsize=(8.9, 5.9))
    ax = fig.add_axes([0.10, 0.22, 0.87, 0.68])
    models = ["WAF Standar\n(Rule 913)", "WAF Standar\n(CRS ≥ 5)", "Hybrid WAF\n(CRS + AI, T=0,65)"]
    rec = [16.67, 83.87, 100.0]
    cols = [BRICK, AMBER, TEAL]
    foot = ["13.701 jendela lolos\nF1: 28,57%", "2.707 jendela lolos\nF1: 91,23%", "0 jendela lolos · 0 salah blokir\nF1: 100%"]
    for i in range(3):
        ax.bar(i, rec[i], width=0.52, color=cols[i], zorder=2)
        ax.text(i, rec[i] + 2.5, (idn(rec[i]) if rec[i] < 100 else "100") + "%", ha="center", va="bottom",
                fontsize=18, fontweight="bold", color=cols[i])
        ax.text(i, -19, foot[i], ha="center", va="top", fontsize=11.5, color=SLATE, linespacing=1.4)
    ax.set_xticks(range(3)); ax.set_xticklabels(models, fontsize=13.5, fontweight="bold")
    ax.set_ylim(0, 118); ax.set_yticks([0, 25, 50, 75, 100])
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}%"))
    ax.tick_params(axis="y", labelsize=11, colors=SLATE, length=0); ax.tick_params(axis="x", length=0, pad=10)
    ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="y", color=GRID, lw=0.8, zorder=0); ax.set_axisbelow(True)
    ax.set_ylabel("% Serangan Scanning Tertangkap (Recall)", fontsize=12, color=SLATE)
    save(fig, "s08_simple_compare.png")

def slide8b():
    T = [0.30, 0.40, 0.50, 0.60, 0.65, 0.70, 0.80, 0.85, 0.90]
    FP = [3, 3, 3, 3, 0, 0, 0, 0, 0]
    FN = [0, 0, 0, 0, 0, 0, 0, 1, 2]
    fig = plt.figure(figsize=(6.4, 3.0))
    ax = fig.add_axes([0.11, 0.22, 0.86, 0.62])
    ax.axvspan(0.625, 0.825, color=TEAL, alpha=0.13, zorder=0)
    ax.plot(T, FP, color=BRICK, lw=2.8, marker="o", ms=6.5, label="Salah blokir user normal (FP)", zorder=3)
    ax.plot(T, FN, color=AMBER, lw=2.8, marker="s", ms=6, label="Scanner lolos (FN)", zorder=3)
    ax.axvline(0.65, color=TEAL, lw=2.2, ls="--", zorder=2)
    ax.text(0.73, 2.0, "ZONA AMAN\n0 salah blokir\n0 lolos", ha="center", va="center", fontsize=10.5, fontweight="bold", color=TEAL)
    ax.text(0.45, 3.65, "Batas 0,50: masih 3 salah blokir", ha="center", va="center", fontsize=10.5, color=BRICK, fontweight="bold")
    ax.text(0.64, 4.15, "Dipilih: 0,65", fontsize=10.5, fontweight="bold", color=TEAL, ha="right")
    ax.set_xlim(0.28, 0.92); ax.set_ylim(-0.4, 4.5)
    ax.set_xticks([0.3, 0.5, 0.65, 0.8, 0.9])
    ax.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: idn(v, 2).rstrip("0").rstrip(",")))
    ax.set_yticks([0, 1, 2, 3])
    ax.tick_params(labelsize=10.5, colors=SLATE, length=0)
    ax.set_xlabel("Batas Skor AI (Threshold)", fontsize=10.5, color=SLATE)
    ax.set_ylabel("Jumlah salah", fontsize=10.5, color=SLATE)
    ax.spines["left"].set_color(GRID); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="y", color=GRID, lw=0.7); ax.set_axisbelow(True)
    ax.legend(loc="upper left", bbox_to_anchor=(-0.03, 1.32), ncol=2, frameon=False, fontsize=9.8)
    save(fig, "s08_simple_threshold.png")

# ---------------------------------------------------------------- Slide 9 (Simplified: Top Fitur & LOTO)
def slide9_fi():
    feats = [
        ("Skor Anomali WAF", 18.9, SLATE),
        ("Jumlah Aturan WAF", 17.2, SLATE),
        ("Rasio Total Error", 13.7, TEAL),
        ("Jumlah Parameter", 13.2, NAVY),
        ("Rasio Error 404", 10.7, TEAL),
        ("Panjang Payload", 9.0, NAVY),
    ]
    fig = plt.figure(figsize=(7.6, 2.55))
    ax = fig.add_axes([0.30, 0.06, 0.64, 0.88])
    for i, (lab, v, c) in enumerate(feats):
        ax.barh(i, v, height=0.62, color=c)
        ax.text(v + 0.4, i, idn(v, 1) + "%", va="center", fontsize=12, fontweight="bold", color=c)
        ax.text(-0.5, i, lab, ha="right", va="center", fontsize=12, fontweight="bold", color=NAVY)
    ax.set_xlim(0, 23.5); ax.set_ylim(5.55, -0.55)
    ax.set_yticks([]); ax.set_xticks([])
    for s in ["left", "bottom"]: ax.spines[s].set_visible(False)
    save(fig, "s09_simple_fi.png")

def slide9_loto():
    fig = plt.figure(figsize=(7.6, 2.45))
    ax = fig.add_axes([0.24, 0.14, 0.72, 0.78])
    rows = [
        ("sqlmap (baru)", 100.0, TEAL, "100% tertangkap"),
        ("OWASP ZAP (baru)", 98.38, TEAL, "98,38% tertangkap"),
        ("Nikto (baru)", 72.14, AMBER, "72,14%  (raw 98,42% · sulit di mode slow)"),
    ]
    for i, (lab, v, c, ann) in enumerate(rows):
        ax.barh(i, 100, height=0.58, color=SOFT2, zorder=1)
        ax.barh(i, v, height=0.58, color=c, zorder=2)
        if v >= 90:
            ax.text(v - 2.0, i, ann, ha="right", va="center", color="white", fontsize=11.5, fontweight="bold", zorder=3)
        else:
            ax.text(v - 2.0, i, "72,14%", ha="right", va="center", color="white", fontsize=11.5, fontweight="bold", zorder=3)
            ax.text(v + 1.8, i, "raw 98,42%", ha="left", va="center", color=AMBER, fontsize=10.5, fontweight="bold", zorder=3)
        ax.text(-2.5, i, lab, ha="right", va="center", fontsize=11.5, fontweight="bold", color=NAVY)
    ax.set_xlim(0, 100); ax.set_ylim(2.55, -0.55)
    ax.set_yticks([]); ax.set_xticks([0, 25, 50, 75, 100])
    ax.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}%"))
    ax.tick_params(axis="x", labelsize=10, colors=SLATE, length=0)
    ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="x", color=GRID, lw=0.7, zorder=0); ax.set_axisbelow(True)
    save(fig, "s09_simple_loto.png")

# ---------------------------------------------------------------- Slide 11 (Simplified TTD)
def slide11():
    fig = plt.figure(figsize=(10.2, 2.85))
    ax = fig.add_axes([0.26, 0.22, 0.71, 0.72])
    rows = [
        ("sqlmap Default", "Langsung oleh CRS (Layer 1)", 0.0044, NAVY, "Request ke-1  ·  0,0044 detik"),
        ("Scanner Tersamar", "Oleh AI Random Forest (Layer 2)", 5.40, TEAL, "Request ke-15  ·  5,34–5,44 detik"),
        ("Nikto Lambat Asli", "Oleh AI Random Forest (Layer 2)", 15.50, TEAL, "Request ke-15  ·  15,50 detik"),
    ]
    for i, (n, s, t, c, ann) in enumerate(rows):
        ax.plot([0, 17], [i, i], color=SOFT, lw=10, solid_capstyle="round", zorder=1)
        ax.plot([0, t], [i, i], color=c, lw=10, solid_capstyle="round", zorder=2)
        ax.scatter([t], [i], s=240, color="white", edgecolor=c, lw=3, zorder=3)
        ax.scatter([t], [i], s=55, color=c, zorder=4)
        if t < 10:
            ax.text(t + 0.5, i, ann, va="center", ha="left", fontsize=12, fontweight="bold", color=c)
        else:
            ax.text(t - 0.5, i - 0.38, ann, va="center", ha="right", fontsize=12, fontweight="bold", color=c)
        ax.text(-0.5, i - 0.12, n, ha="right", va="center", fontsize=12.5, fontweight="bold", color=NAVY)
        ax.text(-0.5, i + 0.28, s, ha="right", va="center", fontsize=10, color=SLATE)
    ax.set_xlim(-0.2, 17.2); ax.set_ylim(2.6, -0.6)
    ax.set_yticks([]); ax.set_xticks([0, 5, 10, 15])
    ax.xaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)} detik"))
    ax.tick_params(axis="x", labelsize=10.5, colors=SLATE, length=0)
    ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
    ax.grid(axis="x", color=GRID, lw=0.7, zorder=0); ax.set_axisbelow(True)
    save(fig, "s11_simple_ttd.png")

# ---------------------------------------------------------------- Slide 12 (Simplified Benchmark)
def slide12():
    C = ["1 User", "5 User", "10 User"]
    lat = {"Tanpa WAF": [21.65, 49.92, 82.80], "WAF CRS Saja": [23.54, 48.59, 91.66], "Hybrid WAF (CRS+AI)": [23.70, 49.66, 92.80]}
    rps = {"Tanpa WAF": [46.02, 97.37, 114.15], "WAF CRS Saja": [42.35, 100.47, 103.24], "Hybrid WAF (CRS+AI)": [42.06, 98.11, 102.49]}
    cols = {"Tanpa WAF": "#B8AF9E", "WAF CRS Saja": SLATE, "Hybrid WAF (CRS+AI)": TEAL}
    fig = plt.figure(figsize=(10.2, 6.2))
    axes = [fig.add_axes([0.075, 0.16, 0.40, 0.68]), fig.add_axes([0.575, 0.16, 0.40, 0.68])]
    for ax, data, title, top in [
        (axes[0], lat, "Waktu Tunggu Halaman (ms)\nMakin pendek = makin cepat", 112),
        (axes[1], rps, "Kapasitas Layanan (Req / detik)\nMakin tinggi = makin kuat", 136),
    ]:
        w = 0.25
        for k, (name, vals) in enumerate(data.items()):
            xs = [i + (k - 1) * (w + 0.025) for i in range(3)]
            ax.bar(xs, vals, width=w, color=cols[name], zorder=2, label=name)
            for xx, v in zip(xs, vals):
                ax.text(xx, v + top * 0.015, idn(v, 1), ha="center", va="bottom", fontsize=9.5, rotation=90,
                        color=cols[name] if name != "Tanpa WAF" else "#7D7565", fontweight="bold")
        ax.set_xticks(range(3)); ax.set_xticklabels(C, fontsize=13, fontweight="bold")
        ax.set_ylim(0, top)
        ax.tick_params(axis="y", labelsize=10.5, colors=SLATE, length=0); ax.tick_params(axis="x", length=0, pad=7)
        ax.spines["left"].set_visible(False); ax.spines["bottom"].set_color(GRID)
        ax.grid(axis="y", color=GRID, lw=0.7, zorder=0); ax.set_axisbelow(True)
        ax.set_title(title, fontsize=13, fontweight="bold", color=NAVY, loc="left", pad=12, linespacing=1.35)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, frameon=False, fontsize=11.5, bbox_to_anchor=(0.5, 0.01))
    save(fig, "s12_simple_benchmark.png")

if __name__ == "__main__":
    slide3(); slide6(); slide8a(); slide8b(); slide9_fi(); slide9_loto(); slide11(); slide12()
