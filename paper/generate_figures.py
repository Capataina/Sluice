# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "matplotlib>=3.9",
#   "numpy>=2.0",
# ]
# ///
"""
Reproducibly generates all vector PDF figures for `paper/sluice.tex` directly from
`results/v1.0-research-bundle.json` (zero hardcoded benchmark numbers).

Matches the Google/DeepMind visual kit:
- 6.7 in width matching LaTeX textwidth, pdf.fonttype = 42 (editable vector text)
- Consistent polarity: higher / longer / right = faster / better
- Muted Material 600/700 palette matching `paper/sluice.tex`
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
BUNDLE_PATH = ROOT / "results" / "v1.0-research-bundle.json"
FIG_DIR = ROOT / "paper" / "figures"

# Shared Material 600/700 palette (mirrors paper/sluice.tex)
C_SLUICE = "#1A73E8"
C_PR4570 = "#E37400"
C_STOCK = "#5F6368"
C_GREEN = "#1E8E3E"
C_GREEN_BG = "#E6F4EA"
C_RED = "#D93025"
C_RED_BG = "#FCE8E6"
C_GRID = "#E8EAED"
C_INK = "#202124"
C_MUTED = "#5F6368"


def round_half_up(val: float) -> int:
    return int(math.floor(val + 0.5))


def configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Helvetica", "DejaVu Sans", "Arial"],
            "font.size": 8.5,
            "axes.titlesize": 9.0,
            "axes.titleweight": "bold",
            "axes.labelsize": 8.4,
            "axes.edgecolor": "#DADCE0",
            "axes.linewidth": 0.7,
            "axes.labelcolor": C_INK,
            "xtick.color": C_MUTED,
            "ytick.color": C_INK,
            "text.color": C_INK,
            "grid.color": C_GRID,
            "grid.linestyle": "--",
            "grid.linewidth": 0.65,
            "legend.frameon": False,
            "legend.fontsize": 7.9,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )


def clean_axes(ax: plt.Axes, axis_grid: str = "y") -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_axisbelow(True)
    ax.grid(True, axis=axis_grid, color=C_GRID, linestyle="--", linewidth=0.65)


def load_bundle() -> dict:
    return json.loads(BUNDLE_PATH.read_text(encoding="utf-8"))


def fig1_headline_goodput(bundle: dict) -> None:
    """Figure 1: Healthy-domain goodput (req/s, higher is faster) with 3-repeat [min, max] bars."""
    scenarios = [
        ("clean", "Clean\n20-Domain"),
        ("thrash", "50-Session\nThrash"),
        ("storm429", "2-Domain\n429 Storm"),
        ("tarpit", "2-Domain\n1.2s Tarpit"),
    ]
    x = np.arange(len(scenarios))
    width = 0.25

    fig, ax = plt.subplots(figsize=(6.7, 2.7))
    clean_axes(ax, axis_grid="y")

    candidates = [
        ("stock", "Stock Crawlee v4 (LRU 10)", C_STOCK, -width),
        ("pr4570", "Crawlee + PR #4570 (LRU 256)", C_PR4570, 0.0),
        ("sluice", "Sluice v1.0 (Adaptive Shards + AIMD)", C_SLUICE, width),
    ]

    for key, label, color, offset in candidates:
        meds, err_lo, err_hi = [], [], []
        for sc_id, _ in scenarios:
            c = bundle["scenarios"][sc_id]["candidates"][key]
            m = c["healthy_goodput_rps"]
            lo, hi = c["spread"]["healthy_goodput_rps"]
            meds.append(m)
            err_lo.append(max(0.0, m - lo))
            err_hi.append(max(0.0, hi - m))

        bars = ax.bar(
            x + offset,
            meds,
            width=width * 0.9,
            color=color,
            label=label,
            yerr=[err_lo, err_hi],
            error_kw={"ecolor": C_INK, "elinewidth": 0.75, "capsize": 2.2, "capthick": 0.75},
            zorder=3,
        )

        for idx, bar in enumerate(bars):
            val = meds[idx]
            top = val + err_hi[idx]
            if key == "sluice":
                st_val = bundle["scenarios"][scenarios[idx][0]]["candidates"]["stock"][
                    "healthy_goodput_rps"
                ]
                mult = val / max(1e-6, st_val)
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    top + 42,
                    f"{round_half_up(val):,}\n({mult:.1f}×)",
                    ha="center",
                    va="bottom",
                    fontsize=7.3,
                    fontweight="bold",
                    color=C_SLUICE,
                    linespacing=1.05,
                )
            else:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    top + 32,
                    f"{round_half_up(val):,}",
                    ha="center",
                    va="bottom",
                    fontsize=6.9,
                    color=C_MUTED,
                )

    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in scenarios], fontsize=8.3)
    ax.set_ylabel("Healthy Goodput (req/s, higher = faster)")
    ax.set_ylim(0, 2280)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.15), ncol=3, columnspacing=1.2)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig1_headline_goodput.pdf", bbox_inches="tight")
    plt.close(fig)


def fig2_reuse_and_handshake_reduction(bundle: dict) -> None:
    """Figure 2 (2-panel): (a) Warm TLS/H2 reuse %, (b) TLS handshake reduction factor vs Stock."""
    scenarios = [
        ("clean", "Clean"),
        ("thrash", "Thrash"),
        ("storm429", "429 Storm"),
        ("tarpit", "Tarpit"),
    ]
    x = np.arange(len(scenarios))
    width = 0.25

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.7, 2.7))

    # Panel (a): Warm connection reuse ratio (%, higher is better)
    clean_axes(ax1, axis_grid="y")
    for key, label, color, offset in [
        ("stock", "Stock Crawlee v4 (LRU 10)", C_STOCK, -width),
        ("pr4570", "Crawlee + PR #4570 (LRU 256)", C_PR4570, 0.0),
        ("sluice", "Sluice v1.0", C_SLUICE, width),
    ]:
        vals = [bundle["scenarios"][s]["candidates"][key]["warm_reuse_ratio"] * 100.0 for s, _ in scenarios]
        bars = ax1.bar(x + offset, vals, width=width * 0.9, color=color, label=label, zorder=3)
        for bar, v in zip(bars, vals):
            if key == "sluice":
                ax1.text(
                    bar.get_x() + bar.get_width() / 2,
                    v + 2.0,
                    f"{v:.1f}%",
                    ha="center",
                    va="bottom",
                    fontsize=6.7,
                    fontweight="bold",
                    color=C_SLUICE,
                )
            elif key == "pr4570":
                ax1.text(
                    bar.get_x() + bar.get_width() / 2,
                    v + 2.0,
                    f"{v:.0f}%",
                    ha="center",
                    va="bottom",
                    fontsize=6.4,
                    color=C_PR4570,
                )
    ax1.set_title("(a) Warm Socket Reuse (higher = better)", loc="left", pad=8)
    ax1.set_xticks(x)
    ax1.set_xticklabels([lbl for _, lbl in scenarios], fontsize=8.0)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.set_ylabel("Warm Reuse (%)")
    ax1.set_ylim(0, 114)

    # Panel (b): Server TLS Handshake Reduction Factor vs Stock (higher = fewer handshakes)
    clean_axes(ax2, axis_grid="x")
    y = np.arange(len(scenarios))
    h = 0.34
    pr_red, sl_red, sl_hs = [], [], []
    for s, _ in scenarios:
        st_hs = bundle["scenarios"][s]["candidates"]["stock"]["server_tls_handshakes"]
        p_hs = bundle["scenarios"][s]["candidates"]["pr4570"]["server_tls_handshakes"]
        s_hs = bundle["scenarios"][s]["candidates"]["sluice"]["server_tls_handshakes"]
        pr_red.append(st_hs / max(1, p_hs))
        sl_red.append(st_hs / max(1, s_hs))
        sl_hs.append(s_hs)

    pr_bars = ax2.barh(y + h / 2, pr_red, height=h * 0.88, color=C_PR4570, zorder=3)
    sl_bars = ax2.barh(y - h / 2, sl_red, height=h * 0.88, color=C_SLUICE, zorder=3)
    for bar, mult in zip(pr_bars, pr_red):
        ax2.text(
            mult + 0.55,
            bar.get_y() + bar.get_height() / 2,
            f"{mult:.1f}×",
            va="center",
            ha="left",
            fontsize=6.6,
            color=C_PR4570,
        )
    for bar, mult, hs in zip(sl_bars, sl_red, sl_hs):
        ax2.text(
            mult + 0.55,
            bar.get_y() + bar.get_height() / 2,
            f"{mult:.1f}× ({hs} HS)",
            va="center",
            ha="left",
            fontsize=7.0,
            fontweight="bold",
            color=C_SLUICE,
        )
    ax2.axvline(1.0, color=C_STOCK, linestyle=":", linewidth=1.0, zorder=2)
    ax2.text(
        1.55,
        -0.56,
        "Stock = 1.0×",
        fontsize=6.5,
        color=C_MUTED,
        va="center",
        ha="left",
    )
    ax2.set_title("(b) TLS Handshake Reduction vs. Stock", loc="left", pad=8)
    ax2.set_yticks(y)
    ax2.set_yticklabels([lbl for _, lbl in scenarios], fontsize=8.0)
    ax2.set_ylim(3.55, -0.82)
    ax2.set_xlabel("Reduction Factor (× fewer HS, right = better)")
    ax2.set_xlim(0, 37.5)

    # Shared figure-level legend cleanly above both panels (zero bar-label collision)
    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.03),
        ncol=3,
        columnspacing=1.3,
        fontsize=7.8,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.92), w_pad=1.7)
    fig.savefig(FIG_DIR / "fig2_reuse_and_handshakes.pdf", bbox_inches="tight")
    plt.close(fig)


def fig3_storm_and_aimd(bundle: dict) -> None:
    """Figure 3 (2-panel): (a) storm429 hot delivery % & 429 efficiency, (b) live AIMD cwnd isolation."""
    storm = bundle["scenarios"]["storm429"]["candidates"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(6.7, 2.65))

    # Panel (a): Hot-origin delivery success rate (%, higher = better) under 15 rps 429 storm
    clean_axes(ax1, axis_grid="x")
    labels = ["Stock v4\n(LRU 10)", "PR #4570\n(LRU 256)", "Sluice v1.0\n(AIMD)"]
    keys = ["stock", "pr4570", "sluice"]
    colors = [C_STOCK, C_PR4570, C_SLUICE]
    deliv_pct = [storm[k]["hot_200"] / 500.0 * 100.0 for k in keys]
    wasted_429 = [storm[k]["server_429s"] for k in keys]
    y = np.arange(len(keys))

    ax1.axvline(100.0, color=C_GREEN, linestyle="--", linewidth=0.9, alpha=0.8, zorder=1)
    bars = ax1.barh(y, deliv_pct, height=0.5, color=colors, zorder=3)
    for bar, pct, w429, k in zip(bars, deliv_pct, wasted_429, keys):
        ax1.text(
            pct + 2.2,
            bar.get_y() + bar.get_height() / 2,
            f"{pct:.1f}%\n({w429:,} 429s)",
            va="center",
            ha="left",
            fontsize=7.0,
            fontweight="bold" if k == "sluice" else "normal",
            color=C_SLUICE if k == "sluice" else C_INK,
            linespacing=1.08,
            zorder=5,
            bbox={"facecolor": "white", "edgecolor": "none", "pad": 1.0, "alpha": 0.92},
        )
    ax1.set_yticks(y)
    ax1.set_yticklabels(labels, fontsize=8.0)
    ax1.invert_yaxis()
    ax1.set_xticks([0, 25, 50, 75, 100])
    ax1.set_xticklabels(["0%", "25%", "50%", "75%", "100%"], fontsize=7.8)
    ax1.set_xlabel("Hot-Origin 200 Delivery Rate (right = better)")
    ax1.set_xlim(0, 140)
    ax1.set_title("(a) 429 Storm: Hot Delivery & Wasted 429s", loc="left", pad=8)

    # Panel (b): Live Sluice AIMD per-lane cwnd separation during storm429 (fail loudly if schema changes)
    clean_axes(ax2, axis_grid="y")
    ticks = storm["sluice"]["ticks"]
    assert ticks, "storm429 sluice ticks must be non-empty"
    t_sec = [t["elapsed_ms"] / 1000.0 for t in ticks]
    healthy_cwnd = [float(t["healthy_mean_cwnd"]) for t in ticks]
    hot_cwnd = [float(t["hot_mean_cwnd"]) for t in ticks]
    cooling = [int(t["hot_cooling_lanes"]) for t in ticks]
    assert max(healthy_cwnd) >= 5.0, f"unexpected healthy_mean_cwnd max={max(healthy_cwnd)}"

    # Shade active Retry-After cooldown intervals
    for idx, c_lanes in enumerate(cooling):
        if c_lanes > 0:
            x0 = t_sec[idx]
            x1 = t_sec[idx + 1] if idx + 1 < len(t_sec) else x0 + 0.25
            ax2.axvspan(x0, x1, color=C_RED_BG, alpha=0.45, linewidth=0, zorder=1)

    ax2.fill_between(t_sec, hot_cwnd, healthy_cwnd, color=C_GREEN_BG, alpha=0.35, zorder=2)
    l_healthy, = ax2.plot(
        t_sec, healthy_cwnd, color=C_GREEN, linewidth=1.8, label="Healthy origins (3–20)", zorder=4
    )
    l_hot, = ax2.plot(
        t_sec, hot_cwnd, color=C_RED, linewidth=1.5, label="Hot 429 origins (1–2)", zorder=4
    )
    p_cool = mpatches.Patch(facecolor=C_RED_BG, edgecolor="none", alpha=0.75, label="Retry-After cooldown")

    ax2.set_title("(b) Live Per-Lane AIMD Window Isolation", loc="left", pad=8)
    ax2.set_xlabel("Elapsed Time in 429 Storm (s)")
    ax2.set_ylabel("Mean Lane cwnd")
    ax2.set_xlim(0, max(t_sec) + 1.0)
    ax2.set_ylim(0, 9.2)
    ax2.set_yticks([0, 2, 4, 6, 8])
    ax2.legend(
        handles=[l_healthy, l_hot, p_cool],
        loc="center right",
        bbox_to_anchor=(0.99, 0.56),
        fontsize=7.0,
        frameon=True,
        facecolor="white",
        edgecolor=C_GRID,
        framealpha=0.92,
    )

    fig.tight_layout(w_pad=1.8)
    fig.savefig(FIG_DIR / "fig3_storm_and_aimd.pdf", bbox_inches="tight")
    plt.close(fig)


def fig4_latency_speedup(bundle: dict) -> None:
    """Figure 4: Healthy-origin p95 latency speedup (Stock p95 / candidate p95, higher = faster)."""
    scenarios = [
        ("clean", "Clean\n20-Domain"),
        ("thrash", "50-Session\nThrash"),
        ("storm429", "2-Domain\n429 Storm"),
        ("tarpit", "2-Domain\n1.2s Tarpit"),
    ]
    x = np.arange(len(scenarios))
    width = 0.32

    fig, ax = plt.subplots(figsize=(6.7, 2.35))
    clean_axes(ax, axis_grid="y")
    ax.axhspan(1.0, 7.4, color=C_GREEN_BG, alpha=0.32, zorder=1)
    ax.axhline(1.0, color=C_STOCK, linestyle="--", linewidth=0.9, label="Stock Crawlee v4 (1.0× baseline)", zorder=2)

    pr_mults, sl_mults, sl_p95s = [], [], []
    for s, _ in scenarios:
        st_p = bundle["scenarios"][s]["candidates"]["stock"]["healthy_p95_ms"]
        p_p = bundle["scenarios"][s]["candidates"]["pr4570"]["healthy_p95_ms"]
        s_p = bundle["scenarios"][s]["candidates"]["sluice"]["healthy_p95_ms"]
        pr_mults.append(st_p / max(0.1, p_p))
        sl_mults.append(st_p / max(0.1, s_p))
        sl_p95s.append(s_p)

    pr_bars = ax.bar(x - width / 2, pr_mults, width=width * 0.9, color=C_PR4570, label="Crawlee + PR #4570", zorder=3)
    sl_bars = ax.bar(x + width / 2, sl_mults, width=width * 0.9, color=C_SLUICE, label="Sluice v1.0", zorder=3)

    for bar, mult in zip(pr_bars, pr_mults):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            mult + 0.14,
            f"{mult:.1f}×",
            ha="center",
            va="bottom",
            fontsize=6.8,
            color=C_PR4570,
        )

    for bar, mult, ms in zip(sl_bars, sl_mults, sl_p95s):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            mult + 0.14,
            f"{mult:.1f}×\n({ms:.1f} ms)",
            ha="center",
            va="bottom",
            fontsize=7.2,
            fontweight="bold",
            color=C_SLUICE,
            linespacing=1.05,
        )

    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in scenarios], fontsize=8.2)
    ax.set_ylabel("Healthy p95 Speedup (× faster)")
    ax.set_ylim(0, 7.4)
    ax.legend(loc="upper right", fontsize=7.6)
    fig.tight_layout()
    fig.savefig(FIG_DIR / "fig4_latency_speedup.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    configure_style()
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    bundle = load_bundle()
    fig1_headline_goodput(bundle)
    fig2_reuse_and_handshake_reduction(bundle)
    fig3_storm_and_aimd(bundle)
    fig4_latency_speedup(bundle)
    print(f"Generated 4 vector PDF figures in {FIG_DIR} from {bundle['run_id']}")


if __name__ == "__main__":
    main()
