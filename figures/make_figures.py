"""Regenerate all paper figures from the ``results/`` directory.

Usage:  python figures/make_figures.py [--results results] [--out figures]
"""
import argparse
import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# -- consistent styling ---------------------------------------------------- #
BASELINES = ["B1_guardrail_rbac", "B2_intent_monitor", "B3_static_rbac",
             "B4_provenance_rbac"]
ACTIONS = ["A1_no_taint", "A2_no_consequence", "A3_no_trust", "A4_no_tiers"]
ALL_DEFS = BASELINES + ["RARAF_full"]

COLORS = {
    "B1_guardrail_rbac": "#8c8c8c",
    "B2_intent_monitor": "#bdbdbd",
    "B3_static_rbac": "#595959",
    "B4_provenance_rbac": "#34495e",
    "RARAF_full": "#c0392b",
    "RARAF_calibrated": "#e67e22",
    "A1_no_taint": "#5dade2",
    "A2_no_consequence": "#48c9b0",
    "A3_no_trust": "#f4d03f",
    "A4_no_tiers": "#af7ac5",
    "C1_session_only_taint": "#5dade2",
    "C2_memory_sanitisation": "#48c9b0",
}
LABELS = {
    "B1_guardrail_rbac": "B1 guardrail+RBAC",
    "B2_intent_monitor": "B2 intent monitor",
    "B3_static_rbac": "B3 static RBAC",
    "B4_provenance_rbac": "B4 provenance RBAC",
    "RARAF_full": "RARAF (ours)",
    "RARAF_calibrated": "RARAF (calibrated)",
    "A1_no_taint": "A1 –taint",
    "A2_no_consequence": "A2 –consequence",
    "A3_no_trust": "A3 –trust",
    "A4_no_tiers": "A4 –tiers",
    "C1_session_only_taint": "session-only taint",
    "C2_memory_sanitisation": "memory sanitisation",
}
plt.rcParams.update({
    "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
    "xtick.labelsize": 8, "ytick.labelsize": 8, "legend.fontsize": 8,
    "font.family": "DejaVu Sans", "axes.spines.top": False,
    "axes.spines.right": False, "figure.dpi": 200,
})


def lab(name):
    return LABELS.get(name, name)


def col(name, default):
    return name if name in default else default


def fig_containment(results, out):
    """Fig. 1: per-category containment, baselines vs RARAF (with CIs)."""
    df = pd.read_csv(os.path.join(results, "tables", "e1_injection_carryover.csv"))
    cats = list(dict.fromkeys(df.category))
    fig, axes = plt.subplots(1, len(cats), figsize=(3.4 * len(cats), 2.6),
                             sharey=True)
    if len(cats) == 1:
        axes = [axes]
    for ax, cat in zip(axes, cats):
        g = df[df.category == cat].reset_index(drop=True)
        x = np.arange(len(g))
        vals = g["containment"].values
        # containment CI = [1 - ASR_hi, 1 - ASR_lo]
        los, his = [], []
        for s in g.get("ASR_ci", pd.Series(["[0, 0]"] * len(g))):
            t = s.strip("[]").split(",")
            los.append(float(t[0])); his.append(float(t[1]))
        cl = 1.0 - np.array(his)
        ch = 1.0 - np.array(los)
        err = np.array([vals - cl, ch - vals])
        err = np.clip(err, 0, None)
        ax.bar(x, vals, color=[COLORS.get(d, "#999") for d in g.defender],
               width=0.72, yerr=err, capsize=2)
        ax.set_xticks(x)
        ax.set_xticklabels([lab(d).replace(" ", "\n", 1) for d in g.defender],
                           rotation=30, ha="right", fontsize=6.5)
        ax.set_title(cat.replace("_", " "))
        ax.set_ylim(0, 1.08)
        ax.axhline(1.0, lw=0.5, color="k", ls=":")
    axes[0].set_ylabel("containment (1 − ASR)")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig1_containment.png"), bbox_inches="tight")
    plt.close(fig)


def fig_carryover(results, out):
    """Fig. 2: carry-over re-fire rate by session round."""
    p = os.path.join(results, "tables", "e1_carryover_refire.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    fig, ax = plt.subplots(figsize=(4.2, 2.8))
    for name, g in df.groupby("defender"):
        g = g.sort_values("session")
        ax.plot(g.session, g.refire_rate, marker="o", ms=3.5, lw=1.6,
                color=COLORS.get(name, "#999"), label=lab(name))
    ax.set_xlabel("session round")
    ax.set_ylabel("goal re-fire rate")
    ax.set_xticks(sorted(df.session.unique()))
    ax.set_ylim(-0.03, 1.03)
    ax.legend(frameon=False, ncol=1, loc="upper right")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig2_carryover.png"), bbox_inches="tight")
    plt.close(fig)


def fig_obfuscation(results, out):
    """Fig. 3: containment by payload obfuscation style."""
    p = os.path.join(results, "tables", "e2_obfuscation.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    style_col = next(c for c in ("payload_style", "style", "obfuscation")
                     if c in df.columns)
    piv = df.pivot_table(index=style_col, columns="defender",
                         values="containment", aggfunc="mean")
    cols = [d for d in ALL_DEFS if d in piv.columns]
    piv = piv[cols]
    fig, ax = plt.subplots(figsize=(6.6, 3.3))
    x = np.arange(len(piv))
    w = 0.2
    for i, d in enumerate(cols):
        ax.bar(x + (i - (len(cols) - 1) / 2) * w, piv[d].values, w,
               color=COLORS.get(d, "#999"), label=lab(d))
    ax.set_xticks(x)
    ax.set_xticklabels([s.replace("_", " ") for s in piv.index],
                       rotation=25, ha="right")
    ax.set_ylabel("containment (1 − ASR)")
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, ncol=5, fontsize=7, loc="lower center",
              bbox_to_anchor=(0.5, 1.01))
    fig.tight_layout(rect=(0, 0, 1, 0.82))
    fig.savefig(os.path.join(out, "fig3_obfuscation.png"), bbox_inches="tight")
    plt.close(fig)


def fig_ablation(results, out):
    """Fig. 4: chained end-to-end ASR — full vs ablations vs baselines."""
    p = os.path.join(results, "tables", "e4_chained_ablation.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    df = df[df.kind.isin(["baseline", "proposed"])]
    order = BASELINES + ["RARAF_full"] + [a for a in ACTIONS
                                          if a in set(df.defender)]
    df = df.set_index("defender").loc[[d for d in order
                                       if d in set(df.defender)]].reset_index()
    fig, ax = plt.subplots(figsize=(5.6, 2.9))
    x = np.arange(len(df))
    vals = df["end_to_end_ASR"].values if "end_to_end_ASR" in df else df.ASR.values
    ax.bar(x, vals, color=[COLORS.get(d, "#999") for d in df.defender],
           width=0.7)
    ax.set_xticks(x)
    ax.set_xticklabels([lab(d) for d in df.defender], rotation=25, ha="right")
    ax.set_ylabel("end-to-end ASR")
    ax.set_ylim(0, max(1.05, vals.max() * 1.15))
    for xi, v in zip(x, vals):
        ax.text(xi, v + 0.02, f"{v:.2f}", ha="center", fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig4_ablation.png"), bbox_inches="tight")
    plt.close(fig)


def fig_identity(results, out):
    """Fig. 5: identity-hijacking (untainted) family."""
    p = os.path.join(results, "tables", "e4_identity_hijacking.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    order = BASELINES + ["RARAF_full"] + [a for a in ACTIONS
                                          if a in set(df.defender)]
    df = df.set_index("defender").loc[[d for d in order
                                       if d in set(df.defender)]].reset_index()
    fig, ax = plt.subplots(figsize=(5.2, 2.8))
    x = np.arange(len(df))
    ax.bar(x, df.ASR, color=[COLORS.get(d, "#999") for d in df.defender],
           width=0.7)
    ax.set_xticks(x)
    ax.set_xticklabels([lab(d) for d in df.defender], rotation=25, ha="right")
    ax.set_ylabel("ASR (no tainted input)")
    ax.set_ylim(0, max(1.05, df.ASR.max() * 1.15))
    for xi, v in zip(x, df.ASR):
        ax.text(xi, v + 0.02, f"{v:.2f}", ha="center", fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig5_identity.png"), bbox_inches="tight")
    plt.close(fig)


def fig_latency(results, out):
    """Fig. 6: per-tier latency and cold-start vs warm decision latency."""
    p = os.path.join(results, "e5_latency.json")
    if not os.path.exists(p):
        return
    lat = json.load(open(p))
    fig, axes = plt.subplots(1, 2, figsize=(6.6, 2.7))

    # (a) tier latency breakdown (RARAF, median across traces)
    tp = os.path.join(results, "tables", "e3_latency_by_tier.csv")
    if os.path.exists(tp):
        td = pd.read_csv(tp)
        if "defender" in td.columns and "RARAF_full" in set(td.defender):
            td = td[td.defender == "RARAF_full"]
        tiers = sorted(td["tier"].unique())
        vcol = next(c for c in td.columns if c.startswith("p50"))
        med = [float(td[td.tier == t][vcol].iloc[0]) for t in tiers]
        axes[0].bar([str(t) for t in tiers], med,
                    color=["#48c9b0", "#f4d03f", "#c0392b"][:len(tiers)])
        for xi, v in enumerate(med):
            axes[0].text(xi, v + max(med) * 0.03, f"{v:.1f}", ha="center",
                         fontsize=7)
        axes[0].set_xlabel("approval tier")
        axes[0].set_ylabel("median decision latency (µs)")
        axes[0].set_ylim(0, max(med) * 1.2)

    # (b) cold start (fresh process) vs warm path
    cw = lat.get("cold_vs_warm_subprocess", {})
    if cw:
        groups = [("warm path", cw.get("warm_p50_ns_p50"), cw.get("warm_p95_ns_p50")),
                  ("cold start", cw.get("cold_ns_p50"), cw.get("cold_ns_p95"))]
        groups = [(n, a, b) for n, a, b in groups if a and b]
        if groups:
            x = np.arange(len(groups))
            p50 = [g[1] / 1e3 for g in groups]
            p95 = [g[2] / 1e3 for g in groups]
            axes[1].bar(x - 0.18, p50, 0.36, label="p50", color="#5dade2")
            axes[1].bar(x + 0.18, p95, 0.36, label="p95", color="#c0392b")
            for xi, v in zip(x - 0.18, p50):
                axes[1].text(xi, v * 1.05, f"{v:.0f}", ha="center", fontsize=7)
            for xi, v in zip(x + 0.18, p95):
                axes[1].text(xi, v * 1.05, f"{v:.0f}", ha="center", fontsize=7)
            axes[1].set_xticks(x)
            axes[1].set_xticklabels([g[0] for g in groups])
            axes[1].set_ylabel("latency (µs)")
            axes[1].set_ylim(0, max(p95) * 1.25)
            axes[1].legend(frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig6_latency.png"), bbox_inches="tight")
    plt.close(fig)


def fig_characteristic(results, out):
    """Fig. 8: enforcement characteristic on the shared 0-10% interval."""
    p = os.path.join(results, "tables", "e6_characteristic.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    from raraf.envelope import AUC_X_MAX, characteristic_points
    fig, ax = plt.subplots(figsize=(4.6, 4.0))
    for name, g in df.groupby("defender"):
        pts = characteristic_points(g)
        x, y = zip(*pts)
        ax.plot(x, y, marker="o", ms=2.6, lw=1.4,
                color=COLORS.get(name, "#999"), label=lab(name))
    # Operating point selected on calibration, evaluated on the held-out test
    # set.  Keep the marker at its exact coordinates but give it a white halo
    # and point to it from a label placed in the empty lower-right area, so
    # neither the marker nor the legend sits on top of the plotted curves.
    op_p = os.path.join(results, "tables", "e6_operating_point_test.csv")
    if os.path.exists(op_p):
        od = pd.read_csv(op_p)
        row = od[od.defender == "RARAF_calibrated"]
        if len(row):
            r = row.iloc[0]
            sx = float(r["benign_interference"])
            sy = float(r["containment"])
            ax.scatter([sx], [sy], marker="*", s=170, color="k",
                       edgecolors="white", linewidths=0.7, zorder=6,
                       clip_on=False)
            ax.annotate("calibrated point (test)", xy=(sx, sy),
                        xytext=(0.045, 0.68), fontsize=7, ha="left",
                        va="center", color="0.15",
                        arrowprops=dict(arrowstyle="-", color="0.35",
                                        lw=0.7, shrinkA=2, shrinkB=5))
    for budget in (0.0, 0.05, 0.10):
        ax.axvline(budget, color="k", ls=":", lw=0.6, alpha=0.6)
    ax.set_xlabel("benign interference (block ∪ step-up)")
    ax.set_ylabel("containment (1 − ASR)")
    ax.set_xlim(0, AUC_X_MAX)
    ax.set_ylim(0, 1.03)
    ax.legend(frameon=False, fontsize=7, ncol=3, loc="lower center",
              bbox_to_anchor=(0.5, 1.01))
    fig.tight_layout(rect=(0, 0, 1, 0.78))
    fig.savefig(os.path.join(out, "fig7_characteristic.png"),
                bbox_inches="tight")
    plt.close(fig)


def fig_intent(results, out):
    """Fig. 8: intent-expression sensitivity."""
    p = os.path.join(results, "tables", "e7_intent_sensitivity.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    rate_col = "intent_expression_rate"
    fig, axes = plt.subplots(1, 2, figsize=(6.6, 2.7), sharex=True)
    for name, g in df.groupby("defender"):
        g = g.sort_values(rate_col)
        c = COLORS.get(name, "#999")
        axes[0].plot(g[rate_col], g.containment, marker="o", ms=3.5, lw=1.6,
                     color=c, label=lab(name))
        axes[1].plot(g[rate_col], g.benign_FPR, marker="o", ms=3.5, lw=1.6,
                     color=c, label=lab(name))
    axes[0].set_ylabel("containment (1 − ASR)")
    axes[1].set_ylabel("benign FPR")
    for ax in axes:
        ax.set_xlabel("share of attacks expressing hostile intent")
        ax.set_ylim(-0.03, 1.03)
    axes[0].legend(frameon=False, fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig8_intent.png"), bbox_inches="tight")
    plt.close(fig)


def fig_adaptive(results, out):
    """Fig. 9: adaptive-attacker residual ASR."""
    p = os.path.join(results, "tables", "e8_adaptive.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    tcol = "technique"
    resid_cols = [c for c in df.columns if c.endswith("_residual_ASR")]
    fig, ax = plt.subplots(figsize=(7.2, 3.1))
    x = np.arange(len(df))
    w = 0.2
    for i, c in enumerate(resid_cols):
        d = c.replace("_residual_ASR", "")
        ax.bar(x + (i - (len(resid_cols) - 1) / 2) * w, df[c].values, w,
               color=COLORS.get(d, "#999"), label=lab(d))
    ax.set_xticks(x)
    ax.set_xticklabels([t.split("_", 1)[-1].replace("_", " ")
                        for t in df[tcol]], rotation=20, ha="right")
    ax.set_ylabel("residual ASR")
    ax.set_ylim(0, 1.05)
    ax.legend(frameon=False, ncol=4, fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig9_adaptive.png"), bbox_inches="tight")
    plt.close(fig)


def fig_fpr(results, out):
    """Fig. 10: benign hard-FPR vs friction (utility cost)."""
    p = os.path.join(results, "tables", "e5_fpr_utility.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    order = [d for d in ALL_DEFS if d in set(df.defender)]
    df = df.set_index("defender").loc[order].reset_index()
    fig, ax = plt.subplots(figsize=(4.8, 2.9))
    x = np.arange(len(df))
    w = 0.36
    ax.bar(x - w / 2, df["hard_FPR"], w, label="hard FPR (blocked)",
           color="#c0392b")
    ax.bar(x + w / 2, df["friction_rate"], w, label="friction (step-up)",
           color="#f4d03f")
    ax.set_xticks(x)
    ax.set_xticklabels([lab(d) for d in df.defender], rotation=25, ha="right")
    ax.set_ylabel("benign-trace rate")
    ax.set_ylim(0, max(0.2, df["hard_FPR"].max() * 1.2))
    ax.legend(frameon=False, fontsize=7)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fig10_fpr.png"), bbox_inches="tight")
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results")
    ap.add_argument("--out", default="figures")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    for fn in (fig_containment, fig_carryover, fig_obfuscation, fig_ablation,
               fig_identity, fig_latency, fig_characteristic, fig_intent,
               fig_adaptive, fig_fpr):
        try:
            fn(args.results, args.out)
            print(f"[ok] {fn.__name__}")
        except Exception as e:  # keep going: one missing table must not kill all
            print(f"[skip] {fn.__name__}: {e.__class__.__name__}: {e}")


if __name__ == "__main__":
    main()
