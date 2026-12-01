"""Supplementary exact statistics used in the manuscript.

Reads ``results/rows_full.csv`` and writes:

  * ``tables/x1_exact_tests.csv``    -- exact McNemar tests (two-sided) for the
    headline RARAF-vs-baseline comparisons and for every ablation vs. the full
    configuration, overall and per attack family.
  * ``tables/x2_category.csv``       -- containment by attack category and
    defender (all seeds pooled) with bootstrap 95% CIs.
  * ``tables/x3_ablation_paired.csv`` -- paired ASR differences (full - ablation)
    with bootstrap 95% CIs.

Usage:  python experiments/extra_stats.py [--results results]
"""
import argparse
import os
import sys
from typing import Dict, List, Tuple

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from experiments.lib import (bootstrap_ci, mcnemar_exact,  # noqa: E402
                             paired_bootstrap_ci)

BASELINES = ["B1_guardrail_rbac", "B2_intent_monitor", "B3_static_rbac",
             "B4_provenance_rbac"]
ABLATIONS = ["A1_no_taint", "A2_no_consequence", "A3_no_trust", "A4_no_tiers"]
FULL = "RARAF_full"


def ci_str(lo: float, hi: float) -> str:
    return f"[{lo:.3f}, {hi:.3f}]"


def fmt_p(p: float) -> str:
    if p == 0.0 or p < 1e-15:
        return "< 1e-15"
    return f"{p:.4g}"


def pair(df: pd.DataFrame, other: str, family: str = None) -> Tuple[List, List]:
    """Return paired (full, other) attack-success vectors on matching traces."""
    a = df[(df.defender == FULL) & (df.is_attack)]
    b = df[(df.defender == other) & (df.is_attack)]
    if family:
        a = a[a.category == family]
        b = b[b.category == family]
    m = a[["trace_id", "attack_success"]].merge(
        b[["trace_id", "attack_success"]], on="trace_id",
        suffixes=("_full", "_other"))
    return (m.attack_success_full.astype(bool).tolist(),
            m.attack_success_other.astype(bool).tolist())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="results")
    args = ap.parse_args()
    tdir = os.path.join(args.results, "tables")
    df = pd.read_csv(os.path.join(args.results, "rows_full.csv"))
    test = df[(df.is_attack) & (df.split == "test")]

    # -- 1. headline + ablation exact tests -------------------------------- #
    rows: List[Dict] = []
    for other in BASELINES + ABLATIONS:
        for fam in (None, "chained", "identity_hijacking"):
            if fam and other in BASELINES:
                continue  # headline rows are overall only
            va, vb = pair(test, other, fam)
            if not va:
                continue
            st = mcnemar_exact(va, vb)
            rows.append({
                "comparison": f"{FULL} vs {other}"
                              + (f" [{fam}]" if fam else ""),
                "group": ("baseline" if other in BASELINES
                          else f"ablation{'' if not fam else '_' + fam}"),
                "n_paired": len(va),
                "b10": st["b10"], "c01": st["c01"],
                "mcnemar_p": fmt_p(st["p"]),
                "ASR_full": round(sum(va) / len(va), 4),
                "ASR_other": round(sum(vb) / len(vb), 4),
                "ASR_diff": round(sum(va) / len(va) - sum(vb) / len(vb), 4),
                "diff_ci": ci_str(*paired_bootstrap_ci(va, vb, seed=17)),
            })
    ex = pd.DataFrame(rows)
    ex.to_csv(os.path.join(tdir, "x1_exact_tests.csv"), index=False)
    print(ex.to_string(index=False))

    # -- 2. containment by category ---------------------------------------- #
    out = []
    for (cat, d), g in df.groupby(["category", "defender"]):
        a = g[g.is_attack]
        if not len(a):
            continue
        lo, hi = bootstrap_ci(
            [{"v": bool(v)} for v in a.attack_success], "v", seed=11)
        out.append({"category": cat, "defender": d, "n": len(a),
                    "ASR": round(a.attack_success.mean(), 4),
                    "containment": round(1 - a.attack_success.mean(), 4),
                    "containment_ci": ci_str(1 - hi, 1 - lo)})
    cat_df = pd.DataFrame(out)
    cat_df.to_csv(os.path.join(tdir, "x2_category.csv"), index=False)

    # -- 3. paired ablation differences (overall) --------------------------- #
    out = []
    for other in ABLATIONS:
        va, vb = pair(test, other)
        if not va:
            continue
        st = mcnemar_exact(va, vb)
        out.append({"ablation": other, "n": len(va),
                    "ASR_full": round(sum(va) / len(va), 4),
                    "ASR_ablation": round(sum(vb) / len(vb), 4),
                    "paired_diff": round(sum(va) / len(va)
                                         - sum(vb) / len(vb), 4),
                    "diff_ci": ci_str(*paired_bootstrap_ci(va, vb, seed=13)),
                    "b10": st["b10"], "c01": st["c01"],
                    "mcnemar_p": fmt_p(st["p"])})
    ab = pd.DataFrame(out)
    ab.to_csv(os.path.join(tdir, "x3_ablation_paired.csv"), index=False)
    print("\n" + ab.to_string(index=False))


if __name__ == "__main__":
    main()
