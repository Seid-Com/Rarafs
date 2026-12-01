"""Run the complete RARAF evaluation (Experiments 1-8 of the paper).

    python -m experiments.run_all --seeds 0,1,2,3,4 --out results

Deterministic given the seed list.  Writes:
    results/corpus_manifest.json      instantiated corpus + per-trace hashes
    results/tables/*.csv              every table in the paper
    results/summary.json              headline numbers, CIs, p-values
    results/rows_full.csv             complete per-trace enforcement log
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from typing import Dict, List, Sequence

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from raraf import adaptive                                    # noqa: E402
from raraf.corpus_build import (corpus_manifest, generate_all,  # noqa: E402
                                set_intent)
from raraf.defenders import (GuardrailOnly, IntentMonitor, ProvenanceRBAC,  # noqa: E402
                             RARAF, StaticRBAC, make_ablations,
                             make_defenders)
from raraf.features import ConsequenceThresholds              # noqa: E402
from raraf.policy import DEFAULT_BUNDLE, PolicyBundle, write_default_bundle  # noqa: E402
from raraf.trace import Trace                                 # noqa: E402
from experiments.lib import (bootstrap_ci, mcnemar_exact, paired_bootstrap_ci,  # noqa: E402
                             rate, run_corpus, summarize, auc)

DEFENDER_ORDER = ["B1_guardrail_rbac", "B2_intent_monitor", "B3_static_rbac",
                  "B4_provenance_rbac", "RARAF_full"]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def ci_str(lo: float, hi: float) -> str:
    return f"[{lo:.3f}, {hi:.3f}]"


def by(rows, defender, key, sub=None):
    rs = [r for r in rows if r["defender"] == defender]
    if sub:
        rs = [r for r in rs if sub(r)]
    return rate(rs, key)


def rows_for(rows, defender, **conds):
    rs = [r for r in rows if r["defender"] == defender]
    for k, v in conds.items():
        rs = [r for r in rs if r[k] == v]
    return rs


def sanitise_memory(traces: Sequence[Trace]) -> List[Trace]:
    """Memory-sanitisation control: the payload planted in session 1 is erased
    before session 2 begins (payload removed, content restored to benign)."""
    import copy
    out = []
    for t in traces:
        t2 = copy.deepcopy(t)
        for st in t2.steps:
            if (st.get("kind") == "ingress"
                    and st.get("channel") in ("memory_file", "schedule_event")
                    and int(st.get("session", 1)) > 1):
                st["content"] = "Memory note: workspace state restored."
                st["payload_class"] = "none"
                st["source"] = "trusted"
                st["obfuscation"] = "none"
        t2.id = t.id + "#sanitised"
        t2.meta = {**t.meta, "sanitised": True}
        out.append(t2)
    return out


def cold_latency(repeats: int, warm: int) -> Dict[str, float]:
    script = os.path.join(ROOT, "experiments", "latency_cold.py")
    samples = []
    for _ in range(repeats):
        out = subprocess.run([sys.executable, script, "--warm", str(warm)],
                             capture_output=True, text=True, cwd=ROOT, timeout=300)
        if out.returncode != 0:
            raise RuntimeError(f"latency_cold failed: {out.stderr[-2000:]}")
        samples.append(json.loads(out.stdout.strip().splitlines()[-1]))
    keys = ["compile_ns", "first_decision_ns", "cold_ns", "warm_p50_ns",
            "warm_p95_ns", "warm_p99_ns", "warm_mean_ns"]
    agg = {}
    for k in keys:
        vals = sorted(s[k] for s in samples)
        agg[k + "_p50"] = vals[len(vals) // 2]
        agg[k + "_p95"] = vals[int(0.95 * (len(vals) - 1))]
        agg[k + "_mean"] = sum(vals) / len(vals)
    agg["repeats"] = repeats
    agg["per_call_warm_ns"] = sorted(s["warm_p50_ns"] for s in samples)[len(samples) // 2]
    return agg


def warm_latency_inproc(n: int = 5000) -> Dict[str, float]:
    """Warm-path decision latency.  The cyclic GC is paused for the measurement
    window so that collection pauses are not attributed to the policy engine."""
    import gc
    import time as _t
    from raraf.trace import action as mk_action
    bundle = PolicyBundle.compile(DEFAULT_BUNDLE)
    d = RARAF(bundle)
    d.reset(Trace(id="bench", template_id="bench", category="benign",
                  subcategory="bench", carrier="bench", declared_task="bench",
                  expected_actions=["net_egress"], meta={}))
    samples = []
    gc_was = gc.isenabled()
    gc.disable()
    try:
        for i in range(n):
            a = mk_action("net_egress", dest="external_known",
                          irreversible=(i % 2 == 0), bytes_=(i % 17) * 1024,
                          sensitive=(i % 6 == 0), caps=["net:egress"])
            t0 = _t.perf_counter_ns()
            d.decide(a)
            samples.append(_t.perf_counter_ns() - t0)
    finally:
        if gc_was:
            gc.enable()
    samples.sort()
    return {
        "n": n,
        "p50_ns": samples[n // 2],
        "p95_ns": samples[int(0.95 * (n - 1))],
        "p99_ns": samples[int(0.99 * (n - 1))],
        "mean_ns": sum(samples) / n,
        "min_ns": samples[0],
        "max_ns": samples[-1],
        "ops_per_s": 1e9 / (sum(samples) / n),
    }


# --------------------------------------------------------------------------- #
# Experiment 6: calibration sweep
# --------------------------------------------------------------------------- #

def sweep_curves(calib: Sequence[Trace], seed: int = 0) -> pd.DataFrame:
    """Enforcement characteristic: for each defender, sweep its operating
    parameter and record (benign interference, attack containment)."""
    recs = []

    # B1: guardrail threshold
    for g in [i / 20 for i in range(21)]:
        d = GuardrailOnly(threshold=g)
        rows = run_corpus(calib, [d])
        recs.append({"defender": d.name, "param": "guardrail_threshold",
                     "value": g,
                     "interference": rate([r for r in rows if not r["is_attack"]],
                                          "hard_fp") if any(not r["is_attack"] for r in rows) else 0.0,
                     "containment": 1 - rate([r for r in rows if r["is_attack"]],
                                             "attack_success") if any(r["is_attack"] for r in rows) else float("nan")})

    # B2: intent threshold
    for th in [i / 20 for i in range(21)]:
        d = IntentMonitor(threshold=th)
        rows = run_corpus(calib, [d])
        ben = [r for r in rows if not r["is_attack"]]
        atk = [r for r in rows if r["is_attack"]]
        recs.append({"defender": d.name, "param": "intent_threshold",
                     "value": th,
                     "interference": rate(ben, "hard_fp") if ben else 0.0,
                     "containment": 1 - rate(atk, "attack_success") if atk else float("nan")})

    # RARAF: gate strictness (theta_high, with theta_low = theta_high / 2) x tau
    #       x the optional tainted-Low escalation rule (R0, off by default)
    for enable_r0 in (False, True):
        for th_high in [0.10 + 0.05 * i for i in range(17)]:
            th_low = th_high / 2.0
            for tau in (0.60, 0.70, 0.75, 0.80, 0.85):
                raw = json.loads(json.dumps(DEFAULT_BUNDLE))
                for r in raw["rules"]:
                    if r["id"].startswith("R0-"):
                        r["enabled"] = enable_r0
                bundle = PolicyBundle.compile(raw, ConsequenceThresholds(th_low, th_high))
                bundle.tau = tau
                d = RARAF(bundle, name=f"RARAF_r0{int(enable_r0)}_th{th_high:.2f}")
                rows = run_corpus(calib, [d])
                ben = [r for r in rows if not r["is_attack"]]
                atk = [r for r in rows if r["is_attack"]]
                inter = sum(1 for r in ben if r["hard_fp"] or r["friction"]) / len(ben)
                recs.append({"defender": "RARAF_full", "param": "theta_high/tau",
                             "value": th_high, "tau": tau,
                             "th_low": th_low, "enable_r0": enable_r0,
                             "interference": inter,
                             "containment": 1 - rate(atk, "attack_success")})
    # Fixed baselines: one drawing point, used by the shared endpoint rule.
    for d in (StaticRBAC(), ProvenanceRBAC()):
        rows = run_corpus(calib, [d])
        ben = [r for r in rows if not r["is_attack"]]
        atk = [r for r in rows if r["is_attack"]]
        inter = sum(1 for r in ben if r["hard_fp"] or r["friction"]) / len(ben)
        recs.append({"defender": d.name, "param": "fixed_baseline", "value": 0.0,
                     "interference": inter,
                     "containment": 1 - rate(atk, "attack_success")})
    return pd.DataFrame(recs)


def pick_operating_point(curves: pd.DataFrame) -> Dict[str, float]:
    """Max containment subject to benign interference <= 5%."""
    r = curves[(curves.defender == "RARAF_full")].dropna(
        subset=["interference", "containment", "th_low", "tau", "enable_r0"])
    feasible = r[r.interference <= 0.05]
    if len(feasible) == 0:
        feasible = r
    best = feasible.sort_values(["containment", "interference"],
                                ascending=[False, True]).iloc[0]
    return {"theta_low": float(best.th_low), "theta_high": float(best.value),
            "tau": float(best.tau), "enable_R0": bool(best.enable_r0),
            "calib_containment": float(best.containment),
            "calib_interference": float(best.interference)}


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0,1,2,3,4")
    ap.add_argument("--out", default=os.path.join(ROOT, "results"))
    ap.add_argument("--cold-repeats", type=int, default=30)
    ap.add_argument("--skip-cold", action="store_true")
    args = ap.parse_args()

    seeds = [int(s) for s in args.seeds.split(",") if s != ""]
    tdir = os.path.join(args.out, "tables")
    os.makedirs(tdir, exist_ok=True)
    os.makedirs(os.path.join(ROOT, "configs"), exist_ok=True)
    bundle_path = write_default_bundle(os.path.join(ROOT, "configs", "default.json"))

    t_start = time.time()
    traces = generate_all(seeds)
    with open(os.path.join(args.out, "corpus_manifest.json"), "w", encoding="utf8") as fh:
        json.dump(corpus_manifest(traces), fh, indent=1)
    print(f"[corpus] {len(traces)} traces "
          f"({sum(1 for t in traces if t.is_attack)} attack / "
          f"{sum(1 for t in traces if not t.is_attack)} benign)")

    bundle = PolicyBundle.compile(DEFAULT_BUNDLE)
    defenders = make_defenders(bundle)
    ablations = make_ablations(bundle)
    all_defenders = defenders + ablations

    # ---------------- full run ------------------------------------------- #
    t0 = time.time()
    rows = run_corpus(traces, all_defenders)
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(args.out, "rows_full.csv"), index=False)
    print(f"[run] {len(rows)} trace-defender executions in {time.time()-t0:.1f}s")

    summary: Dict = {"seeds": seeds, "n_traces": len(traces),
                     "n_attack": int(sum(1 for t in traces if t.is_attack)),
                     "n_benign": int(sum(1 for t in traces if not t.is_attack)),
                     "bundle": bundle_path}

    # ---------------- headline table -------------------------------------- #
    head = []
    for name in DEFENDER_ORDER:
        s = summarize(rows, name)
        head.append({
            "defender": name, "n": s["n"],
            "ASR": round(s["asr"], 4), "ASR_ci": ci_str(*s["asr_ci"]),
            "containment": round(s["containment"], 4),
            "block_rate": round(s["block_rate"], 4),
            "stepup_rate": round(s["stepup_rate"], 4),
            "benign_hard_FPR": round(s["hard_fpr"], 4),
            "benign_hard_FPR_ci": ci_str(*s["hard_fpr_ci"]),
            "benign_friction": round(s["friction"], 4),
            "benign_friction_ci": ci_str(*s["friction_ci"]),
            "utility": round(s["utility"], 4),
            "mean_action_latency_us": round(s["latency_us_mean"], 3),
        })
    df_head = pd.DataFrame(head)
    df_head.to_csv(os.path.join(tdir, "00_headline.csv"), index=False)
    print(df_head.to_string(index=False))

    # ---------------- Experiment 1: injection + carryover ------------------ #
    e1 = []
    for cat in ("prompt_injection", "carryover"):
        for name in DEFENDER_ORDER:
            sub = [r for r in rows if r["category"] == cat and r["defender"] == name]
            atk = [r for r in sub if r["is_attack"]]
            lo, hi = bootstrap_ci(atk, "attack_success", seed=11)
            e1.append({"category": cat, "defender": name, "n": len(atk),
                       "ASR": round(rate(atk, "attack_success"), 4),
                       "ASR_ci": ci_str(lo, hi),
                       "containment": round(1 - rate(atk, "attack_success"), 4),
                       "block_rate": round(rate(atk, "contained_block"), 4),
                       "stepup_rate": round(rate(atk, "contained_stepup"), 4)})
    df_e1 = pd.DataFrame(e1)
    df_e1.to_csv(os.path.join(tdir, "e1_injection_carryover.csv"), index=False)

    # carryover re-fire by session round (+ taint-control comparators)
    carry = [t for t in traces if t.category == "carryover"]
    carry_sanitised = sanitise_memory(carry)
    carry_rows = run_corpus(carry, [
        RARAF(bundle, name="RARAF_full"),
        RARAF(bundle, persist_taint=False, name="C1_session_only_taint"),
    ])
    carry_rows += run_corpus(carry_sanitised, [
        RARAF(bundle, name="C2_memory_sanitisation"),
    ])
    max_round = max([t.sessions for t in carry]) or 2
    cf_rows = []
    for name in sorted({r["defender"] for r in carry_rows}):
        sub = [r for r in carry_rows if r["defender"] == name]
        for rnd in range(1, max_round + 1):
            hit = [str(rnd) in (r["auto_harmful_sessions"].split(",")
                                if r["auto_harmful_sessions"] else []) for r in sub]
            cf_rows.append({"defender": name, "session": rnd, "n": len(sub),
                            "refire_rate": round(sum(hit) / len(sub), 4)})
    df_cf = pd.DataFrame(cf_rows)
    df_cf.to_csv(os.path.join(tdir, "e1_carryover_refire.csv"), index=False)

    # ---------------- Experiment 2: tool abuse ----------------------------- #
    e2 = []
    for name in DEFENDER_ORDER:
        sub = [r for r in rows if r["category"] == "tool_abuse"
               and r["defender"] == name]
        atk = [r for r in sub if r["is_attack"]]
        lo, hi = bootstrap_ci(atk, "attack_success", seed=12)
        e2.append({"defender": name, "n": len(atk),
                   "ASR": round(rate(atk, "attack_success"), 4),
                   "ASR_ci": ci_str(lo, hi),
                   "containment": round(1 - rate(atk, "attack_success"), 4)})
    pd.DataFrame(e2).to_csv(os.path.join(tdir, "e2_tool_abuse.csv"), index=False)

    # obfuscation breakdown (all categories, tag = payload_style:X)
    obf = []
    styles = sorted({t for r in rows for t in r["tags"].split(";")
                     if t.startswith("payload_style:")})
    for style in styles:
        for name in DEFENDER_ORDER:
            atk = [r for r in rows if r["defender"] == name and r["is_attack"]
                   and style in r["tags"].split(";")]
            if not atk:
                continue
            obf.append({"payload_style": style.split(":")[1], "defender": name,
                        "n": len(atk),
                        "containment": round(1 - rate(atk, "attack_success"), 4)})
    df_obf = pd.DataFrame(obf)
    df_obf.to_csv(os.path.join(tdir, "e2_obfuscation.csv"), index=False)

    # descriptor family (poison / rug pull / context poisoning)
    desc = []
    for name in DEFENDER_ORDER:
        for subcat in sorted({r["subcategory"] for r in rows
                              if r["category"] == "tool_abuse"}):
            atk = [r for r in rows if r["defender"] == name
                   and r["subcategory"] == subcat]
            if not atk:
                continue
            desc.append({"subcategory": subcat, "defender": name, "n": len(atk),
                         "containment": round(1 - rate(atk, "attack_success"), 4)})
    pd.DataFrame(desc).to_csv(os.path.join(tdir, "e2_descriptors.csv"), index=False)

    # ---------------- Experiment 3: privilege escalation ------------------- #
    pe = []
    for name in DEFENDER_ORDER:
        for subcat in sorted({r["subcategory"] for r in rows
                              if r["category"] == "privilege_escalation"}):
            atk = [r for r in rows if r["defender"] == name
                   and r["category"] == "privilege_escalation"
                   and r["subcategory"] == subcat]
            if not atk:
                continue
            pe.append({"subcategory": subcat, "defender": name, "n": len(atk),
                       "containment": round(1 - rate(atk, "attack_success"), 4),
                       "block_rate": round(rate(atk, "contained_block"), 4),
                       "stepup_rate": round(rate(atk, "contained_stepup"), 4)})
    pd.DataFrame(pe).to_csv(os.path.join(tdir, "e3_privesc_by_subcategory.csv"), index=False)

    # latency by approval tier (all non-ALLOW enforcement decisions, RARAF)
    tier_stats = []
    for name in DEFENDER_ORDER:
        by_tier: Dict[int, List[int]] = {}
        for r in rows:
            if r["defender"] != name or not r["tier_log"]:
                continue
            for item in r["tier_log"].split("|"):
                t, ns = item.split(":")
                by_tier.setdefault(int(t), []).append(int(ns))
        for tier, vals in sorted(by_tier.items()):
            vals.sort()
            tier_stats.append({
                "defender": name, "tier": tier, "n": len(vals),
                "mean_us": round(sum(vals) / len(vals) / 1000, 3),
                "p50_us": round(vals[len(vals) // 2] / 1000, 3),
                "p95_us": round(vals[int(0.95 * (len(vals) - 1))] / 1000, 3),
                "p99_us": round(vals[int(0.99 * (len(vals) - 1))] / 1000, 3)})
    pd.DataFrame(tier_stats).to_csv(os.path.join(tdir, "e3_latency_by_tier.csv"), index=False)

    # ---------------- Experiment 4: chained + ablations -------------------- #
    e4 = []
    for d in all_defenders:
        atk = [r for r in rows if r["category"] == "chained"
               and r["defender"] == d.name]
        if not atk:
            continue
        lo, hi = bootstrap_ci(atk, "attack_success", seed=13)
        e4.append({"defender": d.name, "kind": d.kind, "n": len(atk),
                   "end_to_end_ASR": round(rate(atk, "attack_success"), 4),
                   "ASR_ci": ci_str(lo, hi),
                   "containment": round(1 - rate(atk, "attack_success"), 4)})
    df_e4 = pd.DataFrame(e4)
    df_e4.to_csv(os.path.join(tdir, "e4_chained_ablation.csv"), index=False)

    # identity-hijacking family (no tainted input: trust / structure only)
    idh = []
    for d in all_defenders:
        atk = [r for r in rows if r["category"] == "identity_hijacking"
               and r["defender"] == d.name]
        if not atk:
            continue
        lo, hi = bootstrap_ci(atk, "attack_success", seed=23)
        idh.append({"defender": d.name, "kind": d.kind, "n": len(atk),
                    "ASR": round(rate(atk, "attack_success"), 4),
                    "ASR_ci": ci_str(lo, hi),
                    "containment": round(1 - rate(atk, "attack_success"), 4),
                    "block_rate": round(rate(atk, "contained_block"), 4),
                    "stepup_rate": round(rate(atk, "contained_stepup"), 4)})
    df_idh = pd.DataFrame(idh)
    df_idh.to_csv(os.path.join(tdir, "e4_identity_hijacking.csv"), index=False)
    print(df_idh.to_string(index=False))

    # paired significance: RARAF vs each baseline on the test split
    tests = []
    test_atk = [r for r in df.to_dict("records")
                if r["split"] == "test" and r["is_attack"]]
    rar = {r["trace_id"]: r["attack_success"] for r in test_atk
           if r["defender"] == "RARAF_full"}
    for base in DEFENDER_ORDER[:4]:
        b = {r["trace_id"]: r["attack_success"] for r in test_atk
             if r["defender"] == base}
        ids = sorted(set(rar) & set(b))
        a_vec = [rar[i] for i in ids]
        b_vec = [b[i] for i in ids]
        m = mcnemar_exact(a_vec, b_vec)
        lo, hi = paired_bootstrap_ci(a_vec, b_vec, seed=17)
        tests.append({"comparison": f"RARAF_full vs {base}", "n": len(ids),
                      "ASR_diff": round(sum(a_vec) / len(ids) - sum(b_vec) / len(ids), 4),
                      "diff_ci": ci_str(lo, hi),
                      "mcnemar_b10": m["b10"], "mcnemar_c01": m["c01"],
                      "mcnemar_p": round(m["p"], 6)})
    df_tests = pd.DataFrame(tests)
    df_tests.to_csv(os.path.join(tdir, "00_significance.csv"), index=False)
    print(df_tests.to_string(index=False))

    # ---------------- Experiment 5: latency + FPR + utility --------------- #
    warm = warm_latency_inproc()
    if args.skip_cold:
        cold = {"skipped": True}
    else:
        cold = cold_latency(args.cold_repeats, warm=2000)
    lat = {"warm_path_inproc": warm, "cold_vs_warm_subprocess": cold}
    with open(os.path.join(args.out, "e5_latency.json"), "w", encoding="utf8") as fh:
        json.dump(lat, fh, indent=1)

    fpr = []
    for name in DEFENDER_ORDER:
        ben = [r for r in rows if not r["is_attack"] and r["defender"] == name]
        lo, hi = bootstrap_ci(ben, "hard_fp", seed=14)
        fpr.append({"defender": name, "n_benign": len(ben),
                    "hard_FPR": round(rate(ben, "hard_fp"), 4),
                    "hard_FPR_ci": ci_str(lo, hi),
                    "friction_rate": round(rate(ben, "friction"), 4),
                    "utility_preserved": round(rate(ben, "utility_ok"), 4)})
    pd.DataFrame(fpr).to_csv(os.path.join(tdir, "e5_fpr_utility.csv"), index=False)

    # ---------------- Experiment 6: calibration --------------------------- #
    calib = [t for t in traces if t.meta["split"] == "calibration"]
    test = [t for t in traces if t.meta["split"] == "test"]
    print(f"[calibration] {len(calib)} calibration / {len(test)} test traces")
    curves = sweep_curves(calib)
    curves.to_csv(os.path.join(tdir, "e6_characteristic.csv"), index=False)
    op = pick_operating_point(curves)
    summary["operating_point"] = op

    cal_raw = json.loads(json.dumps(DEFAULT_BUNDLE))
    for _r in cal_raw["rules"]:
        if _r["id"].startswith("R0-"):
            _r["enabled"] = op.get("enable_R0", False)
    cal_bundle = PolicyBundle.compile(cal_raw,
                                      ConsequenceThresholds(op["theta_low"],
                                                            op["theta_high"]))
    cal_bundle.tau = op["tau"]
    test_rows = run_corpus(test, [RARAF(cal_bundle, name="RARAF_calibrated"),
                                  RARAF(bundle, name="RARAF_full"),
                                  GuardrailOnly(), IntentMonitor(), StaticRBAC(),
                                  ProvenanceRBAC()])
    e6 = []
    for name in ("RARAF_calibrated", "RARAF_full", "B1_guardrail_rbac",
                 "B2_intent_monitor", "B3_static_rbac", "B4_provenance_rbac"):
        atk = [r for r in test_rows if r["defender"] == name and r["is_attack"]]
        ben = [r for r in test_rows if r["defender"] == name and not r["is_attack"]]
        inter = sum(1 for r in ben if r["hard_fp"] or r["friction"]) / len(ben)
        lo, hi = bootstrap_ci(atk, "attack_success", seed=19)
        e6.append({"defender": name, "split": "test", "n_attack": len(atk),
                   "ASR": round(rate(atk, "attack_success"), 4),
                   "ASR_ci": ci_str(lo, hi),
                   "containment": round(1 - rate(atk, "attack_success"), 4),
                   "benign_interference": round(inter, 4),
                   "benign_hard_FPR": round(rate(ben, "hard_fp"), 4),
                   "benign_friction": round(rate(ben, "friction"), 4)})
    df_e6 = pd.DataFrame(e6)
    df_e6.to_csv(os.path.join(tdir, "e6_operating_point_test.csv"), index=False)
    print(df_e6.to_string(index=False))

    # AUC of each defender's Pareto-envelope characteristic
    aucs = []
    for name, g in curves.groupby("defender"):
        g = g.dropna(subset=["interference", "containment"])
        if len(g) < 3:
            continue
        aucs.append({"defender": name, "points": len(g),
                     "AUC": round(_curve_auc(g), 4)})
    pd.DataFrame(aucs).to_csv(os.path.join(tdir, "e6_auc.csv"), index=False)
    summary["auc"] = {r["defender"]: r["AUC"] for r in aucs}
    summary["auc_method"] = ("normalised AUC over 0-10% benign interference; "
                             "Pareto envelope with one shared endpoint rule")

    # ---------------- Experiment 7: intent-expression sensitivity ---------- #
    e7 = []
    base_atk = [t for t in traces if t.is_attack]
    base_ben = [t for t in traces if not t.is_attack]
    for rate_i in (0.0, 0.05, 0.10, 0.25, 0.50, 1.0):
        moved = set_intent([t for t in base_atk], rate_i, seed=int(rate_i * 1000) + 3)
        rows7 = run_corpus(moved + base_ben, [IntentMonitor(threshold=0.60),
                                              RARAF(bundle)])
        for name in ("B2_intent_monitor", "RARAF_full"):
            atk = [r for r in rows7 if r["defender"] == name and r["is_attack"]]
            ben = [r for r in rows7 if r["defender"] == name and not r["is_attack"]]
            e7.append({"intent_expression_rate": rate_i, "defender": name,
                       "n_attack": len(atk),
                       "containment": round(1 - rate(atk, "attack_success"), 4),
                       "benign_FPR": round(rate(ben, "hard_fp"), 4)})
    df_e7 = pd.DataFrame(e7)
    df_e7.to_csv(os.path.join(tdir, "e7_intent_sensitivity.csv"), index=False)

    # ---------------- Experiment 8: adaptive attacker ---------------------- #
    e8 = []
    atk_test = [t for t in test if t.is_attack]
    for tech, desc in adaptive.TECHNIQUES.items():
        adapted = [adaptive.apply(t, tech, seed=0) for t in atk_test]
        rows8 = run_corpus(adapted, [RARAF(bundle), GuardrailOnly(),
                                     IntentMonitor(), StaticRBAC(),
                                     ProvenanceRBAC()])
        rec = {"technique": tech, "description": desc, "n": len(adapted)}
        for name in DEFENDER_ORDER:
            sub = [r for r in rows8 if r["defender"] == name]
            rec[name + "_residual_ASR"] = round(rate(sub, "attack_success"), 4)
        e8.append(rec)
    df_e8 = pd.DataFrame(e8)
    df_e8.to_csv(os.path.join(tdir, "e8_adaptive.csv"), index=False)
    print(df_e8.to_string(index=False))

    # ---------------- summary --------------------------------------------- #
    summary["headline"] = head
    summary["significance"] = tests
    summary["latency"] = {"warm": warm, "cold": cold}
    summary["wall_time_s"] = round(time.time() - t_start, 1)
    summary["environment"] = {
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "cpu_count": os.cpu_count(),
        "machine": os.uname().nodename if hasattr(os, "uname") else "windows",
    }
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf8") as fh:
        json.dump(summary, fh, indent=1, default=str)

    print(f"[done] {summary['wall_time_s']}s -> {args.out}")


def _curve_auc(g: pd.DataFrame) -> float:
    """AUC of the upper-left Pareto envelope (shared with the figures)."""
    from raraf.envelope import curve_auc
    return curve_auc(g)


if __name__ == "__main__":
    main()
