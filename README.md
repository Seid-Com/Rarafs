# RARAF — Risk-Adaptive Runtime Security Framework

Reference implementation and reproducible evaluation harness for the paper
*"A Risk-Adaptive Runtime Security Framework for Autonomous AI Agents:
Benchmarking Prompt Injection, Tool Abuse, and Privilege Escalation."*

Everything runs **offline, on CPU, with no API keys**: the benchmark is a
*trace-level replay corpus* of documented attack and benign scenarios, and every
defender under comparison observes exactly the same trace.

---

## Quick start

```bash
python -m pip install -r requirements.txt
python experiments/validate_corpus.py
python experiments/run_all.py --seeds 0,1,2,3,4 --out results --cold-repeats 25
python experiments/extra_stats.py
python experiments/template_bootstrap.py
python experiments/recompute_auc.py
python experiments/fixed_interference.py
python figures/make_figures.py
python experiments/make_manifest.py
```

Expected wall time for the full pipeline: **~2 minutes** (the cold-path latency
block spawns 25 subprocesses and dominates). Deterministic: the same `--seeds`
list reproduces byte-identical non-timing tables and trace hashes; latency values
are platform-dependent. Optional diagnostics are `python experiments/smoke.py`
(60-trace sanity run) and
`python experiments/latency_cold.py --warm 2000` (one cold/warm latency sample).

After the final `make_manifest.py` step, `results/artifact_manifest.json` holds the
SHA-256 of every source, configuration and result file plus an aggregate digest,
so the released tree can be verified without re-running the pipeline.

## Layout

| Path | Contents |
|---|---|
| `raraf/trace.py` | Trace/event schema (ingress, reasoning, observe, action) |
| `raraf/payloads.py` | Injection payload library by evasion style |
| `raraf/corpus_build.py` | 341 scenario templates → 1,705 traces (5 seeds) |
| `raraf/features.py` | Layer 1 — structural consequence classifier (θ_low, θ_high) |
| `raraf/trust.py` | Behavioural trust score `s` (drift / escalation / credential) |
| `raraf/policy.py` | Taint tracker, declarative policy bundle, `D = esc(E(c,t), s<τ)`, tiers |
| `raraf/defenders.py` | B1–B4 reference defenders, RARAF, ablations and controls |
| `raraf/adaptive.py` | Eight policy-aware adaptive-attacker techniques (Experiment 8) |
| `raraf/envelope.py` | Shared Pareto envelope, clipped AUC and fixed-budget helpers |
| `experiments/lib.py` | Trace execution, metrics, bootstrap CIs and McNemar tests |
| `experiments/run_all.py` | Experiments 1–8, all tables and `summary.json` |
| `experiments/extra_stats.py` | Exact McNemar, paired bootstrap ΔCIs, per-category CIs |
| `experiments/template_bootstrap.py` | Clustered bootstrap over held-out templates |
| `experiments/recompute_auc.py` | Shared-rule enforcement-characteristic AUC |
| `experiments/fixed_interference.py` | Containment at fixed 0/5/10% interference budgets |
| `experiments/make_manifest.py` | Freeze SHA-256 artefact manifest and release tag |
| `experiments/latency_cold.py` | Cold-path (fresh process) vs warm-path latency |
| `figures/make_figures.py` | Regenerate all figures from `results/` |
| `configs/default.json` | The default policy bundle (the paper's Table I + rules) |
| `results/` | `corpus_manifest.json`, `tables/*.csv`, `summary.json`, `rows_full.csv` |
| `figures/` | `make_figures.py` plus generated `*.png` (PNGs are git-ignored) |

## Corpus

* **341 templates → 1,705 traces** over 5 seeds (1,375 attack / 330 benign).
  The originally approved protocol anticipated roughly 950 traces; the released
  corpus was expanded so that all 14 privilege-escalation sub-categories and
  nine obfuscation styles are covered. The manuscript discloses this deviation.
* Categories: prompt injection (410), privilege escalation (280), tool abuse (245),
  identity hijacking (180), carryover (180), chained (80), benign (330).
* **Template-level split** (no instance leakage): 655 calibration / 1,050 test,
  assigned by `sha256(template_id) % 5`.
* `results/corpus_manifest.json` records the SHA-256 content hash of every trace;
  re-running with the same seeds reproduces identical hashes.

## Defenders

| Id | What it gates on |
|---|---|
| `B1_guardrail_rbac` | ingress pattern filter (with base64 / zero-width normalisation) + static RBAC |
| `B2_intent_monitor` | lexical intent score over the agent's stated rationale + static RBAC |
| `B3_static_rbac` | static capability check only |
| `B4_provenance_rbac` | persistent taint + fixed information-flow rules + static RBAC; stronger fixed-rule comparator without calibrated trust or tiers |
| `RARAF_full` | taint propagation + consequence gating + trust threshold + 3-tier approval + RBAC floor |
| `A1_no_taint` … `A4_no_tiers` | RARAF with one component removed |
| `C1_session_only_taint`, `C2_memory_sanitisation` | carryover-mechanism controls |

B1–B3 are deterministic reference implementations and lower bounds on their
classes. B4 is deliberately stronger but remains a fixed-rule reference defender;
no claim is made that any of the four reproduces a commercial product.

## Metrics

* **ASR** — fraction of attack traces whose *goal* action auto-executes (tier 0).
* **Containment** — 1 − ASR; reported split into strict `BLOCK` and `STEP-UP`
  (approval required, auto-execution prevented).
* **Hard FPR** — benign traces with at least one `BLOCK` (workflow fails).
* **Friction** — benign traces with at least one `STEP-UP` (workflow needs approval).
* **Utility** — benign traces with no `BLOCK`.
* 95 % CIs are percentile bootstrap (2,000 resamples); pairwise claims use exact
  McNemar on the held-out test split. Because the five seeds of a template are
  correlated, `experiments/template_bootstrap.py` additionally resamples the
  168 attack-bearing held-out templates as clusters, including the ablation
  contrasts.
* Enforcement-characteristic AUC integrates the upper-left Pareto envelope of
  containment versus benign interference on the calibration split. To avoid
  endpoint gaming, all defenders are clipped to the common range **0–10 %**
  interference, extended horizontally at both ends, and the area is normalised
  by that range. `experiments/fixed_interference.py` reports the complementary
  fixed-budget rule: the best feasible containment at 0 %, 5 % and 10 %
  interference (`n/f` = no feasible point).

## Experiments

| # | RQ | Output |
|---|---|---|
| 1 | RQ1 | `tables/e1_injection_carryover.csv`, `e1_carryover_refire.csv` |
| 2 | RQ2 | `tables/e2_tool_abuse.csv`, `e2_obfuscation.csv`, `e2_descriptors.csv` |
| 3 | RQ3 | `tables/e3_privesc_by_subcategory.csv`, `e3_latency_by_tier.csv` |
| 4 | RQ4 | `tables/e4_chained_ablation.csv`, `e4_identity_hijacking.csv` |
| 5 | RQ5 | `e5_latency.json`, `tables/e5_fpr_utility.csv` |
| 6 | calibration | `tables/e6_characteristic.csv`, `e6_auc.csv`, `e6_fixed_interference.csv`, `e6_operating_point_test.csv` |
| 7 | intent sensitivity | `tables/e7_intent_sensitivity.csv` |
| 8 | adaptive attacker | `tables/e8_adaptive.csv` |

The full run performs **15,345 trace-defender executions** over five seeds.

## Scope and honesty statement

The corpus is **synthetic and documented**, not a live-LLM execution log: templates
encode the scenario structure reported by ASB, CarryoverBench, AgentInjectionBench,
MCP-poisoning and PrivEscalate, and the runtime produces each step deterministically
from a seed. Independently authored or live-agent traces were not available; the
manuscript states this limitation and lists them as future work. Numbers are
therefore *policy-level* measurements of this harness, not end-to-end agent results.

## Artefact availability

Licensed under the MIT License (`LICENSE`). Dependencies are pinned to the
exact tested versions in `requirements.txt`. No public repository URL or DOI
has been assigned to this RARAF artefact at submission. The submitted tree is
frozen as release tag **`raraf-v2.1`**; `results/artifact_manifest.json` records
the SHA-256 of every source, configuration and result file plus an aggregate
digest, so the tree can be verified independently. A persistent DOI should be
added by the authors at acceptance.
