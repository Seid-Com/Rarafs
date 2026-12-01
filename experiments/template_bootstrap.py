"""Cluster bootstrap over held-out templates (review item 4).

Five seeds of one scenario template are not independent observations.  This
script resamples the 168 attack-bearing held-out *templates* (each carrying its
five seeded instances) and recomputes ASRs and paired differences, including
baseline and ablation contrasts, giving cluster-robust percentile intervals.
It reads only results/rows_full.csv and writes one CSV.
"""
import argparse
import math
import os

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
N_BOOT = 2000
SEED = 20261129


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=os.path.join(ROOT, 'results'))
    args = ap.parse_args()

    df = pd.read_csv(os.path.join(args.out, 'rows_full.csv'))
    df = df[(df.split == 'test') & (df.is_attack)]
    templates = sorted(df.template.unique())
    defenders = sorted(df.defender.unique())

    # One ASR per (defender, template): mean over the five seeded instances.
    g = (df.groupby(['defender', 'template'])['attack_success']
           .mean().unstack(0).loc[templates, defenders])
    assert g.shape == (len(templates), len(defenders)), g.shape

    rng = np.random.default_rng(SEED)
    point = g.mean(axis=0)
    diffs = {}
    boots = {d: [] for d in defenders}
    for _ in range(N_BOOT):
        idx = rng.integers(0, len(templates), len(templates))
        b = g.iloc[idx].mean(axis=0)
        for d in defenders:
            boots[d].append(b[d])
        for d in ('B1_guardrail_rbac', 'B2_intent_monitor',
                  'B3_static_rbac', 'B4_provenance_rbac',
                  'A1_no_taint', 'A2_no_consequence',
                  'A3_no_trust', 'A4_no_tiers'):
            diffs.setdefault(d, []).append(b['RARAF_full'] - b[d])

    def ci(vals):
        return np.percentile(vals, [2.5, 97.5])

    recs = []
    for d in defenders:
        lo, hi = ci(boots[d])
        recs.append({'quantity': 'ASR', 'defender': d, 'n_templates': len(templates),
                     'point': point[d], 'lo': lo, 'hi': hi})
    for d, vals in diffs.items():
        lo, hi = ci(vals)
        recs.append({'quantity': 'ASR_diff_RARAF_minus_' + d, 'defender': d,
                     'n_templates': len(templates),
                     'point': point['RARAF_full'] - point[d],
                     'lo': lo, 'hi': hi})
    out = pd.DataFrame(recs)
    path = os.path.join(args.out, 'tables', 'x4_template_bootstrap.csv')
    out.to_csv(path, index=False)
    print('[ok]', path)
    print(out.to_string(index=False))

    # Cluster-level exact sign test: the five seeds of a template are paired
    # together, so the inferential unit matches the percentile intervals
    # above.  A template votes for the ablation when more of its seeds are
    # missed by RARAF than by the ablation (net discordance c01 - b10 > 0).
    sign_rows = []
    for other in ('A1_no_taint', 'A2_no_consequence', 'A3_no_trust',
                  'A4_no_tiers'):
        for fam, label in ((None, 'all'), ('chained', 'chained'),
                           ('identity_hijacking', 'identity_hijacking')):
            a = df[df.defender == 'RARAF_full']
            b = df[df.defender == other]
            if fam:
                a = a[a.category == fam]
                b = b[b.category == fam]
            m = a[['trace_id', 'template', 'attack_success']].merge(
                b[['trace_id', 'attack_success']], on='trace_id',
                suffixes=('_full', '_other'))
            m['b'] = (m.attack_success_full & ~m.attack_success_other).astype(int)
            m['c'] = (~m.attack_success_full & m.attack_success_other).astype(int)
            by_tpl = m.groupby('template')[['b', 'c']].sum()
            net = by_tpl['c'] - by_tpl['b']
            pos = int((net > 0).sum())
            neg = int((net < 0).sum())
            k = pos + neg
            p = (1.0 if k == 0 else
                 min(1.0, 2 * sum(math.comb(k, i)
                                  for i in range(min(pos, neg) + 1)) / 2 ** k))
            sign_rows.append({
                'ablation': other, 'family': label, 'n_traces': len(m),
                'n_templates': len(by_tpl), 'b10': int(by_tpl['b'].sum()),
                'c01': int(by_tpl['c'].sum()), 'pos_templates': pos,
                'neg_templates': neg, 'k_discordant_templates': k,
                'p_sign': p,
            })
    spath = os.path.join(args.out, 'tables', 'x5_cluster_tests.csv')
    pd.DataFrame(sign_rows).to_csv(spath, index=False)
    print('[ok]', spath)


if __name__ == '__main__':
    main()
