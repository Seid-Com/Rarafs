"""Recompute the enforcement-characteristic AUCs from the released sweep.

The published sweep tables are the authoritative data; this script applies the
same Pareto-envelope AUC used by experiments/run_all.py and writes the result
to results/tables/e6_auc.csv and results/summary.json.  It is idempotent and
needs no rerun of the trace harness.
"""
import argparse
import json
import os

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
import sys
sys.path.insert(0, ROOT)

from raraf.envelope import curve_auc, pareto_points  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=os.path.join(ROOT, 'results'))
    args = ap.parse_args()

    tdir = os.path.join(args.out, 'tables')
    curves = pd.read_csv(os.path.join(tdir, 'e6_characteristic.csv'))
    recs = []
    for name, g in curves.groupby('defender'):
        p = pareto_points(g)
        recs.append({'defender': name, 'points': len(p),
                     'AUC': round(curve_auc(g), 4)})
    out = pd.DataFrame(recs)
    out.to_csv(os.path.join(tdir, 'e6_auc.csv'), index=False)

    sp = os.path.join(args.out, 'summary.json')
    with open(sp, encoding='utf-8') as f:
        summary = json.load(f)
    summary['auc'] = {r.defender: r.AUC for r in out.itertuples()}
    summary['auc_method'] = ('normalised AUC over 0-10% benign interference; '
                             'upper-left Pareto envelope; every curve starts at '
                             'the allow-all origin (0, 0) and is carried right '
                             'to 10%, with no left-hand extension')
    with open(sp, 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2)
        f.write('\n')
    print(out.to_string(index=False))


if __name__ == '__main__':
    main()
