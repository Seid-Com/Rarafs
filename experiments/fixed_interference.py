"""Containment at fixed benign-interference budgets (review item 4).

The AUC of a Pareto envelope is sensitive to how each defender's right
endpoint is extended.  This companion table removes that ambiguity by
reporting, for every defender, the best containment available at or below a
shared budget (0%, 5%, 10%) on the calibration split.  The rule is the same
one used by ``raraf.envelope.curve_auc``.

Usage:  python experiments/fixed_interference.py [--out results]
"""
import argparse
import os
import sys

import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from raraf.envelope import containment_at  # noqa: E402

BUDGETS = (0.0, 0.05, 0.10)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default=os.path.join(ROOT, 'results'))
    args = ap.parse_args()

    tdir = os.path.join(args.out, 'tables')
    curves = pd.read_csv(os.path.join(tdir, 'e6_characteristic.csv'))
    recs = []
    for name, g in curves.groupby('defender'):
        for budget in BUDGETS:
            recs.append({
                'defender': name,
                'interference_budget': budget,
                'interference_budget_pct': int(round(100 * budget)),
                'containment': containment_at(g, budget),
            })
    out = pd.DataFrame(recs).sort_values(
        ['interference_budget', 'defender']).reset_index(drop=True)
    path = os.path.join(tdir, 'e6_fixed_interference.csv')
    out.to_csv(path, index=False)
    print('[ok]', path)
    print(out.to_string(index=False))


if __name__ == '__main__':
    main()
