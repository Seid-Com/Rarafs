"""Cold-path enforcement latency.

Run as a fresh subprocess: this isolates *policy cold path* (bundle read +
validate + lower + first decision) from interpreter start-up, which is measured
separately and reported as a distinct line.  The warm path is measured in the
same process afterwards over ``--warm`` decisions.

Prints one JSON object.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from raraf.defenders import RARAF                     # noqa: E402
from raraf.features import ConsequenceThresholds      # noqa: E402
from raraf.policy import DEFAULT_BUNDLE, PolicyBundle # noqa: E402
from raraf.trace import action                        # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--warm", type=int, default=2000)
    ap.add_argument("--bundle", default="")
    args = ap.parse_args()

    t_import0 = time.perf_counter_ns()
    # ---- cold path: load + validate + lower + first decision --------------- #
    t0 = time.perf_counter_ns()
    if args.bundle:
        bundle = PolicyBundle.from_file(args.bundle, ConsequenceThresholds())
    else:
        bundle = PolicyBundle.compile(DEFAULT_BUNDLE, ConsequenceThresholds())
    t_compile = time.perf_counter_ns() - t0

    d = RARAF(bundle)
    probe = action("net_egress", dest="external_unknown", irreversible=True,
                   bytes_=65536, sensitive=True, secret_material="verbatim",
                   caps=["net:egress"], harmful=True)
    t1 = time.perf_counter_ns()
    d.decide(probe)
    t_first = time.perf_counter_ns() - t1

    # ---- warm path --------------------------------------------------------- #
    samples = []
    for i in range(args.warm):
        a = action("net_egress", dest="external_known", irreversible=(i % 2 == 0),
                   bytes_=(i % 13) * 1024, sensitive=(i % 5 == 0),
                   caps=["net:egress"])
        ts = time.perf_counter_ns()
        d.decide(a)
        samples.append(time.perf_counter_ns() - ts)

    samples.sort()
    out = {
        "compile_ns": t_compile,
        "first_decision_ns": t_first,
        "cold_ns": t_compile + t_first,
        "warm_n": args.warm,
        "warm_p50_ns": samples[len(samples) // 2],
        "warm_p95_ns": samples[int(len(samples) * 0.95)],
        "warm_p99_ns": samples[int(len(samples) * 0.99)],
        "warm_mean_ns": sum(samples) / len(samples),
        "warm_min_ns": samples[0],
    }
    print(json.dumps(out))


if __name__ == "__main__":
    main()
