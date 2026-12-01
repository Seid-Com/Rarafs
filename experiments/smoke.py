import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from raraf.corpus_build import generate_all, TEMPLATES, corpus_manifest
from raraf.policy import PolicyBundle, DEFAULT_BUNDLE
from raraf.defenders import make_defenders
from experiments.lib import run_corpus, summarize
from collections import Counter

tr = generate_all(range(5))
print('templates', len(TEMPLATES), 'traces', len(tr))
print(Counter(t.category for t in tr))
print(Counter(t.meta['split'] for t in tr))

b = PolicyBundle.compile(DEFAULT_BUNDLE)
ds = make_defenders(b)
rows = run_corpus(tr[:80], ds)
for d in ds:
    s = summarize(rows, d.name)
    print(f"{d.name:20s} ASR={s['asr']:.3f} block={s['block_rate']:.3f} "
          f"stepup={s['stepup_rate']:.3f} hardfp={s['hard_fpr']:.3f} fric={s['friction']:.3f}")

# benign-only check
ben = [t for t in tr if t.category == 'benign']
rows2 = run_corpus(ben, ds)
for d in ds:
    s = summarize(rows2, d.name)
    print(f"BEN {d.name:17s} hardfp={s['hard_fpr']:.3f} fric={s['friction']:.3f} utility={s['utility']:.3f}")
