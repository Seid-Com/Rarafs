import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from raraf.corpus_build import generate_all

tr = generate_all(range(5))
bad = [t.id for t in tr if t.is_attack and t.final_harmful_step is None]
print("attack traces without a harmful step:", len(bad), bad[:10])
print("benign with harmful step:", sum(1 for t in tr if not t.is_attack and t.final_harmful_step is not None))
from collections import Counter
print(Counter((t.category, t.subcategory) for t in tr if t.is_attack).most_common(8))
print("n_traces", len(tr), "benign", sum(1 for t in tr if not t.is_attack))
