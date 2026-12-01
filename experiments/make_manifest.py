"""Freeze the reproducibility package with per-file SHA-256 digests.

    python -m experiments.make_manifest [--out results]

The manifest itself and generated figure PNGs are excluded from the digest.
"""
import argparse
import hashlib
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRS = ('raraf', 'experiments', 'figures', 'configs')
FILES = ('.gitattributes', '.gitignore', 'README.md', 'requirements.txt', 'LICENSE')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def collect(root, out):
    paths = []
    for d in DIRS:
        for base, _, names in os.walk(os.path.join(root, d)):
            for name in names:
                if name.endswith('.pyc') or '__pycache__' in base:
                    continue
                if d == 'figures' and name.endswith('.png'):
                    continue
                paths.append(os.path.join(base, name))
    for f in FILES:
        paths.append(os.path.join(root, f))
    results = os.path.join(root, out)
    for name in os.listdir(results):
        if (name.endswith('.json') and name != 'artifact_manifest.json') or \
                name.endswith('.csv'):
            paths.append(os.path.join(results, name))
    tdir = os.path.join(results, 'tables')
    for name in os.listdir(tdir):
        if name.endswith('.csv'):
            paths.append(os.path.join(tdir, name))

    by_rel = {os.path.relpath(p, root).replace('\\', '/'): sha256(p)
              for p in paths if os.path.isfile(p)}
    aggregate = hashlib.sha256()
    for rel in sorted(by_rel):
        aggregate.update((rel + '\0' + by_rel[rel] + '\n').encode('utf-8'))
    return by_rel, aggregate.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='results')
    args = ap.parse_args()

    by_rel, agg = collect(ROOT, args.out)
    manifest = {
        'release_tag': 'raraf-v2.1',
        'algorithm': 'sha256',
        'n_files': len(by_rel),
        'aggregate_sha256': agg,
        'files': dict(sorted(by_rel.items())),
    }
    path = os.path.join(ROOT, args.out, 'artifact_manifest.json')
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
        f.write('\n')
    print(f'[ok] {path}: {len(by_rel)} files, aggregate {agg[:16]}...')


if __name__ == '__main__':
    main()
