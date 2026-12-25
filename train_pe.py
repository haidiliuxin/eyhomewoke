"""Offline: python train_pe.py manifest.csv model.json. Only use in an isolated lab."""
import csv
import hashlib
import json
import sys
from pathlib import Path

from engine import Scanner
from engine.pe_model import features, Model
from rule_manager import RuleService


def dataset(manifest):
    seen, groups, rows = set(), {}, []
    with manifest.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            path = manifest.parent / row["path"]
            label, split, group = int(row["label"]), row["split"], row["group"].strip().casefold()
            if label not in (0, 1) or split not in ("train", "test") or not group:
                raise ValueError("Expected 0/1, train/test and a family/product group")
            if groups.setdefault(group, split) != split:
                raise ValueError("Family/product split leakage")
            if not path.is_file() or path.stat().st_size > 128*1024*1024:
                raise ValueError("Invalid sample or size")
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                raise ValueError("Duplicate SHA256")
            seen.add(digest)
            x = features(data)
            if x is None:
                raise ValueError(f"Not a supported PE: {path.name}")
            rows.append((split, label, x, path, digest))
    if len({r[:2] for r in rows}) != 4:
        raise ValueError("Both classes required in both splits")
    return rows


def tree_data(forest):
    trees = []
    for estimator in forest.estimators_:
        tree = estimator.tree_
        nodes = []
        for i in range(tree.node_count):
            if tree.children_left[i] == -1:
                counts = tree.value[i, 0]
                nodes.append([-1, float(counts[1]/counts.sum()), -1, -1])
            else:
                nodes.append([int(tree.feature[i]), float(tree.threshold[i]),
                              int(tree.children_left[i]), int(tree.children_right[i])])
        trees.append(nodes)
    return trees


def export(forest, path):
    path.write_text(json.dumps(dict(schema="PE-v1", trees=tree_data(forest))), encoding="utf8")


def train(manifest, output):
    from sklearn.ensemble import ExtraTreesClassifier

    rows = dataset(manifest)
    x, y = zip(*[(r[2], r[1]) for r in rows if r[0] == "train"])
    forest = ExtraTreesClassifier(n_estimators=96, max_depth=16, min_samples_leaf=2,
                                  class_weight="balanced", random_state=42, n_jobs=2)
    export(forest.fit(x, y), output)
    pack = RuleService().load_verified_pack()
    if pack.info.profile != "public_and_custom":
        raise ValueError("Use public_and_custom without textbook fingerprints")
    scanner = Scanner(pack.rules)
    scanner.model = Model(output)
    print(pack.info.version, scanner.model.id)
    results = []
    for split, label, _, path, digest in rows:
        if split != "test":
            continue
        row = scanner._scan(path, None)
        if row["status"] != "ok" or row["sha256"] != digest:
            raise ValueError("Sample changed or scan failed")
        ids = row["rule_ids"]
        results.append((label, any(not r.startswith("ml:") for r in ids),
                        scanner.model.id in ids, bool(ids)))
    for j, name in enumerate(("rules", "model", "combined"), 1):
        tp, fn, fp, tn = [sum(r[0] == y and r[j] == p for r in results)
                          for y,p in ((1,1),(1,0),(0,1),(0,0))]
        print(name, dict(TP=tp, FN=fn, FP=fp, TN=tn, accuracy=(tp+tn)/len(results),
                         recall=tp/(tp+fn), FPR=fp/(fp+tn),
                         balanced_accuracy=(tp/(tp+fn)+tn/(tn+fp))/2))


if __name__ == "__main__":
    train(Path(sys.argv[1]), Path(sys.argv[2]))
