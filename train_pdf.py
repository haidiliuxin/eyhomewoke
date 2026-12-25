"""Train a PDF head on numeric features, preserving the frozen PE and script heads."""
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import confusion_matrix

from engine.pe_model import Model
from engine.pdf_features import WIDTH
from train_pe import tree_data

SPLITS = {
    "train": ("Malware2023", "Malware2024", "pyhanko", "pymupdf", "pdfreader"),
    "validation": ("Malware2025_1", "pypdf", "pypdfium2"),
    "holdout": ("Malware2025_2", "pikepdf", "pdfannots", "pdf2docx"),
}


def dataset(folder):
    rows = []
    files = [folder / "pdf.jsonl", *sorted(folder.glob("control-*.jsonl"))]
    for path in files:
        for line in path.read_text(encoding="ascii").splitlines():
            source, version, digest, kind, x = json.loads(line)
            if kind != "pdf" or len(x) != WIDTH or not np.isfinite(x).all():
                raise ValueError("Invalid PDF feature row")
            rows.append((source, version, digest, tuple(x)))
    expected = Counter((r[0], r[2]) for r in map(json.loads,
        (folder / "multi.jsonl").read_text().splitlines()) if r[3] == "pdf")
    if expected != Counter((s,h) for s,_,h,_ in rows if s.startswith("Malware")):
        raise ValueError("Archive inventory mismatch")
    seen, vectors, labels = set(), set(), {}
    sources = Counter()
    grouped = {}
    for split, names in SPLITS.items():
        samples = []
        for src, version, digest, vector in rows:
            if src not in names:
                continue
            label = int(src.startswith("Malware"))
            if labels.setdefault(digest, label) != label:
                raise ValueError("Conflicting sources for same hash")
            if digest in seen or vector in vectors:
                continue
            seen.add(digest)
            vectors.add(vector)
            samples.append((vector, label))
            sources[src + ":" + version] += 1
        x,y = map(np.asarray,zip(*samples))
        if set(y) != {0,1}:
            raise ValueError("Both labels required in "+split)
        grouped[split] = x,y
    return grouped, dict(sources), len(rows)-len(seen)


def train(folder):
    groups,sources,excluded = dataset(folder)
    x,y = groups["train"]
    from pdf_controls import training_controls
    from engine.pdf_features import features
    controls = np.array([features(b) for b in training_controls()])
    known = {tuple(v) for matrix,_ in groups.values() for v in matrix}
    extra = np.asarray(sorted({tuple(v) for v in controls} - known))
    if len(extra):
        x = np.vstack((x, extra))
        y = np.concatenate((y, np.zeros(len(extra), dtype=int)))
    trials = []
    for leaf in (2,5,10):
        clf = ExtraTreesClassifier(n_estimators=128, max_depth=16,
            min_samples_leaf=leaf, class_weight="balanced", random_state=42, n_jobs=2)
        clf.fit(x,y)
        xv,yv = groups["validation"]
        scores = clf.predict_proba(xv)[:,1]
        for threshold in (0.4,0.5,0.6,0.7):
            tpr = np.mean(scores[yv==1]>=threshold)
            fpr = np.mean(scores[yv==0]>=threshold)
            trials.append(((tpr+1-fpr)/2, -fpr, leaf, threshold, clf))
    _,_,leaf,threshold,clf = max(trials,key=lambda r:r[:2])
    base = json.loads((folder/"hybrid-pilot.json").read_text())
    if base["schema"] != "hybrid-v1":
        raise ValueError("Expected hybrid-v1")
    base.update(schema="hybrid-v2", pdf=tree_data(clf), pdf_threshold=threshold)
    path = folder/"hybrid-pdf-pilot.json"
    path.write_text(json.dumps(base,separators=(",",":")))
    model = Model(path)
    report = dict(note="Source labels only. NOT verified malware accuracy.",
                  width=WIDTH, synthetic_train=len(extra), sources=sources, excluded=excluded, model=model.id,
                  train=np.bincount(y).tolist(), leaf=leaf, threshold=threshold)
    for split in ("validation","holdout"):
        x,y = groups[split]
        scores = np.array([model.pdf.predict(v) for v in x])
        if not np.allclose(scores,clf.predict_proba(x)[:,1]):
            raise ValueError("Portable prediction mismatch")
        tn,fp,fn,tp = map(int,confusion_matrix(y,scores>=model.pdf_threshold).ravel())
        report[split] = dict(tp=tp,tn=tn,fn=fn,fp=fp,accuracy=(tp+tn)/len(y),
            recall=tp/(tp+fn),fpr=fp/(tn+fp),
            balanced_accuracy=(tp/(tp+fn)+tn/(tn+fp))/2)
    (folder/"pdf-metrics.json").write_text(json.dumps(report,indent=2))
    print(report)


if __name__ == "__main__":
    train(Path(sys.argv[1]))
