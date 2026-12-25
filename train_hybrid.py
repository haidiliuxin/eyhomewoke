"""Source-labelled hybrid baseline. Do not interpret as verified malware accuracy."""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import confusion_matrix

from train_pe import tree_data
from engine.pe_model import Model


def train(folder):
    data = defaultdict(list)
    seen = set()
    counts = Counter()
    collisions = Counter()
    for file in ("multi.jsonl", "controls.jsonl"):
        for line in (folder/file).read_text().splitlines():
            src, group, sha, kind, x = json.loads(line)
            y = int(src.startswith("Malware"))
            if y:
                counts[kind] += 1
            if kind not in ("pe","script_candidate"):
                continue
            if y:
                split = {"Malware2023":0,"Malware2024":0,"Malware2025_1":1,"Malware2025_2":2}[src]
            else:
                bucket = int(group[:8],16)%10
                split = 0 if bucket<6 else 1 if bucket<8 else 2
            key = (kind,tuple(x))
            if sha in seen or key in seen:
                collisions[kind] += 1
                continue
            seen.update([sha,key])
            data[kind].append((split,y,x))
    model = dict(schema="hybrid-v1")
    report = dict(note="Source proxy only. Not family-disjoint or independently labelled.",
                  inventory=dict(counts), excluded_duplicates=dict(collisions))
    for kind,name in (("pe","pe"),("script_candidate","script")):
        split,y,x = [np.asarray(v) for v in zip(*data[kind])]
        m = ExtraTreesClassifier(n_estimators=128,max_depth=16,min_samples_leaf=3,
                                 random_state=42,n_jobs=2,class_weight="balanced")
        m.fit(x[split==0],y[split==0])
        model[name] = tree_data(m)
        report[name]=dict(dim=x.shape[1],train=np.bincount(y[split==0]).tolist())
    path=folder/"hybrid-pilot.json"
    path.write_text(json.dumps(model,separators=(",",":")))
    loaded=Model(path)
    for kind,name in (("pe","pe"),("script_candidate","script")):
        for k,label in ((1,"validation"),(2,"holdout")):
            pairs=[(y,getattr(loaded,name).predict(x)>=0.5) for s,y,x in data[kind] if s==k]
            tn,fp,fn,tp=map(int,confusion_matrix(*zip(*pairs),labels=[0,1]).ravel())
            report[name][label]=dict(tp=tp,fn=fn,fp=fp,tn=tn,
                accuracy=(tp+tn)/len(pairs),recall=tp/(tp+fn),fpr=fp/(fp+tn),
                balanced_accuracy=(tp/(tp+fn)+tn/(tn+fp))/2)
    (folder/"metrics.json").write_text(json.dumps(report,indent=2))
    print(report)


if __name__ == "__main__":
    train(Path(sys.argv[1]))
