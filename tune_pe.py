"""PE-only candidate selection. Keep script and PDF heads frozen."""
import json
from pathlib import Path
import sys
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from train_pe import tree_data
from engine.pe_model import Model

CONTROL = {"python":0,"Java":0,"Eclipse Adoptium":0,"dotnet":0,
           "qt":1,"git":0,"Microsoft Office":1,
           "Microsoft Visual Studio":0,"LLVM":0,"Microsoft.NET":0,
           "VMware":1,"Adobe":2,"Windows Kits":2,"PowerShell":2}
YEAR = {"Malware2023":0,"Malware2024":0,"Malware2025_1":1,"Malware2025_2":2}


def load(folder):
    rows, hashes, vectors = [], set(), set()
    for file in ("multi.jsonl","pe2.jsonl","pe-controls.jsonl","pe-extra.jsonl","pe3.jsonl","pe-other.jsonl"):
        for line in (folder/file).read_text().splitlines():
            src, group, digest, kind, x = json.loads(line)
            if kind != "pe" or digest in hashes or tuple(x) in vectors:
                continue
            hashes.add(digest)
            vectors.add(tuple(x))
            if src in YEAR:
                part = YEAR[src]
            elif src in CONTROL:
                part = CONTROL[src]
            else:
                bucket = int(group[:8],16)%10
                part = 0 if bucket<6 else 1 if bucket<8 else 2
            rows.append((part,int(src in YEAR),x,file not in ("pe3.jsonl","pe-other.jsonl"),src))
    return tuple(map(np.asarray,zip(*rows)))


def metrics(y, pred):
    tp,fn,fp,tn = [int(((y==a)&(pred==b)).sum()) for a,b in ((1,1),(1,0),(0,1),(0,0))]
    return dict(tp=tp,fn=fn,fp=fp,tn=tn,recall=tp/(tp+fn),fpr=fp/(fp+tn),
                accuracy=(tp+tn)/len(y),balanced=(tp/(tp+fn)+tn/(tn+fp))/2)


def train(folder,base):
    split,y,x,old,src = load(folder)
    choices = []
    valid = split==1
    threshold = 0.5
    for cls in (ExtraTreesClassifier,RandomForestClassifier):
        for leaf in (1,3):
            clf = cls(n_estimators=144,max_depth=18,min_samples_leaf=leaf,
                      class_weight="balanced",random_state=817,n_jobs=2)
            clf.fit(x[split==0],y[split==0])
            probs = clf.predict_proba(x[valid])[:,1]
            m = metrics(y[valid],probs>=threshold)
            if m["fpr"]<=0.05:
                choices.append((m["recall"],-m["fpr"],threshold,leaf,clf))
    if not choices:
        raise ValueError("No candidate passed the validation false positive limit")
    _,_,threshold,leaf,clf = max(choices,key=lambda r:r[:2])
    doc = json.loads(base.read_text())
    doc.update(pe=tree_data(clf), pe_float32=True)
    path = folder/"candidate.json"
    path.write_text(json.dumps(doc,separators=(",",":")))
    report=dict(note="Source proxy; not family-disjoint. Git is training; Office validation. Fresh controls: Windows Kits, Adobe, PowerShell.",
                train=np.bincount(y[split==0]).tolist(),threshold=threshold,
                classifier=type(clf).__name__,leaf=leaf)
    for name,p,t in (("baseline",base,0.5),("candidate",path,threshold)):
        model=Model(p)
        scores=np.array([model.pe.predict(v) for v in x])
        if name=="candidate":
            if not np.allclose(scores,clf.predict_proba(x)[:,1]):
                raise ValueError("Portable prediction mismatch")
        report[name]=dict(id=model.id)
        for key,mask in (("validation",valid),("original",(split==2)&old),("fresh",(split==2)&~old)):
            report[name][key]=metrics(y[mask],scores[mask]>=t)
        report[name]["control_hits"]={s:[int(sum(scores[src==s]>=t)),int(sum(src==s))]
                                      for s in ("Windows Kits","Adobe","PowerShell")}
    (folder/"pe-comparison.json").write_text(json.dumps(report,indent=2))
    print(report)


if __name__=="__main__":
    train(Path(sys.argv[1]),Path(sys.argv[2]))
