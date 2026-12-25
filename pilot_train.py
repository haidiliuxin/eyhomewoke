"""Source-labelled pilot only. Never treat textbook membership as a malware verdict."""
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import confusion_matrix
from train_pe import export
from engine.pe_model import Model, features


def metrics(y, pred):
    tn, fp, fn, tp = map(int, confusion_matrix(y, pred, labels=[0, 1]).ravel())
    return dict(tp=tp, tn=tn, fp=fp, fn=fn, accuracy=(tn+tp)/len(y),
                sensitivity=tp/(tp+fn), fpr=fp/(fp+tn))


def main(source, output):
    rows = [json.loads(line) for line in source.read_text().splitlines()]
    assert len(set(r['sha256'] for r in rows)) == len(rows)
    x = np.array([r['x'] for r in rows])
    y = np.array([int(r['source']=='book') for r in rows])
    groups = np.array([r['group'] for r in rows])
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    pred = np.zeros(len(y), dtype=int)
    report = {'warning':'Source labels only, not independent malware labels',
              'dimensions':x.shape[1], 'n':len(rows),'folds':[]}
    model = ExtraTreesClassifier(n_estimators=96, max_depth=16, min_samples_leaf=2,
                                 class_weight='balanced', random_state=42, n_jobs=2)
    for train, test in folds.split(x,y,groups):
        assert not set(groups[train]) & set(groups[test])
        model.fit(x[train], y[train])
        pred[test] = model.predict(x[test])
        report['folds'].append(metrics(y[test], pred[test]))
    report['out_of_fold'] = metrics(y, pred)
    matched = (x[:,2]==267) & ((x[:,3].astype(int)&8192)==0)
    report['pe32_non_dll'] = metrics(y[matched], pred[matched])
    model.fit(x,y)
    output.mkdir(exist_ok=True)
    path = output/'pilot-only.json'
    export(model,path)
    portable = Model(path)
    # Additional source shift check on installed Qt extension modules.
    extra = [p.read_bytes() for p in sorted(Path('.deps/PySide6').glob('*.pyd'))]
    scores = [portable.score(b) for b in extra]
    if scores:
        expected = model.predict_proba([features(b) for b in extra])[:,1]
        assert np.allclose(scores,expected)
    report['qt_control'] = dict(n=len(scores), hits=sum(s>=0.5 for s in scores))
    report['model_id'] = portable.id
    (output/'metrics.json').write_text(json.dumps(report,indent=2))
    print(report)


if __name__ == '__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
