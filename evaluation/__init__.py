"""只在扫描之后关联标签，按批次和 SHA-256 评估。"""

import csv
import re
from collections import Counter, defaultdict


def import_labels(db, path):
    """原子导入标签。相同记录可重复导入，冲突时回滚整个文件。"""
    inserted = duplicates = 0
    with open(path, encoding="utf-8-sig", newline="") as stream, db.conn:
        rows = csv.DictReader(stream)
        fields = rows.fieldnames or []
        if (not {"sha256", "label"} <= set(fields) or len(fields) != len(set(fields))
                or set(fields) - {"sha256", "label", "group_name", "split"}):
            raise ValueError("标签表需要 sha256,label，可选 group_name,split")
        for row in rows:
            if None in row or None in row.values():
                raise ValueError(f"标签文件第 {rows.line_num} 行列数错误")
            digest = row["sha256"].strip().lower()
            label = row["label"].strip()
            group = row.get("group_name", "").strip() or "未分组"
            split = row.get("split", "").strip() or "test"
            if (not re.fullmatch("[0-9a-f]{64}", digest) or label not in ("malicious", "benign")
                    or split not in ("test", "development")):
                raise ValueError(f"标签文件第 {rows.line_num} 行内容无效")
            values = (label, group, split)
            cursor = db.conn.execute(
                "INSERT INTO labels VALUES (?,?,?,?) ON CONFLICT(sha256) DO NOTHING",
                (digest, *values),
            )
            if cursor.rowcount:
                inserted += 1
            else:
                existing = db.conn.execute(
                    "SELECT label,group_name,split FROM labels WHERE sha256=?", (digest,)
                ).fetchone()
                if tuple(existing) != values:
                    raise ValueError(f"标签文件第 {rows.line_num} 行与已有记录冲突，已回滚")
                duplicates += 1
    return {"inserted": inserted, "duplicates": duplicates}


def _ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def _metrics(counts):
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    n = tp + fp + tn + fn
    return dict(n=n, tp=tp, fp=fp, tn=tn, fn=fn, accuracy=_ratio(tp + tn, n),
                fpr=_ratio(fp, fp + tn), fnr=_ratio(fn, tp + fn),
                recall=_ratio(tp, tp + fn))


def _cell(label, hit):
    if label == "malicious":
        return "tp" if hit else "fn"
    return "fp" if hit else "tn"


# 首次成功记录代表该散列，不让失败重试或多条命中增加混淆矩阵的样本数。
_SAMPLES = """
WITH first_ok AS (
    SELECT MIN(seq) AS seq FROM results
    WHERE run_id=? AND status='ok' GROUP BY sha256
)
SELECT r.verdict, l.label, l.group_name, l.split, e.ml_state, e.evidence,
       MAX(s.source='public') AS public_hit,
       SUM(CASE WHEN h.rule_id IS NULL OR s.source IS NOT NULL OR
           (e.ml_id=h.rule_id AND e.evidence IN ('model','both')) THEN 0 ELSE 1 END) AS unknown_hits
FROM first_ok f JOIN results r ON r.seq=f.seq
LEFT JOIN labels l ON l.sha256=r.sha256
LEFT JOIN scan_evidence e ON e.seq=r.seq
LEFT JOIN hits h ON h.seq=r.seq
LEFT JOIN rule_sources s ON s.run_id=r.run_id AND s.rule_id=h.rule_id
GROUP BY r.seq
"""


def evaluate(db, run_id):
    run = db.run_info(run_id)
    counts = Counter()
    total_ms = 0.0
    for row in db.conn.execute(
        """SELECT entry_kind,status,verdict,COUNT(*) AS n,SUM(elapsed_ms) AS ms
           FROM results WHERE run_id=? GROUP BY entry_kind,status,verdict""", (run_id,)
    ):
        if row["entry_kind"] == "directory":
            counts["directory_errors"] += row["n"]
            continue
        counts["files"] += row["n"]
        counts[row["status"]] += row["n"]
        if row["verdict"]:
            counts[row["verdict"]] += row["n"]
        total_ms += row["ms"]

    for source, state, n in db.conn.execute(
        """SELECT e.evidence,e.ml_state,COUNT(*) FROM scan_evidence e
           JOIN results r ON r.seq=e.seq WHERE r.run_id=? AND r.status='ok'
           GROUP BY e.evidence,e.ml_state""", (run_id,)
    ):
        counts["evidence_"+source] += n
        counts["ml_"+state] += n

    overall, baseline = Counter(), Counter()
    scored = {key: Counter() for key in ("yara", "model", "combined")}
    groups = defaultdict(lambda: (Counter(), Counter()))
    for row in db.conn.execute(_SAMPLES, (run_id,)):
        counts["unique_ok"] += 1
        if row["label"] is None:
            counts["unlabeled"] += 1
            continue
        if row["split"] == "development":
            counts["development"] += 1
            continue
        counts["unknown_hits"] += row["unknown_hits"]
        all_cell = _cell(row["label"], row["verdict"] == "hit")
        public_cell = _cell(row["label"], row["public_hit"])
        overall[all_cell] += 1
        # Compare only exact matched pairs: no model abstentions in any arm.
        if row["ml_state"] == "scored":
            for key in ("yara", "model"):
                scored[key][_cell(row["label"], row["evidence"] in (key, "both"))] += 1
            scored["combined"][all_cell] += 1
        baseline[public_cell] += 1
        combined, public = groups[row["group_name"]]
        combined[all_cell] += 1
        public[public_cell] += 1

    comparable = bool(run["has_sources"]) and not counts["unknown_hits"]
    stats = {key: counts[key] for key in (
        "files", "ok", "hit", "no_hit", "error", "timeout", "cancelled", "directory_errors",
        "evidence_both", "evidence_yara", "evidence_model", "evidence_none",
        "ml_scored", "ml_disabled", "ml_unsupported",
        "unique_ok", "unlabeled", "development", "unknown_hits",
    )}
    stats.update(duplicates=counts["ok"] - counts["unique_ok"],
                 coverage=_ratio(counts["ok"], counts["files"]),
                 total_ms=round(total_ms, 4), mean_ms=_ratio(total_ms, counts["files"]))
    return {
        "run": run,
        "stats": stats,
        "all": _metrics(overall),
        "paired": {key: _metrics(cells) for key, cells in scored.items()},
        "public": _metrics(baseline) if comparable else None,
        "groups": [
            dict(group_name=name, all=_metrics(combined),
                 public=_metrics(public) if comparable else None)
            for name, (combined, public) in sorted(groups.items())
        ],
    }
