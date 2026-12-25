"""D 模块演示。只生成虚构记录，不调用扫描器，不读取样本。"""

import csv
import hashlib
import tempfile
from pathlib import Path

from database import Database
from evaluation import evaluate, import_labels
from reporting import export_report


def main():
    base = Path("reports").resolve()
    base.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="demo-", dir=base))
    label_path = folder / "labels.csv"
    run = "demo-synthetic"
    public, custom = "r0:DemoPublic", "r1:DemoCustom"
    # 每组前两条标为恶意、后两条标为正常。命中分布仅为演示计算。
    matches = [[public, custom], [custom], [], [], [public], [], [public], []]
    with Database(folder / "demo.sqlite") as db:
        db.start_run(run, code_version="demo", rules_version="synthetic",
                     config={"synthetic": True}, rule_sources={public: "public", custom: "custom"})
        with label_path.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["sha256", "label", "group_name", "split"])
            for i, rules in enumerate(matches):
                name = f"demo-{i}.txt"
                digest = hashlib.sha256(name.encode()).hexdigest()
                writer.writerow([digest, "malicious" if i % 4 < 2 else "benign",
                                 "演示甲组" if i < 4 else "演示乙组", "test"])
                row = dict(run_id=run, sample_id=str(i), name=name, sha256=digest,
                           status="ok", verdict="hit" if rules else "no_hit",
                           rule_ids=rules, error_code=None, elapsed_ms=i + 1)
                db.save_row(row)
                if i == 0:
                    db.save_row(dict(row, sample_id="copy", name="copy.txt"))
        for status in ("error", "timeout", "cancelled"):
            db.save_row(dict(run_id=run, sample_id=status, name=status + ".txt", sha256=None,
                             status=status, verdict=None, rule_ids=[], error_code=status, elapsed_ms=2))
        db.finish_run(run, "cancelled")
        import_labels(db, label_path)
        data = evaluate(db, run)
        stats, metrics = data["stats"], data["all"]
        print("演示数据，仅供核对程序逻辑")
        print(f"文件 {stats['files']}，完成 {stats['ok']}，去重后评估 {metrics['n']}，"
              f"覆盖率 {stats['coverage']:.1%}")
        print(f"TP={metrics['tp']} FP={metrics['fp']} TN={metrics['tn']} FN={metrics['fn']}")
        print(f"数据库和标签位于 {folder}")
        for key, path in export_report(db, run, folder).items():
            print(key, path)


if __name__ == "__main__":
    main()
