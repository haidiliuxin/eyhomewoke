"""SQLite 接口。每个工作线程独立打开一个 Database。"""

import json
import math
import sqlite3
from datetime import datetime, timezone

from .schema import SCHEMA


def _now():
    return datetime.now(timezone.utc).isoformat()


def _offset(page, page_size):
    if type(page) is not int or type(page_size) is not int or page < 1 or not 1 <= page_size <= 1000:
        raise ValueError("页码从 1 开始，每页 1 至 1000 条")
    return (page - 1) * page_size


def _run_info(row):
    info = dict(row)
    info["config"] = json.loads(info["config"])
    return info


class Database:
    def __init__(self, path):
        self.conn = sqlite3.connect(path, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.conn.close()

    def start_run(self, run_id, *, code_version, rules_version, config, rule_sources=None):
        if not isinstance(config, dict):
            raise ValueError("扫描配置应为字典")
        if not all(isinstance(s, str) and s.strip() for s in (run_id, code_version, rules_version)):
            raise ValueError("请提供批次号、代码版本和规则版本")
        payload = json.dumps(config, ensure_ascii=False, allow_nan=False)
        with self.conn:
            self.conn.execute(
                """INSERT INTO runs(run_id,started_at,status,code_version,rules_version,config,has_sources)
                   VALUES (?,?,'running',?,?,?,?)""",
                (run_id, _now(), code_version, rules_version, payload, rule_sources is not None),
            )
            if rule_sources is not None:
                self.conn.executemany(
                    "INSERT INTO rule_sources VALUES (?,?,?)",
                    ((run_id, key, value) for key, value in rule_sources.items()),
                )

    def save_row(self, row):
        ids = row["rule_ids"]
        if not isinstance(ids, (list, tuple)) or any(not isinstance(i, str) or not i.strip() for i in ids):
            raise ValueError("rule_ids 应为非空规则 ID 组成的列表或空列表")
        if (row["verdict"] == "hit") != bool(ids):
            raise ValueError("判定与命中规则不一致")
        if not math.isfinite(row["elapsed_ms"]) or not row["sample_id"]:
            raise ValueError("耗时或记录编号无效")
        digest = row["sha256"]
        values = (row["run_id"], row["sample_id"], row["name"], row.get("entry_kind", "file"),
                  digest.lower() if digest is not None else None, row["status"], row["verdict"],
                  row["error_code"], row["elapsed_ms"])
        with self.conn:
            cursor = self.conn.execute(
                """INSERT INTO results(run_id,sample_id,name,entry_kind,sha256,status,verdict,error_code,elapsed_ms)
                   SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS
                   (SELECT 1 FROM runs WHERE run_id=? AND status='running')""",
                (*values, row["run_id"]),
            )
            if not cursor.rowcount:
                raise ValueError("批次不存在或已结束")
            if "evidence" in row:
                self.conn.execute(
                    """INSERT INTO scan_evidence
                       (seq,evidence,ml_state,ml_id,ml_kind,ml_score,ml_threshold)
                       VALUES (?,?,?,?,?,?,?)""",
                    (cursor.lastrowid, row["evidence"], row["ml_state"], row.get("ml_id"),
                     row.get("ml_kind"), row.get("ml_score"), row.get("ml_threshold")),
                )
            self.conn.executemany(
                "INSERT INTO hits VALUES (?,?)",
                ((cursor.lastrowid, rule) for rule in dict.fromkeys(ids)),
            )

    def finish_run(self, run_id, status="completed"):
        if status not in ("completed", "failed", "cancelled"):
            raise ValueError("无效的批次结束状态")
        with self.conn:
            cursor = self.conn.execute(
                "UPDATE runs SET status=?,ended_at=? WHERE run_id=? AND status='running'",
                (status, _now(), run_id),
            )
            if not cursor.rowcount:
                raise ValueError("批次不存在或已结束")

    def run_info(self, run_id):
        row = self.conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        return _run_info(row)

    def list_runs(self, page=1, page_size=50):
        offset = _offset(page, page_size)
        rows = self.conn.execute(
            """SELECT r.*, (SELECT COUNT(*) FROM results WHERE run_id=r.run_id) AS processed
               FROM runs r ORDER BY started_at DESC,rowid DESC LIMIT ? OFFSET ?""",
            (page_size, offset),
        )
        return {"total": self.conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
                "items": [_run_info(row) for row in rows]}

    def query_results(self, run_id=None, *, verdict=None, rule_id=None, status=None,
                      page=1, page_size=50):
        offset = _offset(page, page_size)
        clauses, params = [], []
        for field, value in (("run_id", run_id), ("verdict", verdict), ("status", status)):
            if value is not None:
                clauses.append(field + "=?")
                params.append(value)
        if rule_id is not None:
            clauses.append("seq IN (SELECT seq FROM hits WHERE rule_id=?)")
            params.append(rule_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = self.conn.execute("SELECT COUNT(*) FROM results" + where, params).fetchone()[0]
        rows = self.conn.execute(
            "SELECT * FROM results" + where + " ORDER BY seq LIMIT ? OFFSET ?",
            [*params, page_size, offset],
        )
        return {"total": total, "items": self._with_rules(rows)}

    def _with_rules(self, rows):
        items = [dict(row, rule_ids=[]) for row in rows]
        if items:
            by_seq = {item.pop("seq"): item for item in items}
            keys = list(by_seq)
            for start in range(0, len(keys), 500):
                chunk = keys[start:start + 500]
                marks = ",".join("?" for _ in chunk)
                for evidence in self.conn.execute(
                    f"SELECT * FROM scan_evidence WHERE seq IN ({marks})", chunk
                ):
                    values = dict(evidence)
                    seq = values.pop("seq")
                    by_seq[seq].update(values)
                for seq, rule in self.conn.execute(
                    f"SELECT seq,rule_id FROM hits WHERE seq IN ({marks}) ORDER BY seq,rule_id",
                    chunk,
                ):
                    by_seq[seq]["rule_ids"].append(rule)
        return items

    def iter_results(self, run_id):
        """顺序导出，每次读取 500 条，避免逐页重新计数和跳过已读记录。"""
        rows = self.conn.execute("SELECT * FROM results WHERE run_id=? ORDER BY seq", (run_id,))
        while chunk := rows.fetchmany(500):
            yield from self._with_rules(chunk)


def run_and_store(db, scanner, target, *, code_version, rules_version, rule_sources=None,
                  on_result=None, on_progress=None):
    """适配 A 的 Scanner，批次和逐项回调在同一工作线程执行。"""
    config = dict(target=str(target), timeout=scanner.timeout, max_bytes=scanner.max_bytes)
    model_id = getattr(getattr(scanner, "model", None), "id", None)
    if isinstance(model_id, str):
        config["model_id"] = model_id
    db.start_run(scanner.run_id, code_version=code_version, rules_version=rules_version,
                 config=config, rule_sources=rule_sources)

    def save(row):
        db.save_row(row)
        if on_result is not None:
            on_result(row)

    try:
        summary = scanner.run(target, save, on_progress)
    except BaseException:
        db.finish_run(scanner.run_id, "failed")
        raise
    db.finish_run(scanner.run_id, "cancelled" if summary["cancelled"] else "completed")
    return summary
