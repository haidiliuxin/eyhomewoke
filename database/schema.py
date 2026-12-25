"""D 模块建表语句。所有时间均为 UTC。"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    status TEXT NOT NULL CHECK(status IN ('running','completed','cancelled','failed')),
    code_version TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    config TEXT NOT NULL,
    has_sources INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
    seq INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs,
    sample_id TEXT NOT NULL,
    name TEXT NOT NULL,
    entry_kind TEXT NOT NULL CHECK(entry_kind IN ('file','directory')),
    sha256 TEXT CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    status TEXT NOT NULL CHECK(status IN ('ok','error','timeout','cancelled')),
    verdict TEXT,
    error_code TEXT,
    elapsed_ms REAL NOT NULL CHECK(elapsed_ms>=0),
    UNIQUE(run_id, sample_id),
    CHECK((status='ok' AND sha256 IS NOT NULL AND verdict IS NOT NULL
           AND verdict IN ('hit','no_hit')) OR (status!='ok' AND verdict IS NULL)),
    CHECK(entry_kind='file' OR status='error')
);
CREATE TABLE IF NOT EXISTS hits (
    seq INTEGER NOT NULL REFERENCES results,
    rule_id TEXT NOT NULL,
    PRIMARY KEY(seq, rule_id)
);
CREATE TABLE IF NOT EXISTS scan_evidence (
    seq INTEGER PRIMARY KEY REFERENCES results(seq) ON DELETE CASCADE,
    evidence TEXT NOT NULL CHECK(evidence IN ('both','model','yara','none')),
    ml_state TEXT NOT NULL CHECK(ml_state IN ('disabled','unsupported','scored')),
    ml_id TEXT, ml_kind TEXT, ml_score REAL, ml_threshold REAL,
    CHECK(ml_state!='scored' OR (ml_id IS NOT NULL AND ml_score IS NOT NULL AND
          ml_threshold IS NOT NULL AND ml_score BETWEEN 0 AND 1 AND ml_threshold BETWEEN 0 AND 1))
);
CREATE TABLE IF NOT EXISTS rule_sources (
    run_id TEXT NOT NULL REFERENCES runs,
    rule_id TEXT NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('public','custom')),
    PRIMARY KEY(run_id, rule_id)
);
CREATE TABLE IF NOT EXISTS labels (
    sha256 TEXT PRIMARY KEY NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    label TEXT NOT NULL CHECK(label IN ('malicious','benign')),
    group_name TEXT NOT NULL,
    split TEXT NOT NULL CHECK(split IN ('test','development'))
);
CREATE INDEX IF NOT EXISTS results_by_run ON results(run_id,seq);
CREATE INDEX IF NOT EXISTS results_by_verdict ON results(run_id,verdict,seq);
CREATE INDEX IF NOT EXISTS hits_by_rule ON hits(rule_id,seq);
"""
