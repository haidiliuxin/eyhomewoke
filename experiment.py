"""Join existing Sysmon process telemetry to static results. Never run input files."""
import csv
import io
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree import ElementTree as ET

from sigma_sysmon import PROVIDER, replay


def read_rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows or not {"name","sha256","status","verdict","evidence"} <= rows[0].keys():
        raise ValueError("请选择新版逐文件 files.csv 或关联结果 CSV")
    if len({r.get("run_id") for r in rows}) != 1:
        raise ValueError("请选择单一批次")
    for r in rows:
        if r["status"] == "ok" and (not re.fullmatch("[a-fA-F0-9]{64}",r["sha256"])
                                    or r["verdict"] not in ("hit","no_hit")):
            raise ValueError("文件摘要或判定无效")
        r["sha256"] = r["sha256"].lower()
    return rows


def correlate(rows, path, pack):
    targets = {r["sha256"] for r in rows if r["status"]=="ok"}
    groups = {}
    stats = Counter()
    records = defaultdict(list)
    for _, node in ET.iterparse(path):
        if node.tag.split("}")[-1] != "Event":
            continue
        system = node.find("{*}System")
        if system.find("{*}Provider").get("Name") == PROVIDER:
            stats["events"] += 1
            fields = {d.get("Name","").lower():d.text or "" for d in node.findall("{*}EventData/{*}Data")}
            guid = (fields.get("processguid") or fields.get("sourceprocessguid") or "").lower()
            if system.findtext("{*}EventID") == "1":
                stats["starts"] += 1
                found = re.search(r"(?i)\bSHA256=([0-9a-f]{64})\b",fields.get("hashes",""))
                if found:
                    stats["hashed_starts"] += 1
                    digest = found[1].lower()
                    if digest in targets and guid.strip("{}0-"):
                        groups[guid] = digest
        node.clear()
    if groups:
        for _, node in ET.iterparse(path):
            if node.tag.split("}")[-1] != "Event":
                continue
            system = node.find("{*}System")
            if system.find("{*}Provider").get("Name") == PROVIDER:
                fields = {d.get("Name","").lower():d.text or "" for d in node.findall("{*}EventData/{*}Data")}
                guid = (fields.get("processguid") or fields.get("sourceprocessguid") or "").lower()
                if guid in groups:
                    records[groups[guid]].append(ET.tostring(node))
            node.clear()
    outcomes = {}
    for digest, batch in records.items():
        result = replay(pack,io.BytesIO(b"<Events>"+b"".join(batch)+b"</Events>"))
        outcomes[digest] = ("hit" if result["alerts"] else "no_hit" if result["evaluated"] else "unscored",
                            len(batch),len(result["hits"]))
    for row in rows:
        status,n,h = outcomes.get(row["sha256"],("no_log",0,0))
        row.update(dynamic=status,related_events=n,sigma_rules=h)
    stats["linked_hashes"] = len(records)
    return dict(stats)


if __name__ == "__main__":
    from sigma_compile import compile_rules
    source, xml, output = sys.argv[1:]
    rows = read_rows(source)
    print(correlate(rows,xml,compile_rules(Path(__file__).resolve().parent/"rules")))
    with open(output,"x",encoding="utf-8-sig",newline="") as f:
        writer = csv.DictWriter(f,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
