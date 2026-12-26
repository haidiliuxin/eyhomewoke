"""Offline replay of trusted local Sigma pack on Windows Sysmon XML; output counts only."""
import json
from io import BytesIO
from pathlib import PureWindowsPath
import re
import sqlite3
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

EVENT_IDS = {
    "process_creation": (1,), "network_connection": (3,), "image_load": (7,),
    "create_remote_thread": (8,), "process_access": (10,), "file_event": (11,),
    "registry_event": (12,13,14), "registry_set": (13,), "create_stream_hash": (15,),
    "pipe_created": (17,18), "wmi_event": (19,20,21), "dns_query": (22,),
}
PROVIDER = "Microsoft-Windows-Sysmon"


def replay(pack, stream, records=None):
    # Only the bounded live batch retains sanitized metadata.
    row_map = {}
    counts = Counter()
    hits, skipped = {}, {}
    db = sqlite3.connect(":memory:")
    db.create_function("regexp", 2, lambda p,v: v is not None and re.search(p,str(v)) is not None)
    db.execute("CREATE TABLE logs(EventID INTEGER, Provider_Name TEXT, raw_event TEXT)")
    columns = {"eventid", "provider_name", "raw_event"}
    for _,event in ET.iterparse(stream):
        if event.tag.split("}")[-1] != "Event":
            continue
        system = event.find("{*}System")
        if system.find("{*}Provider").get("Name") != PROVIDER:
            event.clear()
            continue
        eid = int(system.findtext("{*}EventID"))
        counts[eid] += 1
        fields = {"EventID":eid, "Provider_Name":PROVIDER}
        for node in event.findall("{*}EventData/{*}Data"):
            name = node.get("Name","")
            if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*",name):
                continue
            if name.lower() in ("eventid","provider_name","raw_event"):
                continue
            if name.lower() not in columns:
                db.execute(f'ALTER TABLE logs ADD COLUMN "{name}" TEXT COLLATE NOCASE')
                columns.add(name.lower())
            fields[name] = node.text
        fields["raw_event"] = " ".join(str(v) for v in fields.values() if v)
        names = ",".join(f'"{k}"' for k in fields)
        marks = ",".join("?" for _ in fields)
        db.execute(f"INSERT INTO logs ({names}) VALUES ({marks})",list(fields.values()))
        if records is not None:
            lower = {k.lower():v or "" for k,v in fields.items()}
            def get(name):
                return lower.get(name) or lower.get("source"+name, "")
            record = dict(record=system.findtext("{*}EventRecordID",""),
                          utc=lower.get("utctime") or next((t.get("SystemTime","") for t in system.findall("{*}TimeCreated")), ""),
                          event=eid, image=PureWindowsPath(get("image")).name,
                          pid=get("processid"), guid=get("processguid").lower(),
                          parent=lower.get("parentprocessguid","").lower(),
                          parent_image=PureWindowsPath(lower.get("parentimage","")).name,
                          alerts=[])
            row_map[sum(counts.values())] = record
            records.append(record)
        event.clear()
    db.execute("CREATE INDEX by_event ON logs(EventID)")
    db.execute("PRAGMA query_only=ON")
    for rule in pack:
        ids = EVENT_IDS.get(rule["category"])
        if not ids:
            skipped[rule["id"]] = "other_logsource"
            continue
        if not any(counts[i] for i in ids):
            skipped[rule["id"]] = "no_events"
            continue
        sql = rule["sql"]
        prefix = "SELECT * FROM logs WHERE "
        if not sql.startswith(prefix):
            raise ValueError("Invalid pack")
        query = ("SELECT rowid" if records is not None else "SELECT count(*)") + " FROM logs WHERE EventID IN (" + ",".join("?" for _ in ids)
        try:
            cursor = db.execute(query+") AND ("+sql[len(prefix):]+")",ids)
            if records is None:
                hits[rule["id"]] = cursor.fetchone()[0]
            else:
                rows = cursor.fetchall()
                hits[rule["id"]] = len(rows)
                for (seq,) in rows:
                    row_map[seq]["alerts"].append((rule["id"], rule["name"]))
        except sqlite3.Error as exc:
            skipped[rule["id"]] = str(exc)
    db.close()
    return dict(events=sum(counts.values()),rules=len(pack),evaluated=len(hits),
                alerts=sum(hits.values()),hits={k:v for k,v in hits.items() if v},
                skipped=dict(Counter(skipped.values())))


def analyze(pack, events):
    records = []
    xml = ("<Events>" + "".join(events) + "</Events>").encode("utf8")
    summary = replay(pack, BytesIO(xml), records)
    return records, summary


if __name__ == "__main__":
    rules = json.loads(Path(sys.argv[1]).read_text(encoding="utf8"))
    with open(sys.argv[2],"rb") as f:
        print(json.dumps(replay(rules,f)))
