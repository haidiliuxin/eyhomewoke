"""Compile the pinned course Sigma index. Only compile trusted, reviewed rules."""
import csv
import hashlib
import json
from pathlib import Path
import sys

from sigma.collection import SigmaCollection
from sigma.backends.sqlite import sqliteBackend


def compile_rules(root):
    backend = sqliteBackend(collate_nocase=True, fulltext_field="raw_event")
    queries = []
    with (root/"metadata/sigma.csv").open(encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            p = (root/row["file"]).resolve()
            if not p.is_relative_to((root/"sigma").resolve()):
                raise ValueError(row["file"])
            raw = p.read_bytes()
            if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                raise ValueError(row["file"])
            rules = SigmaCollection.from_yaml(raw.decode("utf-8-sig"))
            sql, = backend.convert(rules)
            if not sql.startswith("SELECT * FROM logs WHERE "):
                raise ValueError(row["file"])
            queries.append(dict(id=row["original_id"], name=row["name"],
                                category=row["category"], sql=sql))
    return queries


if __name__ == "__main__":
    rules = compile_rules(Path(__file__).resolve().parent/"rules")
    Path(sys.argv[1]).write_text(json.dumps(rules), encoding="utf8")
    print(len(rules))
