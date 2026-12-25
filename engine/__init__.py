"""Static file scanner. One Scanner instance per batch."""
import hashlib
import os
import time
import uuid
from pathlib import Path
from threading import Event

import yara


def load_rules(path):
    root = Path(path)
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.suffix.lower() in {".yar", ".yara"} and p.is_file()
    )
    if not files:
        raise ValueError("未找到 YARA 规则")
    return yara.compile(sources={f"r{i}": p.read_text(encoding="utf-8-sig")
                                 for i, p in enumerate(files)}, includes=False)


def targets(root, stop):
    if not root.is_dir():
        yield root, None
        return
    errors = []
    for base, dirs, names in os.walk(root, onerror=errors.append):
        if stop.is_set():
            return
        dirs[:] = sorted(d for d in dirs if not (Path(base) / d).is_symlink())
        for name in sorted(names):
            if stop.is_set():
                return
            yield Path(base) / name, None
    for exc in errors:
        yield Path(exc.filename or root), exc


class Scanner:
    def __init__(self, rules, timeout=30, max_bytes=128 * 1024 * 1024):
        if timeout < 1 or max_bytes < 1:
            raise ValueError("超时和大小限制必须为正")
        self.rules = rules
        self.model = None
        self.timeout = int(timeout)
        self.max_bytes = max_bytes
        self.stop = Event()
        self.run_id = uuid.uuid4().hex

    def cancel(self):
        self.stop.set()

    def _read(self, path, start):
        if path.is_symlink() or not path.is_file():
            raise ValueError("not_regular_file")
        data = bytearray()
        with path.open("rb") as stream:
            while True:
                if self.stop.is_set():
                    return None
                if time.monotonic() - start >= self.timeout:
                    raise TimeoutError
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    return bytes(data)
                if len(data) + len(chunk) > self.max_bytes:
                    raise ValueError("size_limit")
                data.extend(chunk)

    def _scan(self, path, error):
        start = time.monotonic()
        row = dict(run_id=self.run_id, sample_id=uuid.uuid4().hex, name=path.name,
                   sha256=None, status="error", verdict=None, rule_ids=[], error_code=None)
        try:
            if error:
                row["entry_kind"] = "directory"
                raise error
            data = self._read(path, start)
            if data is None:
                row.update(status="cancelled")
            else:
                row["sha256"] = hashlib.sha256(data).hexdigest()
                remaining = self.timeout - (time.monotonic() - start)
                if remaining <= 0:
                    raise TimeoutError
                matches = self.rules.match(data=data, timeout=max(1, int(remaining)))
                score = self.model.score(data) if self.model else None
                if self.stop.is_set():
                    row.update(status="cancelled")
                elif time.monotonic() - start > self.timeout:
                    raise TimeoutError
                else:
                    ids = sorted(f"{m.namespace}:{m.rule}" for m in matches)
                    yara_hit = bool(ids)
                    row["ml_state"] = "unsupported" if self.model else "disabled"
                    if score is not None:
                        row["ml_state"] = "scored"
                        row["ml_id"] = self.model.id
                        row["ml_kind"] = ("PE" if data.startswith(b"MZ") else
                                          "PDF" if data.startswith(b"%PDF-") else "script")
                        row["ml_score"] = score
                        if data.startswith(b"MZ"):
                            row["pe_score"] = score
                        threshold = self.model.pdf_threshold if data.startswith(b"%PDF-") else 0.5
                        row["ml_threshold"] = threshold
                        if score >= threshold:
                            ids.append(self.model.id)
                    ml_hit = score is not None and score >= row["ml_threshold"]
                    row["evidence"] = ("both" if yara_hit and ml_hit else "yara" if yara_hit
                                       else "model" if ml_hit else "none")
                    row.update(status="ok", verdict="hit" if ids else "no_hit", rule_ids=ids)
        except (TimeoutError, yara.TimeoutError):
            row.update(status="timeout", error_code="timeout")
        except (OSError, ValueError, yara.Error) as exc:
            row["error_code"] = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        row["elapsed_ms"] = round((time.monotonic() - start) * 1000, 2)
        return row

    def run(self, target, on_result, on_progress=None):
        count = 0
        for path, error in targets(Path(target), self.stop):
            if self.stop.is_set():
                break
            row = self._scan(path, error)
            on_result(row)
            count += 1
            if on_progress:
                on_progress(count, row["name"])
        return dict(run_id=self.run_id, processed=count, cancelled=self.stop.is_set())
