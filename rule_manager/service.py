"""文件级事务，版本目录只写一次。一个桌面进程内可共享多个服务实例。"""
import csv
import hashlib
import json
import os
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from threading import RLock
from typing import Iterable

import yara
from engine import load_rules

from .models import CompileError, RuleError, RuleImportResult, RuleInfo, RulePackageInfo
from .validation import inspect_sigma, inspect_yara, read_import

_ROOT = Path(__file__).resolve().parents[1]
_LOCK = RLock()
_PROFILES = {
    "public_only": {"public"},
    "custom_only": {"custom"},
    "public_and_custom": {"public", "custom"},
    "with_imports": {"public", "custom", "local"},
}


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(data: dict) -> bytes:
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()


def _safe(base: Path, name: str) -> Path:
    path = base / name
    if (not path.is_relative_to(base) or ".." in Path(name).parts
            or path.resolve() != path or path.is_symlink()):
        raise RuleError(f"非法目录或链接 {name}")
    return path


def _store() -> Path:
    return _safe(_ROOT, ".rule-data")


def _read_state(root: Path) -> dict:
    path = _safe(root, "state.json")
    if not path.exists():
        return dict(profile="public_and_custom", overrides={}, imports=[], active=None)
    state = json.loads(path.read_bytes())
    if not isinstance(state, dict) or not {"active", "profile", "imports", "overrides"} <= state.keys():
        raise RuleError("本地规则状态不完整")
    if state["profile"] not in _PROFILES:
        raise RuleError("本地配置损坏")
    return state


def _commit(state: dict, root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        p = Path(tmp) / "new.json"
        p.write_bytes(_json(state))
        os.replace(p, _safe(root, "state.json"))


def _catalog(state: dict) -> dict[str, list[dict]]:
    groups = defaultdict(list)
    ids, names, original_ids = set(), set(), set()
    for origin in ("public", "custom", "sigma", "local"):
        if origin == "local":
            rows = [r for item in state["imports"] for r in item["rows"]]
        else:
            file = _safe(_ROOT, f"rules/metadata/{origin}.csv")
            if not file.exists():
                raise RuleError(f"缺少规则索引 {file.name}")
            with file.open(encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f))
        for row in rows:
            rid, name = row["rule_id"], row["name"]
            kind = "sigma" if rid.startswith("sigma:") else "yara"
            if rid in ids or (kind == "yara" and name in names):
                raise RuleError(f"规则 ID 或名称冲突 {rid}")
            ids.add(rid)
            if kind == "yara":
                names.add(name)
                if uid := row.get("original_id"):
                    if uid in original_ids:
                        raise RuleError(f"重复 meta.id {uid}")
                    original_ids.add(uid)
            row["origin"], row["kind"] = origin, kind
            groups[row["file"]].append(row)
    return dict(sorted(groups.items()))


def _enabled(state: dict, rows: list[dict]) -> bool:
    row = rows[0]
    return row["kind"] == "yara" and state["overrides"].get(row["file"], row["enabled"] == "1")


def _check(state: dict, rows: list[dict], snapshot: bytes | None = None) -> tuple[bytes, tuple[str, ...]]:
    first = rows[0]
    filename = first["file"]
    if snapshot is not None:
        data = snapshot
    elif first["origin"] == "local":
        data = next(i["text"].encode() for i in state["imports"] if i["rows"][0]["file"] == filename)
    else:
        data = _safe(_ROOT / "rules", filename).read_bytes()
    if snapshot is not None and _digest(data) != first["sha256"]:
        raise RuleError("发布文件 SHA-256 不符")
    text = data.decode("utf-8-sig")
    private = ()
    if first["kind"] == "sigma":
        uid, title, _ = inspect_sigma(text)
        if first["rule_id"] != "sigma:" + uid or first["name"] != title:
            raise RuleError("Sigma ID 或标题与索引不符")
    else:
        visible, private, external = inspect_yara(text)
        if any(r.get("original_id", "") != external.get(r["name"], "") for r in rows):
            raise RuleError("meta.id 与索引不符")
        if visible != tuple(r["name"] for r in rows):
            raise RuleError("实际规则名与索引不符")
    sha = _digest(data)
    if any(r["sha256"] != sha for r in rows):
        raise RuleError("文件摘要与索引不符")
    return data, private


def _info(state: dict, root: Path) -> RulePackageInfo:
    active = state["active"]
    if active is None:
        return RulePackageInfo("", (), state["profile"], None)
    version = active["version"]
    if not isinstance(version, str) or not re.fullmatch("[0-9a-f]{64}", version):
        raise RuleError("规则包版本无效")
    return RulePackageInfo(version, tuple(active["ids"]), state["profile"],
                           _safe(root, version))


def _assemble(state: dict, snapshot: dict[str, bytes] | None = None) -> tuple[dict, dict]:
    """发布与验包共用排序和映射逻辑。验包以受信索引及快照重建预期清单。"""
    profile = state["profile"]
    if profile not in _PROFILES:
        raise RuleError("未知发布配置")
    files, entries, ids = {}, [], []
    for key, rows in _catalog(state).items():
        first = rows[0]
        if first["origin"] not in _PROFILES[profile] or not _enabled(state, rows):
            continue
        index = len(entries)
        filename, namespace = f"{index:08d}.yar", f"r{index}"
        if snapshot is not None and filename not in snapshot:
            raise RuleError(f"缺少规则文件 {filename}")
        try:
            content, private = _check(state, rows, None if snapshot is None else snapshot[filename])
        except (ValueError, OSError) as exc:
            raise RuleError(f"{key} {exc}") from exc
        files[filename] = content
        rules = []
        for row in rows:
            ids.append(row["rule_id"])
            rules.append(dict(rule_id=row["rule_id"], name=row["name"],
                              engine_id=namespace + ":" + row["name"], category=row["category"],
                              author=row.get("author", "")))
        entries.append(dict(file=filename, source_file=key, namespace=namespace,
                            origin=first["origin"], source=first["source"], private=private,
                            url=first.get("url", ""), license=first.get("license", ""),
                            sha256=first["sha256"], rules=rules))
    if any(e["origin"] == "public" for e in entries):
        for key in ("bart", "rl", "yr", "elastic", "sb"):
            files[key+".txt"] = _safe(_ROOT, f"rules/licenses/{key}.txt").read_bytes()
    manifest = dict(profile=profile, count=len(ids), files=entries,
                    notices={k: _digest(v) for k, v in files.items() if k.endswith(".txt")})
    version = _digest(_json(manifest))
    files["manifest.json"] = _json(dict(manifest, version=version))
    return files, dict(version=version, ids=ids)


def _publish(state: dict, root: Path, allow_empty: bool = False) -> RulePackageInfo:
    files, active = _assemble(state)
    version, ids = active["version"], active["ids"]
    if not ids:
        if not allow_empty:
            raise RuleError("当前配置没有启用的 YARA 规则")
        state["active"] = None
        _commit(state, root)
        return _info(state, root)
    root.mkdir(parents=True, exist_ok=True)
    dest = _safe(root, version)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp) / "pack"
        stage.mkdir()
        for name, data in files.items():
            (stage / name).write_bytes(data)
        try:
            load_rules(stage)
        except (ValueError, yara.Error, OSError) as exc:
            raise RuleError(f"A 引擎编译失败 {exc}") from exc
        if dest.exists():
            if (set(p.name for p in dest.iterdir()) != set(files)
                    or any(_safe(dest, k).read_bytes() != v for k, v in files.items())):
                raise RuleError("同版本规则包损坏，请隔离该版本后重新发布")
        else:
            stage.rename(dest)
    state["active"] = active
    _commit(state, root)
    return _info(state, root)


@dataclass(frozen=True)
class VerifiedPack:
    info: RulePackageInfo
    rules: yara.Rules
    manifest: bytes

    @cached_property
    def _hits(self) -> dict[str, dict]:
        return {r["engine_id"]: dict(r, origin=f["origin"], source=f["source"],
                                    license=f["license"], url=f["url"])
                for f in json.loads(self.manifest)["files"] for r in f["rules"]}

    def annotate_result(self, row: dict) -> dict:
        """为 A 的结果补充稳定 ID 和署名，保留原字典与原命中 ID。"""
        try:
            hits = [self._hits[raw].copy() for raw in row["rule_ids"]]
        except KeyError as exc:
            raise RuleError(f"命中不属于此版本 {exc}") from exc
        return dict(row, package_version=self.info.version, rule_hits=hits)


def _snapshot(info: RulePackageInfo, state: dict) -> dict[str, bytes]:
    """只读一次目录内容。清单中的路径不参与文件系统访问。"""
    path = info.path
    if path is None:
        raise RuleError("尚无可用的已发布规则包")
    data = {}
    for item in path.iterdir():
        if not item.is_file() or item.is_symlink() or item.resolve() != item:
            raise RuleError(f"规则包包含子目录、链接或特殊文件 {item.name}")
        if not re.fullmatch(r"(?:[0-9]{8}\.yar|manifest\.json|(?:bart|rl|yr|elastic|sb)\.txt)", item.name):
            raise RuleError(f"规则包包含额外文件 {item.name}")
        data[item.name] = item.read_bytes()
    if "manifest.json" not in data:
        raise RuleError("缺少 manifest.json")
    expected, active = _assemble(state, data)
    extra = data.keys() - expected.keys()
    if extra:
        raise RuleError(f"规则包包含额外文件 {sorted(extra)}")
    if active != state["active"]:
        raise RuleError("规则包版本或稳定 ID 与当前配置不符")
    # 字节级比较同时约束 JSON 规范化、版本、数量、文件顺序、命名空间和 ID。
    for name, raw in expected.items():
        if data.get(name) != raw:
            raise RuleError(f"规则包内容或摘要不符 {name}")
    return data


class RuleService:
    def __init__(self, state_dir: str | Path | None = None):
        self._directory = None if state_dir is None else Path(state_dir).absolute()
        self._checks: dict[str, tuple] = {}

    @property
    def _root(self) -> Path:
        if self._directory is None:
            return _store()
        path = self._directory
        if path.resolve() != path or path.is_symlink() or ".." in path.parts:
            raise RuleError("状态目录不能经过符号链接或上级路径")
        return path

    def _read_verified(self, expected_version: str | None = None) -> tuple[RulePackageInfo, dict[str, bytes]]:
        try:
            root = self._root
            state = _read_state(root)
            info = _info(state, root)
            if expected_version is not None and info.version != expected_version:
                raise RuleError("当前版本与请求版本不一致")
            if info.path is None:
                return info, {}
            return info, _snapshot(info, state)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise RuleError(f"拒绝加载规则包，请检查文件或重新发布。{exc}") from exc

    def verify_rule_pack(self, expected_version: str | None = None) -> RulePackageInfo:
        info, data = self._read_verified(expected_version)
        if not data:
            raise RuleError("尚无可用的已发布规则包")
        return info

    def load_verified_pack(self, expected_version: str | None = None) -> VerifiedPack:
        info, data = self._read_verified(expected_version)
        if not data:
            raise RuleError("尚无可用的已发布规则包")
        # 与 A 的 UTF-8-sig 文本读取、排序和命名空间一致，绝不重新打开磁盘文件。
        names = sorted(n for n in data if n.endswith(".yar"))
        sources = {f"r{i}": data[n].decode("utf-8-sig").replace("\\r\\n", "\\n").replace("\\r", "\\n")
                   for i, n in enumerate(names)}
        try:
            rules = yara.compile(sources=sources, includes=False)
        except yara.Error as exc:
            raise RuleError(f"规则包编译失败 {exc}") from exc
        visible = [r.identifier for r in rules if not r.is_private]
        manifest = data["manifest.json"]
        if visible != [r["name"] for f in json.loads(manifest)["files"] for r in f["rules"]]:
            raise RuleError("编译结果与规则清单不符")
        return VerifiedPack(info, rules, manifest)

    def load_verified_rules(self, expected_version: str | None = None) -> yara.Rules:
        return self.load_verified_pack(expected_version).rules

    def affected_rule_ids(self, rule_ids: Iterable[str]) -> tuple[str, ...]:
        if isinstance(rule_ids, str):
            raise RuleError("需要 ID 集合")
        requested = set(rule_ids)
        groups = _catalog(_read_state(self._root))
        result = []
        for rows in groups.values():
            ids = [r["rule_id"] for r in rows]
            if rows[0]["kind"] == "yara" and requested.intersection(ids):
                result.extend(ids)
                requested.difference_update(ids)
        if requested:
            raise RuleError(f"未知或不可执行的规则 {sorted(requested)}")
        return tuple(result)

    def list_rules(self, *, kind: str | None = None, category: str | None = None,
                   source: str | None = None, enabled: bool | None = None,
                   origin: str | None = None, rule_id: str | None = None) -> list[RuleInfo]:
        state = _read_state(self._root)
        active = _info(state, self._root)
        packed = set(active.rule_ids)
        result = []
        for key, rows in _catalog(state).items():
            on = _enabled(state, rows)
            if enabled is not None and enabled != on:
                continue
            group = tuple(r["rule_id"] for r in rows)
            if rule_id is not None and rule_id not in group:
                continue
            selected = [r for r in rows if all(v is None or r[k] == v for k, v in
                        (("kind", kind), ("category", category), ("source", source),
                         ("origin", origin), ("rule_id", rule_id)))]
            if not selected:
                continue
            # 元数据缓存只用于界面，显式校验和发布、加载从不信任它。
            try:
                stamp = tuple((r["rule_id"], r["name"], r["sha256"], r.get("original_id")) for r in rows)
                if rows[0]["origin"] != "local":
                    stat = (_ROOT / "rules" / key).lstat()
                    stamp += (stat.st_mtime_ns, stat.st_size, stat.st_ino)
                cached = self._checks.get(key)
                if cached != stamp:
                    _check(state, rows)
                    self._checks[key] = stamp
                errors = ()
            except (ValueError, OSError) as exc:
                errors = (f"{key} {exc}",)
            for r in selected:
                rid = r["rule_id"]
                result.append(RuleInfo(rid, r["name"], r["category"], r["source"], on,
                                        active.version if rid in packed else None, errors,
                                        r["kind"], r["origin"], group, "" if on else
                                        r.get("reason") or "已停用"))
        return result

    def validate_rules(self) -> list[CompileError]:
        self._checks.clear()
        return [CompileError(r.rule_id, e) for r in self.list_rules() for e in r.compile_errors]

    def get_rule(self, rule_id: str) -> RuleInfo:
        for r in self.list_rules(rule_id=rule_id):
            return r
        raise RuleError(f"未知规则 {rule_id}")

    def get_source(self, rule_id: str) -> dict[str, str]:
        state = _read_state(self._root)
        for rows in _catalog(state).values():
            for r in rows:
                if r["rule_id"] == rule_id:
                    return dict(r, enabled_default=r["enabled"], enabled=str(int(_enabled(state, rows))))
        raise RuleError(f"未知规则 {rule_id}")

    def get_statistics(self) -> dict[str, int]:
        rules = self.list_rules()
        counts = Counter(r.origin for r in rules if r.kind == "yara")
        return dict(yara=sum(counts.values()), sigma=sum(r.kind == "sigma" for r in rules),
                    enabled=sum(r.enabled for r in rules), published=sum(bool(r.package_version) for r in rules),
                    disabled=sum(r.kind == "yara" and not r.enabled for r in rules),
                    errors=sum(bool(r.compile_errors) for r in rules), **counts)

    def get_package_info(self) -> RulePackageInfo:
        return self._read_verified()[0]

    get_rule_pack_info = get_package_info

    def build_rule_pack(self, profile: str = "public_and_custom") -> RulePackageInfo:
        with _LOCK:
            state = _read_state(self._root)
            state["profile"] = profile
            return _publish(state, self._root)

    def set_rules_enabled(self, rule_ids: Iterable[str], enabled: bool) -> None:
        if type(enabled) is not bool or isinstance(rule_ids, str):
            raise RuleError("需要 ID 集合和布尔状态")
        with _LOCK:
            state = _read_state(self._root)
            by_id = {r["rule_id"]: r for rows in _catalog(state).values() for r in rows}
            for rid in rule_ids:
                if rid not in by_id or by_id[rid]["kind"] != "yara":
                    raise RuleError(f"未知或不可执行的规则 {rid}")
                state["overrides"][by_id[rid]["file"]] = enabled
            _publish(state, self._root, allow_empty=True)

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        self.set_rules_enabled([rule_id], enabled)

    def enable_rule(self, rule_id: str) -> None:
        self.set_rule_enabled(rule_id, True)

    def disable_rule(self, rule_id: str) -> None:
        self.set_rule_enabled(rule_id, False)

    def import_rules(self, path: str | Path) -> RuleImportResult:
        try:
            kind, text = read_import(path)
            sha = _digest(text.encode())
            if kind == "sigma":
                uid, title, category = inspect_sigma(text)
                names = {title: "sigma:" + uid}
            else:
                visible, _, external = inspect_yara(text)
                names = {n: "local:" + n for n in visible}
                category = "imported"
            with _LOCK:
                state = _read_state(self._root)
                existing = [r for rows in _catalog(state).values() for r in rows]
                dup = tuple(r["rule_id"] for r in existing if r["kind"] == kind and
                            ((r["name"] in names or r.get("original_id") in external.values())
                             if kind == "yara" else r["rule_id"] in names.values()))
                if dup:
                    return RuleImportResult(duplicate_rule_ids=dup)
                rows = [dict(rule_id=rid, name=name, source="本地导入", category=category,
                             original_id=external.get(name, "") if kind == "yara" else uid,
                             file="local/"+sha, sha256=sha, enabled="0",
                             reason="仅展示" if kind == "sigma" else "默认停用，使用 with_imports 发布")
                        for name, rid in names.items()]
                state["imports"].append(dict(text=text, rows=rows))
                _commit(state, self._root)
                return RuleImportResult(added_rule_ids=tuple(names.values()))
        except (ValueError, OSError) as exc:
            return RuleImportResult(compile_errors=(CompileError(None, f"{Path(path).name} {exc}"),))
