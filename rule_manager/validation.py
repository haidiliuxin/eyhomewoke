"""只接收 UTF-8 规则源码。YARA 自己解析完整文件和依赖。"""
import sys
from functools import lru_cache
from pathlib import Path
from uuid import UUID

import yaml
import yara

from .models import RuleError

if sys.version_info >= (3, 11):
    from sigma.rule import SigmaRule
else:
    SigmaRule = None


def read_import(path: str | Path) -> tuple[str, str]:
    p = Path(path)
    ext = p.suffix.lower()
    if (ext not in {".yar", ".yara", ".yml", ".yaml"} or ".." in p.parts
            or ":" in str(p)[len(p.drive):] or p.drive.startswith("\\\\")
            or p.is_symlink() or not p.is_file()):
        raise RuleError("需要本地普通 YARA 或 Sigma 文件")
    with p.open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024 or b"\0" in data:
        raise RuleError("规则文件超过 1 MiB 或含 NUL")
    return ("sigma" if ext in {".yml", ".yaml"} else "yara",
            data.decode("utf-8-sig").replace("\r\n", "\n"))


@lru_cache(maxsize=640)
def inspect_yara(text: str) -> tuple[tuple[str, ...], tuple[str, ...], dict[str, str]]:
    try:
        rules = yara.compile(source=text, includes=False)
    except yara.Error as exc:
        raise RuleError(str(exc)) from exc
    visible, private, external = [], [], {}
    for item in rules:
        (private if item.is_private else visible).append(item.identifier)
        if not item.is_private and "id" in item.meta:
            uid = str(item.meta["id"])
            if uid in external.values():
                raise RuleError(f"文件内重复 meta.id {uid}")
            external[item.identifier] = uid
    if not visible:
        raise RuleError("没有可报告命中的 YARA 规则")
    return tuple(visible), tuple(private), external


@lru_cache(maxsize=256)
def inspect_sigma(text: str) -> tuple[str, str, str]:
    try:
        # 限制非树结构 YAML，避免别名展开和同一键被静默覆盖。
        for token in yaml.scan(text):
            if isinstance(token, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)):
                raise RuleError("不支持 YAML 锚点或别名")
        class Loader(yaml.SafeLoader):
            def construct_mapping(self, node, deep=False):
                obj = super().construct_mapping(node, deep)
                if len(obj) != len(node.value):
                    raise RuleError("重复 YAML 键")
                return obj
        data = yaml.load(text, Loader=Loader)
        if not isinstance(data, dict):
            raise RuleError("需要单条 Sigma 映射")
        title, src, detection = data["title"], data["logsource"], data["detection"]
        uid = str(UUID(data["id"]))
        if not isinstance(title, str) or not title.strip() or not isinstance(src, dict) or not src:
            raise RuleError("title 或 logsource 无效")
        if (not isinstance(detection, dict) or len(detection) < 2
                or not detection.get("condition")):
            raise RuleError("缺失 detection 选择器或 condition")
        if SigmaRule is not None:
            SigmaRule.from_yaml(text)
        category = src.get("category") or src.get("service") or src.get("product")
        if not isinstance(category, str) or not category.strip():
            raise RuleError("logsource 缺少类别、服务或产品")
        return uid, title, category
    except Exception as exc:
        raise RuleError(f"Sigma 校验错误 {exc}") from exc
