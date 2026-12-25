"""导出到新子目录，避免覆盖历史报告。"""

import csv
import json
import re
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

from evaluation import evaluate


def _cell(value):
    # Excel 打开 CSV 时可能将不可信的文件名、组名等当作公式。
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n"))
                                   or value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value


def _write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(fields)
        for row in rows:
            writer.writerow([_cell(row.get(field)) for field in fields])


def _files(db, run_id):
    for item in db.iter_results(run_id):
        item["rule_ids"] = json.dumps(item["rule_ids"], ensure_ascii=False)
        yield item


def _metrics(group):
    return {f"{mode}_{key}": (group[mode][key] if group[mode] is not None else None)
            for mode in ("all", "public") for key in group["all"]}


def _xml(text):
    return escape(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", text))


def _chart(data):
    title = "合成数据演示 · 分组对比" if data["run"]["config"].get("synthetic") else "独立评估集 · 分组对比"
    groups = [dict(group_name="总体", all=data["all"], public=data["public"]), *data["groups"]]
    height = 146 + 92 * len(groups)
    modes = [("all", "综合判定", "#086e73")]
    if data["public"] is not None:
        modes.append(("public", "仅公开规则（按命中来源推算）", "#955514"))
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="980" height="{height}" viewBox="0 0 980 {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<g font-family="Microsoft YaHei, sans-serif" font-size="14" fill="#19334b">',
        f'<text x="24" y="33" font-size="21" font-weight="bold">{title}</text>',
    ]
    for i, (_, title, color) in enumerate(modes):
        svg.append(f'<text x="{24+i*140}" y="63" fill="{color}">■ {title}</text>')
    if len(modes) == 1:
        svg.append('<text x="164" y="63">未提供完整的命中来源，未推算公开规则指标</text>')
    columns = (("accuracy", "准确率"), ("fpr", "误报率"), ("fnr", "漏报率"), ("recall", "检出率"))
    svg.append('<text x="24" y="98">分组 / 去重样本数</text>')
    for j, (_, title) in enumerate(columns):
        svg.append(f'<text x="{232+185*j}" y="98">{title}</text>')
    for i, group in enumerate(groups):
        y = 110 + i * 92
        name = group["group_name"]
        short = name if len(name) <= 13 else name[:12] + "…"
        svg.extend([
            f'<path d="M24 {y} H956" stroke="#dbe5eb"/>',
            f'<text x="24" y="{y+30}"><title>{_xml(name)}</title>{_xml(short)}</text>',
            f'<text x="24" y="{y+57}">n = {group["all"]["n"]}</text>',
        ])
        for k, (mode, _, color) in enumerate(modes):
            for j, (key, _) in enumerate(columns):
                ratio = group[mode][key]
                x, top = 232 + 185 * j, y + 18 + k * 27
                label = "—" if ratio is None else f"{ratio:.1%}"
                svg.extend([
                    f'<rect x="{x}" y="{top}" width="108" height="12" fill="#ecf1f4"/>',
                    f'<rect x="{x}" y="{top}" width="{108*(ratio or 0):.2f}" height="12" fill="{color}"/>',
                    f'<text x="{x+115}" y="{top+12}" fill="{color}">{label}</text>',
                ])
    svg.append(f'<text x="24" y="{height-18}">各条范围 0–100%。横线表示分母为零，无法计算。</text></g></svg>')
    return "\n".join(svg)


def export_report(db, run_id, destination):
    """返回四个文件的绝对路径，供 C 的保存按钮调用。"""
    data = evaluate(db, run_id)
    if data["run"]["status"] == "running":
        raise ValueError("请等待批次结束后再导出")
    parent = Path(destination).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="report-", dir=parent))
    paths = {key: folder / (key + ".csv") for key in ("files", "summary", "groups")}
    paths["chart"] = folder / "comparison.svg"
    fields = ("run_id", "sample_id", "name", "entry_kind", "sha256", "status", "verdict",
              "rule_ids", "elapsed_ms", "error_code", "evidence", "ml_state", "ml_id",
              "ml_kind", "ml_score", "ml_threshold")
    _write_csv(paths["files"], fields, _files(db, run_id))
    summary = {**data["run"], **data["stats"], **_metrics(data)}
    for mode, metrics in data["paired"].items():
        summary.update({f"paired_{mode}_{key}": value for key, value in metrics.items()})
    summary["config"] = json.dumps(summary["config"], ensure_ascii=False)
    _write_csv(paths["summary"], list(summary), [summary])
    grouped = (dict(group_name=g["group_name"], **_metrics(g)) for g in data["groups"])
    _write_csv(paths["groups"], ["group_name", *_metrics(data)], grouped)
    paths["chart"].write_text(_chart(data), encoding="utf-8")
    return {key: str(path) for key, path in paths.items()}
