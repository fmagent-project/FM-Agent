from __future__ import annotations

import html
import json
from pathlib import Path


STATUS = {"queued": "排队中", "running": "验证中", "cancelling": "停止中", "completed": "已完成", "failed": "失败", "cancelled": "已取消"}
CONFIRMATION = {"pending": "等待动态验证", "confirmed": "动态验证已确认", "not_confirmed": "动态验证未确认", "error": "动态验证出错"}
FIELDS = {"spec_claim": "规约要求", "actual_behavior": "实际行为", "code_evidence": "代码证据", "trigger_condition": "触发条件"}


def atomic_text(path: Path, content: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)


def generate(root: Path, task: dict, issues: list[dict]) -> None:
    reports = root / "reports"
    reports.mkdir(exist_ok=True)
    notice = "问题候选来自静态推理；动态验证结论单独列示。"
    if task["demo"]:
        notice = "演示数据：未执行真实验证，以下内容不代表工程存在缺陷。"
    lines = ["# FM-Agent 中文验证报告", "", f"任务：{task['name']}",
             f"状态：{STATUS[task['status']]}", f"完成时间：{task.get('finished_at') or '尚未完成'}",
             f"函数：{task['verified']}/{task['total']}；验证错误：{task['errors']}",
             f"候选问题：{len(issues)}", "", notice, ""]
    cards = []
    for index, issue in enumerate(issues, 1):
        title = f"{index}. {issue['function_name']}"
        location = f"{issue['source_file']}:{issue.get('start_line') or '?'}"
        confirmation = CONFIRMATION.get(issue["confirmation_status"], "未知")
        translation = issue.get("chinese") or {}
        fields = [("问题描述", translation.get("description") or "中文解读不可用；请复核下方原始验证证据。"),
                  ("反例（静态推理）", translation.get("counterexample") or "未生成可靠反例。"),
                  ("修改建议", translation.get("suggestion") or "结合原始证据复核代码与规约。")]
        lines.extend([f"## {title}", "", f"位置：{location}", f"动态验证：{confirmation}", ""])
        for label, content in fields:
            lines.extend([f"### {label}", "", str(content), ""])
        for key, label in FIELDS.items():
            lines.extend([f"### 原始{label}", "", str(issue["raw"].get(key) or "—"), ""])
        if issue.get("translation_error"):
            lines.extend([f"中文解读失败：{issue['translation_error']}", ""])
        raw = json.dumps(issue["raw"], ensure_ascii=False, indent=2)
        validation = json.dumps(issue.get("validation", {}), ensure_ascii=False, indent=2)
        lines.extend(["### 原始动态验证结果", "", "```json", validation, "```", ""])
        sections = "".join(f"<h3>{html.escape(label)}</h3><p>{html.escape(str(content))}</p>" for label, content in fields)
        cards.append(f"<article><h2>{html.escape(title)}</h2><p>{html.escape(location)} · {confirmation}</p>"
                     f"{sections}<details><summary>原始验证证据</summary><pre>{html.escape(raw)}</pre></details>"
                     f"<details><summary>原始动态验证结果</summary><pre>{html.escape(validation)}</pre></details></article>")
    atomic_text(reports / "report.md", "\n".join(lines))
    atomic_text(reports / "report.json", json.dumps({"报告语言": "中文", "说明": notice, "任务": task, "问题": issues}, ensure_ascii=False, indent=2))
    document = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FM-Agent 中文验证报告</title><style>body{{font:16px/1.7 system-ui;margin:32px auto;padding:0 24px;max-width:1050px;background:#f5f7fb;color:#18263c}}article,header{{background:white;padding:24px;border:1px solid #d8e0ec;border-radius:12px;margin:18px 0}}pre,p{{white-space:pre-wrap;overflow-wrap:anywhere}}pre{{overflow:auto}}h3{{font-size:16px;color:#345c9c}}</style>
<header><h1>{html.escape(task['name'])} · 中文验证报告</h1><p>状态：{STATUS[task['status']]} · 函数：{task['verified']}/{task['total']} · 验证错误：{task['errors']}</p><p>{notice}</p></header>
{''.join(cards) or '<p>当前没有问题候选；请结合任务状态和验证错误数判断结果。</p>'}</html>"""
    atomic_text(reports / "report.html", document)
