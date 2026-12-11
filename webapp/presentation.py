from __future__ import annotations


def task_view(task: dict, issue_count: int = 0) -> dict:
    return {
        **task,
        "project_name": task.get("project_name") or "工程源码",
        "file_count": task.get("file_count", 0),
        "started_at": task.get("started_at") or (task["created_at"] if task["status"] != "queued" else None),
        "stage_number": task.get("stage", 0),
        "progress_total": task.get("total", 0),
        "spec_completed": task.get("specs", 0),
        "progress_completed": task.get("verified", 0),
        "verification_error_count": task.get("errors", 0),
        "progress_source_file": task.get("source_file", ""),
        "progress_function": task.get("function_name", ""),
        "issue_count": issue_count,
    }


def issue_view(task_id: str, issue: dict) -> dict:
    chinese = issue.get("chinese") or {}
    english = issue.get("english") or {}
    status = issue.get("enrichment_status")
    if chinese:
        status = "ready"
    elif issue.get("translation_error"):
        status = "failed"
    english_error = issue.get("english_error") or (issue.get("translation_error") if not chinese else "") or ""
    english_status = "ready" if english else "failed" if english_error else issue.get("english_status") or "pending"
    raw = dict(issue.get("raw") or {})
    confirmation_names = {"pending": "等待动态验证", "confirmed": "动态验证已确认",
                          "not_confirmed": "动态验证未确认", "error": "动态验证出错"}
    raw["动态验证结论"] = confirmation_names.get(issue.get("confirmation_status"), "等待动态验证")
    if issue.get("validation"):
        raw["动态验证结果"] = issue["validation"]
    reasons_en = english.get("spec_reasons") or {}
    traced = chinese.get("violated_specs")
    violated = None if traced is None else [
        {**item, "reason_en": reasons_en.get(item.get("rule_id"), "")} for item in traced
    ]
    return {
        **issue,
        "id": f"{task_id}_{issue['fingerprint']}",
        "violated_specs": violated,
        "trace_candidates": chinese.get("trace_candidates", 0),
        "task_id": task_id,
        "description_zh": chinese.get("description", ""),
        "counterexample_zh": chinese.get("counterexample", ""),
        "suggestion_zh": chinese.get("suggestion", ""),
        "description_en": english.get("description", ""),
        "counterexample_en": english.get("counterexample", ""),
        "suggestion_en": english.get("suggestion", ""),
        "severity": chinese.get("severity"),
        "confidence": chinese.get("confidence"),
        "enrichment_status": status or "pending",
        "enrichment_error": issue.get("translation_error", ""),
        "enrichment_status_en": english_status,
        "enrichment_error_en": english_error,
        "is_marked": bool(issue.get("is_marked")),
        "raw": raw,
    }
