from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from report import _enrich_locations, _extracted_suffix, _map_source
from src.extract import EXT_TO_LANG

from .service import ServiceError, contained_file, decode_text


CANDIDATE = re.compile(r"\.bug-\d{3}\.json$")


def read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def source_location(project: Path, function: str, source: str) -> tuple[int | None, int | None]:
    try:
        content = decode_text(contained_file(project, source).read_bytes())
        extracted = contained_file(project / "fm_agent" / "extracted_functions", _extracted_suffix(function))
        body = extracted.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, ServiceError):
        return None, None
    offset = content.find(body) if body else -1
    if offset >= 0:
        start = content.count("\n", 0, offset) + 1
        return start, start + body.count("\n")
    return None, None


def scan(project: Path) -> tuple[dict, list[dict]]:
    work = project / "fm_agent"
    extracted = work / "extracted_functions"
    functions = [path for path in extracted.rglob("*") if path.is_file()
                 and path.suffix.lstrip(".").lower() in EXT_TO_LANG
                 and "__pycache__" not in path.relative_to(extracted).parts]
    specifications = []
    for path in functions:
        sidecar = Path(str(path) + ".spec.json")
        spec = read_json(sidecar)
        if isinstance(spec, dict) and all(isinstance(spec.get(key), str)
                                          for key in ("signature", "pre_condition", "post_condition")):
            specifications.append((sidecar, str(path)))
    output = work / "logic_verification_results"
    results = []
    for path in sorted(output.rglob("*.json")):
        result = read_json(path)
        if isinstance(result, dict):
            results.append((path, result))
    primary = [(path, result) for path, result in results if not CANDIDATE.search(path.name)]
    progress = {
        "total": len(functions), "specs": len(specifications),
        "verified": sum(result.get("verdict") in {"MATCH", "MISMATCH", "ERROR", "SKIPPED"} for _, result in primary),
        "errors": sum(result.get("verdict") == "ERROR" for _, result in primary),
    }
    updates = specifications + [(path, str(result.get("function") or "")) for path, result in primary]
    if updates:
        _, latest = max(updates, key=lambda pair: pair[0].stat().st_mtime)
        progress.update(source_file=_map_source(latest), function_name=Path(latest).stem)
    issues = {}
    for path, result in results:
        gap = result.get("gaps")
        if result.get("verdict") != "MISMATCH" or not isinstance(gap, dict):
            continue
        if result.get("all_bugs") and any(path.with_name(path.stem + ".bug-001.json") == candidate for candidate, _ in results):
            continue
        function = str(result.get("function") or "")
        source = _map_source(function)
        bug_id = path.relative_to(output).with_suffix("").as_posix().replace("/", "--")
        validation = read_json(work / "bug_validation" / f"{bug_id}.result.json")
        if not isinstance(validation, dict):
            validation = {}
        start, end = source_location(project, function, source)
        identity = json.dumps([_extracted_suffix(function), gap], sort_keys=True, ensure_ascii=False)
        fingerprint = hashlib.sha256(identity.encode()).hexdigest()
        issues[fingerprint] = {
            "fingerprint": fingerprint, "source_file": source,
            "function_name": Path(function).stem, "extracted_function": _extracted_suffix(function),
            "start_line": start, "end_line": end,
            "raw": gap, "confirmation_status": validation.get("confirmation_status", "pending"),
            "validation": validation,
        }
    unresolved = [{**issue, "location": ""} for issue in issues.values() if issue["start_line"] is None]
    if unresolved:
        _enrich_locations(str(work), unresolved)
        for item in unresolved:
            location = re.fullmatch(r"L(\d+)(?:-L?(\d+))?", item["location"])
            if location:
                issues[item["fingerprint"]].update(
                    start_line=int(location.group(1)), end_line=int(location.group(2) or location.group(1))
                )
    return progress, list(issues.values())
