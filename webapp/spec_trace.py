"""Trace findings back to the specification clauses they violate.

Candidate clauses come from the uploaded design-intent and domain materials and
from the function specification FM-Agent generated for the finding. Uploaded
files are never rewritten; clause IDs are derived deterministically when read.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from report import _extracted_suffix

from .requirements import canonical_category


KINDS = {"intent": "Intent", "domain": "Domain"}
EXPLICIT_ID = re.compile(
    r"^(?:\*\*)?【\s*(?P<id>[A-Za-z][A-Za-z0-9_.-]{1,63})\s*】(?:\*\*)?\s*(?P<rest>.*)$"
)
BULLET = re.compile(r"^(?P<indent>\s*)(?:[-*+]|\d+[.)])\s+(?P<text>.+)$")
HEADING = re.compile(r"^\s*#{1,6}\s+(?P<title>.+?)\s*#*\s*$")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
SOURCE_HEADING = re.compile(r"^来源(?:材料|文档)?[：:]")
UNRESOLVED = "待确认事项"
PLACEHOLDER = ("未识别到明确约束", "未从上传文档中识别到明确约束", "未从本段识别到明确约束")
MAX_CANDIDATES = 120
MAX_CLAUSE_CHARS = 600
MAX_PROMPT_CHARS = 24_000


def _digest(value: str, size: int = 8) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:size].upper()


def material_rules(text: str, filename: str, kind: str) -> list[dict]:
    """Parse list items (Markdown) or non-empty lines (TXT) into traceable clauses."""
    if kind not in KINDS:
        raise ValueError(f"unknown material kind: {kind}")
    prefix = f"Spec-{KINDS[kind]}-{_digest(filename.casefold())}"
    plain = filename.lower().endswith(".txt")
    rules: list[dict] = []
    seen: set[str] = set()
    category = ""
    fenced = False
    current: dict | None = None
    for number, line in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        if FENCE.match(line):
            fenced, current = not fenced, None
            continue
        if fenced:
            continue
        heading = HEADING.match(line)
        if heading:
            title = heading.group("title").strip()
            current = None
            # Per-document "来源" subheadings inside a category do not replace the category.
            if not SOURCE_HEADING.match(title):
                category = canonical_category(title) or title
            continue
        if category == UNRESOLVED:  # Open questions are not confirmed constraints.
            continue
        if not line.strip():
            current = None
            continue
        bullet = BULLET.match(line)
        if bullet:
            content = bullet.group("text").strip()
        elif plain and not line.lstrip().startswith((">", "|")):
            content = line.strip()
        else:
            if current is not None and not line.lstrip().startswith(("|", ">")):
                current["content"] += "\n" + line.strip()
            continue
        if any(phrase in content for phrase in PLACEHOLDER):
            current = None
            continue
        explicit = EXPLICIT_ID.match(content)
        rule_id = f"{prefix}-{len(rules) + 1:03d}"
        if explicit and explicit.group("rest").strip():
            content = explicit.group("rest").strip()
            if explicit.group("id") not in seen:
                rule_id = explicit.group("id")
        seen.add(rule_id)
        current = {"rule_id": rule_id, "kind": kind, "category": category,
                   "content": content, "source_file": filename, "source_line": number}
        rules.append(current)
    return rules


def material_files(root: Path) -> list[tuple[str, Path]]:
    """List uploaded materials as (kind, path), mirroring TaskService.materials."""
    materials = root / "materials"
    found: list[tuple[str, Path]] = []
    for kind in ("intent", "domain"):  # Design intent keeps its explicit IDs on collisions.
        directory = materials / kind
        paths = sorted(directory.iterdir()) if directory.is_dir() else []
        if kind == "domain" and materials.is_dir():
            paths += sorted(path for path in materials.iterdir() if path.is_file())
        found.extend((kind, path) for path in paths
                     if path.is_file() and not path.is_symlink() and path.suffix.lower() in {".md", ".txt"})
    return found


def function_rules(project: Path, issue: dict) -> list[dict]:
    """Expose the generated pre/postcondition of the finding's function as clauses."""
    relative = _extracted_suffix(issue.get("extracted_function") or "")
    if not relative:
        return []
    extracted = (project / "fm_agent" / "extracted_functions").resolve()
    sidecar = (extracted / f"{relative}.spec.json").resolve()
    if not sidecar.is_relative_to(extracted):
        return []
    try:
        spec = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(spec, dict):
        return []
    digest = _digest(relative, 10)
    rules = []
    for key, suffix, label in (("pre_condition", "Pre", "前置条件"), ("post_condition", "Post", "后置条件")):
        content = spec.get(key)
        if isinstance(content, str) and content.strip():
            rules.append({"rule_id": f"Spec-Code-{digest}-{suffix}", "kind": "code", "category": label,
                          "content": content.strip(), "source_file": issue.get("source_file", ""),
                          "source_line": issue.get("start_line"), "function_name": issue.get("function_name", "")})
    return rules


def candidates(root: Path, issue: dict, decode) -> list[dict]:
    """Collect clauses an interpretation may cite; the function spec comes first."""
    rules = function_rules(root / "project", issue)
    for kind, path in material_files(root):
        try:
            rules.extend(material_rules(decode(path.read_bytes()), path.name, kind))
        except (OSError, ValueError):
            continue
    seen: set[str] = set()
    for rule in rules:
        if rule["rule_id"] in seen:  # The same explicit ID reused in another file.
            rule["rule_id"] += "-" + _digest(f"{rule['kind']}/{rule['source_file']}", 4)
        seen.add(rule["rule_id"])
    return rules[:MAX_CANDIDATES]


def prompt_candidates(rules: list[dict]) -> list[dict]:
    """Compact clauses for the model prompt within a fixed character budget."""
    result, used = [], 0
    for rule in rules:
        item = {"id": rule["rule_id"], "kind": rule["kind"], "category": rule["category"],
                "content": rule["content"][:MAX_CLAUSE_CHARS]}
        size = len(json.dumps(item, ensure_ascii=False))
        if used + size > MAX_PROMPT_CHARS:
            break
        result.append(item)
        used += size
    return result


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    return []


def evidence_corpus(*values) -> str:
    return "\n".join(text for value in values for text in _strings(value))


def _normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def verify(claimed, rules: list[dict], corpus: str) -> list[dict]:
    """Keep only citations of offered clauses backed by a verbatim evidence quote."""
    if not isinstance(claimed, list):
        return []
    by_id = {rule["rule_id"]: rule for rule in rules}
    haystack = _normalize(corpus)
    traced, seen = [], set()
    for item in claimed:
        if not isinstance(item, dict):
            continue
        rule = by_id.get(str(item.get("id") or "").strip())
        quote = str(item.get("evidence_quote") or "").strip()
        reason = str(item.get("reason") or "").strip()
        if (not rule or rule["rule_id"] in seen or not reason or len(_normalize(quote)) < 4
                or _normalize(quote) not in haystack):
            continue
        seen.add(rule["rule_id"])
        traced.append({**rule, "evidence_quote": quote[:500], "reason": reason[:500]})
    return traced
