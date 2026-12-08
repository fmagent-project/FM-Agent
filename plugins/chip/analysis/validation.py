"""Lightweight validation of Chisel analysis cards and constraints."""

import json
import re
from collections import defaultdict
from pathlib import Path

from plugins.chip.validation import dependency_names, find_dependency_section, validate_dependency_info
from src.specification import ArtifactValidationInput, ArtifactValidationResult

from .handoff import HANDOFF_SNAPSHOT, TOPDOWN_PATH


_PARENT_HEADING = "父约束回应"
ANALYSIS_HEADINGS = (
    "模块职责与配置边界",
    "接口与协议要点",
    "核心行为与时序",
    _PARENT_HEADING,
    "待核实项",
)
_HEADING = re.compile(r"^(#+)\s+(.*)$")
_CALLERS_KEY = re.compile(r"phase\d+_callers")
_PARENT_VERDICTS = ("满足", "冲突", "待核实")
_ALIASES_KEY = "phase1_callee_info_names_by_caller"


def validate_analysis_card(
    text: str, path: Path, *, require_parent_verdict: bool = False,
) -> list[str]:
    """Check required headings and their body text, allowing nested headings."""
    sections: dict[str, list[list[str]]] = {title: [] for title in ANALYSIS_HEADINGS}
    body: list[str] | None = None
    for line in text.splitlines():
        heading = _HEADING.fullmatch(line)
        if heading is not None:
            level, title = heading.groups()
            if len(level) <= 2:
                body = None
                title = title.strip()
                if level == "##" and title in sections:
                    body = []
                    sections[title].append(body)
        elif body is not None and line.strip():
            body.append(line)

    errors = []
    for title, bodies in sections.items():
        if not bodies:
            errors.append(f"{path.name} 缺少必备标题 `## {title}`")
            continue
        if len(bodies) > 1:
            errors.append(f"{path.name} 重复出现标题 `## {title}`")
        if any(not body for body in bodies):
            errors.append(f"{path.name} 的 `## {title}` 节缺少正文")

    if require_parent_verdict and not any(
        verdict in line
        for body in sections[_PARENT_HEADING]
        for line in body
        for verdict in _PARENT_VERDICTS
    ):
        errors.append(
            f"{path.name} 的 `## {_PARENT_HEADING}` 须逐条回应父约束，"
            "并标明 `满足`、`冲突` 或 `待核实`"
        )
    return errors


def load_topdown_entries(
    unit_file: Path,
) -> tuple[str | None, dict[str, tuple[int, dict]], bool]:
    """Find the unit in a layer graph and report whether it belongs to a generated workspace."""
    unit_path = unit_file.resolve()
    work_dirs = dict.fromkeys(
        parent.parent.resolve()
        for path in (unit_file.absolute(), unit_path)
        for parent in path.parents
        if parent.name == "extracted_functions"
    )
    in_workspace = False
    for work_dir in work_dirs:
        try:
            content = (work_dir / TOPDOWN_PATH).read_text(encoding="utf-8")
        except FileNotFoundError:
            in_workspace |= (work_dir / HANDOFF_SNAPSHOT).exists()
            continue
        except (OSError, UnicodeError):
            in_workspace = True
            continue

        in_workspace = True
        try:
            entries = {
                entry["name"]: (layer["layer"], entry)
                for layer in json.loads(content)["layers"]
                for entry in layer["functions"]
            }
        except (ValueError, TypeError, KeyError):
            continue
        for name, (_, entry) in entries.items():
            file = entry.get("file")
            if not isinstance(file, str) or not file:
                continue
            work_relative = file.replace("\\", "/").removeprefix(f"{work_dir.name}/")
            if (work_dir / work_relative).resolve() == unit_path:
                return name, entries, True
    return None, {}, in_workspace


def _requires_parent_verdict(unit_name, entries) -> bool:
    if unit_name is None:
        return False
    unit_layer, entry = entries[unit_name]
    return any(
        entries[name][0] < unit_layer and entries[name][1].get("artifact_eligible", True) is not False
        for key, callers in entry.items() if _CALLERS_KEY.fullmatch(key)
        for name in callers if name in entries
    )


def dependency_aliases(callee: str, caller: str | None, entries: dict) -> list[str]:
    _, entry = entries.get(callee, (None, {}))
    return entry.get(_ALIASES_KEY, {}).get(caller, [])


def dependencies_requiring_fqn(caller: str | None, entries: dict) -> set[str]:
    """Find direct hardware dependencies whose short names or aliases overlap."""
    _, caller_entry = entries.get(caller, (None, {}))
    by_name = defaultdict(set)
    for callee in caller_entry.get("all_callees", ()):
        _, dependency = entries.get(callee, (None, {}))
        if dependency.get("artifact_eligible", True) is False:
            continue
        aliases = dependency_aliases(callee, caller, entries)
        for name in dependency_names(callee, aliases):
            if name != callee:
                by_name[name].add(callee)
    return {callee for group in by_name.values() if len(group) > 1 for callee in group}


def _read_markdown(path: Path, errors: list[str]) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        errors.append(f"无法读取 {path}（{exc}）")
        return None
    if not text.strip():
        errors.append(f"{path} 内容为空")
        return None
    return text


def validate_analysis_artifacts(validation_input: ArtifactValidationInput) -> ArtifactValidationResult:
    errors: list[str] = []
    warnings: list[str] = []
    unit_name, entries, in_workspace = load_topdown_entries(validation_input.unit_file)
    analysis_path = validation_input.self_spec
    analysis = _read_markdown(analysis_path, errors)
    if analysis is not None:
        errors.extend(validate_analysis_card(
            analysis, analysis_path,
            require_parent_verdict=_requires_parent_verdict(unit_name, entries),
        ))

    constraints_path = validation_input.dependency_info
    constraints = _read_markdown(constraints_path, errors)
    if constraints is not None:
        errors.extend(validate_dependency_info(constraints, constraints_path))
        exact_names = dependencies_requiring_fqn(unit_name, entries)
        require_exact = in_workspace and unit_name is None
        missing = set()
        for name in validation_input.expected_dependencies:
            _, dependency = entries.get(name, (None, {}))
            if dependency.get("artifact_eligible", True) is False:
                continue
            aliases = dependency_aliases(name, unit_name, entries)
            if find_dependency_section(constraints, name, aliases, exact=require_exact or name in exact_names) is None:
                missing.add(name)
        if missing:
            warnings.append(
                f"{constraints_path.name} 缺少以下直接依赖的 `# Submodule:` 条目"
                f"（{', '.join(sorted(missing))}）"
            )

    return ArtifactValidationResult(ready=not errors, errors=tuple(errors), warnings=tuple(warnings))
