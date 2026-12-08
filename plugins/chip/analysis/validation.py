"""Lightweight validation of Chisel analysis cards and constraints."""

import json
import re
from pathlib import Path

from plugins.chip.validation import find_dependency_section, validate_dependency_info
from src.specification import ArtifactValidationInput, ArtifactValidationResult

from .handoff import TOPDOWN_PATH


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


def _load_topdown_entries(
    unit_file: Path,
) -> tuple[str | None, dict[str, tuple[int, dict]]]:
    unit_path = unit_file.resolve()
    extracted_dir = next(
        (
            parent
            for path in (unit_file.absolute(), unit_path)
            for parent in path.parents
            if parent.name == "extracted_functions"
        ),
        None,
    )
    if extracted_dir is None:
        return None, {}
    work_dir = extracted_dir.parent
    try:
        data = json.loads((work_dir / TOPDOWN_PATH).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, {}

    entries = {
        entry["name"]: (layer["layer"], entry)
        for layer in data.get("layers", ())
        for entry in layer["functions"]
    }
    for name, (_, entry) in entries.items():
        file = entry.get("file")
        if not isinstance(file, str) or not file:
            continue
        work_relative = file.replace("\\", "/").removeprefix(f"{work_dir.name}/")
        if (work_dir / work_relative).resolve() == unit_path:
            return name, entries
    return None, entries


def _requires_parent_verdict(unit_name, entries) -> bool:
    if unit_name is None:
        return False
    unit_layer, entry = entries[unit_name]
    return any(
        entries[name][0] < unit_layer and entries[name][1].get("artifact_eligible", True) is not False
        for key, callers in entry.items() if _CALLERS_KEY.fullmatch(key)
        for name in callers if name in entries
    )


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
    unit_name, entries = _load_topdown_entries(validation_input.unit_file)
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
        missing = set()
        for name in validation_input.expected_dependencies:
            _, dependency = entries.get(name, (None, {}))
            if dependency.get("artifact_eligible", True) is False:
                continue
            aliases = dependency.get("phase1_callee_info_names_by_caller", {}).get(unit_name, ())
            if find_dependency_section(constraints, name, aliases) is None:
                missing.add(name)
        if missing:
            warnings.append(
                f"{constraints_path.name} 缺少以下直接依赖的 `# Submodule:` 条目"
                f"（{', '.join(sorted(missing))}）"
            )

    return ArtifactValidationResult(ready=not errors, errors=tuple(errors), warnings=tuple(warnings))
