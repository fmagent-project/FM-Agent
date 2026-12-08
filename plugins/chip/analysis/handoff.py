"""Validate the RTL2Spec handoff and map RTL modules to Scala declarations."""

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from plugins.chip.detection import read_plugin_context
from plugins.chip.eligibility import _normalize_work_relative_path

HANDOFF_ENV = "RTL2SPEC_FMAGENT_HANDOFF"
AUDIT_DIR = "chip_analysis"
HANDOFF_SNAPSHOT = Path(AUDIT_DIR) / "handoff_snapshot.json"
TOPDOWN_PATH = Path("spec_prompts/phase_01_topdown_layers.json")
ScalaDeclaration = tuple[str, str]  # declared class name, project-relative source file
_SCALA_STATUSES = {"exact", "explicit", "suffix_candidate", "unresolved"}
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def write_bytes(path: Path, content: bytes) -> None:
    """Replace generated metadata atomically so retries can read complete JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(content)
            output.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def write_json(path: Path, data: dict) -> None:
    write_bytes(path, (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))


def _nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _source_path(raw_path: str, project: Path, source_project: Path | None = None) -> str:
    relative = Path(raw_path)
    if relative.is_absolute() or ".." in relative.parts or "\\" in raw_path or "\0" in raw_path:
        raise ValueError(f"scala.path must be a safe relative path: {raw_path!r}")
    if relative.suffix.lower() != ".scala":
        raise ValueError(f"scala.path must point to a .scala file: {raw_path!r}")

    # The workspace prefix can be any trailing portion of the project path,
    # for example third_party/XiangShan. Try the path as supplied first.
    candidates = [relative]
    prefix_parts = (source_project or project).parts
    for length in range(min(len(relative.parts) - 1, len(prefix_parts)), 0, -1):
        if relative.parts[:length] == prefix_parts[-length:]:
            candidates.append(Path(*relative.parts[length:]))
    project_root = project.resolve()
    for candidate in candidates:
        source = project / candidate
        if not source.resolve().is_relative_to(project_root):
            raise ValueError(f"scala.path escapes the project: {raw_path!r}")
        if source.is_file():
            with source.open("rb"):
                pass
            return candidate.as_posix()
    raise ValueError(f"scala.path {raw_path!r} does not identify a file under {project}")


def _validate(data: Any, project: Path, source_project: Path | None) -> None:
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("schema_version must be 1")
    for key in ("root_module", "config"):
        if not _nonempty_string(data.get(key)):
            raise ValueError(f"{key} must be a non-empty string")
    for key, minimum in (("max_depth", 0), ("max_modules", 1)):
        value = data.get(key)
        if type(value) is not int or value < minimum:
            raise ValueError(f"{key} must be an integer >= {minimum}")
    for key in ("modules", "edges", "depth_truncated_modules"):
        if not isinstance(data.get(key), list):
            raise ValueError(f"{key} must be an array")
    if not all(_nonempty_string(name) for name in data["depth_truncated_modules"]):
        raise ValueError("depth_truncated_modules must contain non-empty RTL module names")
    if len(data["modules"]) > data["max_modules"]:
        raise ValueError("modules exceeds max_modules")

    rtl_names = set()
    source_digests: dict[Path, str] = {}
    for module in data["modules"]:
        if not isinstance(module, dict) or not _nonempty_string(module.get("rtl_name")):
            raise ValueError("each modules entry needs a non-empty rtl_name")
        name = module["rtl_name"]
        if name in rtl_names:
            raise ValueError(f"duplicate RTL module {name!r}")
        rtl_names.add(name)
        scala = module.get("scala")
        if not isinstance(scala, dict) or not _nonempty_string(scala.get("status")):
            raise ValueError(f"RTL module {name!r} needs a Scala mapping status")
        if scala["status"] not in _SCALA_STATUSES:
            allowed = ", ".join(sorted(_SCALA_STATUSES))
            raise ValueError(f"RTL module {name!r} has invalid scala.status {scala['status']!r}; expected {allowed}")
        if scala["status"] == "unresolved":
            continue
        if not all(_nonempty_string(scala.get(key)) for key in ("class", "path")):
            raise ValueError(f"resolved RTL module {name!r} needs scala.class and scala.path")
        try:
            scala["path"] = _source_path(scala["path"], project, source_project)
            expected = scala.get("sha256")
            if expected is not None:
                source = project / scala["path"]
                if not isinstance(expected, str) or _SHA256.fullmatch(expected) is None:
                    raise ValueError(f"scala.sha256 for {source} must be a 64-digit hexadecimal string")
                key = source.resolve()
                if key not in source_digests:
                    with source.open("rb") as file:
                        source_digests[key] = hashlib.file_digest(file, "sha256").hexdigest()
                scala["sha256"] = expected.lower()
                if source_digests[key] != scala["sha256"]:
                    raise ValueError(f"scala.sha256 mismatch for {source}")
        except (OSError, ValueError) as exc:
            raise ValueError(f"RTL module {name!r}: {exc}") from exc

    root = data["root_module"]
    if root not in resolved_scala_modules(data):
        raise ValueError(f"root_module {root!r} has no resolved Scala file")
    for edge in data["edges"]:
        if not isinstance(edge, dict):
            raise ValueError("each edges entry must be an object")
        for key in ("parent_rtl", "child_rtl"):
            name = edge.get(key)
            if not _nonempty_string(name) or name not in rtl_names:
                raise ValueError(f"edge {key} must name a module in modules: {name!r}")


def read_handoff(path: Path) -> bytes:
    if path.exists() and not path.is_file():
        raise ValueError(f"{HANDOFF_ENV} manifest must be a regular file: {path}")
    try:
        return path.read_bytes()
    except FileNotFoundError as exc:
        raise ValueError(f"{HANDOFF_ENV} manifest not found: {path}") from exc
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read {HANDOFF_ENV} manifest at {path}: {exc}") from exc


def parse_handoff(content: bytes, path: Path, project: Path, *, source_project: Path | None = None) -> dict:
    """Validate input against the run tree, recognizing prefixes from the original checkout."""
    try:
        data = json.loads(content)
        _validate(data, project, source_project)
    except (ValueError, RuntimeError) as exc:
        raise ValueError(f"invalid {HANDOFF_ENV} manifest at {path}: {exc}") from exc
    return data


def parse_project_handoff(content: bytes, path: Path, proj_dir: str) -> dict:
    """Use the same source project when parsing a new input or its snapshot."""
    project = Path(os.path.abspath(proj_dir))
    context = read_plugin_context(project)
    source_project = Path(context.get("source_project_dir", project))
    return parse_handoff(content, path, project, source_project=source_project)


def load_handoff(proj_dir: str) -> dict:
    """Read the input snapshot produced by configure for this run."""
    path = Path(proj_dir) / "fm_agent" / HANDOFF_SNAPSHOT
    return parse_project_handoff(read_handoff(path), path, proj_dir)


def resolved_scala_modules(handoff: dict) -> dict[str, ScalaDeclaration]:
    """Index normalized class and file pairs by RTL module name."""
    return {
        module["rtl_name"]: (module["scala"]["class"], module["scala"]["path"])
        for module in handoff["modules"]
        if module["scala"]["status"] != "unresolved"
    }


def resolved_source_files(handoff: dict, proj_dir: str) -> list[str]:
    """Return the unique Scala source files in project-relative order."""
    project = Path(os.path.abspath(proj_dir))
    return sorted({_source_path(path, project) for _, path in resolved_scala_modules(handoff).values()})


def rtl_declaration_edges(handoff: dict) -> list[tuple[ScalaDeclaration, ScalaDeclaration]]:
    """Return RTL edges whose endpoints both have Scala class and file mappings."""
    resolved = resolved_scala_modules(handoff)
    return sorted({
        (resolved[edge["parent_rtl"]], resolved[edge["child_rtl"]])
        for edge in handoff["edges"]
        if edge["parent_rtl"] in resolved and edge["child_rtl"] in resolved
    })


def unresolved_rtl_modules(handoff: dict) -> list[str]:
    return sorted(
        module["rtl_name"] for module in handoff["modules"]
        if module["scala"]["status"] == "unresolved"
    )


def extracted_declaration(work_dir: Path, entry: dict, classifications: dict) -> ScalaDeclaration | None:
    """Map an extracted class back to its original file using the extraction layout."""
    name = entry["name"]
    records = classifications.get(name, ())
    if records:
        if len(records) != 1 or records[0]["kind"] != "class":
            return None
        declared_name = records[0]["declared_name"]
    else:
        declared_name = name.rsplit("::", 1)[-1]
    _, relative = _normalize_work_relative_path(work_dir, entry["file"])
    source = extracted_source_path(Path(relative))
    return (declared_name, source) if source is not None else None


def extracted_source_path(extracted: Path) -> str | None:
    """Recover the project-relative Scala source from a work-relative unit path."""
    if len(extracted.parts) < 3 or extracted.parts[0] != "extracted_functions":
        return None
    # Extraction maps path/Foo.scala to extracted_functions/path/Foo-scala/.
    stem, separator, extension = extracted.parent.name.rpartition("-")
    if not separator:
        return None
    source = Path(*extracted.parts[1:-2], f"{stem}.{extension}")
    return source.as_posix()
