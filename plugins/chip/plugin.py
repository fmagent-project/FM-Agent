"""Route the public chip hooks to specification or RTL handoff analysis."""

import json
import logging
import os
from pathlib import Path

from src.pipeline_setup import _run_generate_phases
from src.specification import SpecificationProfile, configure_specification

from plugins.chip.analysis import plugin as analysis
from plugins.chip.analysis.handoff import (
    HANDOFF_ENV,
    HANDOFF_SNAPSHOT,
    load_handoff,
    parse_project_handoff,
    read_handoff,
    write_bytes,
    write_json,
)
from plugins.chip.detection import detect_chip_context, read_plugin_context, read_plugin_submodules
from plugins.chip.design_document import (
    generate_design_document as _generate_design_document,
)
from plugins.chip.eligibility import prepare_spec_generation as _prepare_spec_generation
from plugins.chip.profiles import PROFILES

PLUGIN_ROOT = Path(__file__).resolve().parent
MODE_FILE = Path("chip/mode.json")
FRESH_RUN = "Start a fresh run without --resume, --resume-from or FM_AGENT_RESUME=1."
_configured_runs: dict[Path, tuple[str, SpecificationProfile | None]] = {}


def _read_mode(work_dir: Path) -> str | None:
    path = work_dir / MODE_FILE
    try:
        mode_record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot read chip mode at {path}: {exc}. {FRESH_RUN}") from exc
    mode = mode_record.get("mode") if isinstance(mode_record, dict) else None
    if mode not in ("spec", "analysis"):
        raise ValueError(f"Invalid chip mode in {path}: {mode_record!r}. {FRESH_RUN}")
    return mode


def _validate_resume(proj_dir: str, work_dir: Path, mode: str, handoff: dict | None) -> None:
    previous_mode = _read_mode(work_dir)
    snapshot = work_dir / HANDOFF_SNAPSHOT
    if previous_mode is None:
        if snapshot.exists():
            raise ValueError(f"Found a handoff snapshot without a chip mode record. {FRESH_RUN}")
        if mode == "analysis" and any((work_dir / name).exists() for name in ("phases.json", "extracted_functions")):
            raise ValueError(f"Cannot resume analysis with unmarked phase or extraction data. {FRESH_RUN}")
        return
    if previous_mode != mode:
        raise ValueError(f"Cannot resume chip mode {previous_mode!r} as {mode!r}. {FRESH_RUN}")
    if mode == "analysis":
        try:
            previous_handoff = load_handoff(proj_dir)
        except ValueError as exc:
            raise ValueError(f"Cannot resume analysis with an invalid saved handoff: {exc}. {FRESH_RUN}") from exc
        if previous_handoff != handoff:
            raise ValueError(f"Cannot resume analysis with a handoff that differs from the saved snapshot. {FRESH_RUN}")


def _spec_profile(proj_dir: str) -> SpecificationProfile:
    submodules = read_plugin_submodules(proj_dir)
    context = detect_chip_context(proj_dir, submodules=submodules)
    return PROFILES[context.dialect]


def configure(proj_dir: str) -> None:
    """Validate the selected mode and register its Profile before any model call."""
    work_dir = Path(proj_dir) / "fm_agent"
    project = Path(proj_dir).resolve()
    value = os.environ.get(HANDOFF_ENV)
    if value is None:
        print("[Chip] Mode: specification", flush=True)
        _validate_resume(proj_dir, work_dir, "spec", None)
        profile = _spec_profile(proj_dir).with_prompt_root(PLUGIN_ROOT)
        configure_specification(profile)
        write_json(work_dir / MODE_FILE, {"mode": "spec"})
        _configured_runs[project] = ("spec", profile)
        return

    if not value.strip():
        raise ValueError(f"{HANDOFF_ENV} must point to fmagent_handoff.json")
    path = Path(value).absolute()
    content = read_handoff(path)
    handoff = parse_project_handoff(content, path, proj_dir)
    print(f"[Chip] Mode: analysis (root={handoff['root_module']}, "
          f"config={handoff['config']}, handoff={path})", flush=True)
    if read_plugin_context(proj_dir).get("submodules"):
        raise ValueError("The handoff specifies the analysis scope. Remove --submodule.")
    _validate_resume(proj_dir, work_dir, "analysis", handoff)
    analysis.configure(handoff)
    write_bytes(work_dir / HANDOFF_SNAPSHOT, content)
    write_json(work_dir / MODE_FILE, {"mode": "analysis"})
    _configured_runs[project] = ("analysis", None)


def _run_mode_and_profile(proj_dir: str) -> tuple[str, SpecificationProfile | None]:
    work_dir = Path(proj_dir) / "fm_agent"
    mode = _read_mode(work_dir)
    if mode is None:
        raise ValueError(f"Missing chip mode record at {work_dir / MODE_FILE}")
    configured_mode, profile = _configured_runs.get(Path(proj_dir).resolve(), (mode, None))
    if mode != configured_mode:
        raise ValueError(
            f"Chip mode changed after configure at {work_dir / MODE_FILE}: "
            f"configured {configured_mode!r}, found {mode!r}"
        )
    return mode, profile


def generate_phase_plan(proj_dir: str) -> None:
    mode, specification = _run_mode_and_profile(proj_dir)
    if mode == "analysis":
        analysis.generate_phase_plan(proj_dir)
        return

    work_dir = Path(proj_dir) / "fm_agent"
    if specification is None:
        specification = _spec_profile(proj_dir).with_prompt_root(PLUGIN_ROOT)
    _run_generate_phases(
        proj_dir, str(work_dir), str(PLUGIN_ROOT.parent.parent),
        is_incremental=False, resume=(work_dir / "phases.json").exists(),
        submodules=read_plugin_context(proj_dir).get("submodules", []),
        workflow_source=specification.prompts.phase_plan,
        specification=specification,
    )


def validate_file_list(proj_dir: str) -> None:
    mode, _ = _run_mode_and_profile(proj_dir)
    if mode == "analysis":
        analysis.validate_file_list(proj_dir)


def augment_topdown_layers(proj_dir: str) -> None:
    mode, _ = _run_mode_and_profile(proj_dir)
    if mode == "analysis":
        analysis.augment_topdown_layers(proj_dir)


def prepare_spec_generation(proj_dir: str) -> None:
    mode, _ = _run_mode_and_profile(proj_dir)
    if mode == "analysis":
        analysis.prepare_analysis_generation(proj_dir)
    else:
        _prepare_spec_generation(proj_dir)


def generate_design_document(proj_dir: str) -> None:
    """Generate the chip run's Chinese design document unless only-spec is set."""
    mode, _ = _run_mode_and_profile(proj_dir)
    if mode == "analysis":
        return
    only_spec = read_plugin_context(proj_dir).get("only_spec", False)
    if not isinstance(only_spec, bool):
        raise ValueError("plugin context 'only_spec' must be a boolean")
    if only_spec:
        logging.info("Chip design document: skipped (--only-spec); existing document files are unchanged.")
        return
    _generate_design_document(proj_dir)
