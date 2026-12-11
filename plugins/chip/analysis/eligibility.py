"""Restrict Chisel artifacts to declarations in the elaborated RTL instance tree."""

import json
from pathlib import Path

from plugins.chip.eligibility import (
    _backup_original_topdown,
    _entry_eligibility,
    extracted_module_classifications,
)
from plugins.chip.analysis.handoff import (
    AUDIT_DIR,
    TOPDOWN_PATH,
    extracted_declaration,
    load_handoff,
    resolved_scala_modules,
    unresolved_rtl_modules,
    write_bytes,
    write_json,
)


def prepare_analysis_generation(proj_dir: str) -> None:
    """Mark eligible modules while retaining every extracted declaration for context."""
    handoff = load_handoff(proj_dir)
    work_dir = Path(proj_dir) / "fm_agent"
    topdown_path = work_dir / TOPDOWN_PATH
    audit_dir = work_dir / AUDIT_DIR
    content = topdown_path.read_bytes() if topdown_path.is_file() else b""
    data = json.loads(content) if content.strip() else {"layers": []}
    resolved = resolved_scala_modules(handoff)
    targets = set(resolved.values())
    root = handoff["root_module"]
    root_declaration = resolved[root]
    root_matches = 0
    classifications = extracted_module_classifications(proj_dir)
    kept, skipped = [], []
    for layer in data["layers"]:
        for entry in layer["functions"]:
            decision = _entry_eligibility(work_dir, entry, classifications)
            declaration = extracted_declaration(work_dir, entry, classifications)
            eligible, reason = False, decision["reason"]
            if not decision["is_module"]:
                reason = f"not_module:{decision['module_classification_reason']}"
            elif declaration not in targets:
                reason = "not_in_rtl_instance_tree"
            elif decision["has_val_io"]:
                eligible = True
            else:
                # Elaborated RTL modules in the instance tree may declare named IO(...)
                # ports (e.g. val in = IO(...), val out = IO(...)) instead of val io.
                eligible = True
                reason = "in_rtl_instance_tree_named_io"
            entry.update(
                artifact_eligible=eligible,
                eligibility_reason=reason,
                is_module=decision["is_module"],
                module_classification_reason=decision["module_classification_reason"],
                has_val_io=decision["has_val_io"],
            )
            record = {**decision, "eligible": eligible, "reason": reason}
            if declaration is not None:
                record["scala_class"], record["scala_source"] = declaration
            (kept if eligible else skipped).append(record)
            if eligible and declaration == root_declaration:
                root_matches += 1

    if root_matches != 1:
        class_name, source = root_declaration
        raise ValueError(
            f"Root RTL module {root!r} maps to Scala class {class_name!r} in {source!r}, "
            f"but matched {root_matches} artifact-eligible extracted units; expected exactly one"
        )

    backup_dir = audit_dir / "original_topdown"
    original, backup_path, resumed = _backup_original_topdown(topdown_path, backup_dir)
    # Stage 5 regenerates the graph on resume. Refresh the backup if it supplied
    # a different unannotated graph, and preserve it on repeated Stage 6 calls.
    if resumed and "eligibility_view" not in data and data != original:
        write_bytes(backup_path, content)

    data.update(
        artifact_eligible_functions=len(kept),
        context_only_functions=len(skipped),
        eligibility_view="full_context",
    )
    write_json(topdown_path, data)
    write_json(audit_dir / "eligibility.json", {
        "unresolved_modules": unresolved_rtl_modules(handoff),
        "original_backup": backup_path.relative_to(work_dir).as_posix(),
        "kept": sorted(kept, key=lambda record: record["name"]),
        "skipped": sorted(skipped, key=lambda record: record["name"]),
    })
