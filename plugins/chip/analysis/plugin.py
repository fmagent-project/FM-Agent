"""Run deterministic phase planning and layer augmentation for an RTL handoff."""

import json
import logging
from collections import defaultdict
from pathlib import Path

from plugins.chip.analysis.eligibility import prepare_analysis_generation
from plugins.chip.analysis.handoff import (
    AUDIT_DIR,
    TOPDOWN_PATH,
    extracted_declaration,
    extracted_source_path,
    load_handoff,
    resolved_scala_modules,
    resolved_source_files,
    rtl_declaration_edges,
    unresolved_rtl_modules,
    write_json,
)
from plugins.chip.analysis.profiles import CHIP_ANALYSIS_PROFILE
from src.generate_topdown_layers import _compute_layers, _tarjan_scc
from src.languages.chisel import extracted_module_classifications
from src.specification import configure_specification


def configure(handoff: dict) -> None:
    """Register the analysis Profile for a validated handoff."""
    unresolved = unresolved_rtl_modules(handoff)
    if unresolved:
        logging.info("[ChipAnalysis] Unresolved Scala mappings: %s", ", ".join(unresolved))
    configure_specification(CHIP_ANALYSIS_PROFILE.with_prompt_root(Path(__file__).resolve().parent))


def generate_phase_plan(proj_dir: str) -> None:
    """Generate one Chisel phase covering the resolved RTL instance scope."""
    handoff = load_handoff(proj_dir)
    source_files = resolved_source_files(handoff, proj_dir)
    classes_by_file = defaultdict(set)
    resolved = resolved_scala_modules(handoff)
    for class_name, source in resolved.values():
        classes_by_file[source].add(class_name)
    root, config = handoff["root_module"], handoff["config"]
    project = Path(proj_dir)
    write_json(project / "fm_agent" / "phases.json", {
        "project": project.name,
        "languages": ["chisel"],
        "file_extensions": ["scala", "sc"],
        "phases": [{
            "phase": 1,
            "name": f"{root} RTL Instance Scope",
            "description": (
                f"RTL instance scope rooted at {root} for {config}. "
                f"{len(handoff['modules'])} RTL modules, {len(resolved)} resolved to Scala."
            ),
            "depends_on_phases": [],
            "modules": [
                {
                    "name": source,
                    "description": "Scala declarations: " + ", ".join(sorted(classes_by_file[source])),
                    "source_files": [source],
                }
                for source in source_files
            ],
        }],
    })


def validate_file_list(proj_dir: str) -> None:
    """Require at least one extracted unit from the mapped root source."""
    handoff = load_handoff(proj_dir)
    root = handoff["root_module"]
    class_name, source = resolved_scala_modules(handoff)[root]
    path = Path(proj_dir) / "fm_agent" / "fm_agent_file_list.json"
    file_list = json.loads(path.read_text(encoding="utf-8"))
    extracted_dir = Path("extracted_functions")
    if not any(extracted_source_path(extracted_dir / file) == source for file in file_list):
        detail = "the Stage 4 file list is empty" if not file_list else "Stage 4 found no extracted units from that file"
        raise ValueError(f"Root RTL module {root!r} maps to Scala class {class_name!r} in {source!r}, but {detail}")


def _layer_graph(names: set[str], edges: set[tuple[str, str]]) -> list[dict]:
    callees, callers = defaultdict(set), defaultdict(set)
    for parent, child in edges:
        callees[parent].add(child)
        callers[child].add(parent)
    return _compute_layers(names, callees, callers)


def _layer_numbers(layers: list[dict]) -> dict[str, int]:
    return {name: layer["layer"] for layer in layers for name in layer["functions"]}


def _component_ids(names, edges):
    callees = defaultdict(set)
    for parent, child in edges:
        callees[parent].add(child)
    return {
        name: index
        for index, component in enumerate(_tarjan_scc(names, callees))
        for name in component
    }


def _order_layers(
    entries: dict, rtl_edges: set[tuple[str, str]], ordered_edges: set[tuple[str, str]],
) -> tuple[list[dict], list[tuple[str, str]]]:
    names = set(entries)
    edges = {
        (parent, child)
        for parent, entry in entries.items()
        for child in entry.get("phase1_callees", ())
        if child in names
    }
    layers = _layer_graph(names, edges)
    positions = _layer_numbers(layers)
    if all(positions[parent] < positions[child] for parent, child in ordered_edges):
        return layers, []

    rtl_positions = _layer_numbers(_layer_graph(names, rtl_edges))

    # Preserve the call graph for prompt context. Inside a conflicting SCC,
    # omit static edges that go backwards relative to the RTL-only order.
    components = _component_ids(names, edges)
    conflicting_components = {
        components[parent] for parent, child in ordered_edges if components[parent] == components[child]
    }
    ignored = {
        (parent, child) for parent, child in edges - rtl_edges
        if components[parent] == components[child]
        and components[parent] in conflicting_components
        and rtl_positions[parent] > rtl_positions[child]
    }
    return _layer_graph(names, edges - ignored), sorted(ignored)


def augment_topdown_layers(proj_dir: str) -> None:
    """Add RTL instance edges to the current Stage 5 graph.

    The audit describes this invocation's changes to that graph. The public
    Pipeline rebuilds the graph before invoking this hook on resume.
    """
    handoff = load_handoff(proj_dir)
    work_dir = Path(proj_dir) / "fm_agent"
    topdown_path = work_dir / TOPDOWN_PATH
    audit_path = work_dir / AUDIT_DIR / "layer_augmentation.json"
    audit = {
        "unresolved_modules": unresolved_rtl_modules(handoff),
        "added_edges": [],
        "existing_edges": [],
        "unmatched_edges": [],
        "self_mapped_edges": [],
        "cyclic_rtl_edges": [],
        "static_edges_excluded_from_ordering": [],
    }
    try:
        content = topdown_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        content = ""
    data = json.loads(content) if content.strip() else {}
    entries = {
        entry["name"]: entry for layer in data.get("layers", []) for entry in layer["functions"]
    }
    audit["status"] = "augmented" if entries else "no_topdown_entries"
    audit["total_layers"] = len(data.get("layers", []))

    classifications = extracted_module_classifications(proj_dir) if entries else {}
    entries_by_declaration = defaultdict(list)
    for entry in entries.values():
        entries_by_declaration[extracted_declaration(work_dir, entry, classifications)].append(entry)

    rtl_edges = set()
    graph_changed = False
    for parent, child in rtl_declaration_edges(handoff):
        parents, children = entries_by_declaration[parent], entries_by_declaration[child]
        if len(parents) != 1 or len(children) != 1:
            audit["unmatched_edges"].append({
                "parent_class": parent[0], "parent_source": parent[1],
                "child_class": child[0], "child_source": child[1],
                "parent_matches": len(parents), "child_matches": len(children),
            })
            continue
        parent_entry, child_entry = parents[0], children[0]
        parent_name, child_name = parent_entry["name"], child_entry["name"]
        record = {"parent": parent_name, "child": child_name}
        self_mapped = parent_name == child_name
        relations = [(parent_entry, "all_callees", child_name)]
        if not self_mapped:
            rtl_edges.add((parent_name, child_name))
            relations.extend([
                (parent_entry, "phase1_callees", child_name),
                (child_entry, "phase1_callers", parent_name),
            ])
        fields_added = []
        for entry, key, name in relations:
            neighbors = entry.get(key, ())
            if name not in neighbors:
                entry[key] = sorted([*neighbors, name])
                fields_added.append(key)
                graph_changed = True
        declared_name = child[0]
        if declared_name != child_name.rsplit("::", 1)[-1]:
            by_caller = child_entry.setdefault("phase1_callee_info_names_by_caller", {})
            aliases = by_caller.get(parent_name, [])
            if declared_name not in aliases:
                by_caller[parent_name] = sorted({*aliases, declared_name})
                record["alias_added"] = declared_name
                graph_changed = True
        if self_mapped:
            audit["self_mapped_edges"].append(record)
        elif fields_added:
            audit["added_edges"].append({**record, "fields_added": fields_added})
        else:
            audit["existing_edges"].append(record)

    positions = {
        entry["name"]: layer["layer"] for layer in data.get("layers", []) for entry in layer["functions"]
    }
    rtl_components = _component_ids(set(entries), rtl_edges)
    ordered_edges = {(p, c) for p, c in rtl_edges if rtl_components[p] != rtl_components[c]}
    audit["cyclic_rtl_edges"] = [
        {"parent": parent, "child": child} for parent, child in sorted(rtl_edges - ordered_edges)
    ]
    reorder = bool(audit["added_edges"]) or any(positions[p] >= positions[c] for p, c in ordered_edges)
    if reorder:
        layers, ignored = _order_layers(entries, rtl_edges, ordered_edges)
        for layer in layers:
            layer["functions"] = [entries[name] for name in layer["functions"]]
            if not layer["cycle_resolution"]:
                del layer["cycle_resolution"]
        data.update(layers=layers, total_layers=len(layers), total_functions=len(entries))
        audit["total_layers"] = len(layers)
        audit["static_edges_excluded_from_ordering"] = [
            {"parent": parent, "child": child} for parent, child in ignored
        ]
    if reorder or graph_changed:
        write_json(topdown_path, data)
    write_json(audit_path, audit)
