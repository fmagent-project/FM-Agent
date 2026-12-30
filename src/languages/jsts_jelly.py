"""Jelly-backed JavaScript/TypeScript call edges with codegraph fallback.

Jelly is the primary resolver when it is installed and its analysis completes.
Functions it covers use its call edges; codegraph remains the fallback for
uncovered functions and for any Jelly failure, including incomplete diagnostics.
The codegraph database is only read, never modified.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import json
import logging
import math
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import tempfile

from src.file_utils import _is_test_file
from src.languages.codegraph import CodeGraphExtractor, _node_fqn_map


_LANGUAGES = ("javascript", "jsx", "typescript", "tsx")
_HANDLER_LANGUAGES = {
    "javascript": frozenset({"javascript", "jsx"}),
    "typescript": frozenset({"typescript", "tsx"}),
}
_SOURCE_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}
_EXCLUDED_PARTS = {"node_modules", ".git", ".codegraph", "test", "tests", "__tests__"}
_JELLY_VERSION = "0.13.0"
_CACHE = {}
_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class JellyAnalysis:
    edges_by_handler: dict[str, tuple[dict, ...]]
    covered_by_handler: dict[str, frozenset[str]]
    functions: int
    mapped: int
    unmapped: int


def _executable() -> str | None:
    configured = os.environ.get("FMA_JELLY")
    if configured == "0":
        return None
    if configured:
        executable = shutil.which(configured)
        if executable is None:
            _LOGGER.warning(
                "FMA_JELLY=%r not found; falling back to codegraph for JS/TS call edges.",
                configured,
            )
        return executable
    return shutil.which("jelly")


def _timeout() -> float:
    try:
        timeout = float(os.environ.get("FMA_JELLY_TIMEOUT_SECONDS", "210"))
    except (TypeError, ValueError, OverflowError):
        return 210.0
    return timeout if math.isfinite(timeout) and timeout > 0 else 210.0


def _source_file(path: str) -> bool:
    candidate = Path(path)
    return (
        not candidate.is_absolute()
        and ".." not in candidate.parts
        and not _EXCLUDED_PARTS & set(candidate.parts)
        and candidate.suffix.lower() in _SOURCE_EXTENSIONS
        and not candidate.name.endswith((".d.ts", ".d.mts", ".d.cts"))
        and not any(part in candidate.name for part in (".test.", ".spec."))
        and not _is_test_file(path)
    )


def _source_files(extractor, root: Path) -> dict[str, str]:
    with sqlite3.connect(extractor._db) as connection:
        rows = connection.execute(
            "SELECT path, language FROM files WHERE language IN (?,?,?,?)",
            _LANGUAGES,
        ).fetchall()
    result = {}
    for file_path, language in rows:
        file_path = str(file_path).replace("\\", "/")
        if language not in _LANGUAGES or not _source_file(file_path):
            continue
        candidate = (root / file_path).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        if candidate.is_file():
            result[file_path] = language
    return result


def _index_nodes(extractor, root: Path):
    with sqlite3.connect(extractor._db) as connection:
        cursor = connection.cursor()
        fqn_of = _node_fqn_map(cursor, list(_LANGUAGES))
        rows = cursor.execute(
            "SELECT id, file_path, language, start_line, start_column, end_line, end_column "
            "FROM nodes WHERE kind IN ('function', 'method') AND language IN (?,?,?,?)",
            _LANGUAGES,
        ).fetchall()
    by_start = defaultdict(set)
    by_span = defaultdict(set)
    info = {}
    for node_id, file_path, language, start_line, start_column, end_line, end_column in rows:
        fqn = fqn_of.get(node_id)
        if not fqn:
            continue
        file_path = str(file_path).replace("\\", "/")
        start_line = int(start_line or 0)
        start_column = int(start_column or 0)
        end_line = int(end_line or 0)
        end_column = int(end_column or 0)
        by_start[(file_path, start_line, start_column)].add(fqn)
        by_span[(file_path, start_line, start_column, end_line, end_column)].add(fqn)
        info[fqn] = {
            "file": file_path,
            "language": language,
            "start_line": start_line,
            "start_column": start_column,
        }
    return by_start, by_span, info


def _map_endpoint(endpoint, by_start, by_span) -> str | None:
    if not isinstance(endpoint, list) or len(endpoint) < 3:
        return None
    file_path, line, column = endpoint[0], endpoint[1], endpoint[2]
    if line is None or column is None:
        return None
    file_path = str(file_path).replace("\\", "/")
    line, column = int(line), int(column)
    candidates = by_start.get((file_path, line, column), set())
    if not candidates and len(endpoint) >= 4 and isinstance(endpoint[3], dict):
        details = endpoint[3]
        container = details.get("container")
        if isinstance(container, (list, tuple)) and len(container) >= 4:
            start_line, start_column, end_line, end_column = map(int, container[:4])
            candidates = set(by_span.get(
                (file_path, start_line, start_column, end_line, end_column), set()
            ))
            if not candidates:
                end_line = details.get("endLine")
                end_column = details.get("endColumn")
                if end_line is not None and end_column is not None:
                    candidates |= by_span.get(
                        (file_path, start_line, start_column, int(end_line), int(end_column)),
                        set(),
                    )
        if not candidates:
            end_line = details.get("endLine")
            end_column = details.get("endColumn")
            if end_line is not None and end_column is not None:
                candidates = by_span.get(
                    (file_path, line, column, int(end_line), int(end_column)),
                    set(),
                )
    if len(candidates) == 1:
        return next(iter(candidates))
    return None


def _handler_for_language(language: str) -> str | None:
    for handler, languages in _HANDLER_LANGUAGES.items():
        if language in languages:
            return handler
    return None


def _parse_graph_location(files, location):
    if not isinstance(location, str):
        return None
    parts = location.split(":")
    if len(parts) != 5:
        return None
    try:
        file_index, start_line, start_column, end_line, end_column = map(int, parts)
    except ValueError:
        return None
    if not 0 <= file_index < len(files) or start_line <= 0 or end_line < start_line:
        return None
    file_path = str(files[file_index]).replace("\\", "/")
    # Jelly serializes 1-based columns; codegraph/FM-Agent spans use 0-based.
    return (
        file_path,
        start_line,
        max(start_column - 1, 0),
        end_line,
        max(end_column - 1, 0),
    )


def _call_sites_by_pair(graph):
    """Map Jelly function-identity pairs to source call-site spans.

    ``calls`` stores each call expression's location and ``call2fun`` maps it
    to its callee(s).  The caller is the innermost Jelly function containing
    that call.  Unresolved or ambiguous sites are omitted so the caller/callee
    pair keeps the function-level fallback used by ``fun2fun``.
    """
    files = graph.get("files") or ()
    functions = graph.get("functions") or {}
    calls = graph.get("calls") or {}
    by_file = defaultdict(list)
    for identity, location in functions.items():
        span = _parse_graph_location(files, location)
        if span is not None:
            by_file[span[0]].append((span, str(identity)))

    owners = {}
    for call_identity, location in calls.items():
        call_span = _parse_graph_location(files, location)
        if call_span is None:
            continue
        best_key = None
        best_identities = set()
        for span, identity in by_file.get(call_span[0], ()):
            if (
                (span[1], span[2]) <= (call_span[1], call_span[2])
                and (span[3], span[4]) >= (call_span[3], call_span[4])
            ):
                key = (-span[1], -span[2], span[3], span[4])
                if best_key is None or key < best_key:
                    best_key = key
                    best_identities = {identity}
                elif key == best_key:
                    best_identities.add(identity)
        if len(best_identities) == 1:
            owners[str(call_identity)] = next(iter(best_identities))

    callsites = defaultdict(set)
    for pair in graph.get("call2fun") or ():
        if not isinstance(pair, (list, tuple)) or len(pair) < 2:
            continue
        call_identity = str(pair[0])
        callee_identity = str(pair[1])
        owner = owners.get(call_identity)
        if owner is None:
            continue
        call_span = _parse_graph_location(files, calls.get(call_identity))
        if call_span is not None:
            callsites[(owner, callee_identity)].add(call_span[:3])
    return callsites


def _analysis_from_graph(extractor, graph, endpoints) -> JellyAnalysis | None:
    indexed = _index_nodes(extractor, Path(extractor._db).resolve().parent.parent)
    by_start, by_span, info = indexed
    mapped = {}
    for identity, endpoint in (endpoints or {}).items():
        fqn = _map_endpoint(endpoint, by_start, by_span)
        if fqn is not None:
            mapped[str(identity)] = fqn

    callsites = _call_sites_by_pair(graph)
    pairs = {}
    partial_callers = set()
    for pair in graph.get("fun2fun") or ():
        if not isinstance(pair, (list, tuple)) or len(pair) < 2:
            continue
        caller_identity = str(pair[0])
        callee_identity = str(pair[1])
        caller = mapped.get(caller_identity)
        callee = mapped.get(callee_identity)
        if caller is None or callee is None:
            if caller is not None:
                partial_callers.add(caller)
            continue
        pair_spans = pairs.setdefault((caller, callee), set())
        pair_spans.update(callsites.get((caller_identity, callee_identity), ()))

    edges_by_handler = defaultdict(list)
    covered_by_handler = defaultdict(set)
    for fqn in mapped.values():
        node = info.get(fqn)
        if node is None:
            continue
        handler = _handler_for_language(node["language"])
        if handler is not None and fqn not in partial_callers:
            covered_by_handler[handler].add(fqn)

    for (caller, callee), spans in sorted(pairs.items()):
        node = info.get(caller)
        if node is None:
            continue
        handler = _handler_for_language(node["language"])
        if handler is None:
            continue
        if not spans:
            spans = {(node["file"], node["start_line"], node["start_column"])}
        for file_path, start_line, start_column in sorted(spans):
            edges_by_handler[handler].append({
                "caller": caller,
                "callee": callee,
                "kind": "call",
                "span": {
                    "file": file_path,
                    "start_line": start_line,
                    "start_column": start_column,
                },
                "synthesized": "jelly",
            })

    normalized_edges = {}
    for handler, edges in edges_by_handler.items():
        normalized_edges[handler] = tuple(sorted(edges, key=lambda edge: (
            edge["span"]["file"],
            edge["span"]["start_line"],
            edge["span"]["start_column"],
            edge["caller"],
            edge["callee"],
        )))

    functions = len(graph.get("functions") or {})
    return JellyAnalysis(
        edges_by_handler=normalized_edges,
        covered_by_handler={key: frozenset(value) for key, value in covered_by_handler.items()},
        functions=functions,
        mapped=len(mapped),
        unmapped=functions - len(mapped),
    )


def _run(command, root: Path, log: Path, timeout: float, environment: dict) -> None:
    with log.open("w") as stream:
        process = subprocess.Popen(
            command,
            cwd=root,
            env=environment,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=os.name != "nt",
        )
        try:
            process.wait(timeout=timeout)
        except BaseException:
            try:
                if os.name == "nt":
                    process.kill()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
            process.wait()
            raise
    if process.returncode:
        detail = ""
        try:
            detail = log.read_text(errors="replace")[-4000:]
        except OSError:
            pass
        raise RuntimeError(f"Jelly command failed ({process.returncode}): {detail}")


def _cache_key(root: Path, extractor, files: dict[str, str], executable: str, node: str):
    try:
        database = os.stat(extractor._db)
        manifest = tuple(
            (file_path, language, os.stat(root / file_path).st_mtime_ns,
             os.stat(root / file_path).st_size)
            for file_path, language in sorted(files.items())
        )
    except OSError:
        return None
    return (
        str(root),
        database.st_mtime_ns,
        database.st_size,
        manifest,
        executable,
        node,
    )


def _cache_result(key, value) -> None:
    if key is None:
        return
    for old_key in list(_CACHE):
        if old_key[0] == key[0] and old_key != key:
            del _CACHE[old_key]
    _CACHE[key] = value


def analyze(proj_dir: str, extractor=None) -> JellyAnalysis | None:
    """Run Jelly once per project snapshot; return None when codegraph must be used."""
    if extractor is None:
        extractor = CodeGraphExtractor.from_proj_dir(proj_dir)
    if extractor is None:
        return None
    executable = _executable()
    if executable is None:
        return None
    node = shutil.which("node")
    if node is None:
        _LOGGER.warning("Node.js not found; falling back to codegraph for JS/TS call edges.")
        return None
    root = Path(extractor._db).resolve().parent.parent
    try:
        files = _source_files(extractor, root)
    except sqlite3.Error as exc:
        _LOGGER.warning(
            "Cannot read JS/TS files from codegraph (%s: %s); using codegraph call edges.",
            type(exc).__name__,
            exc,
        )
        return None
    if not files:
        return None
    key = _cache_key(root, extractor, files, executable, node)
    if key is not None and key in _CACHE:
        return _CACHE[key]
    try:
        with tempfile.TemporaryDirectory(prefix="fm-agent-jelly-") as directory:
            work = Path(directory)
            manifest = work / "files.json"
            manifest.write_text(json.dumps(sorted(files)), encoding="utf-8")
            environment = dict(os.environ)
            environment["NODE_OPTIONS"] = "--max-old-space-size=768"
            _run(
                [
                    node,
                    str(Path(__file__).with_suffix(".cjs")),
                    executable,
                    str(root),
                    str(manifest),
                    str(work),
                ],
                root,
                work / "jelly.log",
                _timeout(),
                environment,
            )
            diagnostics = json.loads((work / "diagnostics.json").read_text(encoding="utf-8"))
            incomplete = {
                name: diagnostics.get(name)
                for name in (
                    "timeout",
                    "aborted",
                    "waveLimitReached",
                    "indirectionsLimitReached",
                    "errors",
                )
                if diagnostics.get(name)
            }
            if incomplete:
                raise RuntimeError(f"Jelly did not complete analysis: {incomplete}")
            graph = json.loads((work / "graph.json").read_text(encoding="utf-8"))
            endpoints = json.loads((work / "endpoints.json").read_text(encoding="utf-8"))
        analysis = _analysis_from_graph(extractor, graph, endpoints)
        if analysis is None or not any(analysis.covered_by_handler.values()):
            _LOGGER.info("Jelly mapped no JS/TS functions; using codegraph call edges.")
            return None
        _cache_result(key, analysis)
        _LOGGER.info(
            "Jelly JS/TS call resolution: functions=%d mapped=%d unmapped=%d edges=%d",
            analysis.functions,
            analysis.mapped,
            analysis.unmapped,
            sum(len(edges) for edges in analysis.edges_by_handler.values()),
        )
        return analysis
    except Exception as exc:  # noqa: BLE001 - optional backend must fall back to codegraph
        _LOGGER.warning(
            "Jelly JS/TS analysis failed (%s: %s); falling back to codegraph.",
            type(exc).__name__,
            exc,
        )
        return None


def call_edges(proj_dir: str, language: str, extractor=None):
    """Return (jelly_edges, covered_fqns) for one JS/TS handler, or None to fall back."""
    if language not in _HANDLER_LANGUAGES:
        return None
    analysis = analyze(proj_dir, extractor)
    if analysis is None:
        return None
    edges = analysis.edges_by_handler.get(language, ())
    covered = analysis.covered_by_handler.get(language, frozenset())
    if not covered:
        return None
    return list(edges), covered


def merge_call_edges(codegraph_edges, semantic_edges):
    """Prefer Jelly for covered callers, keeping codegraph for the rest."""
    if semantic_edges is None:
        return codegraph_edges
    jelly_edges, covered = semantic_edges
    if not covered:
        return codegraph_edges
    combined = [
        edge for edge in codegraph_edges
        if edge.get("caller") not in covered or edge.get("callee") not in covered
    ]
    existing_pairs = {(edge.get("caller"), edge.get("callee")) for edge in combined}
    seen_sites = set()
    for edge in jelly_edges:
        pair = (edge.get("caller"), edge.get("callee"))
        if pair in existing_pairs:
            continue
        span = edge.get("span") if isinstance(edge.get("span"), dict) else {}
        site = (
            edge.get("caller"),
            edge.get("callee"),
            edge.get("kind", "call"),
            span.get("file"),
            span.get("start_line"),
            span.get("start_column"),
        )
        if site in seen_sites:
            continue
        seen_sites.add(site)
        combined.append(edge)
    return sorted(combined, key=lambda edge: (
        (edge.get("span") or {}).get("file") or "",
        (edge.get("span") or {}).get("start_line") or 0,
        (edge.get("span") or {}).get("start_column") or 0,
        edge.get("caller") or "",
        edge.get("callee") or "",
    ))
