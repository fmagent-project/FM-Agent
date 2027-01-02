"""Tests for Jelly-first JavaScript/TypeScript call edges."""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.languages import jsts_jelly
from src.languages.codegraph import CodeGraphExtractor


def _database(root: Path) -> Path:
    db = root / ".codegraph" / "codegraph.db"
    db.parent.mkdir(parents=True)
    with sqlite3.connect(db) as connection:
        connection.executescript(
            "CREATE TABLE files(path TEXT PRIMARY KEY, language TEXT NOT NULL);"
            "CREATE TABLE nodes(id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, "
            "qualified_name TEXT NOT NULL, file_path TEXT NOT NULL, language TEXT NOT NULL, "
            "start_line INTEGER NOT NULL, start_column INTEGER NOT NULL, "
            "end_line INTEGER NOT NULL, end_column INTEGER NOT NULL);"
        )
    return db


def _function(connection, node_id, name, file_path, language, start, end):
    connection.execute(
        "INSERT INTO nodes VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            node_id,
            "function",
            name,
            name,
            file_path,
            language,
            start[0],
            start[1],
            end[0],
            end[1],
        ),
    )


class JellyMergeTest(unittest.TestCase):
    def test_prefers_jelly_for_covered_callers(self):
        baseline = [
            {"caller": "a", "callee": "old", "kind": "call"},
            {"caller": "a", "callee": "b", "kind": "call"},
            {"caller": "d", "callee": "a", "kind": "call"},
            {"caller": "a", "callee": "x", "kind": "call"},
        ]
        jelly = (
            [
                {"caller": "a", "callee": "b", "kind": "call", "synthesized": "jelly"},
                {"caller": "a", "callee": "c", "kind": "call", "synthesized": "jelly"},
            ],
            frozenset({"a", "b", "c", "old"}),
        )
        result = jsts_jelly.merge_call_edges(baseline, jelly)
        pairs = {(edge["caller"], edge["callee"]) for edge in result}
        self.assertEqual(pairs, {("a", "b"), ("a", "c"), ("d", "a"), ("a", "x")})
        self.assertEqual(sum(1 for edge in result if edge["caller"] == "a"
                             and edge["callee"] == "b"), 1)

    def test_without_jelly_returns_codegraph_edges(self):
        baseline = [{"caller": "a", "callee": "b", "kind": "call"}]
        self.assertIs(jsts_jelly.merge_call_edges(baseline, None), baseline)

    def test_jelly_replaces_covered_self_recursive_edge(self):
        baseline = [{"caller": "a", "callee": "a", "kind": "call"}]
        jelly = (
            [{"caller": "a", "callee": "a", "kind": "call", "synthesized": "jelly"}],
            frozenset({"a"}),
        )
        result = jsts_jelly.merge_call_edges(baseline, jelly)
        self.assertEqual(
            result,
            [{"caller": "a", "callee": "a", "kind": "call", "synthesized": "jelly"}],
        )

    def test_merge_preserves_multiple_jelly_call_sites(self):
        first = {
            "caller": "a",
            "callee": "b",
            "kind": "call",
            "span": {"file": "x.js", "start_line": 3, "start_column": 4},
            "synthesized": "jelly",
        }
        second = {
            "caller": "a",
            "callee": "b",
            "kind": "call",
            "span": {"file": "x.js", "start_line": 5, "start_column": 8},
            "synthesized": "jelly",
        }
        result = jsts_jelly.merge_call_edges([], ([first, second, dict(first)], frozenset({"a", "b"})))
        self.assertEqual(result, [first, second])


class JellyAnalysisTest(unittest.TestCase):
    def setUp(self):
        jsts_jelly._CACHE.clear()
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db = _database(self.root)
        with sqlite3.connect(self.db) as connection:
            connection.executemany(
                "INSERT INTO files VALUES (?,?)",
                [("main.js", "javascript"), ("lib.js", "javascript"), ("app.ts", "typescript")],
            )
            _function(connection, "1", "main", "main.js", "javascript", (1, 0), (5, 1))
            _function(connection, "2", "target", "main.js", "javascript", (10, 0), (12, 1))
            _function(connection, "3", "helper", "lib.js", "javascript", (20, 0), (22, 1))
            _function(connection, "4", "leaf", "main.js", "javascript", (30, 0), (31, 1))
            _function(connection, "5", "assigned", "main.js", "javascript", (50, 0), (55, 20))
            _function(connection, "6", "run", "app.ts", "typescript", (1, 0), (4, 1))

    def tearDown(self):
        self.temporary.cleanup()
        jsts_jelly._CACHE.clear()

    def test_maps_endpoints_and_partial_caller_falls_back(self):
        extractor = CodeGraphExtractor(str(self.db))
        graph = {
            "functions": {str(index): f"0:1:0:2:1" for index in range(1, 7)},
            "fun2fun": [["1", "2"], ["1", "3"], ["1", "99"], ["4", "2"]],
        }
        endpoints = {
            "1": ["main.js", 1, 0],
            "2": ["main.js", 10, 0],
            "3": ["lib.js", 20, 0],
            "4": ["main.js", 30, 0],
            "5": ["main.js", 51, 2, {
                "endLine": 55,
                "endColumn": 20,
                "container": [50, 0, 55, 20],
            }],
            "6": ["app.ts", 1, 0],
        }
        analysis = jsts_jelly._analysis_from_graph(extractor, graph, endpoints)
        self.assertIsNotNone(analysis)
        js_edges = {(edge["caller"], edge["callee"])
                    for edge in analysis.edges_by_handler["javascript"]}
        self.assertIn(("main-js::main", "main-js::target"), js_edges)
        self.assertIn(("main-js::main", "lib-js::helper"), js_edges)
        self.assertIn(("main-js::leaf", "main-js::target"), js_edges)
        fallback = next(
            edge for edge in analysis.edges_by_handler["javascript"]
            if (edge["caller"], edge["callee"]) == ("main-js::main", "main-js::target")
        )
        self.assertEqual(
            fallback["span"],
            {"file": "main.js", "start_line": 1, "start_column": 0},
        )
        self.assertNotIn("main-js::main", analysis.covered_by_handler["javascript"])
        self.assertIn("main-js::assigned", analysis.covered_by_handler["javascript"])
        self.assertIn("app-ts::run", analysis.covered_by_handler["typescript"])
        self.assertEqual(analysis.unmapped, 0)

    def test_uses_call_site_spans_and_preserves_multiple_sites(self):
        extractor = CodeGraphExtractor(str(self.db))
        graph = {
            "files": ["main.js", "lib.js"],
            "functions": {
                "1": "0:1:1:5:2",
                "2": "0:10:1:12:2",
                "3": "1:20:1:22:2",
            },
            "calls": {
                "10": "0:3:5:3:15",
                "11": "0:3:20:3:28",
                "12": "0:4:3:4:12",
            },
            "fun2fun": [["1", "2"], ["1", "3"]],
            "call2fun": [["10", "2"], ["11", "3"], ["12", "2"]],
        }
        endpoints = {
            "1": ["main.js", 1, 0],
            "2": ["main.js", 10, 0],
            "3": ["lib.js", 20, 0],
        }
        analysis = jsts_jelly._analysis_from_graph(extractor, graph, endpoints)
        edges = analysis.edges_by_handler["javascript"]
        target_spans = sorted(
            (
                edge["span"]["file"],
                edge["span"]["start_line"],
                edge["span"]["start_column"],
            )
            for edge in edges
            if (edge["caller"], edge["callee"]) == ("main-js::main", "main-js::target")
        )
        helper_span = next(
            edge["span"]
            for edge in edges
            if (edge["caller"], edge["callee"]) == ("main-js::main", "lib-js::helper")
        )
        self.assertEqual(
            target_spans,
            [("main.js", 3, 4), ("main.js", 4, 2)],
        )
        self.assertEqual(
            helper_span,
            {"file": "main.js", "start_line": 3, "start_column": 19},
        )

    def test_preserves_self_recursive_edge(self):
        extractor = CodeGraphExtractor(str(self.db))
        graph = {
            "functions": {"1": "0:1:0:5:1"},
            "fun2fun": [["1", "1"]],
        }
        endpoints = {"1": ["main.js", 1, 0]}
        analysis = jsts_jelly._analysis_from_graph(extractor, graph, endpoints)
        js_edges = {(edge["caller"], edge["callee"])
                    for edge in analysis.edges_by_handler["javascript"]}
        self.assertIn(("main-js::main", "main-js::main"), js_edges)
        self.assertIn("main-js::main", analysis.covered_by_handler["javascript"])

    def test_disabled_jelly_returns_none(self):
        extractor = CodeGraphExtractor(str(self.db))
        with mock.patch.object(jsts_jelly, "_executable", return_value=None):
            self.assertIsNone(jsts_jelly.analyze(str(self.root), extractor))

    @unittest.skipUnless(
        jsts_jelly.shutil.which("jelly") and jsts_jelly.shutil.which("node"),
        "Jelly and Node.js are required for the integration test",
    )
    def test_real_jelly_maps_callback(self):
        source = (
            "function target() {}\n"
            "function dispatch(callback) { callback(); }\n"
            "function main() { dispatch(target); }\n"
            "main();\n"
        )
        (self.root / "main.js").write_text(source, encoding="utf-8")
        with sqlite3.connect(self.db) as connection:
            connection.execute("DELETE FROM nodes")
            _function(connection, "p1", "target", "main.js", "javascript", (1, 0), (1, 21))
            _function(connection, "p2", "dispatch", "main.js", "javascript", (2, 0), (2, 42))
            _function(connection, "p3", "main", "main.js", "javascript", (3, 0), (3, 35))
        extractor = CodeGraphExtractor(str(self.db))
        analysis = jsts_jelly.analyze(str(self.root), extractor)
        self.assertIsNotNone(analysis)
        pairs = {(edge["caller"], edge["callee"])
                 for edge in analysis.edges_by_handler["javascript"]}
        self.assertIn(("main-js::dispatch", "main-js::target"), pairs)
        self.assertIn(("main-js::main", "main-js::dispatch"), pairs)
        self.assertIn("main-js::main", analysis.covered_by_handler["javascript"])


if __name__ == "__main__":
    unittest.main()
