"""Unit tests for how reasoner() scopes the spec check of each code block."""

import json
import unittest
from unittest import mock

from src import prompts, reasoner

SPEC = "Pre-condition:\nx is an integer\n\nPost-condition:\nreturns x + 1, or 0 if x < 0"
BLOCKS = ["if x < 0 { return 0; }", "let y = x;", "y + 1"]
MATCH = {"verdict": "MATCH", "counterexample": None, "offending_statements": None, "reason": ""}
MISMATCH = {
    "verdict": "MISMATCH",
    "counterexample": "x = -1",
    "offending_statements": "return 0;",
    "reason": "wrong value",
}


class ReasonerBlockScopeTest(unittest.TestCase):
    def run_reasoner(self, verdict, all_bugs):
        """Run reasoner() on BLOCKS and return (result, spec-check messages)."""
        checks = []

        def fake_create(_client, _model, messages, trace_dir=None):
            if "generate the post-condition" in messages[0]["content"]:
                return json.dumps({"post_condition": "state"}), {}, None
            checks.append(messages)
            return json.dumps(verdict), {}, None

        with mock.patch.object(reasoner, "_split_into_blocks_braced", return_value=BLOCKS), \
                mock.patch.object(prompts, "_retry_create", fake_create), \
                mock.patch("src.llm_client._retry_create", fake_create):
            result = reasoner.reasoner("", SPEC, None, "rust", all_bugs=all_bugs)
        return result, checks

    def test_only_last_block_is_checked_for_full_coverage(self):
        for all_bugs in (False, True):
            with self.subTest(all_bugs=all_bugs):
                _, checks = self.run_reasoner(MATCH, all_bugs)
                # The middle block neither exits nor ends the function.
                self.assertEqual(len(checks), 2)
                (early_system, early_user), (last_system, last_user) = checks
                self.assertIn("INTERMEDIATE", early_system["content"])
                self.assertNotIn("Enumerate all", early_system["content"] + early_user["content"])
                self.assertNotIn("INTERMEDIATE", last_system["content"])
                self.assertIn("Enumerate all cases required by condition B", last_user["content"])

    def test_violation_on_early_exit_is_still_reported(self):
        result, checks = self.run_reasoner(MISMATCH, all_bugs=False)
        self.assertEqual(len(checks), 1)
        self.assertIn("Verification FAILED", result)

        result, checks = self.run_reasoner(MISMATCH, all_bugs=True)
        self.assertEqual(len(checks), 2)
        self.assertEqual(result["status"], "MISMATCH")


if __name__ == "__main__":
    unittest.main()
