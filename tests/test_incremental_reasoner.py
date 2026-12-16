"""Unit tests for incremental callee-name propagation."""

import unittest

from src.incremental_reasoner import _resolve_callee_fqns


class ResolveCalleeFqnsTest(unittest.TestCase):
    caller = "caller"

    def resolve(self, names, callees, aliases=None):
        return _resolve_callee_fqns(
            self.caller,
            names,
            {self.caller: callees},
            {callee: {self.caller: values} for callee, values in (aliases or {}).items()},
        )

    def test_rust_qualified_name(self):
        callee = "src::PrewriteMutation::check_lock"
        self.assertEqual(
            self.resolve(["PrewriteMutation::check_lock"], [callee]),
            {callee},
        )

    def test_cpp_qualified_name(self):
        callee = "src::Checker::on_kv"
        self.assertEqual(self.resolve(["Checker::on_kv"], [callee]), {callee})

    def test_dot_qualified_name(self):
        callee = "src::Class::method"
        self.assertEqual(self.resolve(["Class.method"], [callee]), {callee})

    def test_complete_fqn_and_component_suffix(self):
        callee = "project::src::Class::method"
        self.assertEqual(self.resolve([callee], [callee]), {callee})
        self.assertEqual(self.resolve(["src::Class::method"], [callee]), {callee})

    def test_bare_name_keeps_all_shared_targets(self):
        first = "a::Class::method"
        second = "b::Other::method"
        self.assertEqual(self.resolve([" METHOD "], [first, second]), {first, second})

    def test_trusted_alias(self):
        callee = "src::Generated::run"
        aliases = {callee: ["Hook::invoke"]}
        for name in ("Hook::invoke", "HOOK::INVOKE", "Hook.invoke"):
            with self.subTest(name=name):
                self.assertEqual(self.resolve([name], [callee], aliases), {callee})

    def test_alias_is_scoped_to_the_caller(self):
        callee = "src::Generated::run"
        aliases = {callee: {"other_caller": ["Hook::invoke"]}}
        self.assertEqual(
            _resolve_callee_fqns(self.caller, ["Hook.invoke"], {self.caller: [callee]}, aliases),
            set(),
        )

    def test_qualified_name_does_not_match_other_class(self):
        callee = "src::Right::method"
        self.assertEqual(self.resolve(["Wrong::method"], [callee]), set())
        self.assertEqual(self.resolve(["Wrong.method"], [callee]), set())
        other = "src::Wrong::method"
        self.assertEqual(self.resolve(["Right.method"], [other, callee]), {callee})


if __name__ == "__main__":
    unittest.main()
