"""Risk-driven unit tests for pure Domain layer: RFC 8785 JCS, Kahn O(V+E), Layer Purity."""
from __future__ import annotations

import ast
from pathlib import Path
import unittest

from matryoshka.domain.dag import (
    DAGNode,
    ExecutionGraph,
    NodeStatus,
    PlanStepSpec,
    validate_plan_steps,
)
from matryoshka.domain.errors import CanonicalizationError, PlanValidationError
from matryoshka.domain.jcs import canonicalize


class TestJCSCanonicalization(unittest.TestCase):
    """Risk: cross-language hash drift on floats, Unicode, key ordering, or invalid numbers."""

    def test_ecmascript_floats_and_utf16_key_order(self) -> None:
        raw = canonicalize(
            {
                "я": 3,
                "a": 2,
                "Z": 1,
                "nz": -0.0,
                "int_like": 42.0,
                "big": 1e21,
                "small": 1e-7,
            }
        )
        self.assertEqual(
            raw.decode("utf-8"),
            '{"Z":1,"a":2,"big":1e+21,"int_like":42,"nz":0,"small":1e-7,"я":3}',
        )

    def test_control_char_escaping_and_cyrillic(self) -> None:
        raw = canonicalize({"text": "Иван\nпочинил\t\"БД\"\\ok"})
        self.assertEqual(raw.decode("utf-8"), '{"text":"Иван\\nпочинил\\t\\"БД\\"\\\\ok"}')

    def test_rejects_nan_infinity_and_unsafe_int(self) -> None:
        with self.assertRaises(CanonicalizationError):
            canonicalize({"x": float("nan")})
        with self.assertRaises(CanonicalizationError):
            canonicalize({"x": float("inf")})
        with self.assertRaises(CanonicalizationError):
            canonicalize({"x": 2**53})


class TestKahnDAGValidation(unittest.TestCase):
    """Risk: LLM-generated plans causing infinite loops, deadlocks, or unknown worker dispatch."""

    def test_valid_diamond_dag_returns_topological_order(self) -> None:
        steps = [
            PlanStepSpec("n1", "diag", "shell_op", ()),
            PlanStepSpec("n2", "patch", "coder", ("n1",)),
            PlanStepSpec("n3", "docs", "coder", ("n1",)),
            PlanStepSpec("n4", "audit", "critic", ("n2", "n3")),
        ]
        order = validate_plan_steps(steps)
        self.assertEqual(order[0], "n1")
        self.assertEqual(order[-1], "n4")
        self.assertEqual(set(order), {"n1", "n2", "n3", "n4"})

    def test_rejects_cycle(self) -> None:
        steps = [
            PlanStepSpec("n1", "a", "coder", ("n2",)),
            PlanStepSpec("n2", "b", "coder", ("n1",)),
        ]
        with self.assertRaises(PlanValidationError) as ctx:
            validate_plan_steps(steps)
        self.assertEqual(ctx.exception.code, "cyclic_dependency")

    def test_rejects_self_loop(self) -> None:
        with self.assertRaises(PlanValidationError) as ctx:
            validate_plan_steps([PlanStepSpec("n1", "a", "coder", ("n1",))])
        self.assertEqual(ctx.exception.code, "cyclic_dependency")

    def test_rejects_empty_duplicate_depth_unknown_worker_and_missing_dep(self) -> None:
        with self.assertRaises(PlanValidationError) as ctx:
            validate_plan_steps([])
        self.assertEqual(ctx.exception.code, "empty_plan")

        with self.assertRaises(PlanValidationError) as ctx:
            validate_plan_steps([PlanStepSpec(f"n{i}", "t", "coder") for i in range(21)])
        self.assertEqual(ctx.exception.code, "max_depth_exceeded")

        with self.assertRaises(PlanValidationError) as ctx:
            validate_plan_steps([PlanStepSpec("n1", "a", "coder"), PlanStepSpec("n1", "b", "coder")])
        self.assertEqual(ctx.exception.code, "duplicate_step_id")

        with self.assertRaises(PlanValidationError) as ctx:
            validate_plan_steps([PlanStepSpec("n1", "a", "rogue_worker")])
        self.assertEqual(ctx.exception.code, "unknown_worker")

        with self.assertRaises(PlanValidationError) as ctx:
            validate_plan_steps([PlanStepSpec("n1", "a", "coder", ("n99",))])
        self.assertEqual(ctx.exception.code, "missing_dependency")

    def test_upstream_context_data_flow(self) -> None:
        g = ExecutionGraph()
        n1 = DAGNode("n1", "diag", "shell_op", status=NodeStatus.SUCCESS, output={"root": "pool"}, artifact_digests=["a" * 64])
        n2 = DAGNode("n2", "patch", "coder", depends_on=["n1"])
        g.add_node(n1)
        g.add_node(n2)
        ctx = g.upstream_context("n2")
        self.assertIn("n1", ctx)
        self.assertEqual(ctx["n1"]["output"], {"root": "pool"})
        self.assertEqual(ctx["n1"]["artifact_digests"], ["a" * 64])


class TestDomainLayerPurity(unittest.TestCase):
    """Risk: Infrastructure/ORM/network leakage into pure Domain layer (v6 §7.6 / §12)."""

    def test_domain_has_zero_infra_imports(self) -> None:
        forbidden = {"sqlite3", "redis", "httpx", "grpc", "fastapi", "os"}
        domain_dir = Path(__file__).resolve().parents[1] / "src" / "matryoshka" / "domain"
        for py_file in domain_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden, f"{py_file.name} imported forbidden {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, forbidden, f"{py_file.name} imported forbidden {top}")


if __name__ == "__main__":
    unittest.main()
