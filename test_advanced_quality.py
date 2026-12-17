# ---
# title: test_advanced_quality.py
# description: Architectural Fitness Functions(FF-01~07·FF-05 복합 축약어·PEP 562 지연 임포트) + Round 1~3 결함 회귀 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 단위·속성 테스트만으로 탐지할 수 없는 아키텍처 결합도 침식(FF-01~FF-07), L0/L1 순수 경계 누수,
#   PEP 562 지연 파사드 격리, AST 중첩 측정 오차(off-by-one), FF-05 복합 축약어·1글자 식별자 우회,
#   그리고 Round 1(18건)·Round 2(16건)·Round 3(8건) 독립 검증 결함의 재발을 자동 게이트로 영구 차단한다.
#   참고 도서: 소프트웨어 아키텍처 The Hard Parts (Fitness Function·Connascence·Ce/Ca 통제),
#   리팩터링 2판 (Extract Module·Facade·Introduce Parameter Object·Decompose Conditional),
#   읽기 쉬운 코드 Ch.2-5 (명확한 이름·정확한 주석), Code Complete 2 Ch.7·8·11·19·32,
#   클린 소프트웨어 Ch.8·11·20 (SRP·DIP·SDP), 만들면서 배우는 클린 아키텍처 Ch.2~4, 오브젝트 Ch.4·6.
#   참고 표준: ISO/IEC 25010:2023 (Maintainability·Security·Reliability), ISO/IEC/IEEE 42010:2022,
#   PEP 8, PEP 257, PEP 484, PEP 562, MITRE CWE-200, NIST SP 800-218 SSDF PW.4, POSIX.1-2024,
#   source-header decision-1, dev-toolchain decision-26.
# [동작] 진입점·collector/ 전체·test_*.py 전체에 대해 Tarjan SCC 순환탐지, L0/L1 무I/O·무Path.home() 검사,
#   지연 임포트 서브프로세스 검증, FF-01~07(함수 길이<=65·파라미터<=7·실중첩<=3·CC<=12·FF-05 복합 축약어·Ce<=12·imports<=15)
#   게이트와 Round 1~3 회귀 시나리오를 실행한다.
# [확인] python3 -B -m unittest -v test_advanced_quality.py, /usr/bin/python3 -B -m unittest test_advanced_quality.py,
#   arch-fitness.py --strict, ruff check, source-header lint --strict로 검증한다.
# [한계] 변이·상태·변성·차분·장애·동시성 테스트는 각각 test_mutation_quality.py, test_behavioral_quality.py,
#   test_differential_quality.py, test_resilience_quality.py로 단일 책임 분리되어 함께 실행된다.
from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import adapters, cli, domain, models, pipeline

ENTRYPOINT_PATH = REPO_ROOT / "central-docs-collector.py"
L0_KERNEL_MODULES = {
    "collector.paths",
    "collector.config",
    "collector.hierarchy_specs",
    "collector.models",
}
L1_PURE_MODULES = {
    "collector.buckets",
    "collector.classifier",
    "collector.dedup",
    "collector.domain",
    "collector.markdown",
    "collector.redaction",
    "collector.text_utils",
    "collector.trajectory_formatter",
}
FORBIDDEN_PURE_IO_MODULES = {
    "argparse",
    "fcntl",
    "os",
    "plistlib",
    "shutil",
    "signal",
    "sqlite3",
    "subprocess",
    "tempfile",
}
_COMPOUND_BLOCKS = (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)
_FF05_ARCH_FITNESS_TOKENS = frozenset({
    "res", "tmp", "fn", "fp", "dp", "st", "ev", "rec", "hdr", "sz", "val", "cfg",
    "ctx", "ws", "rc", "idx", "cnt", "buf", "pos", "off", "kdir", "sdir", "tok",
    "dlen", "elen", "excl", "chk", "pgroup", "cmd", "proc",
})
_FF05_FORBIDDEN_TOKENS = _FF05_ARCH_FITNESS_TOKENS | frozenset({
    "fd", "tb", "disp", "asst", "agy", "decs", "lyr", "ename",
    "hist", "traj", "sig", "enc", "ext", "conn", "cat", "sid", "prev",
})
_FF05_LEGACY_ALLOWLIST = frozenset({"prev_managed_flat_names"})


def _collect_ff05_identifiers(tree: ast.AST) -> list[tuple[int, str]]:
    """AST 선언부(함수·파라미터·할당·예외·import 별칭)의 (줄번호, 식별자)를 수집한다."""
    declared: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            declared.append((node.lineno, node.name))
            all_args = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
            declared.extend((arg.lineno, arg.arg) for arg in all_args)
            if node.args.vararg:
                declared.append((node.args.vararg.lineno, node.args.vararg.arg))
            if node.args.kwarg:
                declared.append((node.args.kwarg.lineno, node.args.kwarg.arg))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            declared.append((node.lineno, node.id))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            declared.append((node.lineno, node.name))
        elif isinstance(node, ast.alias) and node.asname:
            declared.append((getattr(node, "lineno", 1), node.asname))
    return declared


def _is_ff05_violation(identifier: str) -> bool:
    """식별자가 단일 글자 또는 금지된 축약 서브토큰을 포함하는지 판정한다."""
    if (identifier.startswith("__") and identifier.endswith("__")) or identifier in _FF05_LEGACY_ALLOWLIST:
        return False
    stripped = identifier.strip("_")
    if not stripped:
        return False
    if len(stripped) == 1 and stripped.isalpha():
        return True
    return any(token.lower() in _FF05_FORBIDDEN_TOKENS for token in stripped.split("_") if token)


def _module_name_for_path(file_path: Path) -> str:
    """저장소 상대 경로를 Python 점(.) 모듈명으로 변환한다."""
    relative = file_path.relative_to(REPO_ROOT).with_suffix("")
    parts = relative.parts[:-1] if relative.name == "__init__" else relative.parts
    return ".".join(parts)


def _max_block_depth(statements: list[ast.stmt], current_depth: int) -> int:
    """문장 리스트의 최대 실제 중첩 깊이를 각 문장 단위로 재귀 계산한다."""
    deepest = current_depth
    for statement in statements:
        deepest = max(deepest, _statement_nesting_depth(statement, current_depth))
    return deepest


def _statement_nesting_depth(statement: ast.stmt, current_depth: int) -> int:  # ---- 1
    """단일 문장의 실제 중첩 깊이를 계산한다(if/elif 평탄화, 복합문 직접 카운트)."""
    if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return current_depth
    if isinstance(statement, ast.If):
        branch_depth = current_depth + 1
        deepest = _max_block_depth(statement.body, branch_depth)
        orelse = statement.orelse
        while len(orelse) == 1 and isinstance(orelse[0], ast.If):
            elif_node = orelse[0]
            deepest = max(deepest, _max_block_depth(elif_node.body, branch_depth))
            orelse = elif_node.orelse
        return max(deepest, _max_block_depth(orelse, branch_depth))
    if isinstance(statement, _COMPOUND_BLOCKS):
        inner_depth = current_depth + 1
        deepest = _max_block_depth(statement.body, inner_depth)
        deepest = max(deepest, _max_block_depth(getattr(statement, "orelse", []), inner_depth))
        for handler in getattr(statement, "handlers", []):
            deepest = max(deepest, _max_block_depth(handler.body, inner_depth))
        return max(deepest, _max_block_depth(getattr(statement, "finalbody", []), inner_depth))
    return current_depth


def _compute_real_nesting_depth(func_node: ast.AST) -> int:
    """함수 본문의 실제 제어문 중첩 깊이를 반환한다(quality_gates/fitness.py 동치)."""
    body = getattr(func_node, "body", None)
    if not isinstance(body, list):
        return 0
    return _max_block_depth(body, 0)


def _compute_mccabe_complexity(func_node: ast.AST) -> int:
    """단일 함수의 McCabe 순환 복잡도를 계산한다(중첩 함수·클래스 제외)."""
    complexity = 1
    stack = list(getattr(func_node, "body", []))
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(current, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            complexity += 1
        elif isinstance(current, ast.BoolOp):
            complexity += max(0, len(current.values) - 1)
        elif isinstance(current, ast.comprehension):
            complexity += 1 + len(current.ifs)
        stack.extend(ast.iter_child_nodes(current))
    return complexity


def _record_import_from(node: ast.ImportFrom, internal_deps: set[str], top_imports: set[str]) -> None:
    if not node.module or node.module == "__future__":
        return
    top_imports.add(node.module.split(".")[0])
    if node.module == "collector":
        for alias in node.names:
            internal_deps.add(f"collector.{alias.name}")
    elif node.module.startswith("collector"):
        internal_deps.add(node.module)


def _collect_type_checking_node_ids(tree: ast.AST) -> set[int]:
    type_checking_nodes: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
            type_checking_nodes.update(id(child) for child in ast.walk(node))
    return type_checking_nodes


def _record_import_aliases(node: ast.Import, internal_deps: set[str], top_imports: set[str]) -> None:
    for alias in node.names:
        top_imports.add(alias.name.split(".")[0])
        if alias.name.startswith("collector"):
            internal_deps.add(alias.name)


def _collect_internal_dependencies(tree: ast.AST) -> tuple[set[str], set[str]]:
    """AST에서 내부 collector.* 의존 집합과 최상위 임포트 모듈 집합을 추출한다(TYPE_CHECKING 제외)."""
    internal_deps: set[str] = set()
    top_imports: set[str] = set()
    type_checking_nodes = _collect_type_checking_node_ids(tree)
    for node in ast.walk(tree):
        if id(node) in type_checking_nodes:
            continue
        if isinstance(node, ast.Import):
            _record_import_aliases(node, internal_deps, top_imports)
        elif isinstance(node, ast.ImportFrom):
            _record_import_from(node, internal_deps, top_imports)
    return internal_deps, top_imports


def _has_path_home_call(tree: ast.AST) -> bool:
    """AST에 Path.home() 호출이 존재하는지 검사한다."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "home":
            return True
    return False


def _find_tarjan_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Tarjan SCC 알고리즘으로 방향 그래프의 모든 순환 컴포넌트를 반환한다."""
    counter = [0]
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    cycles: list[list[str]] = []

    def strongconnect(vertex: str) -> None:
        indices[vertex] = lowlink[vertex] = counter[0]
        counter[0] += 1
        stack.append(vertex)
        on_stack.add(vertex)
        for neighbor in sorted(graph.get(vertex, set())):
            if neighbor not in graph:
                continue
            if neighbor not in indices:
                strongconnect(neighbor)
                lowlink[vertex] = min(lowlink[vertex], lowlink[neighbor])
            elif neighbor in on_stack:
                lowlink[vertex] = min(lowlink[vertex], indices[neighbor])
        if lowlink[vertex] == indices[vertex]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == vertex:
                    break
            if len(component) > 1 or vertex in graph.get(vertex, set()):
                cycles.append(component)

    for vertex in sorted(graph):
        if vertex not in indices:
            strongconnect(vertex)
    return cycles


def _create_sample_workspace(workspace_root: Path) -> None:
    (workspace_root / "alpha-app").mkdir(parents=True, exist_ok=True)
    (workspace_root / "alpha-app" / "CLAUDE.md").write_text("# Alpha Rules\nAlways test.\n", encoding="utf-8")
    (workspace_root / "alpha-app" / "AGENTS.md").write_text("# Alpha Agents\nUse DAG.\n", encoding="utf-8")
    dec_dir = workspace_root / "alpha-app" / "decisions"
    dec_dir.mkdir(parents=True, exist_ok=True)
    (dec_dir / "decision-1-아키텍처.md").write_text("# Decision 1\nClean layers.\n", encoding="utf-8")


def _load_entrypoint_facade(module_name: str) -> object:
    spec = importlib.util.spec_from_file_location(module_name, ENTRYPOINT_PATH)
    assert spec is not None and spec.loader is not None
    facade_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(facade_mod)
    return facade_mod


# ==============================================================================
# 1. Architectural Fitness Functions (FF-01 ~ FF-07 + PEP 562 Lazy Isolation)
# ==============================================================================


class TestArchitecturalFitnessFunctions(unittest.TestCase):  # ---- 2
    """모듈 경계·DAG 비순환·지연 임포트·함수 한도·CC·팬아웃·Py3.9 무외부의존성 피트니스 게이트."""

    def _production_files(self) -> list[Path]:
        return [ENTRYPOINT_PATH] + sorted((REPO_ROOT / "collector").rglob("*.py"))

    def _all_test_files(self) -> list[Path]:
        return sorted(REPO_ROOT.glob("test_*.py"))

    def test_ast_nesting_walker_catches_deep_compound_inside_if(self) -> None:
        synthetic_5 = ast.parse(
            "def f(a, xs):\n"
            "    if a:\n"
            "        for x in xs:\n"
            "            if x:\n"
            "                for y in xs:\n"
            "                    if y:\n"
            "                        return 1\n"
        ).body[0]
        synthetic_4 = ast.parse(
            "def g(a, xs, ctx_mgr):\n"
            "    if a:\n"
            "        for x in xs:\n"
            "            with ctx_mgr:\n"
            "                if x:\n"
            "                    return 1\n"
        ).body[0]
        self.assertEqual(_compute_real_nesting_depth(synthetic_5), 5)
        self.assertEqual(_compute_real_nesting_depth(synthetic_4), 4)

    def test_dag_acyclic_zero_circular_imports(self) -> None:
        graph: dict[str, set[str]] = {}
        for file_path in self._production_files():
            tree = ast.parse(file_path.read_text(encoding="utf-8"), str(file_path))
            deps, _ = _collect_internal_dependencies(tree)
            graph[_module_name_for_path(file_path)] = deps
        cycles = _find_tarjan_cycles(graph)
        self.assertEqual(cycles, [], f"순환 import 발견: {cycles}")

    def test_layer_boundaries_l0_and_l1_pure_domain_zero_io(self) -> None:
        violations: list[str] = []
        for file_path in self._production_files():
            mod_name = _module_name_for_path(file_path)
            tree = ast.parse(file_path.read_text(encoding="utf-8"), str(file_path))
            internal_deps, top_imports = _collect_internal_dependencies(tree)
            if mod_name in L0_KERNEL_MODULES:
                if internal_deps:
                    violations.append(f"L0 {mod_name} imports internal {sorted(internal_deps)}")
                if top_imports & FORBIDDEN_PURE_IO_MODULES:
                    violations.append(f"L0 {mod_name} imports IO {sorted(top_imports & FORBIDDEN_PURE_IO_MODULES)}")
                if _has_path_home_call(tree):
                    violations.append(f"L0 {mod_name} calls Path.home()")
            if mod_name in L1_PURE_MODULES:
                if top_imports & FORBIDDEN_PURE_IO_MODULES:
                    violations.append(f"L1 {mod_name} imports IO {sorted(top_imports & FORBIDDEN_PURE_IO_MODULES)}")
                if _has_path_home_call(tree):
                    violations.append(f"L1 {mod_name} calls Path.home()")
                upper_deps = internal_deps - L0_KERNEL_MODULES - L1_PURE_MODULES
                if upper_deps:
                    violations.append(f"L1 {mod_name} imports upper layers {sorted(upper_deps)}")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_lazy_package_facade_l0_l1_import_isolation(self) -> None:
        allowed_pure = {"collector"} | L0_KERNEL_MODULES | L1_PURE_MODULES
        baseline_code = "import sys, pathlib; print('\\n'.join(sorted(sys.modules)))"
        baseline_mods = set(subprocess.check_output([sys.executable, "-B", "-c", baseline_code], text=True).splitlines())
        for target_mod in ("collector.models", "collector.config", "collector.paths", "collector.redaction"):
            probe_code = (
                f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); "
                f"import {target_mod}; print('\\n'.join(sorted(sys.modules)))"
            )
            loaded = set(subprocess.check_output([sys.executable, "-B", "-c", probe_code], text=True).splitlines())
            collector_loaded = {name for name in loaded if name == "collector" or name.startswith("collector.")}
            upper_leaked = sorted(collector_loaded - allowed_pure)
            self.assertEqual(upper_leaked, [], f"{target_mod} eagerly loaded upper modules: {upper_leaked}")
            io_delta = sorted((loaded - baseline_mods) & FORBIDDEN_PURE_IO_MODULES)
            self.assertEqual(io_delta, [], f"{target_mod} loaded IO stdlib beyond pathlib: {io_delta}")

        lazy_probe = (
            f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); import collector; "
            "assert collector.CollectCommand and collector.RuntimeContext and collector.ExclusiveFileLock; "
            "assert collector.build_arg_parser and collector.run_cli and 'CollectCommand' in dir(collector)"
        )
        completed = subprocess.run([sys.executable, "-B", "-c", lazy_probe], capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_function_length_params_and_nesting_limits(self) -> None:
        checked_files = self._production_files() + self._all_test_files()
        violations: list[str] = []
        for file_path in checked_files:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), str(file_path))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                func_len = (node.end_lineno or node.lineno) - node.lineno + 1
                args = node.args
                param_count = len(args.posonlyargs) + len(args.args) + len(args.kwonlyargs) + int(args.vararg is not None) + int(args.kwarg is not None)
                if args.args and args.args[0].arg in ("self", "cls"):
                    param_count -= 1
                depth = _compute_real_nesting_depth(node)
                mccabe = _compute_mccabe_complexity(node)
                if func_len > 65:
                    violations.append(f"FUNC_LEN {file_path.name}:{node.name}={func_len}>65")
                if param_count > 7:
                    violations.append(f"PARAMS {file_path.name}:{node.name}={param_count}>7")
                if depth > 3:
                    violations.append(f"DEPTH {file_path.name}:{node.name}={depth}>3")
                if mccabe > 12:
                    violations.append(f"CC {file_path.name}:{node.name}={mccabe}>12")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_module_size_and_efferent_coupling_limits(self) -> None:
        violations: list[str] = []
        for file_path in self._production_files():
            lines = file_path.read_text(encoding="utf-8").splitlines()
            if len(lines) > 450:
                violations.append(f"FILE_LEN {file_path.relative_to(REPO_ROOT)}={len(lines)}>450")
            tree = ast.parse("\n".join(lines), str(file_path))
            internal_deps, top_imports = _collect_internal_dependencies(tree)
            if len(internal_deps) > 12:
                violations.append(f"FAN_OUT {file_path.relative_to(REPO_ROOT)} Ce={len(internal_deps)}>12")
            if len(top_imports) > 15:
                violations.append(f"IMPORTS {file_path.relative_to(REPO_ROOT)} imports={len(top_imports)}>15")
        for test_file in self._all_test_files():
            tree = ast.parse(test_file.read_text(encoding="utf-8"), str(test_file))
            internal_deps, top_imports = _collect_internal_dependencies(tree)
            if len(internal_deps) > 12:
                violations.append(f"FAN_OUT {test_file.name} Ce={len(internal_deps)}>12")
            if len(top_imports) > 15:
                violations.append(f"IMPORTS {test_file.name} imports={len(top_imports)}>15")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_python39_stdlib_only_compatibility(self) -> None:
        stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
        prod_set = set(self._production_files())
        checked_files = sorted(prod_set | set(self._all_test_files()))
        violations: list[str] = []
        for file_path in checked_files:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), str(file_path))
            _, top_imports = _collect_internal_dependencies(tree)
            if file_path in prod_set and stdlib_names:
                external = top_imports - stdlib_names - {"collector"}
                if external:
                    violations.append(f"EXT_DEP {file_path.name}: {sorted(external)}")
            self._check_py39_ast_compat(file_path, tree, violations)
        self.assertEqual(violations, [], "\n".join(violations))

    def _check_py39_ast_compat(self, file_path: Path, tree: ast.AST, violations: list[str]) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "datetime":
                if any(alias.name == "UTC" for alias in node.names):
                    violations.append(f"PY311_UTC {file_path.name}")
            elif isinstance(node, ast.Call) and any(kw.arg == "slots" for kw in node.keywords):
                violations.append(f"PY310_SLOTS {file_path.name}")

    def test_ff05_naming_and_compound_abbreviation_gate(self) -> None:
        """FF-05: 프로덕션 전 모듈 및 테스트 스위트에서 금지된 축약어 식별자 유입을 차단한다."""
        violations: list[str] = []
        for file_path in self._production_files():
            relative_path = file_path.relative_to(REPO_ROOT).as_posix()
            tree = ast.parse(file_path.read_text(encoding="utf-8"), relative_path)
            for lineno, identifier in _collect_ff05_identifiers(tree):
                if _is_ff05_violation(identifier):
                    violations.append(f"FF-05 {relative_path}:{lineno} '{identifier}'")
        for test_file in self._all_test_files():
            relative_path = test_file.relative_to(REPO_ROOT).as_posix()
            tree = ast.parse(test_file.read_text(encoding="utf-8"), relative_path)
            for lineno, identifier in _collect_ff05_identifiers(tree):
                tokens = [token.lower() for token in identifier.strip("_").split("_") if token]
                if any(token in _FF05_ARCH_FITNESS_TOKENS for token in tokens):
                    violations.append(f"FF-05 {relative_path}:{lineno} '{identifier}'")
        self.assertEqual(violations, [], "\n".join(violations))


# ==============================================================================
# 2. Round 1 Defect Regressions (18 Root-Cause Verification Fixes)
# ==============================================================================


class TestRound1DefectRegressions(unittest.TestCase):
    """Round 1 독립 검증 에이전트가 보고한 18건 근본 결함의 전수 회귀 검증."""

    def test_r1_sibling_gardenning_workspace_collected_zero_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "home"
            workspace_dir, garden, target = home / "githubs", home / "github-gardenning", home / "central-docs"
            (workspace_dir / "proj-a").mkdir(parents=True)
            (workspace_dir / "proj-a" / "CLAUDE.md").write_text("# Proj A\n", encoding="utf-8")
            (garden / "garden-repo" / "decisions").mkdir(parents=True)
            (garden / "garden-repo" / "CLAUDE.md").write_text("# Garden CLAUDE\n", encoding="utf-8")
            (garden / "garden-repo" / "decisions" / "decision-1.md").write_text("# Garden ADR\n", encoding="utf-8")

            runtime_context = adapters.runtime.RuntimeContext(home_dir=home)
            items, _, _, manifest_path = pipeline.CollectCommand(
                workspace_dir, target, options=models.CollectOptions(include_global=False, sanitize=True),
                runtime_context=runtime_context,
            ).execute()
            collected_rels = {item.display_rel_path for item in items}
            self.assertEqual(len(items), 3)
            self.assertIn("github-gardenning/garden-repo/CLAUDE.md", collected_rels)
            self.assertIn("github-gardenning/garden-repo/decisions/decision-1.md", collected_rels)
            self.assertEqual(json.loads(manifest_path.read_text(encoding="utf-8"))["audit_warnings"], [])

    def test_r1_symlinked_ancestor_global_escape_and_blocked_secret(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            home = root / "home"
            workspace_dir, target = home / "githubs", home / "central-docs"
            (workspace_dir / "app").mkdir(parents=True)
            (workspace_dir / "app" / "CLAUDE.md").write_text("# App\n", encoding="utf-8")
            outside = root / "outside_secrets"
            outside.mkdir()
            (outside / "leaked_plan.md").write_text("# LEAKED EXTERNAL PLAN\n", encoding="utf-8")
            bak_dir = root / "secret.bak"
            bak_dir.mkdir()
            (bak_dir / "note.md").write_text("# SECRET BAK\n", encoding="utf-8")

            claude_home = home / ".claude"
            (claude_home / "hooks-logs").mkdir(parents=True)
            (claude_home / "plans").symlink_to(outside)
            (claude_home / "hooks-logs" / "standup").symlink_to(bak_dir)
            self.assertTrue(adapters.path_security.is_symlink_escaping_root(claude_home / "plans" / "leaked_plan.md", claude_home))
            self.assertTrue(adapters.path_security.is_secret_or_blocked_with_symlink(claude_home / "hooks-logs" / "standup" / "note.md"))

            runtime_context = adapters.runtime.RuntimeContext(home_dir=home)
            items, _, _, _ = pipeline.CollectCommand(
                workspace_dir, target, options=models.CollectOptions(include_global=True, sanitize=False),
                runtime_context=runtime_context,
            ).execute()
            self.assertFalse(any("leaked_plan" in item.flat_filename or "note.md" in item.flat_filename for item in items))

    def test_r1_non_http_credential_urls_and_utf32_utf16_nobom_redaction(self) -> None:
        urls = [
            "postgres://admin:SuperSecretPass99@localhost:5432/prod",
            "postgresql://admin:SuperSecretPass99@db:5432/prod",
            "redis://:SuperSecretPass99@redis:6379/0",
            "mysql://root:MyDbSecret123@db.local:3306/app",
            "amqp://user:RabbitSecret456@broker/vhost",
            "mongodb+srv://ops:MongoSecret789@cluster.example.net/db",
        ]
        for url in urls:
            cleaned = domain.redaction.sanitize_public_text(url)
            self.assertIn("[REDACTED_AUTH]@", cleaned, f"URL auth leaked: {url}")
            self.assertNotIn("Secret", cleaned)
            self.assertEqual(cleaned, domain.redaction.sanitize_public_text(cleaned))

        secret = "sk-ant-api03-1234567890abcdef1234567890abcdef"
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            payloads = (
                ("u32_le.md", f"# U32\nkey={secret}\n".encode("utf-32")),
                ("u32_be.md", b"\x00\x00\xfe\xff" + f"# U32BE\nkey={secret}\n".encode("utf-32-be")),
                ("u16_le_nobom.md", f"# U16LE\nkey={secret}\n".encode("utf-16-le")),
                ("u16_be_nobom.md", f"# U16BE\nkey={secret}\n".encode("utf-16-be")),
                ("u16_ko_nobom.md", f"한글키={secret}\n".encode("utf-16-le")),
            )
            for fname, raw_bytes in payloads:
                src, dst = root / fname, root / f"out_{fname}"
                src.write_bytes(raw_bytes)
                stats: dict[str, int] = {}
                adapters.filesystem.sanitize_collected_file(src, dst, custom_rules=[], stats=stats)
                self.assertNotIn(secret.encode("ascii"), dst.read_bytes(), f"secret leaked in {fname}")
                self.assertGreaterEqual(stats.get("API_SECRET", 0), 1, f"missing stats for {fname}")

    def test_r1_ssh_keys_and_secret_dirs_blocked_including_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            ssh_key = root / ".ssh" / "id_rsa"
            ssh_key.parent.mkdir(parents=True)
            ssh_key.write_text("PRIVATE KEY CONTENT", encoding="utf-8")
            link = root / "note.md"
            link.symlink_to(ssh_key)
            self.assertTrue(adapters.path_security.is_secret_or_blocked_with_symlink(link))
            self.assertTrue(domain.redaction.is_secret_or_blocked_path(Path("/Users/someone/.ssh/id_rsa")))
            self.assertTrue(domain.redaction.is_secret_or_blocked_path(Path("/Users/someone/.ssh/id_ed25519")))

            workspace_dir = root / "workspace"
            hook_key = workspace_dir / "proj" / "hooks" / "id_rsa"
            hook_key.parent.mkdir(parents=True)
            hook_key.write_text("PRIVATE KEY CONTENT", encoding="utf-8")
            self.assertIsNone(adapters.scanners.classify_workspace_file(hook_key, workspace_dir))

    def test_r1_corrupt_non_utf8_target_and_hardlink_baseexception(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            corrupt_bytes = b"\xff\xfe\x80\x81invalid utf8"
            index_path = root / "INDEX.md"
            index_path.write_bytes(corrupt_bytes)
            self.assertTrue(adapters.filesystem.write_text_atomic_if_changed(index_path, "# fresh\n"))
            self.assertEqual(index_path.read_text(encoding="utf-8"), "# fresh\n")

            workspace_dir, target = root / "workspace", root / "target"
            workspace_dir.mkdir()
            target.mkdir()
            (target / "COVERAGE_AUDIT.md").write_bytes(corrupt_bytes)
            snap = models.AuditSnapshot(
                target_dir=target, workspace_root=workspace_dir, items=[], prompt_count=0,
                preserved_prompt_count=0, commits_by_repo={}, previous_stats={},
                include_global=False, preserve_if_unchanged=True,
            )
            audit_path, _ = adapters.writers.write_coverage_audit_markdown(snap)
            self.assertIn("COVERAGE_AUDIT", audit_path.read_text(encoding="utf-8"))

            src, dst = root / "src.txt", root / "dst.txt"
            src.write_text("data", encoding="utf-8")
            with mock.patch("os.replace", side_effect=SystemExit(143)), self.assertRaises(SystemExit):
                adapters.filesystem.atomic_hardlink_or_copy(src, dst)
            self.assertEqual(list(root.glob(".cdc_tmp_lnk_*")), [])

    def test_r1_nan_inf_sort_ts_dedup_and_jsonl_loading(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            prompts_path = root / "prompts.jsonl"
            prompts_path.write_text(
                '{"timestamp_iso":"unknown","sort_ts":NaN,"tool":"Claude Code","channel":"history.jsonl","project":"p","session_id":"s1","source_path":"/x","prompt_text":"dup me"}\n'
                '{"timestamp_iso":"2026-10-01 00:01:40","sort_ts":100.0,"tool":"Claude Code","channel":"history.jsonl","project":"p","session_id":"s1","source_path":"/x","prompt_text":"dup me"}\n',
                encoding="utf-8",
            )
            loaded = adapters.extractors.load_existing_prompt_records(prompts_path)
            self.assertTrue(all(math.isfinite(item.sort_ts) for item in loaded))
            self.assertEqual(len(domain.dedup.merge_and_deduplicate_prompt_records(loaded, loaded)), 2)

            direct_nan = models.PromptRecord("unknown", float("nan"), "Claude Code", "history.jsonl", "p", "s1", "/x", "dup me")
            direct_ok = models.PromptRecord("2026-10-01 00:01:40", 100.0, "Claude Code", "history.jsonl", "p", "s1", "/x", "dup me")
            merged_direct = domain.dedup.merge_and_deduplicate_prompt_records([direct_nan, direct_ok], [direct_nan, direct_ok])
            self.assertEqual(len(merged_direct), 2)
            self.assertTrue(all(math.isfinite(item.sort_ts) for item in merged_direct))

            traj_dir = root / "traj"
            traj_dir.mkdir()
            (traj_dir / "s1.jsonl").write_text(
                '{"session_id":"s1","step_index":0,"timestamp_iso":"unknown","sort_ts":Infinity,"tool":"Claude Code","project":"p","role":"user","tool_name":"","content":"hi","source_path":"/x"}\n',
                encoding="utf-8",
            )
            self.assertEqual(adapters.extractors.load_existing_trajectory_events(traj_dir)["s1"][0].sort_ts, 0.0)

    def test_r1_cli_posix_double_dash_and_error_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "target"
            _create_sample_workspace(workspace_dir)
            regular_file = root / "not_a_dir.txt"
            regular_file.write_text("file", encoding="utf-8")

            double_dash_run = subprocess.run([sys.executable, "-B", str(ENTRYPOINT_PATH), "--skip-test", "--no-global", "-w", str(workspace_dir), "-t", str(target), "--"], capture_output=True, text=True, check=False)
            self.assertEqual(double_dash_run.returncode, 0, double_dash_run.stderr)
            bad_double_dash_run = subprocess.run([sys.executable, "-B", str(ENTRYPOINT_PATH), "--skip-test", "--no-global", "--", "unexpected"], capture_output=True, text=True, check=False)
            self.assertEqual(bad_double_dash_run.returncode, 2)
            file_target_run = subprocess.run([sys.executable, "-B", str(ENTRYPOINT_PATH), "--skip-test", "--no-global", "-w", str(workspace_dir), "-t", str(regular_file)], capture_output=True, text=True, check=False)
            self.assertEqual(file_target_run.returncode, 2)
            self.assertNotIn("Traceback", file_target_run.stderr)
            interval_run = subprocess.run([sys.executable, "-B", str(ENTRYPOINT_PATH), "--install-launchd", "--launchd-interval", "10"], capture_output=True, text=True, check=False)
            self.assertEqual(interval_run.returncode, 2)

            empty_tg = root / "empty_tg"
            empty_tg.mkdir()
            find_run = subprocess.run([sys.executable, "-B", str(ENTRYPOINT_PATH), "-t", str(empty_tg), "-f", "hello"], capture_output=True, text=True, check=False)
            self.assertEqual(find_run.returncode, 1)
            self.assertEqual(find_run.stdout, "")
            self.assertIn("MANIFEST.json", find_run.stderr)

    def test_r1_cli_test_no_fallthrough_and_runtime_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "target"
            workspace_dir.mkdir()
            calls: list[str] = []
            hooks = cli.CliActionHooks(
                run_self_tests=lambda verbose: calls.append(f"test:{verbose}"),
                install_launchd_agent=lambda **kw: (_ for _ in ()).throw(RuntimeError("darwin only")),
                uninstall_launchd_agent=lambda: False,
                print_launchd_status=lambda: 0,
                run_keyword_search=lambda t_dir, kw: 0,
                collect_all=lambda **kw: (calls.append("collect"), ([], 0, target / "INDEX.md", target / "MANIFEST.json"))[1],
            )
            cli.run_cli(["--test", "--skip-test", "--no-global", "-w", str(workspace_dir), "-t", str(target)], hooks=hooks)
            self.assertEqual(calls, ["test:True"])

            stderr_buffer = io.StringIO()
            with contextlib.redirect_stderr(stderr_buffer), self.assertRaises(SystemExit) as cm_err:
                cli.run_cli(["--install-launchd"], hooks=hooks)
            self.assertEqual(cm_err.exception.code, 1)
            self.assertIn("darwin only", stderr_buffer.getvalue())

    def test_r1_unsanitized_commits_bucket_and_ports_facade_bridges(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "target"
            workspace_dir.mkdir()
            target.mkdir()
            commits = {
                "../evil_bucket": [models.GitCommitRecord(
                    hash="abc1234", date="2026-10-01 10:00", author="dev", signature_status="N",
                    signer="-", subject="init", trailers="", repo_path=str(workspace_dir / "evil"),
                )]
            }
            _, decisions_index_path = adapters.writers.write_by_repo_structure_and_decisions_index(target, workspace_dir, [], [], commits_by_repo=commits)
            self.assertEqual(domain.buckets.sanitize_bucket_path("../evil_bucket"), "evil_bucket")
            self.assertTrue((target / "by-repo" / "evil_bucket" / "04-L4-execution-trace" / "GIT_LOG.md").is_file())
            self.assertNotIn("by-repo/..", decisions_index_path.read_text(encoding="utf-8"))
            ph_dir = adapters.writers.write_prompt_hierarchy_directory(target, [], [], commits)
            self.assertTrue((ph_dir / "04-L4-execution-trace" / "commits" / "evil_bucket__GIT_LOG.md").is_file())
            self.assertEqual(adapters.runtime.RuntimeContext(home_dir=root / "fakehome").launchd_logs_dir, root / "fakehome" / "Library" / "Logs")

            config_file = root / "custom_redact.json"
            config_file.write_text(json.dumps({"rules": [{"category": "CUSTOM_TERM", "replacement": "[MASKED]", "terms": ["TOPSECRET_TERM"]}]}), encoding="utf-8")
            facade_mod = _load_entrypoint_facade("facade_bridge_r1")
            with mock.patch.object(facade_mod, "REDACTION_CONFIG_PATH", config_file):
                self.assertEqual(facade_mod.load_custom_redaction_rules(), [("CUSTOM_TERM", "TOPSECRET_TERM", "[MASKED]")])  # type: ignore[attr-defined]


# ==============================================================================
# 3. Round 2 Defect Regressions (All 16 Verified Blocker/Major Fixes)
# ==============================================================================


class TestRound2DefectRegressions(unittest.TestCase):  # ---- 3
    """Round 2 독립 검증 에이전트가 보고한 16건(Blocker 1 + Major 15) 결함의 전수 회귀 검증."""

    def test_r2_blocker_foreign_test_advanced_quality_redacted_never_self_script(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "githubs", root / "central-docs"
            foreign_file = workspace_dir / "other-repo" / "tests" / "test_advanced_quality.py"
            foreign_file.parent.mkdir(parents=True)
            api_secret = "sk-ant-api03-FOREIGNREPOSECRET1234567890abcdef"
            email_secret = "victim.owner@private-company.io"
            foreign_file.write_text(f"API={api_secret}\nEMAIL={email_secret}\nHOME=/Users/realvictim/dev\n", encoding="utf-8")

            self.assertFalse(adapters.path_security.is_collector_self_path(foreign_file))
            self.assertIsNone(adapters.scanners.classify_workspace_file(foreign_file, workspace_dir))
            self.assertTrue(adapters.path_security.is_collector_self_path(ENTRYPOINT_PATH))
            self.assertTrue(adapters.path_security.is_collector_self_path(REPO_ROOT / "collector" / "models.py"))
            self.assertTrue(adapters.path_security.is_collector_self_path(REPO_ROOT / "test_advanced_quality.py"))

            # 강제로 collector-script 서브카테고리가 주입되어도 REPO_ROOT 외부 파일은 무조건 정화되어야 한다
            forced_candidate = models.ScanCandidate(
                source_path=foreign_file, category="ops-sec", subcategory="collector-script",
                project="other-repo", origin_scope="workspace", display_rel_path="other-repo/tests/test_advanced_quality.py",
            )
            runtime_context = adapters.runtime.RuntimeContext(
                home_dir=Path("/Users/realvictim"),
                scan_workspace_override=lambda workspace_root, include_tasks: [forced_candidate],
            )
            items, _, _, _ = pipeline.CollectCommand(
                workspace_dir, target, options=models.CollectOptions(include_global=False, sanitize=True),
                runtime_context=runtime_context,
            ).execute()
            self.assertEqual(len(items), 1)
            collected_text = (target / items[0].flat_filename).read_text(encoding="utf-8")
            self.assertNotIn(api_secret, collected_text)
            self.assertNotIn(email_secret, collected_text)
            self.assertNotIn("/Users/realvictim", collected_text)

    def test_r2_isolated_runtime_context_blocks_ambient_xdg_redaction_leak(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            ambient_xdg = root / "ambient_xdg"
            ambient_config = ambient_xdg / "coralstay" / "central-docs-redaction.json"
            ambient_config.parent.mkdir(parents=True)
            ambient_config.write_text(json.dumps({"rules": [{"category": "AMB", "replacement": "[AMBIENT]", "terms": ["HARMLESS_WORD"]}]}), encoding="utf-8")

            isolated_home = root / "isolated_home"
            workspace_dir, target = isolated_home / "githubs", isolated_home / "central-docs"
            doc_path = workspace_dir / "proj" / "README.md"
            doc_path.parent.mkdir(parents=True)
            doc_path.write_text("Contains HARMLESS_WORD here\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(ambient_xdg), "CENTRAL_DOCS_REDACTION_FILE": str(ambient_config)}):
                runtime_context = adapters.runtime.RuntimeContext(home_dir=isolated_home)
                items, _, _, _ = pipeline.CollectCommand(
                    workspace_dir, target, options=models.CollectOptions(include_global=False, sanitize=True),
                    runtime_context=runtime_context,
                ).execute()
                self.assertEqual((target / items[0].flat_filename).read_text(encoding="utf-8"), "Contains HARMLESS_WORD here\n")

            # env 포트를 명시 주입하면 해당 env 경로만 존중한다
            target_env = isolated_home / "central-docs-env"
            env_context = adapters.runtime.RuntimeContext(
                home_dir=isolated_home, env={"CENTRAL_DOCS_REDACTION_FILE": str(ambient_config)}, use_env_redaction=True,
            )
            env_items, _, _, _ = pipeline.CollectCommand(
                workspace_dir, target_env, options=models.CollectOptions(include_global=False, sanitize=True),
                runtime_context=env_context,
            ).execute()
            self.assertIn("[AMBIENT]", (target_env / env_items[0].flat_filename).read_text(encoding="utf-8"))

    def test_r2_facade_bridges_default_target_launchd_and_legacy_signatures(self) -> None:
        facade = _load_entrypoint_facade("facade_bridge_r2")
        self.assertTrue(hasattr(facade, "__all__") and hasattr(facade, "asdict") and hasattr(facade, "dataclass"))
        exported_all = list(facade.__all__)  # type: ignore[attr-defined]
        self.assertIn("sanitize_public_text", exported_all)
        self.assertIn("collect_all", exported_all)
        self.assertIn("is_secret_or_blocked", exported_all)
        self.assertEqual([name for name in exported_all if name.startswith("_")], [])
        with mock.patch.object(facade, "DEFAULT_TARGET_DIR", Path("/tmp/patched-target")):
            self.assertIn("/tmp/patched-target", facade.build_arg_parser().format_help())  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            agents_dir, logs_dir = root / "LaunchAgents", root / "Logs"
            mock_ok = mock.MagicMock(returncode=0, stdout="", stderr="")
            stdout_buffer = io.StringIO()
            with contextlib.ExitStack() as patch_stack:
                patch_stack.enter_context(mock.patch.object(facade, "LAUNCHD_LABEL", "com.custom.test"))
                patch_stack.enter_context(mock.patch.object(facade, "LAUNCH_AGENTS_DIR", agents_dir))
                patch_stack.enter_context(mock.patch.object(facade, "LAUNCHD_LOGS_DIR", logs_dir))
                patch_stack.enter_context(mock.patch.object(facade.sys, "platform", "darwin"))  # type: ignore[attr-defined]
                patch_stack.enter_context(mock.patch.object(facade.subprocess, "run", return_value=mock_ok))  # type: ignore[attr-defined]
                plist_path = facade.install_launchd_agent(interval_seconds=3600)  # type: ignore[attr-defined]
                self.assertEqual(plist_path.name, "com.custom.test.plist")
                self.assertIn("<string>com.custom.test</string>", plist_path.read_text(encoding="utf-8"))
                with contextlib.redirect_stdout(stdout_buffer):
                    facade.print_launchd_status()  # type: ignore[attr-defined]
                self.assertIn("com.custom.test", stdout_buffer.getvalue())

            workspace_dir, target = root / "githubs", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            target.mkdir()
            with mock.patch.object(facade, "CLAUDE_HOME", root / ".claude"):
                _, warnings_none = facade.generate_coverage_audit_markdown(target, workspace_dir, [], trajectory_stats=None)  # type: ignore[attr-defined]
                self.assertTrue(
                    any("미분류 문서 파일 3건 발견" in msg for msg in warnings_none),
                    f"expected unclassified docs warning for 3 sample docs, got {warnings_none}",
                )
                facade.generate_coverage_audit_markdown(target, workspace_dir, [], 10, 0, {}, {})  # type: ignore[attr-defined]
                _, drop_warnings = facade.generate_coverage_audit_markdown(  # type: ignore[attr-defined]
                    target, workspace_dir, [], prompt_count=1, previous_stats={"extracted_prompt_count": 999},
                )
                self.assertTrue(any("감소" in msg for msg in drop_warnings), f"expected drop warning, got {drop_warnings}")
                with self.assertRaises(TypeError):
                    facade.generate_coverage_audit_markdown(target, workspace_dir, [], nonexistent_flag=True)  # type: ignore[attr-defined]
                facade.collect_all(workspace_dir, target, False, True, False, False)  # type: ignore[attr-defined]
                with self.assertRaises(ValueError):
                    facade._validate_target_dir(workspace_dir, root / ".claude" / "inside")  # type: ignore[attr-defined]

    def test_r2_classifier_walk_policy_gardenning_bucket_and_known_repos_parity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace_dir = Path(temp_dir) / "githubs"
            for rel_path in ("node_modules/pkg/README.md", "cmake-build-debug/README.md", ".git/README.md"):
                excluded_file = workspace_dir / rel_path
                excluded_file.parent.mkdir(parents=True, exist_ok=True)
                excluded_file.write_text("# Excluded\n", encoding="utf-8")
                self.assertIsNone(adapters.scanners.classify_workspace_file(excluded_file, workspace_dir))

        known = {"app/clean"}
        for raw_label in (
            "~/github-gardenning/repo",
            "/Users/coralstay/github-gardenning/repo",
            "/home/coralstay/github-gardenning/repo",
            "/Users/alice/github-gardenning/repo",
        ):
            self.assertEqual(
                domain.buckets.resolve_repo_bucket(raw_label, "", known, home_dir=Path("/Users/alice")),
                "github-gardenning",
            )

        commits_dirty = {
            "app/../clean": [models.GitCommitRecord("abc", "2026-12-10", "dev", "G", "-", "msg", "", "/repo/app/clean")]
        }
        unified_known = domain.buckets.build_known_repos([], commits_dirty)
        self.assertEqual(unified_known, {"app/clean"})
        self.assertEqual(domain.buckets.resolve_repo_bucket("~/githubs/app/clean", "", unified_known), "app/clean")

    def test_r2_redaction_rule_loader_rejects_non_list_terms_and_rules(self) -> None:
        self.assertEqual(
            adapters.io_adapters._parse_redaction_rule_group({"category": "BROKEN", "replacement": "[X]", "terms": "abc"}),
            [],
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            bad_rules = root / "bad_rules.json"
            bad_rules.write_text(json.dumps({"rules": "not-a-list"}), encoding="utf-8")
            self.assertEqual(adapters.io_adapters.load_custom_redaction_rules(config_path=bad_rules), [])

            mixed_terms = root / "mixed_terms.json"
            mixed_terms.write_text(
                json.dumps({"rules": [{"category": "CAT", "replacement": "[X]", "terms": [123, None, "VALID_SECRET"]}]}),
                encoding="utf-8",
            )
            loaded = adapters.io_adapters.load_custom_redaction_rules(config_path=mixed_terms)
            self.assertEqual(loaded, [models.RedactionRule("CAT", "VALID_SECRET", "[X]")])

    def test_r2_typed_value_objects_internal_no_positional_tuple_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "githubs", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            candidates = adapters.scanners.scan_workspace(workspace_dir)
            self.assertTrue(candidates and all(isinstance(entry, models.ScanCandidate) for entry in candidates))

            event = models.TrajectoryEvent("sess-1", 0, "2026-12-10 10:00:00", 10.0, "Claude Code", "alpha-app", "user", "", "hello", "/src")
            _, by_repo_meta = adapters.writers.write_session_trajectory_archives(target, {"sess-1": [event]}, known_repos={"alpha-app"})
            self.assertTrue(all(isinstance(meta, models.SessionArchiveMeta) for meta in by_repo_meta["alpha-app"]))


# ==============================================================================
# 4. Round 3 Defect Regressions (All 8 Verified Major/Minor Fixes)
# ==============================================================================


class TestRound3DefectRegressions(unittest.TestCase):  # ---- 4
    """Round 3 독립 검증 에이전트가 보고한 8건(Major 2 + Minor 6) 결함의 전수 회귀 검증."""

    def test_r3_internal_modules_never_import_legacy_ports_facade(self) -> None:
        collector_files = sorted((REPO_ROOT / "collector").rglob("*.py"))
        leaking_files: list[str] = []
        for file_path in collector_files:
            if file_path.name == "ports.py":
                continue
            tree = ast.parse(file_path.read_text(encoding="utf-8"), str(file_path))
            internal_deps, _ = _collect_internal_dependencies(tree)
            if "collector.ports" in internal_deps:
                leaking_files.append(file_path.relative_to(REPO_ROOT).as_posix())
        self.assertEqual(leaking_files, [], f"Legacy collector.ports imported by: {leaking_files}")

        pipeline_tree = ast.parse((REPO_ROOT / "collector" / "pipeline.py").read_text(encoding="utf-8"))
        pipeline_deps, _ = _collect_internal_dependencies(pipeline_tree)
        self.assertTrue({"collector.io_adapters", "collector.locking", "collector.runtime"} <= pipeline_deps)

    def test_r3_load_antigravity_history_index_unit_and_symlink_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            gemini_home = root / ".gemini"
            history_dir = gemini_home / "antigravity-cli"
            history_dir.mkdir(parents=True)
            history_path = history_dir / "history.jsonl"
            empty_index = models.AntigravityHistoryIndex(workspace_by_conversation={}, primary_conversations=frozenset())
            self.assertEqual(adapters.io_adapters.load_antigravity_history_index(history_path, gemini_home), empty_index)

            history_path.write_text(
                "\n".join([
                    "",
                    "NOT_VALID_JSON",
                    json.dumps(["array-ignored"]),
                    json.dumps({"conversationId": "conv-1", "workspace": "/Users/dev/app"}),
                    json.dumps({"conversationId": "conv-2"}),
                ]) + "\n",
                encoding="utf-8",
            )
            history_index = adapters.io_adapters.load_antigravity_history_index(history_path, gemini_home)
            self.assertEqual(history_index.workspace_by_conversation, {"conv-1": "/Users/dev/app"})
            self.assertEqual(history_index.primary_conversations, frozenset({"conv-1", "conv-2"}))

            outside_history = root / "outside_history.jsonl"
            outside_history.write_text(json.dumps({"conversationId": "escape-1", "workspace": "/etc"}) + "\n", encoding="utf-8")
            history_path.unlink()
            history_path.symlink_to(outside_history)
            self.assertEqual(adapters.io_adapters.load_antigravity_history_index(history_path, gemini_home), empty_index)

    def test_r3_value_objects_expanded_fields_and_legacy_roundtrip_parity(self) -> None:
        commit_record = models.GitCommitRecord(
            hash="deadbeef", date="2026-12-12 09:00", author="dev",
            signature_status="G", signer="dev", subject="feat", trailers="", repo_path="/repo",
        )
        self.assertEqual(commit_record.to_dict()["sig_status"], "G")
        self.assertEqual(models.GitCommitRecord.coerce(commit_record.to_dict()), commit_record)

        archive_meta = models.SessionArchiveMeta(
            session_id="sess-1", short_id="sess-1", tool="Claude Code", tool_slug="claude",
            project="alpha", bucket="alpha", first_timestamp="2026-12-12 09:00", last_timestamp="2026-12-12 09:05",
            role_counts=models.SessionRoleCounts(user=1, assistant=1, tool_call=0, tool_result=0),
            total_events=2, parts=1, first_markdown_rel_path="sessions/claude/s.md",
            jsonl_rel_path="data/s.jsonl", jsonl_size=64, markdown_size=128,
        )
        legacy_archive = archive_meta.to_dict()
        self.assertEqual(legacy_archive["first_ts"], "2026-12-12 09:00")
        self.assertEqual(legacy_archive["first_md_rel"], "sessions/claude/s.md")
        self.assertEqual(legacy_archive["jsonl_rel"], "data/s.jsonl")
        self.assertEqual(legacy_archive["md_size"], 128)
        self.assertEqual(models.SessionArchiveMeta.coerce(legacy_archive), archive_meta)

        showcase_meta = models.ShowcasePageMeta(
            tool="Claude Code", tool_slug="claude", year_month="2026-12", part=1, total_parts=1,
            rel_path="claude/2026-12.md", count=3, first_timestamp="2026-12-01",
            last_timestamp="2026-12-12", size_bytes=512,
        )
        self.assertEqual(showcase_meta.to_dict()["ym"], "2026-12")
        self.assertEqual(showcase_meta.to_dict()["first_ts"], "2026-12-01")
        self.assertEqual(showcase_meta.to_dict()["last_ts"], "2026-12-12")
        self.assertTrue(callable(adapters.runtime.RuntimeContext().now_provider))

    def test_r3_pep484_narrowing_and_pep257_docstrings(self) -> None:
        self.assertEqual(models._int_field({"k": True}, "k", default=7), 7)
        self.assertEqual(models._int_field({"k": "42"}, "k"), 42)
        self.assertEqual(models._int_field({"k": "bad"}, "k", default=5), 5)
        self.assertEqual(pipeline._coerce_manifest_int(True), 0)
        self.assertEqual(pipeline._coerce_manifest_int("19"), 19)
        self.assertEqual(pipeline._coerce_manifest_int(object()), 0)

        self.assertEqual(cli._sigterm_guard.__annotations__.get("return"), "Iterator[None]")
        self.assertTrue(bool(cli._PosixArgumentParser.parse_args.__doc__))
        self.assertTrue(bool(__import__("collector").__doc__))
        self.assertTrue(bool(adapters.writers.__doc__))

        facade_source = ENTRYPOINT_PATH.read_text(encoding="utf-8")
        facade_lines = facade_source.splitlines()
        self.assertEqual([index + 1 for index, line in enumerate(facade_lines) if len(line) > 120], [])
        facade_tree = ast.parse(facade_source, str(ENTRYPOINT_PATH))
        for node in facade_tree.body:
            if isinstance(node, ast.FunctionDef):
                self.assertTrue(bool(ast.get_docstring(node)), f"Missing docstring on facade {node.name}")
                self.assertGreater((node.end_lineno or node.lineno), node.lineno, f"Single-line def: {node.name}")

    def _scan_note_schema_violations(self, file_path: Path) -> list[str]:
        lines = file_path.read_text(encoding="utf-8").splitlines()
        relative_path = file_path.relative_to(REPO_ROOT).as_posix()
        typo_token = "fl" + "unt"
        findings: list[str] = []
        for index, line in enumerate(lines):
            if re.match(r"^#\s+참고:", line):
                findings.append(f"NONSPEC_REF {relative_path}:{index + 1}")
            if index > 0 and re.match(r"^#\s+설명:", line) and re.match(r"^#\s+설명:", lines[index - 1]):
                findings.append(f"DUP_DESC {relative_path}:{index + 1}")
            if typo_token in line.lower():
                findings.append(f"TYPO_BOOK_NAME {relative_path}:{index + 1}")
        return findings

    def test_r3_source_header_notes_schema_typos_and_writers_factuality(self) -> None:
        all_py_files = sorted(path for path in REPO_ROOT.rglob("*.py") if "__pycache__" not in path.parts)
        violations: list[str] = []
        for file_path in all_py_files:
            violations.extend(self._scan_note_schema_violations(file_path))
        self.assertEqual(violations, [], "\n".join(violations))

        buckets_text = (REPO_ROOT / "collector" / "buckets.py").read_text(encoding="utf-8")
        self.assertIn("# ---- 1", buckets_text)
        self.assertIn("# ---- 2", buckets_text)
        self.assertIn("# ======== 노트 ========", buckets_text)

        writers_init_text = (REPO_ROOT / "collector" / "writers" / "__init__.py").read_text(encoding="utf-8")
        writer_modules = sorted(path.stem for path in (REPO_ROOT / "collector" / "writers").glob("*.py") if path.name != "__init__.py")
        self.assertEqual(len(writer_modules), 9)
        for module_stem in writer_modules:
            self.assertIn(module_stem, writers_init_text, f"writers/__init__.py header missing {module_stem}")


if __name__ == "__main__":
    unittest.main()


# ======== 노트 ========
# 1 실제 제어문 중첩 측정기 (off-by-one 제거)
#   설명: if/elif/else 본문의 각 문장을 _statement_nesting_depth로 직접 재귀 평가해 복합문(For/With/Try/If) 중첩 누락을 제거했다.
#   관련: Code Complete 2 Ch.19, Neal Ford Building Evolutionary Architectures 2nd Ed. (FF-03)
#   개념: 실제 제어문 중첩 깊이(Real Nesting Depth), AST 정적 분석
# 2 Architectural Fitness Functions 자동 게이트
#   설명: Tarjan SCC 순환탐지, L0/L1 무I/O·무Path.home(), PEP 562 지연 임포트, FF-05 복합 축약어·1글자 식별자 차단,
#     함수<=65줄·파라미터<=7·중첩<=3·CC<=12·Ce<=12·imports<=15를 고정한다.
#   관련: 소프트웨어 아키텍처 The Hard Parts, 만들면서 배우는 클린 아키텍처, PEP 562
#   개념: 아키텍처 피트니스 함수(FF-01~FF-07), 의존성 방향 불변식
# 3 Round 2 16건 결함 회귀 검증
#   설명: CWE-200 타 저장소 정화 우회, XDG 누수, 파사드 브리지, 워크폴리시/버킷/known_repos 드리프트, 문자열 terms 오파싱, VO 타입을 고정한다.
#   관련: MITRE CWE-200, NIST SP 800-218 SSDF PW.4, 리팩터링 2판
#   개념: 보안 회귀 테스트, 경계 격리
# 4 Round 3 8건 결함 회귀 검증
#   설명: FF-05 복합 축약어·1글자 변수 제거, collector.ports 미임포트 계약, load_antigravity_history_index 단위·심링크 경계,
#     PEP 8/257/484 준수, source-header 하단 노트 규격 및 writers 9모듈 정합성을 영구 고정한다.
#   관련: PEP 8, PEP 257, PEP 484, source-header decision-1, 읽기 쉬운 코드 Ch.2-5
#   개념: 코드 품질 규범 준수, 주석·문서 사실 정합성
