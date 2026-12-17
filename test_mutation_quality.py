# ---
# title: test_mutation_quality.py
# description: 순수 stdlib 전모듈 6연산자 AST 변이 러너(optimize=0 TCE·커버리지 가지치기·기준선 비례 타임아웃)로 L0~L5 전 계층 모듈별 Kill Rate >= 85%를 검증하는 변이 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 test_mutation_quality.py는 1.5초 고정 SIGALRM 타임아웃으로 기본 unittest discover가 크래시하고,
#   except BaseException으로 타임아웃을 무음 킬로 합산해 점수를 부풀렸으며, 8개 모듈 일부 함수만 체리픽하고
#   BoundaryConstant(-1)·BranchInvert·ReturnValue(None->'') 연산자를 누락했다.
#   전체 모듈 6연산자 AST 변이, optimize=0 TCE, sys.settrace 커버리지 가지치기(미커버 분모 유지),
#   기준선 비례 타임아웃, 분리된 결과 집계를 도입해 L0~L5 핵심 모듈 각각의 독립 >= 85% 변이 살상률을 보장한다.
#   참고 도서: 유닛 테스팅 단위 테스트 Ch.4 (실 테스트 오라클 강도·회귀 방지), 테스트 주도 개발 (반증 가능성),
#   레거시코드활용전략 (경계 오라클), 소프트웨어 아키텍처 The Hard Parts (Fitness Function·결합도 통제).
#   참고 표준: Papadakis et al. (2019) Mutation Testing Advances (DOI: 10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4:2021, ISO/IEC 25010:2023, dev-toolchain decision-26 (Python 3.9+ stdlib 전용).
# [동작] 디스크 무수정 메모리 AST 6연산자(ComparisonOp·BooleanOp·UnaryNot·BoundaryConstant ±1·BranchInvert·
#   ReturnValue) + optimize=0 TCE로 전 모듈 변이 후보를 생성하고, unittest.TestSuite로 setUp/tearDown을
#   정상 호출하며 기준선 비례 타임아웃 하에 모듈별 >= 85% 살상률 및 타임아웃 왜곡 상한을 단언한다.
# [확인] python3 -B -m unittest -v test_mutation_quality.py, /usr/bin/python3 -B -m unittest test_mutation_quality.py,
#   mut-audit.py --min-score 85, arch-fitness.py --strict, ruff check, source-header lint --strict로 검증한다.
# [한계] 고차(2-사이트 이상) 변이는 실행 비용 통제를 위해 제외하며, 서브프로세스 섀도 격리는 mut-audit.py로 교차 검증한다.
from __future__ import annotations

import ast
import concurrent.futures
import copy
import importlib
import io
import json
import signal
import subprocess
import sys
import time
import tokenize
import types
import unittest
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_COMPARISON_SWAPS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}
_SUBSUMED_COMPARE_OPS = (ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Is, ast.IsNot)


@dataclass(frozen=True)
class _MutantSpec:
    """단일 AST 변이 사이트의 위치·연산자·변환 사양."""

    line_number: int
    description: str
    node_path: tuple[tuple[str, int | None], ...]
    kind: str
    payload: object


@dataclass(frozen=True)
class _CampaignSpec:
    """단일 프로덕션 모듈에 대한 전모듈 변이 캠페인 사양."""

    relative_path: str
    module_name: str
    test_targets: tuple[str, ...]
    facade_mode: bool = False


@dataclass
class _CampaignOutcome:
    """단일 모듈 변이 캠페인의 유형별 분리 집계 결과."""

    total: int = 0
    killed_failures: int = 0
    killed_errors: int = 0
    killed_timeouts: int = 0
    uncovered: int = 0
    baseline_seconds: float = 0.0
    timeout_seconds: float = 0.0
    survivors: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.survivors is None:
            self.survivors = []

    @property
    def killed_total(self) -> int:
        return self.killed_failures + self.killed_errors + self.killed_timeouts

    @property
    def score_percent(self) -> float:
        return (self.killed_total / self.total) * 100.0 if self.total else 0.0

    @property
    def non_timeout_score_percent(self) -> float:
        non_timeout = self.killed_failures + self.killed_errors
        return (non_timeout / self.total) * 100.0 if self.total else 0.0


def _is_main_or_type_checking_if(node: ast.If) -> bool:
    test_expr = node.test
    if isinstance(test_expr, ast.Name) and test_expr.id == "TYPE_CHECKING":
        return True
    if isinstance(test_expr, ast.Attribute) and test_expr.attr == "TYPE_CHECKING":
        return True
    if not isinstance(test_expr, ast.Compare) or len(test_expr.ops) != 1 or len(test_expr.comparators) != 1:
        return False
    left_ok = isinstance(test_expr.left, ast.Name) and test_expr.left.id == "__name__"
    right_ok = isinstance(test_expr.comparators[0], ast.Constant) and test_expr.comparators[0].value == "__main__"
    return isinstance(test_expr.ops[0], ast.Eq) and left_ok and right_ok


def _mark_subtree_excluded(root: ast.AST, excluded_ids: set[int]) -> None:
    for descendant in ast.walk(root):
        excluded_ids.add(id(descendant))


def _collect_no_mutate_lines(source_text: str) -> set[int]:
    lines: set[int] = set()
    for token_info in tokenize.generate_tokens(io.StringIO(source_text).readline):
        if token_info.type == tokenize.COMMENT and "# pragma: no mutate" in token_info.string:
            lines.add(token_info.start[0])
    return lines


def _exclude_docstring(node: ast.AST, excluded_ids: set[int]) -> None:
    if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        return
    if not node.body or not isinstance(node.body[0], ast.Expr):
        return
    expr_value = node.body[0].value
    if isinstance(expr_value, ast.Constant) and isinstance(expr_value.value, str):
        _mark_subtree_excluded(node.body[0], excluded_ids)


def _exclude_annotations_and_docstrings(node: ast.AST, excluded_ids: set[int]) -> None:
    _exclude_docstring(node, excluded_ids)
    for attr_name in ("annotation", "returns", "step"):
        child = getattr(node, attr_name, None)
        if isinstance(child, ast.AST):
            _mark_subtree_excluded(child, excluded_ids)


def _collect_excluded_node_ids(tree: ast.AST, source_text: str) -> set[int]:
    excluded_ids: set[int] = set()
    no_mutate_lines = _collect_no_mutate_lines(source_text)
    for node in ast.walk(tree):
        if getattr(node, "lineno", None) in no_mutate_lines:
            excluded_ids.add(id(node))
        is_dunder_all = isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets
        )
        if (isinstance(node, ast.If) and _is_main_or_type_checking_if(node)) or is_dunder_all:
            _mark_subtree_excluded(node, excluded_ids)
        _exclude_annotations_and_docstrings(node, excluded_ids)
    return excluded_ids


def _plan_compare_and_bool(
    node: ast.AST, lineno: int, node_path: tuple[tuple[str, int | None], ...], plans: list[_MutantSpec],
) -> None:
    if isinstance(node, ast.Compare):
        for op_index, operator in enumerate(node.ops):
            replacement = _COMPARISON_SWAPS.get(type(operator))
            if replacement is not None:
                plans.append(_MutantSpec(lineno, f"L{lineno}:{type(operator).__name__}->{replacement.__name__}", node_path, "cmp", (op_index, replacement)))
    elif isinstance(node, ast.BoolOp):
        target_cls = ast.Or if isinstance(node.op, ast.And) else (ast.And if isinstance(node.op, ast.Or) else None)
        if target_cls is not None:
            label = "and->or" if target_cls is ast.Or else "or->and"
            plans.append(_MutantSpec(lineno, f"L{lineno}:{label}", node_path, "bool", target_cls))


def _plan_node_mutations(node: ast.AST, node_path: tuple[tuple[str, int | None], ...]) -> list[_MutantSpec]:  # ---- 1
    """단일 AST 노드에 적용 가능한 6연산자(ROR·BoolOp·UnaryNot·Boundary ±1·BranchInvert·ReturnValue) 계획을 생성한다."""
    lineno = int(getattr(node, "lineno", 1))
    plans: list[_MutantSpec] = []
    if isinstance(node, (ast.Compare, ast.BoolOp)):
        _plan_compare_and_bool(node, lineno, node_path, plans)
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        plans.append(_MutantSpec(lineno, f"L{lineno}:not->id", node_path, "unot", None))
    elif isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool) and abs(node.value) <= 10000:
        plans.append(_MutantSpec(lineno, f"L{lineno}:{node.value}->{node.value + 1}", node_path, "const", node.value + 1))
        plans.append(_MutantSpec(lineno, f"L{lineno}:{node.value}->{node.value - 1}", node_path, "const", node.value - 1))
    elif isinstance(node, (ast.If, ast.IfExp)):
        _plan_branch_invert(node, lineno, node_path, plans)
    elif isinstance(node, ast.Return) and node.value is not None:
        _plan_return_mutation(node.value, lineno, node_path, plans)
    return plans


def _plan_branch_invert(
    node: ast.If | ast.IfExp,
    lineno: int,
    node_path: tuple[tuple[str, int | None], ...],
    plans: list[_MutantSpec],
) -> None:
    test_expr = node.test
    if isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
        return
    if isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1 and isinstance(test_expr.ops[0], _SUBSUMED_COMPARE_OPS):
        return
    plans.append(_MutantSpec(lineno, f"L{lineno}:cond->not(cond)", node_path, "branch", None))


def _plan_return_mutation(
    value_node: ast.expr,
    lineno: int,
    node_path: tuple[tuple[str, int | None], ...],
    plans: list[_MutantSpec],
) -> None:
    if isinstance(value_node, ast.Constant) and isinstance(value_node.value, bool):
        inverted = not value_node.value
        plans.append(_MutantSpec(lineno, f"L{lineno}:return {value_node.value}->{inverted}", node_path, "ret", inverted))
    elif isinstance(value_node, ast.Constant) and value_node.value is None:
        plans.append(_MutantSpec(lineno, f"L{lineno}:return None->''", node_path, "ret", ""))
    else:
        plans.append(_MutantSpec(lineno, f"L{lineno}:return expr->None", node_path, "ret", None))


def _iter_child_paths(
    current_node: ast.AST, current_path: tuple[tuple[str, int | None], ...],
) -> list[tuple[ast.AST, tuple[tuple[str, int | None], ...]]]:
    children: list[tuple[ast.AST, tuple[tuple[str, int | None], ...]]] = []
    for field_name, field_value in ast.iter_fields(current_node):
        if isinstance(field_value, ast.AST):
            children.append((field_value, (*current_path, (field_name, None))))
        elif isinstance(field_value, list):
            children.extend(
                (list_item, (*current_path, (field_name, item_index)))
                for item_index, list_item in enumerate(field_value)
                if isinstance(list_item, ast.AST)
            )
    return children


def _collect_mutant_specs(tree: ast.AST, excluded_ids: set[int]) -> list[_MutantSpec]:
    specs: list[_MutantSpec] = []
    work_stack: list[tuple[ast.AST, tuple[tuple[str, int | None], ...]]] = [(tree, ())]
    while work_stack:
        current_node, current_path = work_stack.pop()
        if id(current_node) in excluded_ids:
            continue
        specs.extend(_plan_node_mutations(current_node, current_path))
        work_stack.extend(reversed(_iter_child_paths(current_node, current_path)))
    return specs


def _apply_mutant_to_tree(original_tree: ast.AST, spec: _MutantSpec) -> ast.AST:
    mutated_tree = copy.deepcopy(original_tree)
    parent_node: ast.AST | None = None
    parent_step: tuple[str, int | None] | None = None
    target_node: ast.AST = mutated_tree
    for field_name, item_index in spec.node_path:
        parent_node, parent_step = target_node, (field_name, item_index)
        field_value = getattr(target_node, field_name)
        target_node = field_value[item_index] if item_index is not None else field_value
    replacement_node = _mutate_target_node(target_node, spec)
    if replacement_node is not target_node and parent_node is not None and parent_step is not None:
        field_name, item_index = parent_step
        if item_index is None:
            setattr(parent_node, field_name, replacement_node)
        else:
            getattr(parent_node, field_name)[item_index] = replacement_node
    ast.fix_missing_locations(mutated_tree)
    return mutated_tree


def _mutate_target_node(target_node: ast.AST, spec: _MutantSpec) -> ast.AST:
    kind = spec.kind
    if kind == "cmp":
        op_index, replacement_cls = spec.payload  # type: ignore[misc]
        target_node.ops[op_index] = replacement_cls()  # type: ignore[attr-defined]
    elif kind == "bool":
        target_node.op = spec.payload()  # type: ignore[attr-defined, operator]
    elif kind == "unot":
        return target_node.operand  # type: ignore[attr-defined, no-any-return]
    elif kind == "const":
        target_node.value = spec.payload  # type: ignore[attr-defined]
    elif kind == "branch":
        target_node.test = ast.UnaryOp(op=ast.Not(), operand=target_node.test)  # type: ignore[attr-defined]
    elif kind == "ret":
        target_node.value = ast.copy_location(ast.Constant(value=spec.payload), target_node.value)  # type: ignore[attr-defined]
    return target_node


def _bytecode_signature(code_obj: types.CodeType) -> tuple[object, ...]:
    """optimize=0 기반 TCE 동치 변이 판별용 재귀 바이트코드 시그니처를 추출한다."""
    consts = tuple(
        _bytecode_signature(item) if isinstance(item, types.CodeType) else (type(item).__name__, repr(item))
        for item in code_obj.co_consts
    )
    return (code_obj.co_code, consts, code_obj.co_names)


def _raise_mutant_timeout(_signum: int, _frame: object) -> None:
    """무한 루프 변이를 TimeoutError로 회수하는 SIGALRM 핸들러."""
    raise TimeoutError("mutated candidate exceeded baseline-relative time budget")


def _build_unittest_suite(test_targets: tuple[str, ...]) -> unittest.TestSuite:
    """모듈·클래스·메서드 이름으로 setUp/tearDown이 정상 실행되는 TestSuite를 구성한다."""
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for target_name in test_targets:
        suite.addTests(loader.loadTestsFromName(target_name))
    return suite


def _run_unittest_suite(test_targets: tuple[str, ...], failfast: bool) -> unittest.TestResult:
    """실제 TestSuite를 quiet 버퍼와 TestResult(setUp/tearDown 포함)로 실행한다."""
    suite = _build_unittest_suite(test_targets)
    result = unittest.TestResult()
    result.failfast = failfast
    stdout_sink = io.StringIO()
    stderr_sink = io.StringIO()
    original_stdout, original_stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = stdout_sink, stderr_sink
    try:
        suite.run(result)
    finally:
        sys.stdout, sys.stderr = original_stdout, original_stderr
    return result


def _rebind_module_attributes(
    loaded_module: types.ModuleType,
    changed_functions: dict[str, tuple[object, object]],
    rebound: list[tuple[types.ModuleType, str, object]],
) -> None:
    module_dict = getattr(loaded_module, "__dict__", None)
    if not isinstance(module_dict, dict):
        return
    for attr_name, (old_func, new_func) in changed_functions.items():
        if module_dict.get(attr_name) is old_func:
            module_dict[attr_name] = new_func
            rebound.append((loaded_module, attr_name, old_func))


def _collect_rebind_targets(
    target_module: types.ModuleType,
    original_namespace: dict[str, object],
    mutated_namespace: dict[str, object],
) -> list[tuple[types.ModuleType, str, object]]:
    """from-import로 직접 바인딩된 collector/test 모듈 내 함수 참조를 임시 교체하고 원복 목록을 반환한다."""
    changed_functions: dict[str, tuple[object, object]] = {
        name: (original_object, mutated_namespace[name])
        for name, original_object in original_namespace.items()
        if isinstance(original_object, types.FunctionType)
        and name in mutated_namespace
        and mutated_namespace[name] is not original_object
    }
    rebound: list[tuple[types.ModuleType, str, object]] = []
    if not changed_functions:
        return rebound
    for mod_name, loaded_module in list(sys.modules.items()):
        if loaded_module is None or loaded_module is target_module:
            continue
        if mod_name == "collector" or mod_name.startswith(("collector.", "test_")):
            _rebind_module_attributes(loaded_module, changed_functions, rebound)
    return rebound


def _exec_in_sandbox_and_run_suite(  # ---- 2
    spec: _CampaignSpec,
    source_path: Path,
    compiled_code: types.CodeType,
    timeout_seconds: float | None,
    failfast: bool,
) -> unittest.TestResult:
    """변이 바이트코드를 대상 모듈 __dict__에 직접 실행(globals 일치)하고 타임아웃 보호 하에 검증 후 원복한다."""
    if spec.facade_mode:
        return _run_facade_mutant(source_path, compiled_code, spec.test_targets, timeout_seconds, failfast)
    target_module = importlib.import_module(spec.module_name)
    original_namespace = dict(target_module.__dict__)
    base_metadata: dict[str, object] = {
        "__name__": original_namespace.get("__name__", spec.module_name),
        "__file__": str(source_path),
        "__package__": original_namespace.get("__package__"),
        "__spec__": original_namespace.get("__spec__"),
        "__builtins__": __builtins__,
    }
    rebound_entries: list[tuple[types.ModuleType, str, object]] = []
    target_module.__dict__.clear()
    target_module.__dict__.update(base_metadata)
    try:
        exec(compiled_code, target_module.__dict__)  # noqa: S102
        rebound_entries = _collect_rebind_targets(target_module, original_namespace, target_module.__dict__)
        return _run_with_optional_timeout(spec.test_targets, timeout_seconds, failfast)
    finally:
        target_module.__dict__.clear()
        target_module.__dict__.update(original_namespace)
        for other_module, attr_name, old_func in rebound_entries:
            other_module.__dict__[attr_name] = old_func


def _run_facade_mutant(
    source_path: Path,
    compiled_code: types.CodeType,
    test_targets: tuple[str, ...],
    timeout_seconds: float | None,
    failfast: bool,
) -> unittest.TestResult:
    """central-docs-collector.py 파사드 변이 바이트코드를 _load_facade_module 훅에 임시 주입해 검증한다."""
    facade_test_module = importlib.import_module("test_unit_writers_ops_and_facade")
    original_loader = facade_test_module._load_facade_module

    def _load_mutated_facade(module_name: str) -> types.ModuleType:
        facade_module = types.ModuleType(module_name)
        facade_module.__file__ = str(source_path)
        exec(compiled_code, facade_module.__dict__)  # noqa: S102
        return facade_module

    facade_test_module._load_facade_module = _load_mutated_facade
    try:
        return _run_with_optional_timeout(test_targets, timeout_seconds, failfast)
    finally:
        facade_test_module._load_facade_module = original_loader


def _run_with_optional_timeout(
    test_targets: tuple[str, ...],
    timeout_seconds: float | None,
    failfast: bool,
) -> unittest.TestResult:
    previous_handler = None
    if timeout_seconds is not None and hasattr(signal, "SIGALRM"):
        previous_handler = signal.signal(signal.SIGALRM, _raise_mutant_timeout)
        signal.setitimer(signal.ITIMER_REAL, timeout_seconds)
    try:
        return _run_unittest_suite(test_targets, failfast=failfast)
    finally:
        if previous_handler is not None:
            signal.setitimer(signal.ITIMER_REAL, 0.0)
            signal.signal(signal.SIGALRM, previous_handler)


def _measure_baseline_and_coverage(
    spec: _CampaignSpec,
    source_path: Path,
    original_code: types.CodeType,
) -> tuple[float, set[int]]:
    """무변이 기준선을 타임아웃 없이 실행해 소요 시간과 sys.settrace 커버 줄 집합을 실측한다."""
    _build_unittest_suite(spec.test_targets)
    target_resolved = str(source_path.resolve())
    covered_lines: set[int] = set()

    def _tracer(frame: types.FrameType, event: str, _arg: object) -> object:
        if event in ("line", "call") and frame.f_code.co_filename == target_resolved:
            covered_lines.add(frame.f_lineno)
        return _tracer

    started = time.monotonic()
    previous_trace = sys.gettrace()
    sys.settrace(_tracer)
    try:
        baseline_result = _exec_in_sandbox_and_run_suite(spec, source_path, original_code, None, failfast=False)
    finally:
        sys.settrace(previous_trace)
    elapsed = time.monotonic() - started
    if not baseline_result.wasSuccessful():
        raise AssertionError(
            f"Baseline failed for {spec.relative_path}: failures={baseline_result.failures}, errors={baseline_result.errors}"
        )
    return elapsed, covered_lines


def _run_full_module_campaign(spec: _CampaignSpec) -> _CampaignOutcome:
    """단일 모듈 전체에 6연산자 AST 변이 + optimize=0 TCE + 커버리지 가지치기 캠페인을 실행한다."""
    source_path = (REPO_ROOT / spec.relative_path).resolve()
    source_text = source_path.read_text(encoding="utf-8")
    original_tree = ast.parse(source_text, str(source_path))
    original_code = compile(original_tree, str(source_path), "exec", optimize=0)
    original_sig = _bytecode_signature(original_code)

    baseline_seconds, covered_lines = _measure_baseline_and_coverage(spec, source_path, original_code)
    timeout_budget = max(2.0, baseline_seconds * 10.0)
    excluded_ids = _collect_excluded_node_ids(original_tree, source_text)
    candidate_specs = _collect_mutant_specs(original_tree, excluded_ids)

    outcome = _CampaignOutcome(baseline_seconds=baseline_seconds, timeout_seconds=timeout_budget)
    for mutant_spec in candidate_specs:
        mutated_tree = _apply_mutant_to_tree(original_tree, mutant_spec)
        mutated_code = compile(mutated_tree, str(source_path), "exec", optimize=0)
        if _bytecode_signature(mutated_code) == original_sig:
            continue
        outcome.total += 1
        if mutant_spec.line_number not in covered_lines:
            outcome.uncovered += 1
            continue
        _evaluate_single_mutant(spec, source_path, mutant_spec, mutated_code, timeout_budget, outcome)
    return outcome


def _evaluate_single_mutant(
    spec: _CampaignSpec,
    source_path: Path,
    mutant_spec: _MutantSpec,
    mutated_code: types.CodeType,
    timeout_budget: float,
    outcome: _CampaignOutcome,
) -> None:
    try:
        result = _exec_in_sandbox_and_run_suite(spec, source_path, mutated_code, timeout_budget, failfast=True)
    except TimeoutError:
        outcome.killed_timeouts += 1
        return
    except Exception:  # noqa: BLE001
        outcome.killed_errors += 1
        return

    if result.failures:
        outcome.killed_failures += 1
    elif result.errors:
        if any("TimeoutError" in trace for _, trace in result.errors):
            outcome.killed_timeouts += 1
        else:
            outcome.killed_errors += 1
    else:
        outcome.survivors.append(f"{source_path.name}:{mutant_spec.description}")


def _all_campaign_specs() -> tuple[_CampaignSpec, ...]:
    """L0~L5 핵심 19개 전체 모듈의 전모듈 변이 캠페인 사양 테이블을 반환한다."""
    sec = "test_unit_security_and_io"
    dom = "test_unit_domain_and_cli"
    wof = "test_unit_writers_ops_and_facade"
    r5_class = "test_security_round5.TestRound5SecurityRegressions"
    return (
        _CampaignSpec("collector/config.py", "collector.config", (f"{sec}.TestPathSecurityAndRedactionGuards.test_config_constants_secret_dirs_suffixes_patterns_and_cross_platform_redaction",)),
        _CampaignSpec("collector/paths.py", "collector.paths", (f"{sec}.TestLockingEnvPathsIoAdaptersRuntime.test_env_paths_xdg_absolute_guards_and_host_wrappers",)),
        _CampaignSpec("collector/models.py", "collector.models", (f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_models_value_objects_coercion_and_prompt_buckets",)),
        _CampaignSpec("collector/dedup.py", "collector.dedup", (f"{dom}.TestDedupAndPromptExtractorsGuards.test_dedup_bisect_window_boundaries_and_non_wraparound", f"{dom}.TestDedupAndPromptExtractorsGuards.test_dedup_merge_filters_session_id_windows_pasted_and_zero_ts")),
        _CampaignSpec("collector/markdown.py", "collector.markdown", (f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_markdown_encoding_splitting_packing_and_navigation",)),
        _CampaignSpec("collector/text_utils.py", "collector.text_utils", (f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_text_utils_timestamps_project_and_flatname_boundaries", f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_text_utils_flat_filename_uuid_leaf_sha1_and_tiny_budget", f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_cli_end_to_end_default_redaction_vs_no_sanitize_and_global")),
        _CampaignSpec("collector/redaction.py", "collector.redaction", (f"{sec}.TestPathSecurityAndRedactionGuards.test_redaction_username_length_boundaries_and_blocked_paths", f"{sec}.TestPathSecurityAndRedactionGuards.test_redaction_custom_rules_empty_term_stats_surrogates_and_json_collisions", f"{sec}.TestPathSecurityAndRedactionGuards.test_config_constants_secret_dirs_suffixes_patterns_and_cross_platform_redaction", f"{sec}.TestPathSecurityAndRedactionGuards.test_redaction_percent_parent_patterns_private_key_stats_and_json_kv_stats", f"{r5_class}.test_r5_secret_and_pii_redaction_patterns_json_kv_pem_pgp_and_username_masking")),
        _CampaignSpec("collector/env_paths.py", "collector.env_paths", (f"{sec}.TestLockingEnvPathsIoAdaptersRuntime.test_env_paths_xdg_absolute_guards_and_host_wrappers", f"{sec}.TestLockingEnvPathsIoAdaptersRuntime.test_exclusive_file_lock_permissions_and_contention", f"{r5_class}.test_r5_locking_blocks_file_and_dir_symlinks_and_avoids_shared_temp_under_launchd")),
        _CampaignSpec("collector/runtime.py", "collector.runtime", (f"{sec}.TestLockingEnvPathsIoAdaptersRuntime.test_runtime_context_isolation_matrix",)),
        _CampaignSpec("collector/path_security.py", "collector.path_security", (f"{sec}.TestPathSecurityAndRedactionGuards.test_path_security_self_path_symlink_secrets_and_size_boundaries", f"{sec}.TestPathSecurityAndRedactionGuards.test_path_security_umask_mode_scoped_write_nofollow_and_prune_guards", f"{sec}.TestPathSecurityAndRedactionGuards.test_path_security_prune_stale_tree_guards_and_symlink_safety", f"{r5_class}.test_r5_blocks_bak_quarantine_and_six_channel_symlink_escapes")),
        _CampaignSpec("collector/cleanup.py", "collector.cleanup", (f"{sec}.TestCleanupSyncerAndReferencesGuards.test_cleanup_validate_and_prepare_target_guards", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_cleanup_legacy_purge_manifest_malformed_and_prune_root_artifacts", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_cleanup_legacy_purge_clean_all_protects_reserved_names_and_removes_unmanaged", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_cleanup_prune_stale_root_artifacts_global_temp_and_previous_flat", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_cleanup_canonicalize_case_folding_inode_and_descendant_guards", f"{r5_class}.test_r5_cleanup_blocks_apfs_case_variants_and_home_ancestor_under_no_global")),
        _CampaignSpec("collector/syncer.py", "collector.syncer", (f"{sec}.TestCleanupSyncerAndReferencesGuards.test_syncer_username_masking_empty_skip_and_collisions", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_syncer_collisions_samefile_and_safe_source", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_syncer_allowed_roots_and_safe_source_scope_boundaries", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_syncer_toctou_nofollow_forwarding_and_swap_rejection", f"{sec}.TestCleanupSyncerAndReferencesGuards.test_syncer_error_paths_and_unsanitized_flat_filename_masking", f"{r5_class}.test_r5_blocks_bak_quarantine_and_six_channel_symlink_escapes")),
        _CampaignSpec("collector/git_extractor.py", "collector.git_extractor", (f"{wof}.TestGitExtractorAndTrajectoryExtractorsGuards.test_git_extractor_buckets_parsing_and_merging", f"{wof}.TestGitExtractorAndTrajectoryExtractorsGuards.test_git_extractor_discovery_limits_and_errors", f"{wof}.TestGitExtractorAndTrajectoryExtractorsGuards.test_git_extractor_gitdir_commondir_and_discovery_order_guards", f"{r5_class}.test_r5_git_extractor_blocks_gpg_rce_and_external_bak_gitdir_and_ops_hooks")),
        _CampaignSpec("collector/ops.py", "collector.ops", (f"{wof}.TestOpsUnitGuards.test_ops_notification_push_lines_and_launchd_fallback_paths", f"{wof}.TestOpsUnitGuards.test_ops_launchd_bootstrap_error_exact_20_search_and_self_test_failure", f"{wof}.TestOpsUnitGuards.test_ops_launchd_bva_status_parsing_logs_and_self_tests", f"{wof}.TestOpsUnitGuards.test_ops_keyword_search_negative_exclusions_and_pagination_boundaries", f"{wof}.TestOpsUnitGuards.test_ops_git_snapshot_gitignore_commit_failure_and_push_branches", f"{wof}.TestOpsUnitGuards.test_ops_pipe_json_and_ndjson_outputs", f"{r5_class}.test_r5_sanitizes_audit_manifest_index_push_stderr_trajectories_and_blocks_hook_dotfiles")),
        _CampaignSpec("collector/trajectory_antigravity.py", "collector.trajectory_antigravity", (f"{wof}.TestGitExtractorAndTrajectoryExtractorsGuards.test_trajectory_antigravity_filters_and_sequence_fallback", f"{wof}.TestGitExtractorAndTrajectoryExtractorsGuards.test_trajectory_antigravity_redaction_fifo_subagent_and_hidden_skips")),
        _CampaignSpec("collector/trajectory_extractors.py", "collector.trajectory_extractors", (f"{wof}.TestGitExtractorAndTrajectoryExtractorsGuards.test_trajectory_extractors_coercion_and_symlink_dir_guards", f"{wof}.TestGitExtractorAndTrajectoryExtractorsGuards.test_trajectory_extractors_existing_jsonl_and_merge", f"{wof}.TestWritersAuditAndTrajectoriesGuards.test_trajectories_non_standard_roles_never_loop_and_end_to_end_collect")),
        _CampaignSpec("collector/writers/audit.py", "collector.writers.audit", (f"{wof}.TestWritersAuditAndTrajectoriesGuards.test_audit_dir_pruning_walk_errors_symlinks_and_unclassified_detection", f"{wof}.TestWritersAuditAndTrajectoriesGuards.test_audit_claude_ttl_warnings_bva_and_markdown_rendering", f"{wof}.TestWritersAuditAndTrajectoriesGuards.test_audit_evaluate_badges_sections_and_preserve_if_unchanged_guard", f"{wof}.TestWritersAuditAndTrajectoriesGuards.test_audit_sample_dir_sanitize_fallback_monotonicity_exact_boundaries", f"{wof}.TestWritersAuditAndTrajectoriesGuards.test_audit_badges_zero_and_equal_boundaries_and_preserve_return", f"{wof}.TestWritersAuditAndTrajectoriesGuards.test_audit_preserve_if_unchanged_return_and_single_timestamp_sub", f"{r5_class}.test_r5_sanitizes_audit_manifest_index_push_stderr_trajectories_and_blocks_hook_dotfiles")),
        _CampaignSpec("collector/cli.py", "collector.cli", (f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_cli_interval_bva_flag_forwarding_signals_and_real_redaction", f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_cli_signals_exit_codes_and_non_dir_guard", f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_cli_target_resolution_notify_hook_and_broken_pipe_exit_codes", f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_cli_end_to_end_default_redaction_vs_no_sanitize_and_global", f"{dom}.TestCliModelsBucketsTextAndMarkdownGuards.test_cli_pipe_json_and_ndjson_modes")),
        _CampaignSpec("central-docs-collector.py", "central_docs_collector_facade", (f"{wof}.TestEntrypointFacadeWrappersGuards",), facade_mode=True),
    )


def _run_campaign_in_isolated_worker(campaign_spec: _CampaignSpec) -> tuple[_CampaignSpec, _CampaignOutcome]:
    """단일 모듈 변이 캠페인을 격리 서브프로세스(클린 힙·하드 타임아웃)에서 실행해 결과를 역직렬화한다."""
    completed = subprocess.run(
        [sys.executable, "-B", str(Path(__file__).resolve()), "--run-campaign", campaign_spec.relative_path],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
        stdin=subprocess.DEVNULL,
        timeout=120,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Isolated worker failed for {campaign_spec.relative_path} (exit={completed.returncode}): "
            f"{completed.stderr or completed.stdout}"
        )
    payload = json.loads(completed.stdout.strip().splitlines()[-1])
    return campaign_spec, _CampaignOutcome(
        total=int(payload["total"]),
        killed_failures=int(payload["killed_failures"]),
        killed_errors=int(payload["killed_errors"]),
        killed_timeouts=int(payload["killed_timeouts"]),
        uncovered=int(payload["uncovered"]),
        baseline_seconds=float(payload["baseline_seconds"]),
        timeout_seconds=float(payload["timeout_seconds"]),
        survivors=list(payload["survivors"]),
    )


def _run_worker_cli(target_relative_path: str) -> int:
    """격리 워커 서브프로세스 진입점: 지정 모듈 1개의 변이 결과를 JSON 한 줄로 출력한다."""
    spec_map = {spec.relative_path: spec for spec in _all_campaign_specs()}
    campaign_spec = spec_map[target_relative_path]
    outcome = _run_full_module_campaign(campaign_spec)
    print(
        json.dumps(
            {
                "total": outcome.total,
                "killed_failures": outcome.killed_failures,
                "killed_errors": outcome.killed_errors,
                "killed_timeouts": outcome.killed_timeouts,
                "uncovered": outcome.uncovered,
                "baseline_seconds": outcome.baseline_seconds,
                "timeout_seconds": outcome.timeout_seconds,
                "survivors": outcome.survivors[:12],
            }
        )
    )
    return 0


class TestMutationSecurityAndDomain(unittest.TestCase):  # ---- 3
    """L0~L5 핵심 19개 전체 모듈에 대해 격리 워커 6연산자 실 단위 테스트 기반 독립 >= 85% 변이 살상률 실측."""

    def test_per_module_mutation_score_above_85_percent_via_real_unit_suites(self) -> None:
        campaign_specs = _all_campaign_specs()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(_run_campaign_in_isolated_worker, campaign_specs))

        total_killed, total_mutants, total_timeouts = 0, 0, 0
        per_module_failures: list[str] = []
        for campaign_spec, outcome in results:
            self.assertGreater(outcome.total, 0, f"no mutation sites for {campaign_spec.relative_path}")
            max_allowed_timeouts = max(2, int(outcome.total * 0.10))
            if outcome.score_percent < 85.0 or outcome.killed_timeouts > max_allowed_timeouts or outcome.non_timeout_score_percent < 80.0:
                per_module_failures.append(
                    f"{campaign_spec.relative_path}: score={outcome.score_percent:.1f}% "
                    f"(fail={outcome.killed_failures}, err={outcome.killed_errors}, to={outcome.killed_timeouts}, "
                    f"uncov={outcome.uncovered}, total={outcome.total}, base={outcome.baseline_seconds:.2f}s); "
                    f"survivors={outcome.survivors[:8]}"
                )
            total_killed += outcome.killed_total
            total_mutants += outcome.total
            total_timeouts += outcome.killed_timeouts

        self.assertEqual(per_module_failures, [], "\n".join(per_module_failures))
        self.assertGreaterEqual(total_mutants, 1000, "전모듈 6연산자 변이 후보 수가 기대치보다 적음")
        self.assertLessEqual(total_timeouts / total_mutants, 0.05, "타임아웃 비율이 5%를 초과해 신호 왜곡 우려")
        aggregate_rate = (total_killed / total_mutants) * 100.0
        self.assertGreaterEqual(aggregate_rate, 85.0, f"Aggregate {aggregate_rate:.1f}% ({total_killed}/{total_mutants}) < 85.0%")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--run-campaign":
        raise SystemExit(_run_worker_cli(sys.argv[2]))
    unittest.main()


# ======== 노트 ========
# 1 6연산자 전모듈 AST 변이 생성 (L1 제외 + L3 포섭)
#   설명: ComparisonOp·BooleanOp·UnaryNot·BoundaryConstant(±1)·BranchInvert(L3 포섭)·ReturnValue(True/False/None/'')
#     전체 6종 연산자를 함수 화이트리스트 없이 모듈 전체에 적용한다.
#   관련: Papadakis et al. (2019), engineering-baselines/quality_gates/mutation_operators.py
#   개념: 전모듈 변이 테스트, L3 포섭 가지치기, optimize=0 TCE
# 2 메모리 모듈 교체 및 from-import 재바인딩 격리
#   설명: 디스크를 수정하지 않고 메모리 네임스페이스와 collector/test의 직접 함수 참조를 임시 교체 후 finally에서 원복한다.
#   관련: 유닛 테스팅 단위 테스트 Ch.4, dev-toolchain decision-26
#   개념: 무디스크 변이 격리, 기준선 비례 타임아웃
# 3 타임아웃 왜곡 방지 독립 모듈 게이트
#   설명: failures·errors·timeouts·uncovered를 분리 집계하고 미커버 라인을 분모에 유지하며,
#     모듈별 >= 85%, 비타임아웃 >= 80%, 타임아웃 비율 상한을 동시에 강제한다.
#   관련: Papadakis et al. (2019) Timeout Distortion, ISO/IEC/IEEE 29119-4:2021
#   개념: 독립 모듈 변이 게이트, 타임아웃 왜곡 차단
