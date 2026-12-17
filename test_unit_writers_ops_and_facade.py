# ---
# title: test_unit_writers_ops_and_facade.py
# description: audit·trajectories·git_extractor·ops·trajectory_antigravity·trajectory_extractors·파사드 브리지 경계·변이 킬러 단위 테스트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] Round 4 독립 변이 감사에서 writers/audit.py(32.43%), central-docs-collector.py(40.58%),
#   git_extractor.py(41.67%), ops.py(43.40%), trajectory_antigravity.py+trajectory_extractors.py(<=75.78%)가
#   85% 미만으로 실패했고 writers/trajectories.py의 비표준 role 무한 루프가 발견되었다.
#   각 모듈의 핵심 가드·경계·오류 분기·파사드 위임을 고속 결정적 단위 오라클로 직접 검증한다.
#   참고 도서: 유닛 테스팅 단위 테스트 Ch.4-5 (비자명·독립 오라클), 테스트 주도 개발 (정확한 필드 오라클),
#   레거시코드활용전략 Ch.4·13 (파사드 Seam·특성화 테스트·경계 입력 검증), Code Complete 2 Ch.8.
#   참고 표준: Papadakis et al. (2019) Mutation Testing Advances (DOI: 10.1016/bs.adcom.2018.03.015),
#   ISO/IEC/IEEE 29119-4:2021 (EP·BVA·Decision/Branch Coverage), ISTQB CTFL v4.0.1 Ch.4, POSIX.1-2024.
# [동작] 임시 디렉터리와 순수 메모리/모킹 스텁을 사용해 감사 평가·렌더링, 비표준 궤적 역할 종료 보장,
#   Git 커밋 파싱·중첩 병합, launchd/검색/스냅샷 운영 유틸, Antigravity/JSONL 궤적 추출, 파사드 전 래퍼를 검증한다.
# [확인] python3 -B -m unittest -v test_unit_writers_ops_and_facade.py, mut-audit.py --min-score 85,
#   arch-fitness.py --strict, ruff check, source-header lint --strict로 검증한다.
# [한계] 실제 ~/.claude·~/.gemini·launchctl 시스템 상태는 수정하지 않으며 모든 외부 명령은 격리·모킹한다.
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import (
    adapters,
    git_extractor,
    models,
    ops,
    pipeline,
    trajectory_antigravity,
    trajectory_extractors,
)
from collector.writers import audit, trajectories

ENTRYPOINT_PATH = REPO_ROOT / "central-docs-collector.py"


def _load_facade_module(module_name: str) -> object:
    spec = importlib.util.spec_from_file_location(module_name, ENTRYPOINT_PATH)
    assert spec is not None and spec.loader is not None
    loaded_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded_module)
    return loaded_module


class TestWritersAuditAndTrajectoriesGuards(unittest.TestCase):
    """collector/writers/audit.py 및 collector/writers/trajectories.py 단위·회귀 오라클."""

    def test_audit_dir_pruning_walk_errors_symlinks_and_unclassified_detection(self) -> None:
        kept_dirs, noise_count = audit._filter_audit_dirnames(
            [".git", "node_modules", "references", "local", "docs", "alpha"], in_sample=False
        )
        self.assertEqual(kept_dirs, ["alpha", "docs"])
        self.assertEqual(noise_count, 2)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            scan_root = root / "githubs"
            (scan_root / "app" / "references").mkdir(parents=True)
            (scan_root / "app" / "node_modules").mkdir(parents=True)
            (scan_root / "app" / "node_modules" / "ignored.md").write_text("# Ignored\n", encoding="utf-8")
            (scan_root / "app" / "references" / "noise.md").write_text("# Noise\n", encoding="utf-8")
            collected_doc = scan_root / "app" / "collected.md"
            collected_doc.write_text("# Collected\n", encoding="utf-8")
            unclassified_doc = scan_root / "app" / "missing.rst"
            unclassified_doc.write_text("Missing\n=======\n", encoding="utf-8")
            empty_doc = scan_root / "app" / "empty.md"
            empty_doc.write_text("", encoding="utf-8")
            non_doc = scan_root / "app" / "script.py"
            non_doc.write_text("print(1)\n", encoding="utf-8")
            secret_file = scan_root / "app" / ".env"
            secret_file.write_text("SECRET=1\n", encoding="utf-8")
            symlink_doc = scan_root / "app" / "link.md"
            symlink_doc.symlink_to(unclassified_doc)

            collected_set = {str(collected_doc.resolve())}
            walk_errors: list[str] = []
            unclassified, noise_dirs, secret_count = audit._audit_single_workspace_root(
                scan_root, collected_set, walk_errors
            )
            self.assertEqual(unclassified, ["githubs/app/missing.rst"])
            self.assertEqual(noise_dirs, 1)
            self.assertEqual(secret_count, 1)
            self.assertEqual(walk_errors, [])
            self.assertIsNone(audit._check_unclassified_doc(empty_doc, scan_root, set()))
            self.assertIsNone(audit._check_unclassified_doc(collected_doc, scan_root, collected_set))
            outside_doc = root / "outside.md"
            outside_doc.write_text("# Outside\n", encoding="utf-8")
            self.assertEqual(
                audit._check_unclassified_doc(outside_doc, scan_root, set()),
                f"githubs/{outside_doc}",
            )

            real_walk = os.walk

            def walk_with_error(top: object, onerror: object = None):  # type: ignore[no-untyped-def]
                if callable(onerror):
                    onerror(PermissionError(13, "denied", str(scan_root / "locked")))
                    onerror(PermissionError(13, "denied", None))
                return real_walk(top)

            with mock.patch("os.walk", side_effect=walk_with_error):
                _, _, _ = audit._audit_single_workspace_root(scan_root, collected_set, walk_errors)
            self.assertEqual(len(walk_errors), 2)
            self.assertTrue(any("locked" in entry for entry in walk_errors))
            self.assertTrue(any(str(scan_root) in entry for entry in walk_errors))

    def test_audit_claude_ttl_warnings_bva_and_markdown_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            claude_home = root / ".claude"
            self.assertEqual(audit._inspect_claude_ttl_status(False, claude_home), "확인 안 함 (--no-global)")
            self.assertEqual(audit._inspect_claude_ttl_status(True, claude_home), "settings.json 없음")
            claude_home.mkdir()
            settings_path = claude_home / "settings.json"
            settings_path.write_text("{}", encoding="utf-8")
            self.assertIn("미설정", audit._inspect_claude_ttl_status(True, claude_home))
            settings_path.write_text('{"cleanupPeriodDays": 90}', encoding="utf-8")
            self.assertEqual(
                audit._inspect_claude_ttl_status(True, claude_home),
                "`cleanupPeriodDays = 90` (+ Append-only 영구 보존 활성)",
            )
            settings_path.write_text("{corrupt", encoding="utf-8")
            self.assertIn("파싱 불가", audit._inspect_claude_ttl_status(True, claude_home))

            workspace_dir, target_dir = root / "ws", root / "tg"
            workspace_dir.mkdir()
            target_dir.mkdir()
            snap_ok = models.AuditSnapshot(
                target_dir=target_dir, workspace_root=workspace_dir, items=[], prompt_count=10,
                preserved_prompt_count=2, commits_by_repo={},
                previous_stats={"total_count": 5, "decision_digest_count": 10, "extracted_prompt_count": 10},
                include_global=True, redaction_stats={}, extra_warnings=["dup-err"],
            )
            warnings_at_90 = audit._build_audit_warnings(snap_ok, current_decisions=9, unclassified_docs=[], walk_errors=["dup-err", "new-err"])
            self.assertEqual(warnings_at_90, ["dup-err", "new-err"])
            warnings_below_90 = audit._build_audit_warnings(
                models.AuditSnapshot(
                    target_dir=target_dir, workspace_root=workspace_dir, items=[], prompt_count=9,
                    preserved_prompt_count=0, commits_by_repo={},
                    previous_stats={"decision_digest_count": 10, "extracted_prompt_count": 10},
                    include_global=True,
                ),
                current_decisions=8, unclassified_docs=["ws/a.md"], walk_errors=[],
            )
            self.assertTrue(any("프롬프트 수 감소" in entry for entry in warnings_below_90))
            self.assertTrue(any("핵심 결정 문서 10% 이상 감소" in entry for entry in warnings_below_90))
            self.assertTrue(any("미분류 문서 파일 1건" in entry for entry in warnings_below_90))
            warnings_no_global = audit._build_audit_warnings(
                models.AuditSnapshot(
                    target_dir=target_dir, workspace_root=workspace_dir, items=[], prompt_count=1,
                    preserved_prompt_count=0, commits_by_repo={},
                    previous_stats={"decision_digest_count": 0, "extracted_prompt_count": 10},
                    include_global=False,
                ),
                current_decisions=0, unclassified_docs=[], walk_errors=[],
            )
            self.assertEqual(warnings_no_global, [])

    def test_audit_evaluate_badges_sections_and_preserve_if_unchanged_guard(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            doc_decision = workspace_dir / "app" / "decisions" / "decision-1.md"
            doc_readme = workspace_dir / "app" / "README.md"
            doc_decision.parent.mkdir(parents=True)
            doc_decision.write_text("# ADR\n", encoding="utf-8")
            doc_readme.write_text("# Readme\n", encoding="utf-8")
            target_dir.mkdir(parents=True)
            items = [
                models.CollectedItem("decision", "adr", "app", "workspace", str(doc_decision), "app/decisions/decision-1.md", "d.md", ".md", 6, "2026", "aaa"),
                models.CollectedItem("design", "project-readme", "app", "workspace", str(doc_readme), "app/README.md", "r.md", ".md", 8, "2026", "bbb"),
            ]
            commits = {"app": [models.GitCommitRecord("h1", "2026-12-10", "dev", "G", "", "s", "", str(workspace_dir / "app"))]}
            snapshot_warn = models.AuditSnapshot(
                target_dir=target_dir, workspace_root=workspace_dir, items=items, prompt_count=5,
                preserved_prompt_count=1, commits_by_repo=commits,
                previous_stats={"total_count": 5, "decision_digest_count": 10, "extracted_prompt_count": 10},
                include_global=True, redaction_stats={"API_SECRET": 3},
                collected_sources={doc_decision, doc_readme}, preserve_if_unchanged=True,
            )
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            evaluation = audit.evaluate_coverage_audit(snapshot_warn, runtime_context=runtime_context)
            self.assertEqual((evaluation.current_decisions, evaluation.current_commits), (1, 1))
            rendered_warn = audit._render_coverage_audit_markdown(snapshot_warn, evaluation, "2026-12-12 10:00:00")
            self.assertIn("⚠️ WARN", rendered_warn)
            self.assertIn("| 총 수집 파일 | 5 | 2 | -3 | ℹ️ |", rendered_warn)
            self.assertIn("| 핵심 결정·메모리·규칙·플랜 | 10 | 1 | -9 | ⚠️ |", rendered_warn)
            self.assertIn("| 영구 보존 프롬프트 (Append-only) | 10 | 5 | -5 | ⚠️ |", rendered_warn)
            self.assertIn("| `API_SECRET` | 3 |", rendered_warn)
            self.assertIn("## ⚠️ 경고 목록", rendered_warn)
            self.assertNotIn("### 미분류 문서 상세", rendered_warn)

            snapshot_pass = models.AuditSnapshot(
                target_dir=target_dir, workspace_root=workspace_dir, items=items, prompt_count=10,
                preserved_prompt_count=0, commits_by_repo={}, previous_stats={},
                include_global=False, redaction_stats=None, preserve_if_unchanged=True,
            )
            pass_eval = audit.evaluate_coverage_audit(snapshot_pass, runtime_context=runtime_context)
            rendered_pass = audit._render_coverage_audit_markdown(snapshot_pass, pass_eval, "2026-12-12 10:00:00")
            self.assertIn("✅ PASS", rendered_pass)
            self.assertIn("| 총 수집 파일 | 0 | 2 | +2 | ✅ |", rendered_pass)
            self.assertNotIn("Public Redaction Summary", rendered_pass)
            self.assertNotIn("## ⚠️ 경고 목록", rendered_pass)

            audit_path, _ = audit.write_coverage_audit_markdown(snapshot_pass, runtime_context=runtime_context)
            first_text = audit_path.read_text(encoding="utf-8")
            with mock.patch.object(runtime_context, "current_local_timestamp", return_value="2099-01-01 00:00:00"):
                audit.write_coverage_audit_markdown(snapshot_pass, runtime_context=runtime_context)
            self.assertEqual(audit_path.read_text(encoding="utf-8"), first_text)

            external_file = root / "external_audit.md"
            external_file.write_text(first_text, encoding="utf-8")
            audit_path.unlink()
            audit_path.symlink_to(external_file)
            audit.write_coverage_audit_markdown(snapshot_pass, runtime_context=runtime_context)
            self.assertFalse(audit_path.is_symlink())

    def test_audit_sample_dir_sanitize_fallback_monotonicity_exact_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "alice"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            (workspace_dir / "sample" / "pages").mkdir(parents=True)
            (workspace_dir / "sample" / "pages" / "skip.md").write_text("# Skip\n", encoding="utf-8")
            (workspace_dir / "regular" / "pages").mkdir(parents=True)
            (workspace_dir / "regular" / "pages" / "keep.md").write_text("# Keep\n", encoding="utf-8")
            target_dir.mkdir(parents=True)

            unclassified, noise_dirs, secret_count = audit._audit_single_workspace_root(workspace_dir, set(), [])
            self.assertEqual(unclassified, ["githubs/regular/pages/keep.md"])
            self.assertEqual((noise_dirs, secret_count), (1, 0))
            with mock.patch.object(Path, "resolve", side_effect=OSError("bad")):
                self.assertIsNone(audit._check_unclassified_doc(workspace_dir / "regular" / "pages" / "keep.md", workspace_dir, set()))

            claude_home = fake_home / ".claude"
            claude_home.mkdir(parents=True)
            (claude_home / "settings.json").write_text("[1, 2]", encoding="utf-8")
            self.assertIn("파싱 불가", audit._inspect_claude_ttl_status(True, claude_home))

            snap_nosan = models.AuditSnapshot(target_dir, workspace_dir, [], 0, 0, {}, {}, redaction_stats=None, redaction_context=None)
            snap_san = models.AuditSnapshot(target_dir, workspace_dir, [], 0, 0, {}, {}, redaction_stats={}, redaction_context=None)
            self.assertEqual(audit._sanitize_audit_strings([f"{fake_home}/x"], snap_nosan, fake_home), [f"{fake_home}/x"])
            self.assertEqual(audit._sanitize_audit_strings([f"{fake_home}/x"], snap_san, fake_home), ["~/x"])

            self.assertEqual(audit._build_audit_warnings(snap_nosan, 0, [], []), [])
            snap_one = models.AuditSnapshot(
                target_dir, workspace_dir, [], prompt_count=0, preserved_prompt_count=0, commits_by_repo={},
                previous_stats={"extracted_prompt_count": 1, "decision_digest_count": 2}, include_global=True,
            )
            self.assertEqual(len(audit._build_audit_warnings(snap_one, 0, [], [])), 2)
            snap_zero = models.AuditSnapshot(
                target_dir, workspace_dir, [], prompt_count=0, preserved_prompt_count=0, commits_by_repo={},
                previous_stats={"extracted_prompt_count": 0, "decision_digest_count": 0}, include_global=True,
            )
            self.assertEqual(audit._build_audit_warnings(snap_zero, 0, [], []), [])

    def test_audit_badges_zero_and_equal_boundaries_and_preserve_return(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            workspace_dir.mkdir(parents=True)
            target_dir.mkdir(parents=True)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)

            empty_snap = models.AuditSnapshot(target_dir, workspace_dir, [], 0, 0, {}, {}, include_global=True)
            empty_eval = audit.evaluate_coverage_audit(empty_snap, runtime_context=runtime_context)
            self.assertEqual((empty_eval.excluded_noise_docs, empty_eval.excluded_secret_files, empty_eval.current_decisions), (0, 0, 0))
            rendered_empty = audit._render_coverage_audit_markdown(empty_snap, empty_eval, "2026-12-12 10:00:00")
            self.assertIn("| 총 수집 파일 | 0 | 0 | +0 | ✅ |", rendered_empty)
            self.assertIn("| 핵심 결정·메모리·규칙·플랜 | 0 | 0 | +0 | ✅ |", rendered_empty)
            self.assertIn("| 영구 보존 프롬프트 (Append-only) | 0 | 0 | +0 | ✅ |", rendered_empty)

            decision_items = [
                models.CollectedItem("decision", "adr", "app", "workspace", "/a", "a.md", "a.md", ".md", 1, "t", "h"),
                models.CollectedItem("decision", "backlog-decision", "app", "workspace", "/b", "b.md", "b.md", ".md", 1, "t", "h"),
                models.CollectedItem("design", "project-readme", "app", "workspace", "/c", "c.md", "c.md", ".md", 1, "t", "h"),
            ]
            equal_snap = models.AuditSnapshot(
                target_dir, workspace_dir, decision_items, prompt_count=5, preserved_prompt_count=0, commits_by_repo={},
                previous_stats={"total_count": 3, "decision_digest_count": 2, "extracted_prompt_count": 5},
                include_global=True, preserve_if_unchanged=True,
            )
            equal_eval = audit.evaluate_coverage_audit(equal_snap, runtime_context=runtime_context)
            self.assertEqual(equal_eval.current_decisions, 2)
            rendered_equal = audit._render_coverage_audit_markdown(equal_snap, equal_eval, "2026-12-12 10:00:00")
            self.assertIn("| 총 수집 파일 | 3 | 3 | +0 | ✅ |", rendered_equal)
            self.assertIn("| 핵심 결정·메모리·규칙·플랜 | 2 | 2 | +0 | ✅ |", rendered_equal)
            self.assertIn("| 영구 보존 프롬프트 (Append-only) | 5 | 5 | +0 | ✅ |", rendered_equal)

            drop_from_one = models.AuditSnapshot(
                target_dir, workspace_dir, [], prompt_count=0, preserved_prompt_count=0, commits_by_repo={},
                previous_stats={"total_count": 1, "decision_digest_count": 2, "extracted_prompt_count": 1},
                include_global=True,
            )
            fifty_two_docs = [f"ws/unclassified-{index:02d}.md" for index in range(52)]
            rendered_drop = audit._render_coverage_audit_markdown(
                drop_from_one, models.AuditEvaluation([], fifty_two_docs, 0, 0, 0, 0, "ok"), "2026-12-12 10:00:00"
            )
            self.assertIn("| 총 수집 파일 | 1 | 0 | -1 | ℹ️ |", rendered_drop)
            self.assertIn("| 핵심 결정·메모리·규칙·플랜 | 2 | 0 | -2 | ⚠️ |", rendered_drop)
            self.assertIn("| 영구 보존 프롬프트 (Append-only) | 1 | 0 | -1 | ⚠️ |", rendered_drop)
            self.assertIn("- `ws/unclassified-49.md`", rendered_drop)
            self.assertNotIn("- `ws/unclassified-50.md`", rendered_drop)

            snap_exact_ninety = models.AuditSnapshot(
                target_dir, workspace_dir, [], prompt_count=0, preserved_prompt_count=0, commits_by_repo={},
                previous_stats={"total_count": 0, "decision_digest_count": 10, "extracted_prompt_count": 0},
                include_global=False,
            )
            rendered_ninety = audit._render_coverage_audit_markdown(
                snap_exact_ninety, models.AuditEvaluation([], [], 0, 0, 9, 0, "ok"), "2026-12-12 10:00:00"
            )
            self.assertIn("| 핵심 결정·메모리·규칙·플랜 | 10 | 9 | -1 | ✅ |", rendered_ninety)

    def test_audit_preserve_if_unchanged_return_and_single_timestamp_sub(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            workspace_dir.mkdir(parents=True)
            target_dir.mkdir(parents=True)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            decision_items = [
                models.CollectedItem("decision", "adr", "app", "workspace", "/a", "a.md", "a.md", ".md", 1, "t", "h"),
                models.CollectedItem("decision", "backlog-decision", "app", "workspace", "/b", "b.md", "b.md", ".md", 1, "t", "h"),
                models.CollectedItem("design", "project-readme", "app", "workspace", "/c", "c.md", "c.md", ".md", 1, "t", "h"),
            ]
            equal_snap = models.AuditSnapshot(
                target_dir, workspace_dir, decision_items, prompt_count=5, preserved_prompt_count=0, commits_by_repo={},
                previous_stats={"total_count": 3, "decision_digest_count": 2, "extracted_prompt_count": 5},
                include_global=True, preserve_if_unchanged=True,
            )
            audit_path, _ = audit.write_coverage_audit_markdown(equal_snap, runtime_context=runtime_context)
            with mock.patch.object(audit, "write_text_atomic_if_changed") as spy_write:
                returned = audit.write_coverage_audit_markdown(equal_snap, runtime_context=runtime_context)
            self.assertEqual(returned, (audit_path, []))
            self.assertEqual(spy_write.call_count, 0)
            snap_ts_v1 = models.AuditSnapshot(
                target_dir, workspace_dir, decision_items, 5, 0, {},
                previous_stats={"total_count": 3, "decision_digest_count": 2, "extracted_prompt_count": 5},
                include_global=True, preserve_if_unchanged=True, extra_warnings=["w\n- **검증 일시**: `inner-v1`"],
            )
            snap_ts_v2 = models.AuditSnapshot(
                target_dir, workspace_dir, decision_items, 5, 0, {},
                previous_stats={"total_count": 3, "decision_digest_count": 2, "extracted_prompt_count": 5},
                include_global=True, preserve_if_unchanged=True, extra_warnings=["w\n- **검증 일시**: `inner-v2`"],
            )
            audit.write_coverage_audit_markdown(snap_ts_v1, runtime_context=runtime_context)
            with mock.patch.object(audit, "write_text_atomic_if_changed", wraps=audit.write_text_atomic_if_changed) as spy_rewrite:
                audit.write_coverage_audit_markdown(snap_ts_v2, runtime_context=runtime_context)
            self.assertEqual(spy_rewrite.call_count, 1)

    def test_trajectories_non_standard_roles_never_loop_and_end_to_end_collect(self) -> None:
        mixed_events = [
            models.TrajectoryEvent("s1", 0, "2026-12-12 10:00:00", 10.0, "Antigravity", "~/app", "thought", "", "internal thought", "/src"),
            models.TrajectoryEvent("s1", 1, "2026-12-12 10:00:01", 11.0, "Antigravity", "~/app", "system", "", "system banner", "/src"),
            models.TrajectoryEvent("s1", 2, "2026-12-12 10:00:02", 12.0, "Antigravity", "~/app", "user", "", "real prompt", "/src"),
            models.TrajectoryEvent("s1", 3, "2026-12-12 10:00:03", 13.0, "Antigravity", "~/app", "assistant", "", "real reply", "/src"),
            models.TrajectoryEvent("s1", 4, "2026-12-12 10:00:04", 14.0, "Antigravity", "~/app", "tool_call", "Bash", "$ echo ok", "/src"),
            models.TrajectoryEvent("s1", 5, "2026-12-12 10:00:05", 15.0, "Antigravity", "~/app", "tool_result", "Bash", "ok", "/src"),
        ]
        blocks = trajectories._build_session_blocks(mixed_events, max_body_bytes=10_000)
        self.assertEqual(len(blocks), 5)
        self.assertIn("기타 이벤트 (`thought`", blocks[0][0])
        self.assertIn("기타 이벤트 (`system`", blocks[1][0])
        self.assertIn("Turn 1", blocks[2][0])
        self.assertIn("에이전트 응답", blocks[3][0])
        self.assertIn("실행 기록 (2건", blocks[4][0])

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            (workspace_dir / "app").mkdir(parents=True)
            (workspace_dir / "app" / "CLAUDE.md").write_text("# App\n", encoding="utf-8")
            legacy_data = target_dir / "trajectories" / "data"
            legacy_data.mkdir(parents=True)
            (legacy_data / "sess-legacy.jsonl").write_text(
                "\n".join([
                    json.dumps({"session_id": "sess-legacy", "step_index": 0, "timestamp_iso": "2026-12-12 09:00:00", "sort_ts": 100.0, "tool": "Antigravity", "project": "~/app", "role": "thought", "tool_name": "", "content": "drop-thought", "source_path": "/a"}),
                    json.dumps({"session_id": "sess-legacy", "step_index": 1, "timestamp_iso": "2026-12-12 09:00:01", "sort_ts": 101.0, "tool": "Antigravity", "project": "~/app", "role": "system", "tool_name": "", "content": "drop-system", "source_path": "/a"}),
                    json.dumps({"session_id": "sess-legacy", "step_index": 2, "timestamp_iso": "2026-12-12 09:00:02", "sort_ts": 102.0, "tool": "Antigravity", "project": "~/app", "role": " USER ", "tool_name": "", "content": "keep-normalized-user", "source_path": "/a"}),
                ]) + "\n",
                encoding="utf-8",
            )
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            pipeline.CollectCommand(
                workspace_dir, target_dir, options=models.CollectOptions(include_global=True, sanitize=True),
                runtime_context=runtime_context,
            ).execute()
            persisted = [json.loads(line) for line in (legacy_data / "sess-legacy.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual([(entry["role"], entry["content"]) for entry in persisted], [("user", "keep-normalized-user")])


class TestGitExtractorAndTrajectoryExtractorsGuards(unittest.TestCase):
    """collector/git_extractor.py, trajectory_antigravity.py, trajectory_extractors.py 단위 오라클."""

    def test_git_extractor_buckets_parsing_and_merging(self) -> None:
        scan_root = Path("/ws/githubs")
        self.assertEqual(git_extractor._infer_git_repo_bucket(scan_root / "a", scan_root, "override-bucket"), "override-bucket")
        self.assertEqual(git_extractor._infer_git_repo_bucket(Path("/outside/other"), scan_root, None), "other")
        self.assertEqual(git_extractor._infer_git_repo_bucket(scan_root, scan_root, None), "githubs")
        self.assertEqual(
            git_extractor._infer_git_repo_bucket(scan_root / "coralstay-software-factory" / "components" / "orch", scan_root, None),
            "coralstay-software-factory/orch",
        )
        self.assertEqual(
            git_extractor._infer_git_repo_bucket(scan_root / "coralstay-software-factory" / "components", scan_root, None),
            "coralstay-software-factory/components",
        )
        self.assertEqual(git_extractor._infer_git_repo_bucket(scan_root / "dev-tools" / "cdc" / "sub", scan_root, None), "dev-tools/cdc")
        self.assertEqual(git_extractor._infer_git_repo_bucket(scan_root / "freeride", scan_root, None), "freeride")
        self.assertEqual(git_extractor._infer_git_repo_bucket(scan_root / "plain" / "nested", scan_root, None), "plain/nested")

        raw_log = (
            "\x1eabc1234\x1f2026-12-10 11:00\x1fAlice\x1fG\x1fAlice Key\x1ffeat: full\x1fSigned-off-by: Alice"
            "\x1edef5678\x1f2026-12-09 10:00\x1fBob\x1fN\x1f\x1ffix: sixcols"
            "\x1ebad1\x1fshort\x1fonly\x1ffive\x1fcols\x1e   "
        )
        parsed = git_extractor._parse_git_log_output(raw_log, Path("/repo/x"))
        self.assertEqual(len(parsed), 2)
        self.assertEqual(
            (parsed[0].hash, parsed[0].date, parsed[0].author, parsed[0].signature_status, parsed[0].signer, parsed[0].subject, parsed[0].trailers, parsed[0].repo_path),
            ("abc1234", "2026-12-10 11:00", "Alice", "G", "Alice Key", "feat: full", "Signed-off-by: Alice", "/repo/x"),
        )
        self.assertEqual((parsed[1].hash, parsed[1].trailers), ("def5678", ""))

        merged = git_extractor._merge_bucket_commits(
            [parsed[1]],
            [parsed[1], parsed[0], models.GitCommitRecord("abc1234", "2026-12-10 11:00", "A", "G", "", "dup-diff-repo", "", "/repo/y")],
        )
        self.assertEqual([(item.hash, item.repo_path) for item in merged], [("abc1234", "/repo/y"), ("abc1234", "/repo/x"), ("def5678", "/repo/x")])

    def test_git_extractor_discovery_limits_and_errors(self) -> None:
        raw_log = "\x1eabc1234\x1f2026-12-10 11:00\x1fAlice\x1fG\x1fAlice Key\x1ffeat: full\x1f"
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            parent_repo = root / "dev-tools" / "app"
            nested_repo = parent_repo / "sub"
            (parent_repo / ".git").mkdir(parents=True)
            nested_repo.mkdir(parents=True)
            (nested_repo / ".git").write_text("gitdir: ../.git/modules/sub\n", encoding="utf-8")
            (root / "node_modules" / "skip" / ".git").mkdir(parents=True)

            runtime_context = adapters.runtime.RuntimeContext(home_dir=root / "home")
            discovered = git_extractor._discover_git_repositories(root, runtime_context)
            self.assertEqual(discovered, [(parent_repo, "dev-tools/app"), (nested_repo, "dev-tools/app")])

            seen_commands: list[list[str]] = []

            def fake_git_run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_commands.append(command)
                repo_arg = command[2]
                out = "\x1e111\x1f2026-12-01 09:00\x1fA\x1fG\x1fS\x1fparent\x1f" if repo_arg == str(parent_repo) else "\x1e222\x1f2026-12-02 09:00\x1fB\x1fG\x1fS\x1fnested\x1f"
                return subprocess.CompletedProcess(command, 0, stdout=out, stderr="")

            with mock.patch("subprocess.run", side_effect=fake_git_run):
                commits_map = git_extractor.extract_git_commit_logs(root, runtime_context=runtime_context, max_count=2)
            self.assertEqual([item.hash for item in commits_map["dev-tools/app"]], ["222", "111"])
            self.assertTrue(all("--max-count=2" in command for command in seen_commands))

            seen_commands.clear()
            with mock.patch("subprocess.run", side_effect=fake_git_run):
                git_extractor._extract_single_repo_commits("git", parent_repo, "b", 5.0, 0, None)
                git_extractor._extract_single_repo_commits("git", parent_repo, "b", 5.0, 1, None)
            self.assertNotIn("--max-count=0", seen_commands[0])
            self.assertIn("--max-count=1", seen_commands[1])

            warnings_list: list[str] = []
            with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["git"], 1)):
                timed_out = git_extractor._extract_single_repo_commits("git", parent_repo, "b", 5.0, None, warnings_list)
            self.assertEqual(timed_out, [])
            self.assertEqual(len(warnings_list), 1)
            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["git"], 1, stdout=raw_log, stderr="err")):
                self.assertEqual(git_extractor._extract_single_repo_commits("git", parent_repo, "b", 5.0, None, None), [])
            with mock.patch("shutil.which", return_value=None):
                self.assertEqual(git_extractor.extract_git_commit_logs(root, runtime_context=runtime_context), {})

    def test_trajectory_antigravity_filters_and_sequence_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fake_home = Path(temp_dir) / "home"
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            cli_dir = runtime_context.gemini_home / "antigravity-cli"
            brain = cli_dir / "brain"
            cli_dir.mkdir(parents=True)
            (cli_dir / "history.jsonl").write_text(
                json.dumps({"conversationId": "prim-1", "workspace": str(fake_home / "ws-history")}) + "\n"
                + json.dumps({"conversationId": "prim-empty"}) + "\n", encoding="utf-8",
            )
            prim_lines = [
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "<CONTEXT_SUMMARY>only summary</CONTEXT_SUMMARY>"},
                {"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "<CONTEXT_SUMMARY>s</CONTEXT_SUMMARY><USER_REQUEST>extracted inner</USER_REQUEST>"},
                {"type": "PLANNER_RESPONSE", "content": "planner reply", "tool_calls": ["bad", {"name": "Bash", "args": {"command": "ls"}}]},
                {"type": "GENERIC", "content": "dir listing"},
                {"type": "CHECKPOINT", "content": ""},
                {"type": "GENERIC", "content": "fallback tool output"},
                {"type": "SYSTEM_MESSAGE", "content": "bg done"},
                {"type": "ERROR_MESSAGE", "content": "err output"},
                {"type": "GENERIC", "content": "<CONTEXT_SUMMARY>skip result</CONTEXT_SUMMARY>"},
            ]
            fixtures = (
                ("prim-1", "transcript_full.jsonl", prim_lines),
                ("nonprim-explicit", "transcript.jsonl", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"Active Workspaces:\n- {fake_home}/ws-active\n<USER_REQUEST>explicit req</USER_REQUEST>"}]),
                ("subagent-drop", "transcript.jsonl", [{"type": "USER_INPUT", "source": "SYSTEM", "content": "subagent prompt"}, {"type": "PLANNER_RESPONSE", "content": "subagent reply"}]),
                ("planner-only", "transcript.jsonl", [{"type": "PLANNER_RESPONSE", "content": "orphan reply"}]),
                ("tmp-drop", "transcript.jsonl", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Command Working Directory: /tmp/ephemeral\n<USER_REQUEST>drop me</USER_REQUEST>"}]),
                ("priv-tmp-drop", "transcript.jsonl", [{"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "Command Working Directory: /private/tmp/ephemeral\n<USER_REQUEST>drop me</USER_REQUEST>"}]),
                ("prim-empty", "transcript.jsonl", [{"type": "CHECKPOINT", "content": ""}]),
            )
            for slug, filename, records in fixtures:
                log_path = brain / slug / ".system_generated" / "logs" / filename
                log_path.parent.mkdir(parents=True)
                log_path.write_text("\n".join(json.dumps(item) for item in records) + "\n", encoding="utf-8")

            sessions = trajectory_antigravity.extract_antigravity_trajectories(runtime_context)
            self.assertEqual(set(sessions.keys()), {"prim-1", "nonprim-explicit"})
            prim_events = sessions["prim-1"]
            self.assertEqual([event.step_index for event in prim_events], [0, 1, 2, 3, 4, 5, 6])
            self.assertEqual((prim_events[0].content, prim_events[0].project), ("extracted inner", "~/ws-history"))
            self.assertEqual([prim_events[index].tool_name for index in (3, 4, 5, 6)], ["Bash", "tool", "background_task", "error"])
            self.assertEqual(sessions["nonprim-explicit"][0].project, "~/ws-active")

    def test_trajectory_extractors_existing_jsonl_and_merge(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            cli_dir = runtime_context.gemini_home / "antigravity-cli"
            expl_log = cli_dir / "brain" / "nonprim-explicit" / ".system_generated" / "logs" / "transcript.jsonl"
            expl_log.parent.mkdir(parents=True)
            expl_log.write_text(
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": f"Active Workspaces:\n- {fake_home}/ws-active\n<USER_REQUEST>explicit req</USER_REQUEST>"}) + "\n",
                encoding="utf-8",
            )
            data_dir = root / "traj_data"
            data_dir.mkdir()
            (data_dir / "s_a.jsonl").write_text(
                json.dumps({"session_id": "sess-first", "step_index": "", "role": "user", "content": "first"}) + "\n"
                + json.dumps({"session_id": "sess-second-ignored-key", "step_index": 7, "role": "assistant", "content": "second"}) + "\n"
                + json.dumps({"session_id": "sess-first", "step_index": 8, "role": "thought", "content": "invalid-role"}) + "\n"
                + json.dumps({"session_id": "sess-first", "step_index": 9, "role": "user", "content": ""}) + "\n",
                encoding="utf-8",
            )
            loaded_sessions = trajectory_extractors.load_existing_trajectory_events(data_dir)
            self.assertEqual(set(loaded_sessions.keys()), {"sess-first"})
            self.assertEqual([(item.step_index, item.role) for item in loaded_sessions["sess-first"]], [(0, "user"), (7, "assistant")])
            merged_all = trajectory_extractors.extract_all_trajectory_events(existing_sessions=loaded_sessions, runtime_context=runtime_context)
            self.assertEqual(set(merged_all.keys()), {"nonprim-explicit", "sess-first"})

    def test_git_extractor_gitdir_commondir_and_discovery_order_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            scan_root = root / "githubs"
            outside_git = root / "outside_git"
            outside_git.mkdir()
            repo_dir = scan_root / "dev-tools" / "cdc"
            real_git, colon_git = repo_dir / ".real_git", repo_dir / "dir:sub"
            bak_git, common_git = repo_dir / "old.bak", scan_root / "dev-tools" / "common_git"
            for folder in (real_git, colon_git, bak_git, common_git):
                folder.mkdir(parents=True)

            git_file = repo_dir / ".git"
            git_file.write_bytes(b"\xff\xfe")
            self.assertFalse(git_extractor._is_safe_gitdir_file(git_file, repo_dir, scan_root))
            for bad_payload in ("not-a-header\n", "gitdir:   \n", "gitdir: bad\x00path\n", "gitdir: ./old.bak\n", f"gitdir: {outside_git}\n"):
                git_file.write_text(bad_payload, encoding="utf-8")
                self.assertFalse(git_extractor._is_safe_gitdir_file(git_file, repo_dir, scan_root))
            git_file.write_text("gitdir: ./dir:sub\nignored-second-line\n", encoding="utf-8")
            self.assertTrue(git_extractor._is_safe_gitdir_file(git_file, repo_dir, scan_root))

            git_file.write_text("gitdir: ./.real_git\n", encoding="utf-8")
            commondir_file = real_git / "commondir"
            commondir_file.symlink_to(common_git)
            self.assertFalse(git_extractor._is_safe_gitdir_file(git_file, repo_dir, scan_root))
            commondir_file.unlink()
            commondir_file.write_bytes(b"\xff\xfe")
            self.assertFalse(git_extractor._is_safe_gitdir_file(git_file, repo_dir, scan_root))
            for bad_common in ("   \n", f"{outside_git}\n", "../old.bak\n"):
                commondir_file.write_text(bad_common, encoding="utf-8")
                self.assertFalse(git_extractor._is_safe_gitdir_file(git_file, repo_dir, scan_root))
            commondir_file.write_text("../../common_git\n", encoding="utf-8")
            self.assertTrue(git_extractor._is_safe_gitdir_file(git_file, repo_dir, scan_root))

            outside_repo = root / "outside_repo"
            (outside_repo / ".git").mkdir(parents=True)
            linked_repo = scan_root / "linked_repo"
            linked_repo.symlink_to(outside_repo)
            bak_repo = scan_root / "backup.bak"
            (bak_repo / ".git").mkdir(parents=True)
            self.assertFalse(git_extractor._is_safe_git_repo_entry(linked_repo, scan_root))
            self.assertFalse(git_extractor._is_safe_git_repo_entry(bak_repo, scan_root))

            nested_repo = repo_dir / "nested"
            (nested_repo / ".git").mkdir(parents=True)
            discovered = git_extractor._discover_git_repositories(scan_root, adapters.runtime.RuntimeContext(home_dir=root))
            self.assertEqual([entry[0] for entry in discovered], [repo_dir, nested_repo])
            with mock.patch("subprocess.run", side_effect=OSError("git-missing")):
                self.assertEqual(git_extractor._extract_single_repo_commits("git", repo_dir, "dev-tools/cdc", 5.0, None, []), [])

    def test_trajectory_extractors_coercion_and_symlink_dir_guards(self) -> None:
        self.assertEqual(trajectory_antigravity._resolve_step_index(3.0, 9), 3)
        self.assertEqual(trajectory_antigravity._resolve_step_index(float("nan"), 9), 9)
        self.assertEqual(trajectory_antigravity._resolve_step_index(float("inf"), 9), 9)
        self.assertEqual(trajectory_extractors._nfc_value({"a": None, "b": "", "c": "ok"}, "a", "def"), "def")
        self.assertEqual(trajectory_extractors._nfc_value({"a": None, "b": "", "c": "ok"}, "b", "def"), "def")
        self.assertEqual(trajectory_extractors._nfc_value({"a": None, "b": "", "c": "ok"}, "c", "def"), "ok")
        for bad_step in (True, None, "", float("nan"), float("inf"), "not-int", object()):
            self.assertEqual(trajectory_extractors._coerce_finite_step_index(bad_step), 0)
        self.assertEqual(trajectory_extractors._coerce_finite_step_index(4.0), 4)
        self.assertEqual(trajectory_extractors._coerce_finite_step_index("7"), 7)
        valid_event = trajectory_extractors._parse_trajectory_event_dict({"role": "user", "content": "hi", "sort_ts": 12.5}, Path("s.jsonl"))
        nan_event = trajectory_extractors._parse_trajectory_event_dict({"role": "user", "content": "hi", "sort_ts": float("nan")}, Path("s.jsonl"))
        assert valid_event is not None and nan_event is not None
        self.assertEqual((valid_event.sort_ts, nan_event.sort_ts), (12.5, 0.0))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            real_data = root / "real_data"
            real_data.mkdir()
            (real_data / "s.jsonl").write_text('{"role":"user","content":"ok"}\n', encoding="utf-8")
            link_data = root / "link_data"
            link_data.symlink_to(real_data)
            self.assertEqual(trajectory_extractors.load_existing_trajectory_events(root / "missing"), {})
            self.assertEqual(trajectory_extractors.load_existing_trajectory_events(link_data), {})

    def test_trajectory_antigravity_redaction_fifo_subagent_and_hidden_skips(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            brain_dir = fake_home / ".gemini" / "antigravity-cli" / "brain"
            (brain_dir / ".hidden_conv" / ".system_generated" / "logs").mkdir(parents=True)
            (brain_dir / "stray_file.txt").write_text("ignore", encoding="utf-8")

            conv_keep = "abcdef1234567890"
            keep_log = brain_dir / conv_keep / ".system_generated" / "logs" / "transcript.jsonl"
            keep_log.parent.mkdir(parents=True)
            keep_log.write_text(
                "\n".join([
                    json.dumps({"type": "PLANNER_RESPONSE", "content": "start", "tool_calls": [{"name": "Bash", "args": {"command": "echo AKIAIOSFODNN7EXAMPLE"}}, {"name": "CustomTool", "args": {"api_key": "secret-val"}}]}),
                    json.dumps({"type": "GENERIC", "content": "AKIAIOSFODNN7EXAMPLE"}),
                    json.dumps({"type": "GENERIC", "content": "second-output"}),
                    json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "<USER_REQUEST>keep me</USER_REQUEST>"}),
                    json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "   "}),
                ]) + "\n",
                encoding="utf-8",
            )
            sub_log = brain_dir / "subagent12345678" / ".system_generated" / "logs" / "transcript.jsonl"
            sub_log.parent.mkdir(parents=True)
            sub_log.write_text(
                json.dumps({"type": "USER_INPUT", "source": "USER_EXPLICIT", "content": "no user request tag"}) + "\n",
                encoding="utf-8",
            )
            no_explicit_log = brain_dir / "noexplicit123456" / ".system_generated" / "logs" / "transcript.jsonl"
            no_explicit_log.parent.mkdir(parents=True)
            no_explicit_log.write_text(
                "\n".join([
                    json.dumps({"type": "PLANNER_RESPONSE", "content": "assistant first"}),
                    json.dumps({"type": "USER_INPUT", "source": "SYSTEM", "content": "auto turn"}),
                ]) + "\n",
                encoding="utf-8",
            )

            runtime_context = adapters.runtime.RuntimeContext(home_dir=fake_home)
            san_sessions = trajectory_antigravity.extract_antigravity_trajectories(
                runtime_context, redaction_context=models.RedactionContext(enabled=True, stats={})
            )
            self.assertEqual(set(san_sessions.keys()), {conv_keep})
            self.assertTrue(san_sessions[conv_keep][0].project.endswith("/abcdef12"))
            results = [event for event in san_sessions[conv_keep] if event.role == "tool_result"]
            self.assertEqual([event.tool_name for event in results], ["Bash", "CustomTool"])
            self.assertIn("[REDACTED_API_KEY]", results[0].content)
            calls = [event for event in san_sessions[conv_keep] if event.role == "tool_call"]
            self.assertIn("[REDACTED_API_KEY]", calls[0].content)
            self.assertIn("[REDACTED_KEY]", calls[1].content)

            raw_sessions = trajectory_antigravity.extract_antigravity_trajectories(
                runtime_context, redaction_context=models.RedactionContext(enabled=False)
            )
            raw_results = [event for event in raw_sessions[conv_keep] if event.role == "tool_result"]
            self.assertIn("AKIAIOSFODNN7EXAMPLE", raw_results[0].content)
            with mock.patch.object(Path, "stat", side_effect=OSError("gone")):
                self.assertIsNone(
                    trajectory_antigravity._extract_session_file(
                        keep_log, "Antigravity CLI", "antigravity-cli",
                        models.AntigravityHistoryIndex(frozenset(), {}), fake_home,
                    )
                )


class TestOpsUnitGuards(unittest.TestCase):
    """collector/ops.py Git 스냅샷·원격 push·launchd·키워드 검색·자체 테스트 단위 오라클."""

    def test_ops_git_snapshot_gitignore_commit_failure_and_push_branches(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "repo"
            target.mkdir()
            (target / "doc.md").write_text("# Doc\n", encoding="utf-8")
            self.assertTrue(ops.commit_local_git_snapshot(target, 1, 0, 0, push_remote=False))
            self.assertTrue((target / ".gitignore").is_file())
            self.assertIn(".central-docs.lock", (target / ".gitignore").read_text(encoding="utf-8"))
            self.assertFalse(ops.commit_local_git_snapshot(target, 1, 0, 0, push_remote=False))

            (target / ".gitignore").write_text("CUSTOM_IGNORE\n", encoding="utf-8")
            ops._ensure_local_git_repo("git", target)
            self.assertEqual((target / ".gitignore").read_text(encoding="utf-8"), "CUSTOM_IGNORE\n")

            with mock.patch("shutil.which", return_value=None):
                self.assertFalse(ops.commit_local_git_snapshot(target, 1, 0, 0))
            with mock.patch("subprocess.run", side_effect=OSError("no git")):
                self.assertIsNone(ops._run_git_command("git", target, ["status"]))

            (target / "doc.md").write_text("# Changed\n", encoding="utf-8")
            with mock.patch.object(ops, "_run_git_command", side_effect=[
                subprocess.CompletedProcess(["git"], 0, "", ""),
                subprocess.CompletedProcess(["git"], 0, " M doc.md\n", ""),
                subprocess.CompletedProcess(["git"], 1, "", "commit failed"),
            ]):
                self.assertFalse(ops.commit_local_git_snapshot(target, 1, 0, 0))

            push_cases = [
                ([None], "생략"),
                ([subprocess.CompletedProcess(["git"], 1, "origin-url\n", "")], "생략"),
                ([subprocess.CompletedProcess(["git"], 0, "   ", "")], "생략"),
                ([subprocess.CompletedProcess(["git"], 0, "git@x:y.git\n", ""), None], "타임아웃"),
                ([subprocess.CompletedProcess(["git"], 0, "git@x:y.git\n", ""), subprocess.CompletedProcess(["git"], 0, "", "")], "push 완료"),
                ([subprocess.CompletedProcess(["git"], 0, "git@x:y.git\n", ""), subprocess.CompletedProcess(["git"], 1, "", "rejected\nmore")], "rejected"),
                ([subprocess.CompletedProcess(["git"], 0, "git@x:y.git\n", ""), subprocess.CompletedProcess(["git"], 1, "", "")], "unknown error"),
            ]
            for side_effects, expected_text in push_cases:
                output_buffer = io.StringIO()
                with mock.patch.object(ops, "_run_git_command", side_effect=side_effects), contextlib.redirect_stdout(output_buffer):
                    ops._push_to_origin_remote("git", target)
                self.assertIn(expected_text, output_buffer.getvalue())

    def test_ops_launchd_bva_status_parsing_logs_and_self_tests(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=root / "home")
            with mock.patch.object(sys, "platform", "linux"):
                ops.send_macos_notification("t", "m")
                self.assertRaises(RuntimeError, ops.install_launchd_agent, 60, False, False, runtime_context)
                self.assertRaises(RuntimeError, ops.uninstall_launchd_agent, runtime_context)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(ops.print_launchd_status(runtime_context), 1)

            with mock.patch.object(sys, "platform", "darwin"):
                with self.assertRaises(ValueError):
                    ops.install_launchd_agent(interval_seconds=59, runtime_context=runtime_context)
                ok_process = subprocess.CompletedProcess(["launchctl"], 0, stdout="", stderr="")
                with mock.patch("subprocess.run", return_value=ok_process), contextlib.redirect_stdout(io.StringIO()):
                    plist_path = ops.install_launchd_agent(interval_seconds=60, git_push=True, notify=True, runtime_context=runtime_context)
                plist_data = plistlib.loads(plist_path.read_bytes())
                self.assertEqual(plist_data["StartInterval"], 60)
                self.assertIn("--notify", plist_data["ProgramArguments"])
                self.assertIn("--git-push", plist_data["ProgramArguments"])

                (runtime_context.launchd_logs_dir / "central-docs.log").write_text("l1\nl2\nl3\nl4\n", encoding="utf-8")
                (runtime_context.launchd_logs_dir / "central-docs.err.log").write_text("e1\n", encoding="utf-8")
                status_process = subprocess.CompletedProcess(
                    ["launchctl"], 0, stdout="header\n  state = running\n  runs = 5\n  last exit code = 0\n", stderr=""
                )
                status_out = io.StringIO()
                with mock.patch("subprocess.run", return_value=status_process), contextlib.redirect_stdout(status_out):
                    self.assertEqual(ops.print_launchd_status(runtime_context), 0)
                rendered_status = status_out.getvalue()
                self.assertIn("state = running | runs = 5 | last exit code = 0", rendered_status)
                self.assertIn("l4", rendered_status)
                self.assertNotIn("      l1\n", rendered_status)
                self.assertIn("stderr 로그", rendered_status)

                fail_process = subprocess.CompletedProcess(["launchctl"], 1, stdout="", stderr="not loaded")
                with mock.patch("subprocess.run", return_value=fail_process), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(ops.print_launchd_status(runtime_context), 1)
                with mock.patch("subprocess.run", return_value=ok_process), contextlib.redirect_stdout(io.StringIO()):
                    self.assertTrue(ops.uninstall_launchd_agent(runtime_context))
                    self.assertFalse(ops.uninstall_launchd_agent(runtime_context))
                    self.assertEqual(ops.print_launchd_status(runtime_context), 1)

            with mock.patch.object(ops, "UNITTEST_PATH", root / "missing_test.py"), mock.patch("subprocess.run") as spy_miss_run:
                self.assertIsNone(ops.run_self_tests(verbose=False))
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as miss_exit:
                    ops.run_self_tests(verbose=True)
                self.assertEqual(miss_exit.exception.code, 1)
                self.assertEqual(spy_miss_run.call_count, 0)
            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["py"], 0, "", "")) as spy_run:
                with contextlib.redirect_stdout(io.StringIO()):
                    ops.run_self_tests(verbose=False)
                self.assertNotIn("-v", spy_run.call_args[0][0])
                with self.assertRaises(SystemExit) as verbose_exit:
                    ops.run_self_tests(verbose=True)
                self.assertEqual(verbose_exit.exception.code, 0)
                self.assertIn("-v", spy_run.call_args[0][0])

    def test_ops_keyword_search_negative_exclusions_and_pagination_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "target"
            target.mkdir()
            (target / "MANIFEST.json").write_text("[]", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(ops.run_keyword_search(target, "needle"), 1)

            manifest_items = [
                {"category": "design", "subcategory": "s", "project": "p", "flat_filename": "needle_flat.md", "source_path": "/a"},
                {"category": "design", "subcategory": "s", "project": "p", "flat_filename": "other1.md", "source_path": "/needle/src"},
                {"category": "design", "subcategory": "s", "project": "needle-proj", "flat_filename": "other2.md", "source_path": "/b"},
                {"category": "needle-cat", "subcategory": "s", "project": "p", "flat_filename": "other3.md", "source_path": "/c"},
                {"category": "design", "subcategory": "s", "project": "unrelated", "flat_filename": "unrelated.md", "source_path": "/z"},
            ]
            (target / "MANIFEST.json").write_text(json.dumps({"items": manifest_items}), encoding="utf-8")

            exact_120 = "needle " + ("a" * 113)
            over_120 = "needle " + ("b" * 114)
            prompt_lines = [
                json.dumps({"timestamp_iso": "t", "tool": "C", "project": "p", "session_id": "s", "source_path": "/x", "prompt_text": exact_120}),
                json.dumps({"timestamp_iso": "t", "tool": "C", "project": "p", "session_id": "s", "source_path": "/x", "prompt_text": over_120}),
                json.dumps({"timestamp_iso": "t", "tool": "C", "project": "needle-proj", "session_id": "s", "source_path": "/x", "prompt_text": "proj-only-hit"}),
                json.dumps({"timestamp_iso": "t", "tool": "C", "project": "other", "session_id": "s", "source_path": "/x", "prompt_text": "UNRELATED_PROMPT"}),
                *[
                    json.dumps({"timestamp_iso": "t", "tool": "C", "project": "p", "session_id": f"p{index}", "source_path": "/x", "prompt_text": f"needle extra {index}"})
                    for index in range(18)
                ],
            ]
            (target / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl").write_text("\n".join(prompt_lines) + "\n", encoding="utf-8")

            traj_data = target / "trajectories" / "data"
            traj_data.mkdir(parents=True)
            traj_lines = [
                json.dumps({"role": "user", "tool_name": "", "content": "needle EXCLUDED_USER_ROLE", "timestamp_iso": "t", "tool": "C", "project": "p", "session_id": "s", "step_index": 0}),
                json.dumps({"role": "assistant", "tool_name": "", "content": "UNRELATED_TRAJ", "timestamp_iso": "t", "tool": "C", "project": "p", "session_id": "s", "step_index": 1}),
                json.dumps({"role": "assistant", "tool_name": "", "content": exact_120, "timestamp_iso": "t", "tool": "C", "project": "p", "session_id": "s", "step_index": 2}),
                json.dumps({"role": "tool_call", "tool_name": "needle_tool", "content": "tool-name-hit", "timestamp_iso": "t", "tool": "C", "project": "p", "session_id": "s", "step_index": 3}),
                *[
                    json.dumps({"role": "assistant", "tool_name": "", "content": f"needle traj {index} " + ("q" * 120), "timestamp_iso": "t", "tool": "C", "project": "p", "session_id": "s", "step_index": index + 4})
                    for index in range(19)
                ],
            ]
            (traj_data / "s1.jsonl").write_text("\n".join(traj_lines) + "\n", encoding="utf-8")

            search_out = io.StringIO()
            with contextlib.redirect_stdout(search_out):
                self.assertEqual(ops.run_keyword_search(target, "needle"), 0)
            output_text = search_out.getvalue()
            self.assertIn("🔎 [파일/경로 검색] 'needle' 결과: 4건", output_text)
            self.assertNotIn("unrelated.md", output_text)
            self.assertIn("💬 [프롬프트 본문 검색] 'needle' 결과: 21건", output_text)
            self.assertIn("... 외 1건 (전체 내용은 prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md 참조)", output_text)
            self.assertIn(f"↳ 내용: {exact_120}\n", output_text)
            self.assertIn(f"↳ 내용: {over_120[:120]}...\n", output_text)
            self.assertNotIn("UNRELATED_PROMPT", output_text)
            self.assertIn("⚙️ [세션 응답·생성 프롬프트·실행 기록 검색 (L4)] 'needle' 결과: 21건", output_text)
            self.assertIn("... 외 1건 (전체 내용은 trajectories/README.md 참조)", output_text)
            self.assertIn("tool_call:needle_tool", output_text)
            self.assertNotIn("EXCLUDED_USER_ROLE", output_text)
            self.assertNotIn("UNRELATED_TRAJ", output_text)

    def test_ops_notification_push_lines_and_launchd_fallback_paths(self) -> None:
        with mock.patch.object(ops.sys, "platform", "linux"), mock.patch("subprocess.run") as spy_run:
            ops.send_macos_notification("t", "m")
            self.assertEqual(spy_run.call_count, 0)
        with (
            mock.patch.object(ops.sys, "platform", "darwin"),
            mock.patch.object(ops.shutil, "which", return_value=None),
            mock.patch("subprocess.run") as spy_run,
        ):
            ops.send_macos_notification("t", "m")
            self.assertEqual(spy_run.call_count, 0)
        with (
            mock.patch.object(ops.sys, "platform", "darwin"),
            mock.patch.object(ops.shutil, "which", return_value="/usr/bin/osascript"),
            mock.patch("subprocess.run") as spy_run,
        ):
            ops.send_macos_notification("T" * 130 + "\nX", "M" * 210 + "\rY")
        self.assertEqual((spy_run.call_count, spy_run.call_args.kwargs["timeout"]), (1, 5))
        self.assertEqual((len(spy_run.call_args.args[0][-1]), len(spy_run.call_args.args[0][-2])), (120, 200))

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=root / "home")
            push_out = io.StringIO()
            with (
                mock.patch.object(
                    ops, "_run_git_command",
                    side_effect=[
                        mock.MagicMock(returncode=0, stdout="https://origin\n", stderr=""),
                        mock.MagicMock(returncode=1, stdout="", stderr="first-err-line\nsecond-err-line\n"),
                    ],
                ),
                contextlib.redirect_stdout(push_out),
            ):
                ops._push_to_origin_remote("/usr/bin/git", root, runtime_context=runtime_context)
            self.assertIn("first-err-line", push_out.getvalue())
            self.assertNotIn("second-err-line", push_out.getvalue())

            with (
                mock.patch.object(ops.shutil, "which", return_value="/usr/bin/git"),
                mock.patch.object(ops, "_ensure_local_git_repo"),
                mock.patch.object(ops, "_run_git_command", return_value=mock.MagicMock(returncode=0, stdout="", stderr="")) as spy_git,
            ):
                self.assertFalse(ops.commit_local_git_snapshot(root, 1, 0, 0, runtime_context=runtime_context))
            self.assertEqual(spy_git.call_count, 2)

            launch_out = io.StringIO()
            with (
                mock.patch.object(ops.sys, "platform", "darwin"),
                mock.patch.object(ops.shutil, "which", return_value=None),
                mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout="state = active\n", stderr="")) as spy_lc,
                contextlib.redirect_stdout(launch_out),
            ):
                plist_path = ops.install_launchd_agent(interval_seconds=1800000, runtime_context=runtime_context)
                self.assertEqual(plistlib.loads(plist_path.read_bytes())["ProgramArguments"][0], str(ops.ENTRYPOINT_SCRIPT))
                self.assertIn("(500.0시간)", launch_out.getvalue())
                (runtime_context.launchd_logs_dir / "central-docs.log").write_text("L1\nL2\nL3\nL4\n", encoding="utf-8")
                self.assertEqual(ops.print_launchd_status(runtime_context=runtime_context), 0)
                self.assertTrue(ops.uninstall_launchd_agent(runtime_context=runtime_context))
            self.assertTrue(all(call.args[0][0] == "/bin/launchctl" for call in spy_lc.call_args_list))
            self.assertNotIn("      L1\n", launch_out.getvalue())
            self.assertIn("      L2\n", launch_out.getvalue())

    def test_ops_launchd_bootstrap_error_exact_20_search_and_self_test_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=root / "home")
            with (
                mock.patch.object(ops.sys, "platform", "darwin"),
                mock.patch("subprocess.run", side_effect=[mock.MagicMock(returncode=0), mock.MagicMock(returncode=2, stdout="", stderr="boom")]),
                self.assertRaises(RuntimeError),
            ):
                ops.install_launchd_agent(interval_seconds=60, runtime_context=runtime_context)

            self.assertEqual(ops.run_keyword_search(root / "no_manifest_dir", "needle"), 1)
            exact_twenty_dir = root / "exact20"
            (exact_twenty_dir / "trajectories" / "data").mkdir(parents=True)
            (exact_twenty_dir / "MANIFEST.json").write_text('{"items": []}', encoding="utf-8")
            body_exact = "needle " + ("a" * 113)
            body_over = "needle " + ("b" * 114)
            (exact_twenty_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl").write_text(
                "\n".join(json.dumps({"prompt_text": body_exact if index == 0 else f"needle {index}"}) for index in range(20)) + "\n",
                encoding="utf-8",
            )
            (exact_twenty_dir / "trajectories" / "data" / "s.jsonl").write_text(
                "\n".join(
                    json.dumps({"role": "assistant", "content": body_exact if index == 0 else (body_over if index == 1 else f"needle {index}")})
                    for index in range(20)
                ) + "\n",
                encoding="utf-8",
            )
            exact_out = io.StringIO()
            with contextlib.redirect_stdout(exact_out):
                self.assertEqual(ops.run_keyword_search(exact_twenty_dir, "needle"), 0)
            self.assertNotIn("... 외 ", exact_out.getvalue())
            self.assertEqual(exact_out.getvalue().count("↳ 내용:"), 40)
            self.assertIn(f"↳ 내용: {body_exact}\n", exact_out.getvalue())
            self.assertIn(f"↳ 내용: {body_over[:120]}...\n", exact_out.getvalue())

            with (
                mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=1, stdout="", stderr="fail")),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as test_exit,
            ):
                ops.run_self_tests(verbose=False)
            self.assertEqual(test_exit.exception.code, 1)

    def test_ops_pipe_json_and_ndjson_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            runtime_context = adapters.runtime.RuntimeContext(home_dir=root / "home")
            linux_out = io.StringIO()
            with mock.patch.object(sys, "platform", "linux"), contextlib.redirect_stdout(linux_out):
                self.assertEqual(ops.print_launchd_status(runtime_context, output_format="json"), 1)
            self.assertEqual(json.loads(linux_out.getvalue())["summary"]["platform"], "linux")

            darwin_out = io.StringIO()
            with mock.patch.object(sys, "platform", "darwin"), contextlib.redirect_stdout(darwin_out):
                self.assertEqual(ops.print_launchd_status(runtime_context, output_format="json"), 1)
                plist_path = runtime_context.launch_agents_dir / f"{runtime_context.launchd_label}.plist"
                plist_path.parent.mkdir(parents=True, exist_ok=True)
                plist_path.write_text("ok", encoding="utf-8")
                self.assertEqual(ops.print_launchd_status(runtime_context, output_format="ndjson"), 0)
            lines = darwin_out.getvalue().strip().splitlines()
            self.assertEqual(json.loads(lines[-1])["installed"], True)

            missing_out, bad_out, hit_out = io.StringIO(), io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(missing_out):
                self.assertEqual(ops.run_keyword_search(root / "missing", "q", output_format="json"), 1)
            self.assertEqual(json.loads(missing_out.getvalue())["verdict"], "FAIL")

            target = root / "tg"
            target.mkdir()
            (target / "MANIFEST.json").write_text("{bad", encoding="utf-8")
            with contextlib.redirect_stdout(bad_out):
                self.assertEqual(ops.run_keyword_search(target, "q", output_format="json"), 1)
            self.assertIn("unreadable", json.loads(bad_out.getvalue())["summary"]["error"])

            (target / "MANIFEST.json").write_text(
                json.dumps({"items": ["not-dict", {"flat_filename": "q.md", "source_path": "/a/q.md", "project": "p", "category": "design", "subcategory": "s"}]}),
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(hit_out):
                self.assertEqual(ops.run_keyword_search(target, "q", output_format="json"), 0)
            payload = json.loads(hit_out.getvalue())
            self.assertEqual((payload["verdict"], payload["summary"]["matches"], payload["items"][0]["path"]), ("PASS", 1, "/a/q.md"))


class TestEntrypointFacadeWrappersGuards(unittest.TestCase):
    """central-docs-collector.py 파사드 전 래퍼·REDACTION_CONFIG_PATH 우선순위·인자 경계·__all__ 단위 오라클."""

    def test_facade_binding_redaction_precedence_all_exports_and_main(self) -> None:
        facade = _load_facade_module("facade_unit_r4_a")
        exported_all = list(facade.__all__)  # type: ignore[attr-defined]
        self.assertIn("sanitize_public_text", exported_all)
        self.assertIn("is_secret_or_blocked", exported_all)
        self.assertEqual([name for name in exported_all if name.startswith("_")], [])

        bound_exact = facade._bind_positional_and_keyword_args("fn", 2, ("a", "b"), (1, 2), {})  # type: ignore[attr-defined]
        self.assertEqual(bound_exact, {"a": 1, "b": 2})
        with self.assertRaises(TypeError):
            facade._bind_positional_and_keyword_args("fn", 2, ("a", "b"), (1, 2, 3), {})  # type: ignore[attr-defined]
        with self.assertRaises(TypeError):
            facade._bind_positional_and_keyword_args("fn", 2, ("a", "b"), (1,), {"a": 9})  # type: ignore[attr-defined]

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            ambient_config = root / "ambient.json"
            patched_config = root / "patched.json"
            ambient_config.write_text(json.dumps({"rules": [{"category": "AMB", "replacement": "<AMB>", "terms": ["SECRET_A"]}]}), encoding="utf-8")
            patched_config.write_text(json.dumps({"rules": [{"category": "PAT", "replacement": "<PAT>", "terms": ["SECRET_P"]}]}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"CENTRAL_DOCS_REDACTION_FILE": str(ambient_config)}):
                default_context = facade._build_runtime_context()  # type: ignore[attr-defined]
                self.assertTrue(default_context.use_env_redaction)
                self.assertEqual(facade.load_custom_redaction_rules(), [("AMB", "SECRET_A", "<AMB>")])  # type: ignore[attr-defined]
                with mock.patch.object(facade, "REDACTION_CONFIG_PATH", patched_config):
                    patched_context = facade._build_runtime_context()  # type: ignore[attr-defined]
                    self.assertFalse(patched_context.use_env_redaction)
                    self.assertEqual(facade.load_custom_redaction_rules(), [("PAT", "SECRET_P", "<PAT>")])  # type: ignore[attr-defined]
                    self.assertEqual(facade.load_custom_redaction_rules(ambient_config), [("AMB", "SECRET_A", "<AMB>")])  # type: ignore[attr-defined]

        with mock.patch.object(facade._cli, "run_cli") as spy_run_cli:  # type: ignore[attr-defined]
            facade.main()  # type: ignore[attr-defined]
        self.assertIs(spy_run_cli.call_args.kwargs["install_signal_handlers"], False)

    def test_facade_all_scanner_extractor_writer_and_audit_wrappers(self) -> None:
        facade = _load_facade_module("facade_unit_r4_b")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_home = root / "home"
            workspace_dir, target_dir = fake_home / "githubs", fake_home / "central-docs"
            doc_path = workspace_dir / "app" / "CLAUDE.md"
            doc_path.parent.mkdir(parents=True)
            doc_path.write_text("# App\n", encoding="utf-8")
            target_dir.mkdir(parents=True)

            with contextlib.ExitStack() as patch_stack:
                patch_stack.enter_context(mock.patch.object(facade, "CLAUDE_HOME", fake_home / ".claude"))
                patch_stack.enter_context(mock.patch.object(facade, "GEMINI_HOME", fake_home / ".gemini"))
                patch_stack.enter_context(mock.patch.object(facade, "CODEX_HOME", fake_home / ".codex"))
                patch_stack.enter_context(mock.patch.object(facade, "CURSOR_HOME", fake_home / ".cursor"))
                self.assertEqual(facade._scan_claude_global(), [])  # type: ignore[attr-defined]
                self.assertEqual(facade._scan_antigravity_global(), [])  # type: ignore[attr-defined]
                self.assertEqual(facade._scan_codex_global(), [])  # type: ignore[attr-defined]
                self.assertEqual(facade._scan_cursor_global(), [])  # type: ignore[attr-defined]
                self.assertEqual(facade.scan_global_ai_dirs(), [])  # type: ignore[attr-defined]
                self.assertEqual(len(facade.scan_workspace(workspace_dir)), 1)  # type: ignore[attr-defined]
                self.assertEqual(facade.write_codex_memories_goals_archive(target_dir), [])  # type: ignore[attr-defined]
                self.assertEqual(facade.extract_all_trajectory_events(), {})  # type: ignore[attr-defined]

                sample_prompt = models.PromptRecord("2026-12-10 10:00:00", 100.0, "Claude Code", "history.jsonl", "~/app", "s1", "/s", "hello")
                self.assertGreaterEqual(len(facade.write_extracted_prompt_archives(target_dir, [sample_prompt])), 1)  # type: ignore[attr-defined]
                pages = facade._write_chunked_tool_months(target_dir / "chunks", "claude", "Claude", [sample_prompt])  # type: ignore[attr-defined]
                self.assertEqual(pages[0]["ym"], "2026-12")
                sample_event = models.TrajectoryEvent("s1", 0, "2026-12-10 10:00:00", 100.0, "Claude Code", "~/githubs/app", "user", "", "hi", "/s")
                traj_readme, by_repo_traj = facade.write_session_trajectory_archives(target_dir, {"s1": [sample_event]}, {"app"})  # type: ignore[attr-defined]
                self.assertTrue(traj_readme.is_file())
                self.assertIn("app", by_repo_traj)
                sample_item = models.CollectedItem("agent", "claude-md", "app", "workspace", str(doc_path), "app/CLAUDE.md", "agent__app__CLAUDE.md", ".md", 6, "2026", "abc")
                by_repo_dir, decisions_md = facade.write_by_repo_structure_and_decisions_index(target_dir, workspace_dir, [sample_item], [sample_prompt], {}, by_repo_traj)  # type: ignore[attr-defined]
                self.assertTrue(by_repo_dir.is_dir() and decisions_md.is_file())
                self.assertTrue(facade.write_references_directory(target_dir, workspace_dir).is_dir())  # type: ignore[attr-defined]
                self.assertTrue(facade.write_prompt_hierarchy_directory(target_dir, [sample_item], [sample_prompt], {}).is_dir())  # type: ignore[attr-defined]
                self.assertTrue(facade.write_prompt_hierarchy_markdown(target_dir, [sample_item], 1, {}).is_file())  # type: ignore[attr-defined]
                self.assertTrue(facade.generate_index_markdown(target_dir, workspace_dir, [sample_item], 1, False, (1, 1)).is_file())  # type: ignore[attr-defined]

                audit_path, audit_warns = facade.generate_coverage_audit_markdown(  # type: ignore[attr-defined]
                    target_dir, workspace_dir, [sample_item], 1, 0, {}, {}, False, {"API_SECRET": 2}, (3, 9), {doc_path.resolve()}, False,
                )
                audit_text = audit_path.read_text(encoding="utf-8")
                self.assertEqual(audit_warns, [])
                self.assertIn("3개 세션 (9 스텝)", audit_text)
                self.assertIn("| `API_SECRET` | 2 |", audit_text)
                with self.assertRaises(TypeError):
                    facade.generate_coverage_audit_markdown(target_dir, workspace_dir, [], prev_stats={}, previous_stats={})  # type: ignore[attr-defined]
                with self.assertRaises(TypeError):
                    facade.generate_coverage_audit_markdown(target_dir, workspace_dir, [], 0, 0, {}, {}, False, None, None, None, False, "extra")  # type: ignore[attr-defined]
                with self.assertRaises(TypeError):
                    facade.collect_all(workspace_dir, target_dir, False, True, False, False, False, False, True, "extra")  # type: ignore[attr-defined]

    def test_facade_remaining_wrappers_overrides_defaults_and_arity_bounds(self) -> None:
        facade = _load_facade_module("facade_unit_r4_c")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target_dir = root / "githubs", root / "central-docs"
            workspace_dir.mkdir()
            target_dir.mkdir()
            def custom_scan(root_arg: Path, include_tasks: bool = True) -> list[object]:
                del root_arg, include_tasks
                return []
            with mock.patch.object(facade, "scan_workspace", custom_scan):
                self.assertIs(facade._build_runtime_context().scan_workspace_override, custom_scan)  # type: ignore[attr-defined]
            self.assertIsNone(facade._build_runtime_context().scan_workspace_override)  # type: ignore[attr-defined]

            shared_stats: dict[str, int] = {"S": 1}
            with mock.patch.object(facade._writers, "write_codex_memories_goals_archive", return_value=[]) as spy_codex:  # type: ignore[attr-defined]
                facade.write_codex_memories_goals_archive(target_dir, redaction_stats=shared_stats)  # type: ignore[attr-defined]
            self.assertIs(spy_codex.call_args.kwargs["redaction_context"].stats, shared_stats)

            with mock.patch.object(facade._extractors, "extract_all_prompt_records", return_value=[]):  # type: ignore[attr-defined]
                self.assertEqual(facade.extract_all_prompt_records(), [])  # type: ignore[attr-defined]
            with mock.patch.object(facade._writers, "write_public_prompts_showcase", return_value=target_dir / "prompts"):  # type: ignore[attr-defined]
                self.assertEqual(facade.write_public_prompts_showcase(target_dir, []), target_dir / "prompts")  # type: ignore[attr-defined]
            commit_sample = models.GitCommitRecord("h1", "2026", "a", "G", "", "s", "", "/r")
            with mock.patch.object(facade._extractors, "extract_git_commit_logs", return_value={"app": [commit_sample]}):  # type: ignore[attr-defined]
                self.assertEqual(facade.extract_git_commit_logs(workspace_dir)["app"][0]["hash"], "h1")  # type: ignore[attr-defined]

            with mock.patch.object(facade._writers, "generate_index_markdown", return_value=target_dir / "INDEX.md") as spy_index:  # type: ignore[attr-defined]
                self.assertEqual(facade.generate_index_markdown(target_dir, workspace_dir, []), target_dir / "INDEX.md")  # type: ignore[attr-defined]
            self.assertEqual(spy_index.call_args.kwargs["prompt_count"], 0)
            self.assertEqual(spy_index.call_args.kwargs["trajectory_stats"], models.TrajectoryStats(0, 0))

            with mock.patch.object(facade._writers, "write_coverage_audit_markdown", return_value=(target_dir / "A.md", [])) as spy_audit:  # type: ignore[attr-defined]
                facade.generate_coverage_audit_markdown(  # type: ignore[attr-defined]
                    target_dir, workspace_dir, [], commits_by_repo={"app": []}, prev_stats={"total_count": 7}, collected_sources={workspace_dir}
                )
                first_snapshot = spy_audit.call_args.args[0]
                facade.generate_coverage_audit_markdown(target_dir, workspace_dir, [], previous_stats={"total_count": 9})  # type: ignore[attr-defined]
                second_snapshot = spy_audit.call_args.args[0]
            self.assertEqual((first_snapshot.commits_by_repo, first_snapshot.previous_stats, first_snapshot.collected_sources), ({"app": []}, {"total_count": 7}, {workspace_dir}))
            self.assertEqual(second_snapshot.previous_stats, {"total_count": 9})

            with self.assertRaisesRegex(TypeError, "takes from 3 to 12"):
                facade.generate_coverage_audit_markdown(target_dir, workspace_dir, [], 0, 0, {}, {}, False, None, None, None, False, "extra")  # type: ignore[attr-defined]
            with self.assertRaisesRegex(TypeError, "takes from 2 to 9"):
                facade.collect_all(workspace_dir, target_dir, False, True, False, False, False, False, True, "extra")  # type: ignore[attr-defined]

            with (
                mock.patch.object(facade._ops, "commit_local_git_snapshot", return_value=True),  # type: ignore[attr-defined]
                mock.patch.object(facade._ops, "install_launchd_agent", return_value=target_dir / "a.plist"),  # type: ignore[attr-defined]
                mock.patch.object(facade._ops, "uninstall_launchd_agent", return_value=True),  # type: ignore[attr-defined]
                mock.patch.object(facade._ops, "print_launchd_status", return_value=0),  # type: ignore[attr-defined]
                mock.patch.object(facade._pipeline.CollectCommand, "execute", return_value=([], 0, target_dir / "I", target_dir / "M")),  # type: ignore[attr-defined]
            ):
                self.assertTrue(facade.commit_local_git_snapshot(target_dir, 1, 0, 0))  # type: ignore[attr-defined]
                self.assertEqual(facade.install_launchd_agent(), target_dir / "a.plist")  # type: ignore[attr-defined]
                self.assertTrue(facade.uninstall_launchd_agent())  # type: ignore[attr-defined]
                self.assertEqual(facade.print_launchd_status(), 0)  # type: ignore[attr-defined]
                self.assertEqual(facade.collect_all(workspace_dir, target_dir)[1], 0)  # type: ignore[attr-defined]
                self.assertIsNotNone(facade.build_arg_parser())  # type: ignore[attr-defined]


if __name__ == "__main__":
    unittest.main()
