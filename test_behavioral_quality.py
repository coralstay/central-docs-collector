# ---
# title: test_behavioral_quality.py
# description: 상태 머신(ST-1~3)·변성 관계(MR-1~5)·쌍대 조합(PW-1~3) 행위 불변량 검증 스위트
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 단일 실행 단위 테스트로 잡기 어려운 다단계 파일 생성·수정·삭제·재수집 상태 전이 버그(ST),
#   NFC/NFD·노이즈 주입·정화 단조성·청크 분할·탐색 순서 변성 불변량(MR), CLI·보안·스캐너 조합 결함(PW)을 검증하고
#   테스트 스위트의 SRP와 FF-06(Ce<=12·imports<=15) 기준을 유지한다.
#   참고 도서: 데이터 중심 어플리케이션 설계 Ch.7 (원자성·복구·멱등성), 실용주의 프로그래머,
#   클린 소프트웨어 Ch.8 (SRP), 리팩터링 2판 (Extract Module).
#   참고 표준: ISO/IEC 25010:2023 (Reliability·Maintainability), POSIX.1-2024.
# [동작] Hypothesis 설치 시 RuleBasedStateMachine으로, 순수 stdlib 환경에서는 시드 고정 전이 시퀀스로
#   동일한 상태·변성·쌍대 조합 불변식을 검증한다.
# [확인] python3 -B -m unittest -v test_behavioral_quality.py, pytest -p no:cacheprovider -v test_behavioral_quality.py,
#   arch-fitness.py --strict, ruff check, source-header lint --strict로 검증한다.
# [한계] 실제 시스템 홈 디렉터리는 접근하지 않으며 모든 상태 전이는 임시 디렉터리 내부에서 실행된다.
from __future__ import annotations

import json
import os
import random
import shutil
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collector import adapters, domain, models, pipeline

try:
    from hypothesis import HealthCheck, settings
    from hypothesis import strategies as hypothesis_strategies
    from hypothesis.stateful import (
        RuleBasedStateMachine,
        initialize,
        invariant,
        rule,
        run_state_machine_as_test,
    )

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False


def _snapshot_directory_bytes(root_dir: Path) -> dict[str, bytes]:
    """디렉터리 하위 모든 파일의 타임스탬프 정규화 바이트 맵을 생성한다."""
    snapshot: dict[str, bytes] = {}
    for file_path in sorted(root_dir.rglob("*")):
        if not file_path.is_file() or ".git" in file_path.parts:
            continue
        rel_path = file_path.relative_to(root_dir).as_posix()
        raw_bytes = file_path.read_bytes()
        if rel_path == "MANIFEST.json":
            parsed = json.loads(raw_bytes.decode("utf-8"))
            parsed.pop("generated_at", None)
            raw_bytes = json.dumps(parsed, ensure_ascii=False, sort_keys=True).encode("utf-8")
        elif file_path.suffix == ".md":
            kept_lines = [
                line for line in raw_bytes.decode("utf-8").splitlines()
                if not domain.config.GENERATED_TS_LINE_RE.match(line)
            ]
            raw_bytes = "\n".join(kept_lines).encode("utf-8")
        snapshot[rel_path] = raw_bytes
    return snapshot


def _create_sample_workspace(workspace_root: Path) -> None:
    """결정적·변성·조합 테스트용 합성 워크스페이스를 생성한다."""
    (workspace_root / "alpha-app").mkdir(parents=True, exist_ok=True)
    (workspace_root / "alpha-app" / "CLAUDE.md").write_text("# Alpha Rules\nAlways test.\n", encoding="utf-8")
    (workspace_root / "alpha-app" / "AGENTS.md").write_text("# Alpha Agents\nUse DAG.\n", encoding="utf-8")
    dec_dir = workspace_root / "alpha-app" / "decisions"
    dec_dir.mkdir(parents=True, exist_ok=True)
    (dec_dir / "decision-1-아키텍처.md").write_text("# Decision 1\nClean layers.\n", encoding="utf-8")
    (workspace_root / "beta-lib" / "docs").mkdir(parents=True, exist_ok=True)
    (workspace_root / "beta-lib" / "docs" / "architecture.rst").write_text("Architecture\n============\n", encoding="utf-8")
    (workspace_root / "beta-lib" / "SECURITY.md").write_text("# Security\nNo secrets.\n", encoding="utf-8")
    (workspace_root / "beta-lib" / ".env").write_text("SECRET_KEY=SHOULD_NEVER_COLLECT\n", encoding="utf-8")


class _WorkspaceCollectionModel:  # ---- 1
    """ST-1 상태 머신 핵심 모델: Hypothesis와 stdlib 폴백 양쪽에서 공용으로 실행된다."""

    def __init__(self) -> None:
        self._temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self._temp_dir.name)
        self.workspace = self.root / "workspace"
        self.target = self.root / "central-docs"
        self.workspace.mkdir()
        self.expected_docs: dict[str, str] = {}
        self.injected_secret = "sk-ant-api03-STATEFULSECRETTOKEN1234567890"

    def close(self) -> None:
        self._temp_dir.cleanup()

    def add_or_edit_doc(self, name: str, body: str, include_secret: bool) -> None:
        rel_path = f"proj/decisions/{name}.md"
        file_path = self.workspace / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        content = f"# {name}\n{body}\n"
        if include_secret:
            content += f"secret={self.injected_secret}\n"
        file_path.write_text(content, encoding="utf-8")
        self.expected_docs[rel_path] = content

    def delete_doc(self, name: str) -> None:
        rel_path = f"proj/decisions/{name}.md"
        file_path = self.workspace / rel_path
        if file_path.exists():
            file_path.unlink()
        self.expected_docs.pop(rel_path, None)

    def inject_blocked_noise(self, kind: str) -> None:
        noise_map = {
            "bak": self.workspace / "proj" / "decisions" / "old.md.bak",
            "env": self.workspace / "proj" / ".env",
            "pem": self.workspace / "proj" / "private.pem",
        }
        noise_path = noise_map[kind]
        noise_path.parent.mkdir(parents=True, exist_ok=True)
        noise_path.write_text(f"BLOCKED={self.injected_secret}\n", encoding="utf-8")

    def run_collect_and_verify(self, sanitize: bool, clean_all: bool) -> None:
        opts = models.CollectOptions(include_global=False, clean_all=clean_all, sanitize=sanitize)
        items, _, _, manifest_path = pipeline.CollectCommand(self.workspace, self.target, options=opts).execute()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["total_count"] == len(items) == len(self.expected_docs)
        assert not list(self.target.rglob(".cdc_tmp_*"))
        for item in items:
            flat_path = self.target / item.flat_filename
            assert flat_path.is_file()
            assert adapters.filesystem.compute_sha256(flat_path) == item.sha256
            assert not item.flat_filename.endswith((".bak", ".env", ".pem"))
            if sanitize:
                assert self.injected_secret not in flat_path.read_text(encoding="utf-8")


if HAS_HYPOTHESIS:

    class _HypothesisWorkspaceMachine(RuleBasedStateMachine):
        def __init__(self) -> None:
            super().__init__()
            self.model = _WorkspaceCollectionModel()

        @initialize()
        def seed_initial(self) -> None:
            self.model.add_or_edit_doc("decision-0", "initial", include_secret=False)

        @rule(
            name=hypothesis_strategies.sampled_from(["decision-1", "decision-2", "decision-3"]),
            body=hypothesis_strategies.sampled_from(["alpha", "beta", "한글본문"]),
            include_secret=hypothesis_strategies.booleans(),
        )
        def step_add_or_edit(self, name: str, body: str, include_secret: bool) -> None:
            self.model.add_or_edit_doc(name, body, include_secret)

        @rule(name=hypothesis_strategies.sampled_from(["decision-1", "decision-2", "decision-3"]))
        def step_delete(self, name: str) -> None:
            self.model.delete_doc(name)

        @rule(kind=hypothesis_strategies.sampled_from(["bak", "env", "pem"]))
        def step_noise(self, kind: str) -> None:
            self.model.inject_blocked_noise(kind)

        @rule(sanitize=hypothesis_strategies.booleans(), clean_all=hypothesis_strategies.booleans())
        def step_collect(self, sanitize: bool, clean_all: bool) -> None:
            self.model.run_collect_and_verify(sanitize=sanitize, clean_all=clean_all)

        @invariant()
        def no_temp_file_leaks(self) -> None:
            if self.model.target.exists():
                assert not list(self.model.target.rglob(".cdc_tmp_*"))

        def teardown(self) -> None:
            self.model.close()


class TestStatefulModelBased(unittest.TestCase):
    """ST-1 워크스페이스 상태 머신, ST-2 Append-only 컴팩션 생존, ST-3 타겟 손상 복구 검증."""

    def test_st1_workspace_state_machine(self) -> None:
        if HAS_HYPOTHESIS:
            run_state_machine_as_test(
                _HypothesisWorkspaceMachine,
                settings=settings(
                    max_examples=8, stateful_step_count=8, deadline=None,
                    suppress_health_check=[HealthCheck.too_slow],
                ),
            )
            return
        model = _WorkspaceCollectionModel()
        rng = random.Random(20261211)
        try:
            names = ["decision-1", "decision-2", "decision-3"]
            for step_index in range(18):
                action = rng.choice(["edit", "edit", "delete", "noise", "collect"])
                if action == "edit":
                    model.add_or_edit_doc(rng.choice(names), f"body-{step_index}", rng.choice([True, False]))
                elif action == "delete":
                    model.delete_doc(rng.choice(names))
                elif action == "noise":
                    model.inject_blocked_noise(rng.choice(["bak", "env", "pem"]))
                else:
                    model.run_collect_and_verify(sanitize=rng.choice([True, False]), clean_all=rng.choice([True, False]))
            model.run_collect_and_verify(sanitize=True, clean_all=False)
        finally:
            model.close()

    def test_st2_append_only_prompts_and_trajectories_compaction_survival(self) -> None:
        rng = random.Random(42)
        ever_seen_prompts: set[str] = set()
        ever_seen_traj: set[str] = set()
        stored_prompts: list[models.PromptRecord] = []
        stored_traj: dict[str, list[models.TrajectoryEvent]] = {}

        for step in range(12):
            live_prompts = [
                models.PromptRecord(
                    timestamp_iso=f"2026-10-01 10:{step:02d}:{entry_num:02d}", sort_ts=float(step * 100 + entry_num),
                    tool="Claude Code", channel="history-jsonl", project="proj",
                    session_id=f"s{step}", source_path="/src", prompt_text=f"prompt-{step}-{entry_num}",
                )
                for entry_num in range(rng.randint(1, 3))
            ]
            for prompt_item in live_prompts:
                ever_seen_prompts.add(prompt_item.prompt_text)
            stored_prompts = domain.dedup.merge_and_deduplicate_prompt_records(live_prompts, stored_prompts)
            self.assertTrue(ever_seen_prompts.issubset({item.prompt_text for item in stored_prompts}))

            live_events = [
                models.TrajectoryEvent(
                    session_id="sess-main", step_index=step,
                    timestamp_iso=f"2026-10-01 10:{step:02d}:00", sort_ts=float(step * 10),
                    tool="Claude Code", project="proj", role="user", tool_name="",
                    content=f"ev-{step}", source_path="/src",
                )
            ]
            ever_seen_traj.add(f"ev-{step}")
            stored_traj = domain.dedup.merge_trajectory_sessions({"sess-main": live_events}, stored_traj)
            self.assertTrue(ever_seen_traj.issubset({entry.content for entry in stored_traj["sess-main"]}))

    def test_st3_target_adversarial_corruption_recovery_preserves_references(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            opts = models.CollectOptions(include_global=False, clean_all=False, sanitize=True)
            pipeline.CollectCommand(workspace_dir, target, options=opts).execute()

            custom_ref = target / "references" / "my-custom-note.md"
            custom_ref.write_text("# User Reference\nMust survive.\n", encoding="utf-8")
            (target / "MANIFEST.json").write_text("{corrupt json", encoding="utf-8")
            bad_link = target / "by-repo"
            shutil.rmtree(bad_link)
            bad_link.symlink_to(root / "nonexistent-target")

            pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
            self.assertTrue(custom_ref.is_file())
            self.assertEqual(custom_ref.read_text(encoding="utf-8"), "# User Reference\nMust survive.\n")
            parsed = json.loads((target / "MANIFEST.json").read_text(encoding="utf-8"))
            self.assertGreater(parsed["total_count"], 0)


class TestMetamorphicRelations(unittest.TestCase):
    """MR-1 NFC/NFD, MR-2 노이즈 주입 불변, MR-3 정화 멱등·단조, MR-4 청크 보존, MR-5 탐색 순서 순열."""

    def test_mr1_nfc_nfd_unicode_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_nfc, workspace_nfd = root / "ws_nfc", root / "ws_nfd"
            tg_nfc, tg_nfd = root / "tg_nfc", root / "tg_nfd"
            for workspace_path, form in ((workspace_nfc, "NFC"), (workspace_nfd, "NFD")):
                fname = unicodedata.normalize(form, "decision-1-한글문서.md")
                doc_path = workspace_path / "proj" / "decisions" / fname
                doc_path.parent.mkdir(parents=True, exist_ok=True)
                doc_path.write_text(unicodedata.normalize(form, "# 한글 결정\n내용\n"), encoding="utf-8")
            opts = models.CollectOptions(include_global=False, sanitize=True)
            pipeline.CollectCommand(workspace_nfc, tg_nfc, options=opts).execute()
            pipeline.CollectCommand(workspace_nfd, tg_nfd, options=opts).execute()

            snap_nfc = _snapshot_directory_bytes(tg_nfc)
            snap_nfd = _snapshot_directory_bytes(tg_nfd)
            self.assertEqual(set(snap_nfc.keys()), set(snap_nfd.keys()))
            m_nfc = json.loads(snap_nfc["MANIFEST.json"].decode("utf-8"))
            m_nfd = json.loads(snap_nfd["MANIFEST.json"].decode("utf-8"))
            self.assertEqual([i["flat_filename"] for i in m_nfc["items"]], [i["flat_filename"] for i in m_nfd["items"]])

    def test_mr2_blocked_noise_injection_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_a, workspace_b = root / "ws_a", root / "ws_b"
            tg_a, tg_b = root / "tg_a", root / "tg_b"
            _create_sample_workspace(workspace_a)
            _create_sample_workspace(workspace_b)
            for rel_path in (
                "alpha-app/CLAUDE.md.bak", "alpha-app/secret.pem",
                "alpha-app/node_modules/CLAUDE.md", "alpha-app/.opensource/AGENTS.md", "alpha-app-wt/CLAUDE.md",
            ):
                noise_path = workspace_b / rel_path
                noise_path.parent.mkdir(parents=True, exist_ok=True)
                noise_path.write_text("# Noise\n", encoding="utf-8")
            opts = models.CollectOptions(include_global=False, sanitize=True)
            items_a, _, _, _ = pipeline.CollectCommand(workspace_a, tg_a, options=opts).execute()
            items_b, _, _, _ = pipeline.CollectCommand(workspace_b, tg_b, options=opts).execute()
            self.assertEqual([(i.flat_filename, i.sha256) for i in items_a], [(i.flat_filename, i.sha256) for i in items_b])

    def test_mr3_redaction_idempotency_and_monotonicity(self) -> None:
        secrets = [
            "sk-ant-api03-1234567890abcdef1234567890abcdef",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
            "192.168.10.25.",
            "alice.real@company.org",
        ]
        base_text = "Clean architecture note with public IP 8.8.8.8 and safe@example.com."
        for secret in secrets:
            base_stats: dict[str, int] = {}
            injected_stats: dict[str, int] = {}
            domain.redaction.sanitize_public_text(base_text, stats=base_stats)
            once = domain.redaction.sanitize_public_text(f"{base_text}\n{secret}", stats=injected_stats)
            twice = domain.redaction.sanitize_public_text(once)
            self.assertNotIn(secret.rstrip("."), once)
            self.assertEqual(once, twice)
            self.assertGreater(sum(injected_stats.values()), sum(base_stats.values()))

    def test_mr4_chunk_threshold_content_conservation_and_ec26(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            oversized = "\n".join(f"line-{num:03d}: " + ("x" * 120) for num in range(70))
            records = [
                models.PromptRecord("2026-10-01 10:00:00", 100.0, "Claude Code", "history-jsonl", "proj", "s1", "/src", oversized),
                models.PromptRecord("2026-10-01 10:01:00", 101.0, "Claude Code", "history-jsonl", "proj", "s1", "/src", "tail-marker-ok"),
            ]
            large_dir, small_dir = root / "large", root / "small"
            adapters.writers.write_public_prompts_showcase(large_dir, records, max_md_bytes=380_000)
            adapters.writers.write_public_prompts_showcase(small_dir, records, max_md_bytes=6_000)

            large_parts = sorted((large_dir / "prompts" / "claude").glob("2026-10*.md"))
            small_parts = sorted((small_dir / "prompts" / "claude").glob("2026-10*.md"))
            self.assertEqual(len(large_parts), 1, "MR-4: 380KB 임계 미만 단일 프롬프트는 1개 파트여야 함")
            self.assertGreater(len(small_parts), 1, "EC-26: 6KB 임계 초과 단일 프롬프트가 분할되어야 함")
            joined_large = "\n".join(part.read_text(encoding="utf-8") for part in large_parts)
            joined_small = "\n".join(part.read_text(encoding="utf-8") for part in small_parts)
            for marker in [*(f"line-{num:03d}:" for num in range(70)), "tail-marker-ok"]:
                self.assertIn(marker, joined_large)
                self.assertIn(marker, joined_small)
            for part in small_parts:
                self.assertLessEqual(part.stat().st_size, 7_500)

            traj_events = [
                models.TrajectoryEvent(
                    session_id="sess-big", step_index=step_num, timestamp_iso=f"2026-10-01 10:00:{step_num:02d}",
                    sort_ts=float(step_num), tool="Claude Code", project="proj", role="tool_call", tool_name="Bash",
                    content=f"tool-marker-{step_num:02d} " + ("z" * 400), source_path="/src",
                )
                for step_num in range(25)
            ]
            traj_dir = root / "traj"
            adapters.writers.write_session_trajectory_archives(traj_dir, {"sess-big": traj_events}, known_repos={"proj"}, max_md_bytes=6_000)
            traj_parts = sorted((traj_dir / "trajectories" / "sessions" / "claude").glob("*.md"))
            self.assertGreater(len(traj_parts), 1, "EC-26: 대용량 exec_group이 분할되어야 함")
            joined_traj = "\n".join(part.read_text(encoding="utf-8") for part in traj_parts)
            self.assertIn("tool-marker-00", joined_traj)
            self.assertIn("tool-marker-24", joined_traj)

    def test_mr5_os_walk_permutation_invariance(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir, target = root / "workspace", root / "central-docs"
            _create_sample_workspace(workspace_dir)
            real_walk = os.walk

            def reversed_walk(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
                for dirpath, dirnames, filenames in real_walk(*args, **kwargs):
                    dirnames.reverse()
                    filenames.reverse()
                    yield dirpath, dirnames, filenames

            opts = models.CollectOptions(include_global=False, sanitize=True)
            pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
            snap_normal = _snapshot_directory_bytes(target)
            shutil.rmtree(target)
            with mock.patch("os.walk", side_effect=reversed_walk):
                pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
            snap_reversed = _snapshot_directory_bytes(target)
            self.assertEqual(snap_normal, snap_reversed)


class TestCombinatorialPairwise(unittest.TestCase):
    """CLI/수집 옵션 2-way, 보안 3-way, 스캐너 환경 매트릭스 쌍대 조합 검증."""

    def _assert_pw1_option_effects(
        self,
        target: Path,
        items: list[models.CollectedItem],
        include_tasks: bool,
        clean_all: bool,
        sanitize: bool,
        git_snapshot: bool,
    ) -> None:
        has_task = any("task-1-demo.md" in item.display_rel_path for item in items)
        self.assertEqual(has_task, include_tasks)
        self.assertEqual((target / "stale_unmanaged.txt").exists(), not clean_all)
        claude_flat = (target / "agent__alpha-app__CLAUDE.md").read_text(encoding="utf-8")
        if sanitize:
            self.assertIn("[REDACTED_API_KEY]", claude_flat)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", claude_flat)
        else:
            self.assertIn("AKIAIOSFODNN7EXAMPLE", claude_flat)
        self.assertEqual((target / ".git").is_dir(), git_snapshot)

    def test_pw1_collect_options_pairwise_matrix(self) -> None:
        cases = [
            (True, False, True, False, "missing"),
            (True, True, False, True, "valid"),
            (False, False, False, True, "corrupt"),
            (False, True, True, False, "missing"),
            (True, False, False, False, "valid"),
            (False, True, False, False, "corrupt"),
            (True, True, True, True, "corrupt"),
            (False, False, True, True, "valid"),
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir = root / "workspace"
            _create_sample_workspace(workspace_dir)
            (workspace_dir / "alpha-app" / "CLAUDE.md").write_text(
                "# Alpha Rules\nkey=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8"
            )
            task_path = workspace_dir / "alpha-app" / "backlog" / "tasks" / "task-1-demo.md"
            task_path.parent.mkdir(parents=True, exist_ok=True)
            task_path.write_text("# Task 1\nImplement feature.\n", encoding="utf-8")
            for case_index, (inc_tasks, clean_all, sanitize, git_snap, manifest_state) in enumerate(cases):
                target = root / f"tg_{case_index}"
                target.mkdir()
                (target / "stale_unmanaged.txt").write_text("UNMANAGED", encoding="utf-8")
                if manifest_state == "valid":
                    (target / "MANIFEST.json").write_text('{"items": []}', encoding="utf-8")
                elif manifest_state == "corrupt":
                    (target / "MANIFEST.json").write_text("{broken", encoding="utf-8")
                opts = models.CollectOptions(
                    include_global=False, include_tasks=inc_tasks,
                    clean_all=clean_all, sanitize=sanitize, git_snapshot=git_snap,
                )
                items, _, _, manifest_path = pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
                self.assertGreater(len(items), 0)
                parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
                self.assertEqual(parsed["total_count"], len(items))
                self._assert_pw1_option_effects(target, items, inc_tasks, clean_all, sanitize, git_snap)

    def test_pw2_security_3way_preservation_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            workspace_dir = root / "workspace"
            _create_sample_workspace(workspace_dir)
            (workspace_dir / "alpha-app" / "CLAUDE.md").write_text(
                "# Alpha Rules\nkey=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8"
            )
            for sanitize, clean_all in ((True, True), (True, False), (False, True), (False, False)):
                target = root / f"sec_{int(sanitize)}_{int(clean_all)}"
                (target / "references").mkdir(parents=True)
                (target / "references" / "keep.md").write_text("KEEP_REF", encoding="utf-8")
                (target / "LICENSE").write_text("KEEP_LICENSE", encoding="utf-8")
                (target / "extra_unmanaged.txt").write_text("UNMANAGED", encoding="utf-8")
                opts = models.CollectOptions(include_global=False, clean_all=clean_all, sanitize=sanitize)
                pipeline.CollectCommand(workspace_dir, target, options=opts).execute()
                self.assertEqual((target / "references" / "keep.md").read_text("utf-8"), "KEEP_REF")
                self.assertEqual((target / "LICENSE").read_text("utf-8"), "KEEP_LICENSE")
                self.assertEqual((target / "extra_unmanaged.txt").exists(), not clean_all)
                claude_flat = (target / "agent__alpha-app__CLAUDE.md").read_text(encoding="utf-8")
                self.assertEqual("[REDACTED_API_KEY]" in claude_flat, sanitize)
                self.assertEqual("AKIAIOSFODNN7EXAMPLE" in claude_flat, not sanitize)

    def test_pw3_scanner_environment_pairwise_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            outside_secret = root / "outside.env"
            outside_secret.write_text("OUTSIDE_SECRET=LEAK\n", encoding="utf-8")
            for case_index, (home_str, form, ext) in enumerate([
                ("/Users/dev", "NFC", ".md"),
                ("/home/alice", "NFD", ".rst"),
                ("/Users/dev", "NFD", ".adoc"),
                ("/home/alice", "NFC", ".md"),
            ]):
                workspace_dir = root / f"ws_{case_index}"
                doc = workspace_dir / "devproj" / "docs" / unicodedata.normalize(form, f"설계{ext}")
                doc.parent.mkdir(parents=True, exist_ok=True)
                doc.write_text("device developer design\n", encoding="utf-8")
                (workspace_dir / "devproj" / "escape.md").symlink_to(outside_secret)
                (workspace_dir / "devproj" / "broken.md").symlink_to(workspace_dir / "devproj" / "missing.md")
                runtime_context = adapters.runtime.RuntimeContext(home_dir=Path(home_str))
                candidates = adapters.scanners.scan_workspace(workspace_dir, runtime_context=runtime_context)
                rel_paths = [candidate.display_rel_path for candidate in candidates]
                self.assertEqual(len(candidates), 1, f"expected 1 valid doc, got {rel_paths}")
                self.assertNotIn("escape.md", " ".join(rel_paths))


if __name__ == "__main__":
    unittest.main()


# ======== 노트 ========
# 1 Hypothesis RuleBasedStateMachine + stdlib 이중 호환 모델
#   설명: Hypothesis 설치 환경에서는 RuleBasedStateMachine을, stdlib 단독 환경(Python 3.9 포함)에서는 시드 고정 전이를 실행한다.
#   관련: 데이터 중심 어플리케이션 설계 Ch.7, 실용주의 프로그래머
#   개념: 상태 기반 모델 테스트(Stateful Model-Based Testing), 변성 테스트(Metamorphic Testing)
