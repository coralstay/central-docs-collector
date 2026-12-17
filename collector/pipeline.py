# ---
# title: collector/pipeline.py
# description: Split Phase + Command 패턴 수집 파이프라인 오케스트레이터 CollectCommand (L4 Orchestrator)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 CollectCommand는 default_path 전달로 격리 RuntimeContext(home_dir=...)에 호스트 XDG_CONFIG_HOME이
#   누출되는 결함, sanitize_bucket_path 미적용 known_repos 드리프트, aux_bundle/aux_meta 익명 튜플 결합을
#   포함했다. RuntimeContext.resolve_redaction_path(), build_known_repos SSOT, CollectionArtifacts·ManifestInput·
#   TrajectoryStats 명명 Value Object로 일괄 개선한다.
#   참고 도서: 리팩터링 2판 Ch.6·11 (Split Phase·Replace Function with Command·Introduce Parameter Object),
#   만들면서 배우는 클린아키텍처 Ch.3-4 (Hexagonal Ports), 소프트웨어 아키텍처 The Hard Parts,
#   데이터 중심 어플리케이션 설계 Ch.7 (배타 락·격리), 오브젝트 Ch.3.
#   참고 표준: POSIX.1-2024 flock, NIST SP 800-218, ISO/IEC 25010:2023.
# [동작] CollectCommand.execute()가 타겟 검증 -> 배타락 획득 -> 직전상태 로드 -> 평탄동기화 ->
#   프롬프트/Git/궤적 추출·정화 -> 뷰/감사/매니페스트 기록 -> 잔여정리 -> 스냅샷/알림 7단계를 실행한다.
# [확인] test_central_docs_collector.py, test_properties_central_docs_collector.py,
#   test_advanced_quality.py (XDG 격리·known_repos 일치), test_resilience_quality.py (CC-1·EC-05),
#   test_behavioral_quality.py (ST-2 EC-12 컴팩션 생존)로 검증한다.
# [한계] 원격 Git push 네트워크 실패는 경고만 출력하고 로컬 스냅샷을 유지한다.
from __future__ import annotations

import contextlib
import json
import math
import sys
from pathlib import Path

from collector import domain
from collector.cleanup import (
    prepare_target_directory,
    prune_stale_root_artifacts,
    scoped_write_security,
    validate_target_dir,
)
from collector.extractors import (
    extract_all_prompt_records,
    extract_all_trajectory_events,
    extract_git_commit_logs,
    load_existing_prompt_records,
    load_existing_trajectory_events,
)
from collector.io_adapters import load_custom_redaction_rules
from collector.locking import ExclusiveFileLock
from collector.models import (
    AuditSnapshot,
    CollectedItem,
    CollectionArtifacts,
    CollectOptions,
    GitCommitRecord,
    ManifestInput,
    PreviousTargetState,
    PromptRecord,
    RedactionContext,
    SessionArchiveMeta,
    TrajectoryEvent,
    TrajectoryStats,
)
from collector.ops import commit_local_git_snapshot, send_macos_notification
from collector.runtime import RuntimeContext
from collector.syncer import scan_and_sync_flat_items, sort_and_finalize_items
from collector.writers import (
    build_manifest_core,
    generate_index_markdown,
    write_by_repo_structure_and_decisions_index,
    write_codex_memories_goals_archive,
    write_coverage_audit_markdown,
    write_extracted_prompt_archives,
    write_manifest_if_changed,
    write_prompt_hierarchy_directory,
    write_prompt_hierarchy_markdown,
    write_public_prompts_showcase,
    write_references_directory,
    write_session_trajectory_archives,
)


def _coerce_manifest_int(raw_value: object) -> int:
    """MANIFEST.json 통계 필드를 유한성·엄격 타입 내로잉 후 정수로 변환한다."""
    if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float, str)):
        return 0
    if isinstance(raw_value, float) and not math.isfinite(raw_value):
        return 0
    try:
        return int(raw_value)
    except (ValueError, OverflowError):
        return 0


class CollectCommand:  # ---- 1
    """Split Phase 7단계로 중앙 문서 수집·정화·아카이브 생성을 조율하는 Command 객체."""

    def __init__(
        self,
        workspace_root: Path,
        target_dir: Path,
        options: CollectOptions | None = None,
        runtime_context: RuntimeContext | None = None,
    ) -> None:
        self._workspace_root = workspace_root
        self._target_dir = target_dir
        self._options = options or CollectOptions()
        self._runtime_context = runtime_context or RuntimeContext()
        self._manifest_path = target_dir / "MANIFEST.json"
        resolved_redaction_path = self._runtime_context.resolve_redaction_path()
        custom_rules = (
            load_custom_redaction_rules(
                config_path=resolved_redaction_path,
                strict=True,
                require_exists=self._runtime_context.has_explicit_redaction_env(),
            )
            if self._options.sanitize
            else []
        )
        self._redaction = RedactionContext(
            enabled=self._options.sanitize,
            custom_rules=custom_rules,
            stats={},
        )
        self._extra_warnings: list[str] = []

    def execute(self) -> tuple[list[CollectedItem], int, Path, Path]:
        """타겟 검증 및 배타 락 획득 후 전체 수집 파이프라인을 실행한다."""
        validate_target_dir(
            self._workspace_root,
            self._target_dir,
            include_global=self._options.include_global,
            runtime_context=self._runtime_context,
        )
        with ExclusiveFileLock(self._target_dir):
            return self._execute_locked()

    def _execute_locked(self) -> tuple[list[CollectedItem], int, Path, Path]:
        """배타 락 보유 상태에서 타겟 쓰기 경계·최소 권한 모드 하에 7개 수집 단계를 실행한다."""
        prepare_target_directory(self._target_dir)
        write_mode = None if self._options.sanitize else 0o600
        with scoped_write_security(target_root=self._target_dir, file_mode=write_mode):
            previous_state = self._load_previous_state()
            collected_items, seen_sources = scan_and_sync_flat_items(
                self._workspace_root, self._target_dir, self._options,
                self._redaction, self._runtime_context, self._extra_warnings,
            )
            prompt_records, preserved_prompt_count = self._extract_and_write_prompts(collected_items, previous_state)
            sort_and_finalize_items(collected_items)

            commits_by_repo = self._extract_and_sanitize_git_commits()
            repo_trajectories, trajectory_stats = self._extract_and_write_trajectories(
                collected_items, commits_by_repo, previous_state
            )
            artifacts = CollectionArtifacts(
                collected_items=collected_items,
                seen_sources=seen_sources,
                prompt_records=prompt_records,
                preserved_prompt_count=preserved_prompt_count,
                commits_by_repo=commits_by_repo,
                repo_trajectories=repo_trajectories,
                trajectory_stats=trajectory_stats,
                previous_state=previous_state,
            )
            index_path, audit_warnings = self._materialize_views_and_manifest(artifacts)
            self._finalize_snapshot_and_notify(collected_items, prompt_records, commits_by_repo, audit_warnings)
        return collected_items, len(prompt_records), index_path, self._manifest_path

    def _load_previous_state(self) -> PreviousTargetState:
        """이전 MANIFEST.json과 Append-only 프롬프트·궤적 데이터셋을 미리 로드한다."""
        state = PreviousTargetState()
        if self._manifest_path.is_file() and not self._manifest_path.is_symlink():
            with contextlib.suppress(OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError, RecursionError):
                loaded_manifest = json.loads(self._manifest_path.read_text(encoding="utf-8"))
                if isinstance(loaded_manifest, dict):
                    self._populate_manifest_state(state, loaded_manifest)

        if self._options.include_global and not self._options.clean_all:
            state.existing_prompts = load_existing_prompt_records(
                self._target_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl"
            )
            state.existing_trajectories = load_existing_trajectory_events(self._target_dir / "trajectories" / "data")
        return state

    def _populate_manifest_state(self, state: PreviousTargetState, loaded_manifest: dict[str, object]) -> None:
        """로드된 이전 MANIFEST 딕셔너리에서 관리 파일명과 이전 통계를 추출한다."""
        state.manifest = loaded_manifest
        raw_items = loaded_manifest.get("items", [])
        if isinstance(raw_items, list):
            for previous_item in raw_items:
                if isinstance(previous_item, dict) and previous_item.get("flat_filename"):
                    state.managed_flat_names.add(str(previous_item["flat_filename"]))
        if not self._options.clean_all:
            state.stats = {
                "total_count": _coerce_manifest_int(loaded_manifest.get("total_count", 0)),
                "extracted_prompt_count": _coerce_manifest_int(loaded_manifest.get("extracted_prompt_count", 0)),
                "decision_digest_count": _coerce_manifest_int(loaded_manifest.get("decision_digest_count", 0)),
            }

    def _extract_and_write_prompts(
        self,
        collected_items: list[CollectedItem],
        previous_state: PreviousTargetState,
    ) -> tuple[list[PromptRecord], int]:
        """Codex 메모리/목표 및 4대 AI 프롬프트를 추출·정화·병합하고 아카이브·쇼케이스를 생성한다."""
        if not self._options.include_global:
            return [], 0
        collected_items.extend(
            write_codex_memories_goals_archive(
                self._target_dir,
                redaction_context=self._redaction,
                runtime_context=self._runtime_context,
            )
        )
        live_prompts = extract_all_prompt_records(runtime_context=self._runtime_context)
        if self._redaction.enabled:
            self._sanitize_prompt_list(live_prompts)
            self._sanitize_prompt_list(previous_state.existing_prompts)
        prompt_records = domain.dedup.merge_and_deduplicate_prompt_records(
            live_prompts, previous_state.existing_prompts
        )
        preserved_prompt_count = max(0, len(prompt_records) - len(live_prompts))
        collected_items.extend(
            write_extracted_prompt_archives(self._target_dir, prompt_records, runtime_context=self._runtime_context)
        )
        write_public_prompts_showcase(self._target_dir, prompt_records, runtime_context=self._runtime_context)
        return prompt_records, preserved_prompt_count

    def _sanitize_metadata_field(self, raw_text: str) -> str:
        """공개 메타데이터(경로·프로젝트·세션ID·도구명)에서 계정명·시크릿·커스텀 PII를 정화한다."""
        return domain.redaction.sanitize_public_text(
            raw_text, custom_rules=self._redaction.custom_rules, stats=None, home_dir=self._runtime_context.home_dir
        )

    def _sanitize_prompt_list(self, records: list[PromptRecord]) -> None:
        """프롬프트 레코드 목록의 본문·프로젝트·세션ID·출처 경로를 인플레이스 공개 정화한다."""
        home_dir = self._runtime_context.home_dir
        for prompt_record in records:
            prompt_record.prompt_text = domain.redaction.sanitize_public_text(
                prompt_record.prompt_text,
                custom_rules=self._redaction.custom_rules,
                stats=self._redaction.stats,
                home_dir=home_dir,
            )
            prompt_record.project = self._sanitize_metadata_field(prompt_record.project)
            prompt_record.source_path = self._sanitize_metadata_field(prompt_record.source_path)
            prompt_record.session_id = self._sanitize_metadata_field(prompt_record.session_id)

    def _sanitize_single_commit(self, commit_record: GitCommitRecord) -> GitCommitRecord:
        """단일 GitCommitRecord의 author·signer·subject·trailers·repo_path를 공개 정화한다."""
        home_dir = self._runtime_context.home_dir
        rules = self._redaction.custom_rules
        stats = self._redaction.stats
        return GitCommitRecord(
            hash=commit_record.hash,
            date=commit_record.date,
            author=domain.redaction.sanitize_public_text(
                commit_record.author, custom_rules=rules, stats=stats, home_dir=home_dir
            ),
            signature_status=commit_record.signature_status,
            signer=domain.redaction.sanitize_public_text(
                commit_record.signer, custom_rules=rules, stats=stats, home_dir=home_dir
            ),
            subject=domain.redaction.sanitize_public_text(
                commit_record.subject, custom_rules=rules, stats=stats, home_dir=home_dir
            ),
            trailers=domain.redaction.sanitize_public_text(
                commit_record.trailers, custom_rules=rules, stats=stats, home_dir=home_dir
            ),
            repo_path=self._sanitize_metadata_field(commit_record.repo_path),
        )

    def _extract_and_sanitize_git_commits(self) -> dict[str, list[GitCommitRecord]]:  # ---- 2
        """워크스페이스 Git 커밋을 추출하고 저장소 키·signer 포함 모든 필드를 공개 정화한다 (EC-05, EC-20)."""
        raw_commits = extract_git_commit_logs(
            self._workspace_root, runtime_context=self._runtime_context, warnings=self._extra_warnings
        )
        normalized: dict[str, list[GitCommitRecord]] = {
            repo_key: [GitCommitRecord.coerce(entry) for entry in entries]
            for repo_key, entries in raw_commits.items()
        }
        if not self._redaction.enabled:
            return normalized
        sanitized_commits: dict[str, list[GitCommitRecord]] = {}
        for repo_key, entries in normalized.items():
            clean_repo_key = self._sanitize_metadata_field(repo_key)
            sanitized_commits.setdefault(clean_repo_key, []).extend(
                self._sanitize_single_commit(entry) for entry in entries
            )
        return sanitized_commits

    def _extract_and_write_trajectories(
        self,
        collected_items: list[CollectedItem],
        commits_by_repo: dict[str, list[GitCommitRecord]],
        previous_state: PreviousTargetState,
    ) -> tuple[dict[str, list[SessionArchiveMeta]], TrajectoryStats]:
        """L4 세션 실행 궤적을 선제 정화·추출·항상-합집합 병합(EC-12) 후 trajectories/를 생성한다."""
        if not self._options.include_global:
            return {}, TrajectoryStats(0, 0)
        live_trajectories = extract_all_trajectory_events(
            runtime_context=self._runtime_context, redaction_context=self._redaction
        )
        existing_trajectories = previous_state.existing_trajectories
        if self._redaction.enabled:
            live_trajectories = self._sanitize_trajectory_map(live_trajectories)
            existing_trajectories = self._sanitize_trajectory_map(existing_trajectories)
        trajectory_sessions = domain.dedup.merge_trajectory_sessions(live_trajectories, existing_trajectories)
        known_repos = domain.buckets.build_known_repos(collected_items, commits_by_repo)
        _, repo_trajectories = write_session_trajectory_archives(
            self._target_dir, trajectory_sessions, known_repos=known_repos, runtime_context=self._runtime_context
        )
        trajectory_stats = TrajectoryStats(
            session_count=len(trajectory_sessions),
            event_count=sum(len(events) for events in trajectory_sessions.values()),
        )
        return repo_trajectories, trajectory_stats

    def _sanitize_trajectory_map(
        self,
        session_map: dict[str, list[TrajectoryEvent]],
    ) -> dict[str, list[TrajectoryEvent]]:
        """L4 궤적 세션 맵의 키·본문·프로젝트·세션ID·도구명·출처 경로를 정화한 새 맵을 반환한다."""
        home_dir = self._runtime_context.home_dir
        sanitized_map: dict[str, list[TrajectoryEvent]] = {}
        for raw_session_id, event_list in session_map.items():
            clean_session_id = self._sanitize_metadata_field(raw_session_id)
            for event in event_list:
                event.content = domain.redaction.sanitize_public_text(
                    event.content,
                    custom_rules=self._redaction.custom_rules,
                    stats=self._redaction.stats,
                    home_dir=home_dir,
                )
                event.project = self._sanitize_metadata_field(event.project)
                event.source_path = self._sanitize_metadata_field(event.source_path)
                event.session_id = self._sanitize_metadata_field(event.session_id)
                event.tool_name = self._sanitize_metadata_field(event.tool_name)
            sanitized_map.setdefault(clean_session_id, []).extend(event_list)
        return sanitized_map

    def _build_audit_snapshot(self, artifacts: CollectionArtifacts, base_snapshot_unchanged: bool) -> AuditSnapshot:
        """COVERAGE_AUDIT 생성에 필요한 AuditSnapshot Parameter Object를 조립한다."""
        return AuditSnapshot(
            target_dir=self._target_dir, workspace_root=self._workspace_root, items=artifacts.collected_items,
            prompt_count=len(artifacts.prompt_records), preserved_prompt_count=artifacts.preserved_prompt_count,
            commits_by_repo=artifacts.commits_by_repo, previous_stats=artifacts.previous_state.stats,
            include_global=self._options.include_global,
            redaction_stats=self._redaction.stats if self._redaction.enabled else None,
            trajectory_stats=artifacts.trajectory_stats, collected_sources=artifacts.seen_sources,
            preserve_if_unchanged=base_snapshot_unchanged, extra_warnings=self._extra_warnings,
            redaction_context=self._redaction,
        )

    def _materialize_views_and_manifest(
        self,
        artifacts: CollectionArtifacts,
    ) -> tuple[Path, list[str]]:
        """by-repo, COVERAGE_AUDIT, references, prompt-hierarchy, INDEX, MANIFEST를 생성하고 잔여물을 정리한다."""
        manifest_input = ManifestInput(
            workspace_root=self._workspace_root, target_dir=self._target_dir,
            collected_items=artifacts.collected_items, prompt_records=artifacts.prompt_records,
            preserved_prompt_count=artifacts.preserved_prompt_count, commits_by_repo=artifacts.commits_by_repo,
            trajectory_stats=artifacts.trajectory_stats,
        )
        manifest_core = build_manifest_core(manifest_input, self._redaction, self._runtime_context)
        previous_manifest = artifacts.previous_state.manifest
        previous_core = (
            {key: value for key, value in previous_manifest.items() if key not in {"generated_at", "audit_warnings"}}
            if previous_manifest is not None
            else None
        )
        base_snapshot_unchanged = previous_core == manifest_core

        write_by_repo_structure_and_decisions_index(
            self._target_dir, self._workspace_root, artifacts.collected_items, artifacts.prompt_records,
            commits_by_repo=artifacts.commits_by_repo, repo_trajectories=artifacts.repo_trajectories,
            runtime_context=self._runtime_context,
        )
        audit_snapshot = self._build_audit_snapshot(artifacts, base_snapshot_unchanged)
        _, audit_warnings = write_coverage_audit_markdown(audit_snapshot, runtime_context=self._runtime_context)
        write_references_directory(
            self._target_dir, workspace_root=self._workspace_root,
            redaction_context=self._redaction, runtime_context=self._runtime_context,
        )
        write_prompt_hierarchy_directory(
            self._target_dir, artifacts.collected_items, artifacts.prompt_records,
            artifacts.commits_by_repo, runtime_context=self._runtime_context,
        )
        write_prompt_hierarchy_markdown(
            self._target_dir, artifacts.collected_items, len(artifacts.prompt_records),
            artifacts.commits_by_repo, runtime_context=self._runtime_context,
        )
        index_path = generate_index_markdown(
            self._target_dir, self._workspace_root, artifacts.collected_items,
            prompt_count=len(artifacts.prompt_records), include_global=self._options.include_global,
            trajectory_stats=artifacts.trajectory_stats, runtime_context=self._runtime_context,
        )
        write_manifest_if_changed(
            self._manifest_path, manifest_core, audit_warnings, previous_manifest, self._runtime_context
        )
        prune_stale_root_artifacts(
            self._target_dir, clean_all=self._options.clean_all,
            keep_flat_names={item.flat_filename for item in artifacts.collected_items},
            previous_managed_flat_names=artifacts.previous_state.managed_flat_names,
            include_global=self._options.include_global,
        )
        return index_path, audit_warnings

    def _finalize_snapshot_and_notify(
        self,
        collected_items: list[CollectedItem],
        prompt_records: list[PromptRecord],
        commits_by_repo: dict[str, list[GitCommitRecord]],
        audit_warnings: list[str],
    ) -> None:
        """선택적 로컬 Git 스냅샷 커밋/push와 경고 macOS 알림을 실행한다."""
        if self._options.git_snapshot or self._options.git_push:
            total_commits = sum(len(entries) for entries in commits_by_repo.values())
            committed = commit_local_git_snapshot(
                self._target_dir, len(collected_items), len(prompt_records), total_commits,
                push_remote=self._options.git_push, runtime_context=self._runtime_context,
            )
            if committed:
                print("📸 로컬 Git 스냅샷 커밋 완료 (~/central-docs)", file=sys.stderr)
            else:
                print("📦 로컬 Git 스냅샷: 변경 사항 없음 (커밋 생략)", file=sys.stderr)
        if self._options.notify and audit_warnings:
            send_macos_notification("central-docs 감사 경고", "; ".join(audit_warnings))


# ======== 노트 ========
# 1 Split Phase + Replace Function with Command + Hexagonal Isolation
#   설명: RuntimeContext.resolve_redaction_path()로 격리 컨텍스트 환경 누출을 차단하고,
#     CollectionArtifacts·ManifestInput·TrajectoryStats 명명 Value Object로 단계 간 결합을 약화했다.
#   관련: 리팩터링 2판 Ch.6·11, 만들면서 배우는 클린아키텍처 Ch.3-4
#   개념: Split Phase, Command 패턴, Hexagonal Ports
# 2 Git 커밋 서명자(%GS) PII 정화
#   설명: author·signer·subject·trailers·repo_path 전 필드를 GitCommitRecord로 안전 정화한다(EC-05).
#   관련: NIST SP 800-218, 실용주의 프로그래머 (단일 정화 경계)
#   개념: 단일 정화 경계, PII 마스킹
