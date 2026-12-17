#!/usr/bin/env python3
# ---
# title: central-docs-collector.py
# description: 계층형 collector/ 패키지로 위임하는 얇은 CLI 진입점 및 기존 테스트 100% 호환 파사드 (L5 Facade)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-11-06'
# updated_date: '2026-12-12'
# ---
# [왜] 6,528줄 모놀리스를 5계층 DAG 패키지(collector/)로 모듈화하면서도 ~/githubs/bin/central-docs 심링크,
#   임의 CWD 동적 로드, 17종+ mock.patch.object(DEFAULT_TARGET_DIR·LAUNCHD_LABEL 포함),
#   HEAD 위치 인자 계약(generate_coverage_audit_markdown·collect_all), AST 명세표 테스트를 100% 보존하면서
#   FF-06(Ce<=12, total_imports<=15) 및 450줄 피트니스 기준을 모두 충족한다.
#   참고 도서: 리팩터링 2판 (Extract Module·Facade·Seam 보존), 레거시코드활용전략 Ch.4 (Seam 패턴),
#   오브젝트 Ch.6 (인터페이스와 구현 분리), 소프트웨어 아키텍처 The Hard Parts (계층형 DAG·Ce 통제).
#   참고 표준: POSIX.1-2024 Ch.12, clig.dev, Python signal Note on SIGPIPE,
#     ISO/IEC 25010:2023, dev-toolchain decision-26.
# [동작] sys.path 부트스트랩 후 domain/adapters 서브파사드로 결합도를 통제하며 공개 심볼을 재노출하고,
#   호출 시점의 파사드 전역 심볼을 RuntimeContext에 동적 바인딩해 내부 서비스에 주입한다.
# [확인] python3 -B -m unittest, pytest(Hypothesis 활성), /usr/bin/python3(3.9.6), arch-fitness.py --strict,
#   ruff check, source-header lint --strict 및 ~/githubs/bin/central-docs CLI 2회 실행 멱등성으로 검증한다.
# [한계] macOS launchd 관리 및 알림 옵션은 darwin 전용이며, 상세 구현은 collector/ 하위 모듈에 위치한다.
#
# [파사드 공개 심볼 · 함수 명세표 (AST 정합성 검증 대상)]
# 상수/전역: DEFAULT_WORKSPACE_DIR, DEFAULT_TARGET_DIR, CLAUDE_HOME, GEMINI_HOME, CODEX_HOME, CURSOR_HOME,
#   LAUNCHD_LABEL, LAUNCH_AGENTS_DIR, LAUNCHD_LOGS_DIR, REDACTION_CONFIG_PATH
# 함수/래퍼: _build_runtime_context, _bind_positional_and_keyword_args, _nfc, is_secret_or_blocked,
#   load_custom_redaction_rules, _mask_home_username, sanitize_public_text, _sanitize_json_value,
#   sanitize_collected_file, _write_text_atomic_if_changed, _copy_file_atomic_if_changed, _prune_stale_tree,
#   _link_or_copy, should_skip_path, detect_project_name, build_flat_filename, classify_workspace_file,
#   scan_workspace, _scan_claude_global, _scan_antigravity_global, _scan_codex_global, _scan_cursor_global,
#   scan_global_ai_dirs, _read_sqlite_readonly, _extract_codex_text, _normalize_cursor_project_slug,
#   _parse_timestamp, _normalize_project_label, _extract_user_text_from_claude_message,
#   load_existing_prompt_records, _merge_prompt_records, extract_all_prompt_records, compute_sha256,
#   format_size, _to_file_uri, _escape_md_table, _wrap_markdown_code_block, write_codex_memories_goals_archive,
#   write_extracted_prompt_archives, _write_jsonl_records, _write_chunked_tool_months,
#   write_public_prompts_showcase, _summarize_tool_call_args, _summarize_tool_output,
#   load_existing_trajectory_events, extract_all_trajectory_events, write_session_trajectory_archives,
#   _resolve_repo_bucket, classify_hierarchy_layer, extract_git_commit_logs,
#   write_by_repo_structure_and_decisions_index, write_references_directory, write_prompt_hierarchy_directory,
#   write_prompt_hierarchy_markdown, generate_coverage_audit_markdown, commit_local_git_snapshot,
#   send_macos_notification, install_launchd_agent, uninstall_launchd_agent, print_launchd_status,
#   generate_index_markdown, _validate_target_dir, _clean_previous_managed_files, collect_all,
#   run_keyword_search, run_self_tests, build_arg_parser, main
from __future__ import annotations

import argparse
import os  # noqa: F401
import subprocess  # noqa: F401
import sys
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent)
if _REPO_ROOT not in sys.path:  # ---- 1
    sys.path.insert(0, _REPO_ROOT)

from collector import adapters as _adapters
from collector import cleanup as _cleanup
from collector import cli as _cli
from collector import domain as _domain
from collector import pipeline as _pipeline

UTC = timezone.utc
globals().update(_domain.LEGACY_PUBLIC_SYMBOLS)
globals().update(_adapters.LEGACY_ADAPTER_ALIASES)

_env_paths = _adapters.env_paths
_models = _domain.models
_scanners = _adapters.scanners
_extractors = _adapters.extractors
_writers = _adapters.writers
_ops = _adapters.ops
_DEFAULT_REDACTION_CONFIG_PATH = _env_paths.REDACTION_CONFIG_PATH
_MAX_MARKDOWN_BYTES = _domain.config.SHOWCASE_MAX_MD_BYTES
_Item = _models.CollectedItem
_Prompt = _models.PromptRecord
_Event = _models.TrajectoryEvent
_LegacyCandidate = tuple[Path, str, str, str, str, str]
_LegacyCommitMap = dict[str, list[dict[str, str]]]
_LegacyMetaMap = dict[str, list[dict[str, object]]]

DEFAULT_WORKSPACE_DIR: Path = _env_paths.DEFAULT_WORKSPACE_DIR
DEFAULT_TARGET_DIR: Path = _env_paths.DEFAULT_TARGET_DIR
CLAUDE_HOME: Path = _env_paths.CLAUDE_HOME
GEMINI_HOME: Path = _env_paths.GEMINI_HOME
CODEX_HOME: Path = _env_paths.CODEX_HOME
CURSOR_HOME: Path = _env_paths.CURSOR_HOME
LAUNCHD_LABEL: str = _domain.paths.LAUNCHD_LABEL
LAUNCH_AGENTS_DIR: Path = _env_paths.LAUNCH_AGENTS_DIR
LAUNCHD_LOGS_DIR: Path = _env_paths.LAUNCHD_LOGS_DIR
REDACTION_CONFIG_PATH: Path = _env_paths.REDACTION_CONFIG_PATH

_COLLECT_POSITIONAL_NAMES = (
    "include_global", "include_tasks", "clean_all", "git_snapshot", "git_push", "notify", "sanitize",
)
_AUDIT_POSITIONAL_NAMES = (
    "prompt_count", "preserved_prompt_count", "commits_by_repo", "prev_stats",
    "include_global", "redaction_stats", "trajectory_stats", "collected_sources", "preserve_if_unchanged",
)
_AUDIT_ALLOWED_KWARGS = frozenset((*_AUDIT_POSITIONAL_NAMES, "previous_stats", "extra_warnings"))


def _bind_positional_and_keyword_args(
    func_name: str, fixed_count: int, positional_names: tuple[str, ...],
    extra_positional: tuple[object, ...], keyword_args: dict[str, object],
) -> dict[str, object]:
    """레거시 위치 인자와 키워드 인자를 병합하며 초과·중복 인자에 TypeError를 발생시킨다."""
    max_args = fixed_count + len(positional_names)
    if len(extra_positional) > len(positional_names):
        given = fixed_count + len(extra_positional)
        raise TypeError(
            f"{func_name}() takes from {fixed_count} to {max_args} positional arguments but {given} were given"
        )
    bound: dict[str, object] = {}
    for param_name, arg_value in zip(positional_names, extra_positional):
        if param_name in keyword_args:
            raise TypeError(f"{func_name}() got multiple values for argument {param_name!r}")
        bound[param_name] = arg_value
    bound.update(keyword_args)
    return bound


def _build_runtime_context() -> _adapters.runtime.RuntimeContext:  # ---- 2
    """파사드 전역 경로·라벨·시계·스캐너 훅을 호출 시점에 동적 바인딩한 RuntimeContext를 생성한다."""
    scan_override = scan_workspace if scan_workspace is not _DEFAULT_SCAN_WORKSPACE else None
    redaction_patched = REDACTION_CONFIG_PATH is not _DEFAULT_REDACTION_CONFIG_PATH
    return _adapters.runtime.RuntimeContext(
        default_workspace_dir=DEFAULT_WORKSPACE_DIR, default_target_dir=DEFAULT_TARGET_DIR,
        claude_home=CLAUDE_HOME, gemini_home=GEMINI_HOME, codex_home=CODEX_HOME, cursor_home=CURSOR_HOME,
        launch_agents_dir=LAUNCH_AGENTS_DIR, launchd_logs_dir=LAUNCHD_LOGS_DIR,
        redaction_config_path=REDACTION_CONFIG_PATH, launchd_label=LAUNCHD_LABEL,
        now_provider=lambda: datetime.now().astimezone(), scan_workspace_override=scan_override,
        use_env_redaction=not redaction_patched,
    )


# CLI 훅·호환 브리지 (명시적 심볼 바인딩)
_clean_previous_managed_files = _cleanup.clean_previous_managed_files
run_keyword_search = _ops.run_keyword_search
run_self_tests = _ops.run_self_tests


def load_custom_redaction_rules(config_path: Path | None = None) -> list[tuple[str, str, str]]:
    """사용자 정의 정화 규칙을 로드하고 레거시 3-튜플 목록으로 변환해 반환한다."""
    if config_path is None and REDACTION_CONFIG_PATH is not _DEFAULT_REDACTION_CONFIG_PATH:
        rules = _adapters.io_adapters.load_custom_redaction_rules(config_path=REDACTION_CONFIG_PATH)
    else:
        rules = _adapters.io_adapters.load_custom_redaction_rules(config_path, default_path=REDACTION_CONFIG_PATH)
    return [rule.to_legacy_tuple() for rule in rules]


def sanitize_collected_file(
    source_path: Path, destination_path: Path, custom_rules: list[tuple[str, str, str]],
    stats: dict[str, int], is_self_script: bool = False,
) -> None:
    """원본 무수정 상태에서 수집 대상 파일을 공개 정화 사본으로 기록한다."""
    _adapters.filesystem.sanitize_collected_file(
        source_path, destination_path, custom_rules, stats,
        is_self_script=is_self_script, home_dir=_env_paths.get_home_dir(),
    )


def scan_workspace(workspace_root: Path, include_tasks: bool = True) -> list[_LegacyCandidate]:
    """워크스페이스 문서를 스캔하고 레거시 6-튜플 후보 목록으로 반환한다."""
    candidates = _scanners.scan_workspace(
        workspace_root, include_tasks=include_tasks, runtime_context=_build_runtime_context()
    )
    return [candidate.to_legacy_tuple() for candidate in candidates]


_DEFAULT_SCAN_WORKSPACE = scan_workspace


def _scan_claude_global() -> list[_LegacyCandidate]:
    """글로벌 Claude 홈(~/.claude) 후보를 스캔해 레거시 6-튜플로 반환한다."""
    return [candidate.to_legacy_tuple() for candidate in _scanners.scan_claude_global(_build_runtime_context())]


def _scan_antigravity_global() -> list[_LegacyCandidate]:
    """글로벌 Antigravity 홈(~/.gemini) 후보를 스캔해 레거시 6-튜플로 반환한다."""
    return [candidate.to_legacy_tuple() for candidate in _scanners.scan_antigravity_global(_build_runtime_context())]


def _scan_codex_global() -> list[_LegacyCandidate]:
    """글로벌 Codex 홈(~/.codex) 후보를 스캔해 레거시 6-튜플로 반환한다."""
    return [candidate.to_legacy_tuple() for candidate in _scanners.scan_codex_global(_build_runtime_context())]


def _scan_cursor_global() -> list[_LegacyCandidate]:
    """글로벌 Cursor 홈(~/.cursor) 후보를 스캔해 레거시 6-튜플로 반환한다."""
    return [candidate.to_legacy_tuple() for candidate in _scanners.scan_cursor_global(_build_runtime_context())]


def scan_global_ai_dirs() -> list[_LegacyCandidate]:
    """4대 글로벌 AI 경로의 수집 후보를 레거시 6-튜플 목록으로 반환한다."""
    return [candidate.to_legacy_tuple() for candidate in _scanners.scan_global_ai_dirs(_build_runtime_context())]


def extract_all_prompt_records(existing_records: list[_Prompt] | None = None) -> list[_Prompt]:
    """4대 AI 도구에서 프롬프트를 추출하고 기존 레코드와 중복 제거 병합한다."""
    return _extractors.extract_all_prompt_records(existing_records, runtime_context=_build_runtime_context())


def write_codex_memories_goals_archive(
    target_dir: Path, sanitize: bool = True, custom_rules: list[tuple[str, str, str]] | None = None,
    redaction_stats: dict[str, int] | None = None,
) -> list[_Item]:
    """Codex 메모리·목표 SQLite 아카이브를 작성하고 수집 항목 목록을 반환한다."""
    redaction_context = _models.RedactionContext(
        enabled=sanitize, custom_rules=list(custom_rules or []),
        stats=redaction_stats if redaction_stats is not None else {},
    )
    return _writers.write_codex_memories_goals_archive(
        target_dir, redaction_context=redaction_context, runtime_context=_build_runtime_context()
    )


def write_extracted_prompt_archives(target_dir: Path, records: list[_Prompt]) -> list[_Item]:
    """추출된 4대 AI 프롬프트 통합 마크다운·JSONL 아카이브를 작성한다."""
    return _writers.write_extracted_prompt_archives(target_dir, records, runtime_context=_build_runtime_context())


def _write_chunked_tool_months(
    tool_dir: Path, tool_slug: str, tool_title: str, records: list[_Prompt],
    max_md_bytes: int = _MAX_MARKDOWN_BYTES, jsonl_name: str | None = None,
) -> list[dict[str, object]]:
    """도구별 월·파트 분할 프롬프트 마크다운을 기록하고 레거시 딕셔너리 목록을 반환한다."""
    pages = _writers.write_chunked_tool_months(
        tool_dir, tool_slug, tool_title, records, max_md_bytes=max_md_bytes, jsonl_name=jsonl_name
    )
    return [page.to_dict() for page in pages]


def write_public_prompts_showcase(
    target_dir: Path, records: list[_Prompt], max_md_bytes: int = _MAX_MARKDOWN_BYTES,
) -> Path:
    """GitHub 웹 열람용 prompts/ 공개 프롬프트 쇼케이스와 JSONL을 생성한다."""
    return _writers.write_public_prompts_showcase(
        target_dir, records, max_md_bytes=max_md_bytes, runtime_context=_build_runtime_context()
    )


def extract_all_trajectory_events(existing_sessions: dict[str, list[_Event]] | None = None) -> dict[str, list[_Event]]:
    """Antigravity·Claude 주 세션의 L4 실행 궤적 이벤트를 추출·병합한다."""
    return _extractors.extract_all_trajectory_events(existing_sessions, runtime_context=_build_runtime_context())


def write_session_trajectory_archives(
    target_dir: Path, sessions: dict[str, list[_Event]], known_repos: set[str], max_md_bytes: int = _MAX_MARKDOWN_BYTES,
) -> tuple[Path, _LegacyMetaMap]:
    """L4 세션 실행 궤적 아카이브를 기록하고 레거시 딕셔너리 맵을 반환한다."""
    readme_path, by_repo = _writers.write_session_trajectory_archives(
        target_dir, sessions, known_repos, max_md_bytes=max_md_bytes, runtime_context=_build_runtime_context()
    )
    return readme_path, {bucket: [meta.to_dict() for meta in metas] for bucket, metas in by_repo.items()}


def extract_git_commit_logs(workspace_root: Path) -> _LegacyCommitMap:
    """워크스페이스 전체 Git 저장소의 커밋 이력을 레거시 딕셔너리 맵으로 추출한다."""
    commits = _extractors.extract_git_commit_logs(workspace_root, runtime_context=_build_runtime_context())
    return {bucket: [entry.to_dict() for entry in entries] for bucket, entries in commits.items()}


def write_by_repo_structure_and_decisions_index(
    target_dir: Path, workspace_root: Path, items: list[_Item], prompt_records: list[_Prompt],
    commits_by_repo: _LegacyCommitMap | None = None, repo_trajectories: _LegacyMetaMap | None = None,
) -> tuple[Path, Path]:
    """저장소별 by-repo/ L0~L4 트리와 최상위 DECISIONS_INDEX.md를 생성한다."""
    return _writers.write_by_repo_structure_and_decisions_index(
        target_dir, workspace_root, items, prompt_records, commits_by_repo=commits_by_repo,
        repo_trajectories=repo_trajectories, runtime_context=_build_runtime_context(),
    )


def write_references_directory(target_dir: Path, workspace_root: Path | None = None) -> Path:
    """Chip Huyen·논문·서지 대장 레퍼런스 라이브러리(references/)를 생성한다."""
    return _writers.write_references_directory(
        target_dir, workspace_root=workspace_root, runtime_context=_build_runtime_context()
    )


def write_prompt_hierarchy_directory(
    target_dir: Path, items: list[_Item], prompt_records: list[_Prompt], commits_by_repo: _LegacyCommitMap,
) -> Path:
    """최상위 prompt-hierarchy/ 5계층 디렉터리와 규약·인덱스를 생성한다."""
    return _writers.write_prompt_hierarchy_directory(
        target_dir, items, prompt_records, commits_by_repo, runtime_context=_build_runtime_context()
    )


def write_prompt_hierarchy_markdown(
    target_dir: Path, items: list[_Item], prompt_count: int, commits_by_repo: _LegacyCommitMap,
) -> Path:
    """루트 PROMPT_HIERARCHY.md 5계층 요약 및 문헌 근거 문서를 생성한다."""
    return _writers.write_prompt_hierarchy_markdown(
        target_dir, items, prompt_count, commits_by_repo, runtime_context=_build_runtime_context()
    )


def generate_coverage_audit_markdown(
    target_dir: Path, workspace_root: Path, items: list[_Item], *legacy_positional: object, **audit_options: object,
) -> tuple[Path, list[str]]:
    """COVERAGE_AUDIT.md를 생성한다 (HEAD 위치 인자 및 prev_stats/previous_stats 엄격 검증 호환)."""
    unknown_keys = sorted(set(audit_options.keys()) - _AUDIT_ALLOWED_KWARGS)
    if unknown_keys:
        joined = ", ".join(unknown_keys)
        raise TypeError(f"generate_coverage_audit_markdown() got unexpected keyword argument(s): {joined}")
    bound = _bind_positional_and_keyword_args(
        "generate_coverage_audit_markdown", 3, _AUDIT_POSITIONAL_NAMES, legacy_positional, audit_options
    )
    if "prev_stats" in bound and "previous_stats" in bound:
        raise TypeError("generate_coverage_audit_markdown() got both 'prev_stats' and 'previous_stats'")
    raw_previous = bound.get("previous_stats") if "previous_stats" in bound else bound.get("prev_stats")
    raw_commits, raw_redaction = bound.get("commits_by_repo"), bound.get("redaction_stats")
    raw_trajectory, raw_sources = bound.get("trajectory_stats"), bound.get("collected_sources")
    raw_warnings = bound.get("extra_warnings")
    is_valid_trajectory = isinstance(raw_trajectory, (_models.TrajectoryStats, tuple))
    trajectory_stats = (
        _models.TrajectoryStats.coerce(raw_trajectory) if is_valid_trajectory else _models.TrajectoryStats()
    )
    snapshot = _models.AuditSnapshot(
        target_dir=target_dir, workspace_root=workspace_root, items=items,
        prompt_count=_models._int_field(bound, "prompt_count"),
        preserved_prompt_count=_models._int_field(bound, "preserved_prompt_count"),
        commits_by_repo=raw_commits if isinstance(raw_commits, Mapping) else {},
        previous_stats=raw_previous if isinstance(raw_previous, dict) else {},
        include_global=bool(bound.get("include_global", True)),
        redaction_stats=raw_redaction if isinstance(raw_redaction, dict) else None,
        trajectory_stats=trajectory_stats,
        collected_sources=raw_sources if isinstance(raw_sources, set) else None,
        preserve_if_unchanged=bool(bound.get("preserve_if_unchanged", False)),
        extra_warnings=[str(entry) for entry in raw_warnings] if isinstance(raw_warnings, list) else [],
    )
    return _writers.write_coverage_audit_markdown(snapshot, runtime_context=_build_runtime_context())


def commit_local_git_snapshot(
    target_dir: Path, file_count: int, prompt_count: int, commit_count: int, push_remote: bool = False,
) -> bool:
    """변경 사항이 있을 때 중앙 저장소에 로컬 Git 스냅샷을 커밋하고 선택적으로 push한다."""
    return _ops.commit_local_git_snapshot(
        target_dir, file_count, prompt_count, commit_count,
        push_remote=push_remote, runtime_context=_build_runtime_context(),
    )


def install_launchd_agent(interval_seconds: int = 10800, git_push: bool = False, notify: bool = False) -> Path:
    """macOS LaunchAgent 주기 실행 plist를 설치하고 launchctl에 등록한다."""
    return _ops.install_launchd_agent(
        interval_seconds=interval_seconds, git_push=git_push, notify=notify, runtime_context=_build_runtime_context()
    )


def uninstall_launchd_agent() -> bool:
    """등록된 macOS LaunchAgent를 해제하고 plist 파일을 삭제한다."""
    return _ops.uninstall_launchd_agent(runtime_context=_build_runtime_context())


def print_launchd_status(output_format: str = "text") -> int:
    """macOS LaunchAgent 등록·활성 상태와 최근 로그 요약을 출력한다."""
    return _ops.print_launchd_status(runtime_context=_build_runtime_context(), output_format=output_format)


def generate_index_markdown(
    target_dir: Path, workspace_root: Path, items: list[_Item],
    prompt_count: int = 0, include_global: bool = True, trajectory_stats: tuple[int, int] | None = (0, 0),
) -> Path:
    """통합 마스터 목차(INDEX.md), 공개 README.md, LICENSE를 생성한다."""
    return _writers.generate_index_markdown(
        target_dir, workspace_root, items, prompt_count=prompt_count, include_global=include_global,
        trajectory_stats=_models.TrajectoryStats.coerce(trajectory_stats), runtime_context=_build_runtime_context(),
    )


def _validate_target_dir(workspace_root: Path, target_dir: Path, include_global: bool = True) -> None:
    """타겟 폴더가 워크스페이스·홈·글로벌 AI 홈과 충돌하지 않는지 검증한다."""
    _cleanup.validate_target_dir(
        workspace_root, target_dir, include_global=include_global, runtime_context=_build_runtime_context()
    )


def collect_all(
    workspace_root: Path, target_dir: Path, *legacy_positional: object, **extra_options: object,
) -> tuple[list[_Item], int, Path, Path]:
    """전체 수집 파이프라인을 실행한다 (HEAD 최대 9개 위치 인자 및 키워드 옵션 100% 호환)."""
    bound = _bind_positional_and_keyword_args(
        "collect_all", 2, _COLLECT_POSITIONAL_NAMES, legacy_positional, extra_options
    )
    options = _models.CollectOptions.from_kwargs(bound)
    return _pipeline.CollectCommand(
        workspace_root, target_dir, options=options, runtime_context=_build_runtime_context()
    ).execute()


def build_arg_parser() -> argparse.ArgumentParser:
    """현재 파사드 컨텍스트가 바인딩된 CLI ArgumentParser를 반환한다."""
    return _cli.build_arg_parser(_build_runtime_context())


def main() -> None:
    """파사드 훅이 연결된 최상위 central-docs CLI 진입점을 실행한다."""
    hooks = _cli.CliActionHooks(
        run_self_tests=run_self_tests, install_launchd_agent=install_launchd_agent,
        uninstall_launchd_agent=uninstall_launchd_agent, print_launchd_status=print_launchd_status,
        run_keyword_search=run_keyword_search, collect_all=collect_all,
    )
    _cli.run_cli(
        runtime_context=_build_runtime_context(), hooks=hooks, install_signal_handlers=(__name__ == "__main__")
    )


__all__ = [
    "CLAUDE_HOME", "CODEX_HOME", "CURSOR_HOME", "DEFAULT_TARGET_DIR", "DEFAULT_WORKSPACE_DIR", "GEMINI_HOME",
    "LAUNCHD_LABEL", "LAUNCHD_LOGS_DIR", "LAUNCH_AGENTS_DIR", "REDACTION_CONFIG_PATH", "UTC", "asdict",
    "build_arg_parser", "collect_all", "commit_local_git_snapshot", "dataclass", "extract_all_prompt_records",
    "extract_all_trajectory_events", "extract_git_commit_logs", "generate_coverage_audit_markdown",
    "generate_index_markdown", "install_launchd_agent", "load_custom_redaction_rules", "main",
    "print_launchd_status", "run_keyword_search", "run_self_tests", "sanitize_collected_file",
    "scan_global_ai_dirs", "scan_workspace", "uninstall_launchd_agent",
    "write_by_repo_structure_and_decisions_index", "write_codex_memories_goals_archive",
    "write_extracted_prompt_archives", "write_prompt_hierarchy_directory", "write_prompt_hierarchy_markdown",
    "write_public_prompts_showcase", "write_references_directory", "write_session_trajectory_archives",
]
__all__.extend(
    sorted(
        {name for name in _domain.LEGACY_PUBLIC_SYMBOLS if not name.startswith("_")}
        | {name for name in _adapters.LEGACY_ADAPTER_ALIASES if not name.startswith("_")}
    )
)

if __name__ == "__main__":  # pragma: no cover
    main()


# ======== 노트 ========
# 1 임의 CWD 및 심링크 실행 sys.path 부트스트랩
#   설명: ~/githubs/bin/central-docs 심링크 실행이나 테스트의 spec_from_file_location 동적 로드 시
#     저장소 루트가 sys.path에 없을 수 있으므로 collector 패키지 임포트 직전에 주입한다.
#   관련: 레거시코드활용전략 Ch.4 (Seam)
#   개념: 실행 경로 부트스트랩, Seam 패턴
# 2 파사드 전역 동적 바인딩 및 엄격 계약 보존
#   설명: DEFAULT_TARGET_DIR·LAUNCHD_LABEL·REDACTION_CONFIG_PATH·CLAUDE_HOME·datetime·scan_workspace 패치를
#     호출 시점 RuntimeContext에 바인딩하고 HEAD 위치 인자 계약을 100% 보존한다.
#   관련: 만들면서 배우는 클린아키텍처 Ch.4 (Ports & Adapters), 리팩터링 2판 (Facade)
#   개념: 동적 Seam 바인딩, 하위 호환 파사드
