# ---
# title: collector/writers/by_repo.py
# description: 저장소별 by-repo/<저장소>/ L0~L4 트리·PROMPTS·GIT_LOG·SESSIONS·REPO_SUMMARY 및 DECISIONS_INDEX 라이터 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 by_repo.py는 6-튜플(counts_and_paths)·4-튜플(maps) 익명 위치 파라미터와 18-키/8-키 비타입
#   딕셔너리 매직 키를 사용했고 known_repos 구축이 pipeline.py와 중복되어 드리프트가 발생했다.
#   명명 Parameter Object, GitCommitRecord/SessionArchiveMeta Value Object, build_known_repos SSOT로 개선한다.
#   참고 도서: 클린 소프트웨어 Ch.8 (SRP), 리팩터링 2판 Ch.3·6 (Extract Function·Introduce Parameter Object),
#   소프트웨어 아키텍처 The Hard Parts (Connascence of Position/Meaning 축소), 읽기 쉬운 코드 Ch.2-3.
#   참고 표준: CWE-22, NIST SP 800-218, ISO/IEC 25010:2023.
# [동작] 각 저장소 버킷 아래 00-L0..04-L4 실물 사본과 PROMPTS.md·GIT_LOG.md·SESSIONS.md·REPO_SUMMARY.md를
#   생성하고 최상위 DECISIONS_INDEX.md를 원자적으로 기록한다.
# [확인] test_central_docs_collector.py, test_resilience_quality.py (EC-05 서명자 정화),
#   test_advanced_quality.py (버킷 정화·known_repos 일치)로 검증한다.
# [한계] 커밋 서명자·작성자 텍스트 정화는 호출자(pipeline.py)가 수행하고 본 모듈은 안전한 렌더링을 담당한다.
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from collector.buckets import (
    build_known_repos,
    resolve_repo_bucket,
    sanitize_bucket_path,
)
from collector.classifier import classify_hierarchy_layer
from collector.config import DECISION_DIGEST_SUBCATS, L1_DECISION_SUBCATS
from collector.filesystem import (
    copy_file_atomic_if_changed,
    prune_stale_tree,
    write_text_atomic_if_changed,
)
from collector.hierarchy_specs import HIERARCHY_LAYER_META
from collector.markdown import (
    escape_md_table,
    to_masked_file_uri,
    wrap_markdown_code_block,
)
from collector.models import (
    CollectedItem,
    GitCommitRecord,
    PromptRecord,
    SessionArchiveMeta,
)
from collector.path_security import (
    ensure_safe_dir_under_root,
    is_safe_non_symlink_scoped_file,
    scoped_write_security,
)
from collector.redaction import mask_home_username
from collector.runtime import RuntimeContext
from collector.text_utils import format_size, is_safe_single_filename

_ADR_SUBCATS: frozenset[str] = frozenset({"backlog-decision", "decision-index", "architecture-decision", "adr", "lesson-learned"})
_MEMORY_SUBCATEGORIES: frozenset[str] = frozenset({"claude-project-memory", "claude-plan", "antigravity-global-rule", "agent-rule", "cursor-project-rule", "codex-memory-goal"})
_DRAFT_SUBCATS: frozenset[str] = frozenset({"backlog-draft", "dead-end-registry", "bounty-board", "dead-rules-audit"})


@dataclass(frozen=True)
class _RepoSummaryArtifacts:
    """저장소별 REPO_SUMMARY.md 렌더링용 집계·산출물 경로 Parameter Object."""
    prompt_count: int
    commit_count: int
    session_count: int
    prompts_md_path: Path | None
    git_log_path: Path | None
    sessions_md_path: Path | None


@dataclass(frozen=True)
class _ByRepoCollections:
    """DECISIONS_INDEX.md 렌더링용 저장소 버킷별 컬렉션 묶음 Parameter Object."""
    repo_items: dict[str, list[tuple[CollectedItem, str, Path]]]
    repo_prompts: dict[str, list[PromptRecord]]
    commits_map: dict[str, list[GitCommitRecord]]
    trajectories_map: dict[str, list[SessionArchiveMeta]]


def _coerce_commit_bucket_map(
    raw_map: Mapping[str, Sequence[GitCommitRecord | Mapping[str, object]]] | None,
) -> dict[str, list[GitCommitRecord]]:
    """commits_by_repo 맵의 모든 버킷 키를 정화하고 엔트리를 GitCommitRecord로 정규화한다."""
    sanitized: dict[str, list[GitCommitRecord]] = {}
    if not raw_map:
        return sanitized
    for raw_key, entries in raw_map.items():
        safe_key = sanitize_bucket_path(raw_key)
        sanitized.setdefault(safe_key, []).extend(GitCommitRecord.coerce(entry) for entry in entries)
    return sanitized


def _coerce_session_bucket_map(
    raw_map: Mapping[str, Sequence[SessionArchiveMeta | Mapping[str, object]]] | None,
) -> dict[str, list[SessionArchiveMeta]]:
    """repo_trajectories 맵의 모든 버킷 키를 정화하고 엔트리를 SessionArchiveMeta로 정규화한다."""
    sanitized: dict[str, list[SessionArchiveMeta]] = {}
    if not raw_map:
        return sanitized
    for raw_key, entries in raw_map.items():
        safe_key = sanitize_bucket_path(raw_key)
        sanitized.setdefault(safe_key, []).extend(SessionArchiveMeta.coerce(entry) for entry in entries)
    return sanitized


def _resolve_repo_layer_rel_folder(hierarchy_layer: str, subcategory: str) -> str:
    """계층 코드와 세부분류에 따른 by-repo/<저장소>/ 하위 상대 폴더 경로를 반환한다."""
    layer_dir_name = HIERARCHY_LAYER_META[hierarchy_layer][0]
    if hierarchy_layer == "L1-repo-context":
        sub_dir = "decisions" if subcategory in L1_DECISION_SUBCATS else "docs"
        return f"{layer_dir_name}/{sub_dir}"
    if hierarchy_layer == "L3-intent-prompts":
        sub_dir = "tasks" if subcategory == "backlog-task" else "plans"
        return f"{layer_dir_name}/{sub_dir}"
    if hierarchy_layer == "L4-execution-trace":
        return f"{layer_dir_name}/logs"
    return layer_dir_name


def _place_repo_items(
    target_dir: Path,
    by_repo_dir: Path,
    items: list[CollectedItem],
    known_repos: set[str],
    home_dir: Path,
) -> tuple[dict[str, list[tuple[CollectedItem, str, Path]]], set[Path]]:
    """수집된 평탄 파일들을 by-repo/<저장소>/<계층> 폴더로 복사 배치한다."""
    repo_items: dict[str, list[tuple[CollectedItem, str, Path]]] = {}
    keep_by_repo_files: set[Path] = set()
    for collected_item in items:
        if collected_item.origin_scope == "extracted-prompts" or not is_safe_single_filename(collected_item.flat_filename):
            continue
        bucket = sanitize_bucket_path(
            resolve_repo_bucket(collected_item.project, collected_item.display_rel_path, known_repos, home_dir=home_dir)
        )
        hierarchy_layer = collected_item.hierarchy_layer or classify_hierarchy_layer(
            collected_item.category, collected_item.subcategory, collected_item.display_rel_path
        )
        rel_folder = _resolve_repo_layer_rel_folder(hierarchy_layer, collected_item.subcategory)
        dest_dir = ensure_safe_dir_under_root(by_repo_dir / bucket / rel_folder, target_dir, unlink_symlink=True)
        source_flat_path = target_dir / collected_item.flat_filename
        dest_file = dest_dir / collected_item.flat_filename
        if is_safe_non_symlink_scoped_file(source_flat_path, target_dir):
            copy_file_atomic_if_changed(source_flat_path, dest_file, nofollow_source=True)
            keep_by_repo_files.add(dest_file)
        repo_items.setdefault(bucket, []).append((collected_item, hierarchy_layer, dest_file))
    return repo_items, keep_by_repo_files


def _write_repo_prompts_md(
    bucket_dir: Path, bucket: str, bucket_prompts: list[PromptRecord], now_str: str, home_dir: Path,
) -> Path | None:
    """저장소별 L3 PROMPTS.md를 작성한다."""
    if not bucket_prompts:
        return None
    prompts_layer_dir = ensure_safe_dir_under_root(
        bucket_dir / HIERARCHY_LAYER_META["L3-intent-prompts"][0], bucket_dir, unlink_symlink=True
    )
    prompts_md_path = prompts_layer_dir / "PROMPTS.md"
    prompts_md_lines = [
        f"# 💬 `{bucket}` 프롬프트 아카이브 (`L3 · User Intent`)", "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 프롬프트 수**: **{len(bucket_prompts):,}건** (Append-only 영구 보존)",
        "", "---", "",
    ]
    for item_index, prompt_record in enumerate(bucket_prompts, start=1):
        source_uri = to_masked_file_uri(prompt_record.source_path, home_dir=home_dir)
        prompts_md_lines.extend([
            f"### [{item_index}] `{prompt_record.timestamp_iso}` · **{prompt_record.tool}** (`{prompt_record.channel}` · 세션: `{prompt_record.session_id[:12]}`)",
            f"- **원본**: [`{Path(prompt_record.source_path).name}`]({source_uri}) (`{prompt_record.project}`)",
            "", *wrap_markdown_code_block(prompt_record.prompt_text, "text"), "",
        ])
    write_text_atomic_if_changed(prompts_md_path, "\n".join(prompts_md_lines), ignore_timestamp_line=True)
    return prompts_md_path


def _write_repo_git_log_md(  # ---- 1
    bucket_dir: Path, bucket: str, bucket_commits: list[GitCommitRecord], now_str: str,
) -> Path | None:
    """저장소별 L4 GIT_LOG.md를 서명자 이스케이프 적용 후 작성한다 (EC-05)."""
    if not bucket_commits:
        return None
    git_layer_dir = ensure_safe_dir_under_root(
        bucket_dir / HIERARCHY_LAYER_META["L4-execution-trace"][0], bucket_dir, unlink_symlink=True
    )
    git_log_path = git_layer_dir / "GIT_LOG.md"
    git_log_md_lines = [
        f"# 🔎 `{bucket}` Git 커밋 이력 (`L4 · Execution Trace`)", "",
        f"- **추출 일시**: `{now_str}`",
        f"- **저장소 경로**: `{bucket_commits[0].repo_path}`",
        f"- **총 커밋 수**: **{len(bucket_commits):,}건**", "",
        "| 해시 | 일시 | 서명자 (`%G?`) | 작성자 | 커밋 제목 | 트레일러 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for commit_entry in bucket_commits:
        safe_signer = escape_md_table(commit_entry.signer or "-").replace("`", "'")
        signer_display = f"`{safe_signer}` ({commit_entry.signature_status})"
        git_log_md_lines.append(
            f"| `{commit_entry.hash}` | `{commit_entry.date}` | {signer_display} | "
            f"{escape_md_table(commit_entry.author)} | {escape_md_table(commit_entry.subject)} | "
            f"{escape_md_table(commit_entry.trailers)} |"
        )
    write_text_atomic_if_changed(git_log_path, "\n".join(git_log_md_lines) + "\n", ignore_timestamp_line=True)
    return git_log_path


def _write_repo_sessions_md(
    target_dir: Path, bucket_dir: Path, bucket: str, bucket_sessions: list[SessionArchiveMeta], now_str: str,
) -> Path | None:
    """저장소별 L4 SESSIONS.md를 작성한다."""
    if not bucket_sessions:
        return None
    sessions_layer_dir = ensure_safe_dir_under_root(
        bucket_dir / HIERARCHY_LAYER_META["L4-execution-trace"][0], bucket_dir, unlink_symlink=True
    )
    sessions_md_path = sessions_layer_dir / "SESSIONS.md"
    depth_to_root = len(sessions_layer_dir.relative_to(target_dir).parts)
    rel_prefix = "../" * depth_to_root
    session_lines = [
        f"# 🔎 `{bucket}` AI 세션 실행 궤적 (`L4 · Execution Trace`)", "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 세션 수**: **{len(bucket_sessions):,}개** (Append-only 영구 보존)",
        f"- **전체 세션 목차**: [`trajectories/README.md`]({rel_prefix}trajectories/README.md)", "",
        "| 최근 시각 | 도구 | 세션 ID | 사용자 | 응답·프롬프트 | 도구 호출 | 대본 | JSONL |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
    ]
    for session_meta in bucket_sessions:
        first_markdown_path = session_meta.first_markdown_rel_path.lstrip("./")
        jsonl_relative_path = session_meta.jsonl_rel_path.lstrip("./")
        part_label = f"Part 1/{session_meta.parts}" if session_meta.parts > 1 else "단일"
        counts = session_meta.role_counts
        session_lines.append(
            f"| `{session_meta.last_timestamp[:16]}` | `{session_meta.tool}` | `{session_meta.short_id}` | "
            f"{counts.user:,} | **{counts.assistant:,}** | {counts.tool_call:,} | "
            f"[열기 ({part_label})]({rel_prefix}trajectories/{first_markdown_path}) | "
            f"[JSONL]({rel_prefix}trajectories/{jsonl_relative_path}) ({format_size(session_meta.jsonl_size)}) |"
        )
    write_text_atomic_if_changed(sessions_md_path, "\n".join(session_lines) + "\n", ignore_timestamp_line=True)
    return sessions_md_path


def _format_layer_extra_links(layer_key: str, layer_dir_name: str, artifacts: _RepoSummaryArtifacts) -> str:
    """REPO_SUMMARY 계층 분포표의 L3/L4 부속 문서 링크 열을 생성한다."""
    if layer_key == "L3-intent-prompts" and artifacts.prompts_md_path is not None:
        return f"[`PROMPTS.md`](./{layer_dir_name}/PROMPTS.md) ({artifacts.prompt_count:,}건)"
    if layer_key != "L4-execution-trace":
        return ""
    l4_links: list[str] = []
    if artifacts.git_log_path is not None:
        l4_links.append(f"[`GIT_LOG.md`](./{layer_dir_name}/GIT_LOG.md) ({artifacts.commit_count:,}커밋)")
    if artifacts.sessions_md_path is not None:
        l4_links.append(f"[`SESSIONS.md`](./{layer_dir_name}/SESSIONS.md) ({artifacts.session_count:,}세션)")
    return " · ".join(l4_links)


def _write_repo_summary_md(
    bucket_dir: Path, bucket: str, bucket_entries: list[tuple[CollectedItem, str, Path]],
    artifacts: _RepoSummaryArtifacts, now_str: str, home_dir: Path,
) -> Path:
    """저장소별 REPO_SUMMARY.md를 작성한다."""
    layer_counts = {
        layer_key: sum(1 for _, entry_layer, _ in bucket_entries if entry_layer == layer_key)
        for layer_key in HIERARCHY_LAYER_META
    }
    decision_entries = [entry for entry in bucket_entries if entry[0].subcategory in DECISION_DIGEST_SUBCATS]
    summary_md_lines = [
        f"# 📂 `{bucket}` 프롬프트 · 컨텍스트 계층 요약 (`L0`~`L4`)", "",
        f"- **갱신 일시**: `{now_str}`",
        f"- **핵심 결정·메모리·규칙·플랜·마찰**: **{len(decision_entries)}개** | **프롬프트(L3)**: **{artifacts.prompt_count:,}건** | **Git 커밋(L4)**: **{artifacts.commit_count:,}건** | **세션 궤적(L4)**: **{artifacts.session_count:,}개**",
        "", "## 🏛️ 계층별 자산 분포", "", "| 계층 | 폴더 | 파일 수 | 비고 |", "| :--- | :--- | ---: | :--- |",
    ]
    for layer_key, (layer_dir_name, layer_title, _, _) in HIERARCHY_LAYER_META.items():
        extra = _format_layer_extra_links(layer_key, layer_dir_name, artifacts)
        summary_md_lines.append(f"| {layer_title} | `{layer_dir_name}/` | {layer_counts[layer_key]} | {extra} |")

    summary_md_lines.extend(["", "## 🧭 핵심 결정 · 메모리 · 규칙 · 플랜 · 마찰", ""])
    if not decision_entries:
        summary_md_lines.append("- _핵심 결정 문서가 없습니다._")
    else:
        summary_md_lines.extend(["| 계층 | 분류 | 원본 경로 | `by-repo` 사본 | 수정일 |", "| :--- | :--- | :--- | :--- | :--- |"])
        for collected_item, hierarchy_layer, dest_copy_path in sorted(decision_entries, key=lambda entry: (entry[1], entry[0].subcategory, entry[0].display_rel_path)):
            summary_md_lines.append(
                f"| `{hierarchy_layer}` | `{collected_item.subcategory}` | [`{escape_md_table(collected_item.display_rel_path)}`]({to_masked_file_uri(collected_item.source_path, home_dir=home_dir)}) | "
                f"[`{escape_md_table(dest_copy_path.name)}`]({to_masked_file_uri(dest_copy_path, home_dir=home_dir)}) | {collected_item.modified_at} |"
            )
    summary_md_path = bucket_dir / "REPO_SUMMARY.md"
    write_text_atomic_if_changed(summary_md_path, "\n".join(summary_md_lines) + "\n", ignore_timestamp_line=True)
    return summary_md_path


def _append_decisions_detail_sections(
    decisions_index_lines: list[str],
    all_buckets: list[str],
    repo_items: dict[str, list[tuple[CollectedItem, str, Path]]],
    home_dir: Path,
) -> None:
    """DECISIONS_INDEX.md 하단의 저장소별 결정사항 상세 목록 섹션을 추가한다."""
    decisions_index_lines.extend(["", "---", "", "## 🗂️ 2. 저장소별 결정사항 상세 목록", ""])
    for bucket in all_buckets:
        decision_entries = [entry for entry in repo_items.get(bucket, []) if entry[0].subcategory in DECISION_DIGEST_SUBCATS]
        if not decision_entries:
            continue
        decisions_index_lines.extend([
            f"### 📂 `{bucket}` ({len(decision_entries)}건)", "",
            "| 계층 | 분류 | 원본 경로 | `by-repo` 사본 | 수정일 |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for collected_item, hierarchy_layer, dest_copy_path in sorted(
            decision_entries, key=lambda entry: (entry[1], entry[0].subcategory, entry[0].display_rel_path)
        ):
            decisions_index_lines.append(
                f"| `{hierarchy_layer}` | `{collected_item.subcategory}` | [`{escape_md_table(collected_item.display_rel_path)}`]({to_masked_file_uri(collected_item.source_path, home_dir=home_dir)}) | "
                f"[`{escape_md_table(dest_copy_path.name)}`]({to_masked_file_uri(dest_copy_path, home_dir=home_dir)}) | {collected_item.modified_at} |"
            )
        decisions_index_lines.append("")


def _format_decisions_summary_row(
    by_repo_dir: Path,
    bucket: str,
    collections: _ByRepoCollections,
    home_dir: Path,
) -> str:
    """DECISIONS_INDEX.md 요약표의 단일 저장소 버킷 행을 생성한다."""
    decision_entries = [entry for entry in collections.repo_items.get(bucket, []) if entry[0].subcategory in DECISION_DIGEST_SUBCATS]
    adr_count = sum(1 for item, _, _ in decision_entries if item.subcategory in _ADR_SUBCATS)
    memory_count = sum(1 for item, _, _ in decision_entries if item.subcategory in _MEMORY_SUBCATEGORIES)
    draft_count = sum(1 for item, _, _ in decision_entries if item.subcategory in _DRAFT_SUBCATS)
    prompt_count = len(collections.repo_prompts.get(bucket, []))
    commit_count = len(collections.commits_map.get(bucket, []))
    l3_folder = HIERARCHY_LAYER_META["L3-intent-prompts"][0]
    l4_folder = HIERARCHY_LAYER_META["L4-execution-trace"][0]
    links = [
        f"[요약]({to_masked_file_uri(by_repo_dir / bucket / 'REPO_SUMMARY.md', home_dir=home_dir)})",
        f"[폴더]({to_masked_file_uri(by_repo_dir / bucket, home_dir=home_dir)})",
    ]
    if prompt_count > 0:
        links.append(f"[프롬프트]({to_masked_file_uri(by_repo_dir / bucket / l3_folder / 'PROMPTS.md', home_dir=home_dir)})")
    if commit_count > 0:
        links.append(f"[커밋]({to_masked_file_uri(by_repo_dir / bucket / l4_folder / 'GIT_LOG.md', home_dir=home_dir)})")
    bucket_sessions = collections.trajectories_map.get(bucket)
    if bucket_sessions:
        links.append(f"[세션({len(bucket_sessions)})]({to_masked_file_uri(by_repo_dir / bucket / l4_folder / 'SESSIONS.md', home_dir=home_dir)})")
    return f"| **`{escape_md_table(bucket)}`** | {adr_count} | {memory_count} | {draft_count} | {prompt_count:,} | {commit_count:,} | {' · '.join(links)} |"


def _write_decisions_index_md(
    target_dir: Path,
    workspace_root: Path,
    all_buckets: list[str],
    collections: _ByRepoCollections,
    prompt_total_count: int,
    now_str: str,
    home_dir: Path,
) -> Path:
    """최상위 DECISIONS_INDEX.md 통합 색인을 작성한다."""
    by_repo_dir = target_dir / "by-repo"
    decisions_index_path = target_dir / "DECISIONS_INDEX.md"
    total_decision_docs = sum(
        1 for bucket in all_buckets
        for item, _, _ in collections.repo_items.get(bucket, [])
        if item.subcategory in DECISION_DIGEST_SUBCATS
    )
    total_commits = sum(len(entries) for entries in collections.commits_map.values())

    decisions_index_lines: list[str] = [
        "# 🧭 저장소별 결정사항 & 프롬프트 통합 인덱스 (`DECISIONS_INDEX`)", "",
        f"- **최종 갱신**: `{now_str}`",
        f"- **스캔 워크스페이스**: `{mask_home_username(str(workspace_root), home_dir=home_dir)}`",
        f"- **프롬프트·컨텍스트 계층 가이드**: [`PROMPT_HIERARCHY.md`]({to_masked_file_uri(target_dir / 'PROMPT_HIERARCHY.md', home_dir=home_dir)})",
        f"- **누락 감사 리포트**: [`COVERAGE_AUDIT.md`]({to_masked_file_uri(target_dir / 'COVERAGE_AUDIT.md', home_dir=home_dir)})",
        f"- **저장소별 정리 디렉터리**: [`by-repo/`]({to_masked_file_uri(by_repo_dir, home_dir=home_dir)}) (**{len(all_buckets)}개** 버킷)",
        f"- **핵심 결정·메모리·플랜·마찰·규칙 총계**: **{total_decision_docs:,}개** | **총 프롬프트**: **{prompt_total_count:,}건** | **총 Git 커밋**: **{total_commits:,}건**",
        "", "## 📦 1. 저장소별 결정사항 · 프롬프트 · 커밋 요약표", "",
        "| 저장소 (`by-repo/`) | ADR · 결정 (L1) | 메모리 · 플랜 · 규칙 (L0/L1/L3) | 초안 · 마찰 (L3/L4) | 프롬프트 (L3) | Git 커밋 (L4) | 바로가기 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for bucket in all_buckets:
        decisions_index_lines.append(_format_decisions_summary_row(by_repo_dir, bucket, collections, home_dir))

    _append_decisions_detail_sections(decisions_index_lines, all_buckets, collections.repo_items, home_dir)
    write_text_atomic_if_changed(decisions_index_path, "\n".join(decisions_index_lines), ignore_timestamp_line=True)
    return decisions_index_path


def write_by_repo_structure_and_decisions_index(
    target_dir: Path,
    workspace_root: Path,
    items: list[CollectedItem],
    prompt_records: list[PromptRecord],
    commits_by_repo: Mapping[str, Sequence[GitCommitRecord | Mapping[str, object]]] | None = None,
    repo_trajectories: Mapping[str, Sequence[SessionArchiveMeta | Mapping[str, object]]] | None = None,
    runtime_context: RuntimeContext | None = None,
) -> tuple[Path, Path]:
    """L0~L4 by-repo/ 트리와 DECISIONS_INDEX.md를 원자적으로 생성한다."""
    effective_context = runtime_context or RuntimeContext()
    by_repo_dir = ensure_safe_dir_under_root(target_dir / "by-repo", target_dir, unlink_symlink=True)
    now_str = effective_context.current_local_timestamp()
    commits_map = _coerce_commit_bucket_map(commits_by_repo)
    trajectories_map = _coerce_session_bucket_map(repo_trajectories)
    known_repos = build_known_repos(items, commits_map)

    with scoped_write_security(target_root=target_dir):
        repo_items, keep_by_repo_files = _place_repo_items(target_dir, by_repo_dir, items, known_repos, effective_context.home_dir)
        repo_prompts: dict[str, list[PromptRecord]] = {}
        for prompt_record in prompt_records:
            bucket = sanitize_bucket_path(resolve_repo_bucket(prompt_record.project, prompt_record.source_path, known_repos, home_dir=effective_context.home_dir))
            repo_prompts.setdefault(bucket, []).append(prompt_record)

        all_buckets = sorted(
            set(repo_items.keys()) | set(repo_prompts.keys()) | set(commits_map.keys()) | set(trajectories_map.keys()),
            key=lambda bucket_name: ("" if bucket_name == "_global" else bucket_name),
        )
        for bucket in all_buckets:
            bucket_dir = ensure_safe_dir_under_root(by_repo_dir / bucket, target_dir, unlink_symlink=True)
            bucket_prompts, bucket_commits, bucket_sessions = repo_prompts.get(bucket, []), commits_map.get(bucket, []), trajectories_map.get(bucket, [])
            prompts_md_path = _write_repo_prompts_md(bucket_dir, bucket, bucket_prompts, now_str, effective_context.home_dir)
            git_log_path = _write_repo_git_log_md(bucket_dir, bucket, bucket_commits, now_str)
            sessions_md_path = _write_repo_sessions_md(target_dir, bucket_dir, bucket, bucket_sessions, now_str)
            artifacts = _RepoSummaryArtifacts(len(bucket_prompts), len(bucket_commits), len(bucket_sessions), prompts_md_path, git_log_path, sessions_md_path)
            summary_md_path = _write_repo_summary_md(bucket_dir, bucket, repo_items.get(bucket, []), artifacts, now_str, effective_context.home_dir)
            keep_by_repo_files.update(path for path in (prompts_md_path, git_log_path, sessions_md_path, summary_md_path) if path is not None)

        prune_stale_tree(by_repo_dir, keep_by_repo_files)
        collections = _ByRepoCollections(repo_items, repo_prompts, commits_map, trajectories_map)
        return by_repo_dir, _write_decisions_index_md(target_dir, workspace_root, all_buckets, collections, len(prompt_records), now_str, effective_context.home_dir)


# ======== 노트 ========
# 1 GIT_LOG 서명자 이스케이프 및 PII 정화 연동
#   설명: %GS 서명자에 파이프(|)나 백틱(`)이 포함되더라도 마크다운 표가 깨지지 않도록 이스케이프한다(EC-05).
#   관련: Code Complete 2 Ch.8, NIST SP 800-218
#   개념: 마크다운 표 이스케이프, PII 정화 연동
