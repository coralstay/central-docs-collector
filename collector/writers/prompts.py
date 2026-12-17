# ---
# title: collector/writers/prompts.py
# description: Codex 메모리·목표 아카이브 및 4대 AI 추출 프롬프트 통합/도구별 아카이브 라이터 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 prompts.py의 익명 4-튜플(counts_by_tool)과 prompts_showcase.py와의 중복 도구별 필터링을
#   PromptToolBuckets Value Object 단일 진실 공급원으로 통합해 Connascence of Position과 중복을 제거한다.
#   참고 도서: 리팩터링 2판 Ch.3·6-7 (Duplicated Code 제거·Introduce Parameter Object), 클린 소프트웨어 Ch.8 (SRP),
#   소프트웨어 아키텍처 The Hard Parts, 읽기 쉬운 코드 Ch.2-3.
#   참고 표준: RFC 8089 (file URI), Python 3.9 timezone.utc, ISO/IEC 25010:2023.
# [동작] Codex SQLite 메모리/목표 MD, 4종 추출 프롬프트 MD + 통합 JSONL 데이터셋을 원자적으로 기록한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py 및 arch-fitness.py --strict로 검증한다.
# [한계] GitHub 웹용 380KB 분할 쇼케이스는 collector/writers/prompts_showcase.py가 담당한다.
from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from collector.filesystem import compute_sha256, write_text_atomic_if_changed
from collector.io_adapters import read_sqlite_readonly
from collector.markdown import (
    escape_md_table,
    to_masked_file_uri,
    wrap_markdown_code_block,
)
from collector.models import (
    CollectedItem,
    PromptRecord,
    PromptToolBuckets,
    RedactionContext,
)
from collector.path_security import scoped_write_security
from collector.redaction import mask_home_username, sanitize_public_text
from collector.runtime import RuntimeContext
from collector.text_utils import parse_timestamp

UTC = timezone.utc


def write_codex_memories_goals_archive(
    target_dir: Path,
    redaction_context: RedactionContext | None = None,
    runtime_context: RuntimeContext | None = None,
) -> list[CollectedItem]:
    """~/.codex SQLite 메모리·목표 테이블을 마크다운 아카이브로 기록하고 CollectedItem을 반환한다."""
    effective_context = runtime_context or RuntimeContext()
    codex_home = effective_context.codex_home
    if not codex_home.exists():
        return []

    redaction = redaction_context or RedactionContext()
    memory_rows = read_sqlite_readonly(
        codex_home / "memories_1.sqlite",
        "SELECT thread_id, raw_memory, rollout_summary, generated_at FROM stage1_outputs ORDER BY generated_at DESC, thread_id ASC",
        allowed_root=codex_home,
    )
    goal_rows = read_sqlite_readonly(
        codex_home / "goals_1.sqlite",
        "SELECT thread_id, goal_id, objective, status FROM thread_goals ORDER BY thread_id ASC, goal_id ASC",
        allowed_root=codex_home,
    )

    now_str = effective_context.current_local_timestamp()
    out_path = target_dir / "decision__EXTRACTED__CODEX_MEMORIES_GOALS.md"
    lines = _render_codex_memories_and_goals_lines(
        now_str, memory_rows, goal_rows, redaction, effective_context.home_dir
    )
    with scoped_write_security(target_root=target_dir):
        write_text_atomic_if_changed(out_path, "\n".join(lines) + "\n", ignore_timestamp_line=True)
    file_stat = out_path.stat()
    source_str = (
        mask_home_username(str(codex_home), home_dir=effective_context.home_dir)
        if redaction.enabled
        else str(codex_home)
    )
    return [
        CollectedItem(
            category="decision", subcategory="codex-memory-goal", project="global-codex", origin_scope="global-codex",
            source_path=source_str, display_rel_path="~/.codex/{memories_1,goals_1}.sqlite",
            flat_filename=out_path.name, extension=".md", size_bytes=file_stat.st_size,
            modified_at=datetime.fromtimestamp(file_stat.st_mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M"),
            sha256=compute_sha256(out_path),
        )
    ]


def _sanitize_codex_field(raw_value: object, redaction: RedactionContext, home_dir: Path, count_stats: bool) -> str:
    """Codex 아카이브 단일 필드를 정화 활성 시 공개 정화한다."""
    text = str(raw_value)
    if not redaction.enabled:
        return text
    return sanitize_public_text(
        text, redaction.custom_rules, redaction.stats if count_stats else None, home_dir=home_dir
    )


def _render_codex_memories_and_goals_lines(
    now_str: str,
    memory_rows: list[tuple[object, ...]],
    goal_rows: list[tuple[object, ...]],
    redaction: RedactionContext,
    home_dir: Path,
) -> list[str]:
    """Codex 메모리와 목표 테이블을 마크다운 줄 목록으로 렌더링한다."""
    lines: list[str] = [
        "# 🧠 Codex 메모리 및 목표 아카이브 (`~/.codex/*.sqlite`)", "",
        f"- **추출 일시**: `{now_str}`",
        f"- **메모리 (`memories_1.sqlite`)**: **{len(memory_rows)}건**",
        f"- **목표 (`goals_1.sqlite`)**: **{len(goal_rows)}건**",
        "", "## 1. Codex 메모리 (`stage1_outputs`)", "",
    ]
    if not memory_rows:
        lines.append("- _기록된 Codex 메모리가 아직 없습니다._")
    else:
        for thread_id, raw_memory, summary, generated_at_raw in memory_rows:
            timestamp_iso, _ = parse_timestamp(generated_at_raw, 0.0)
            safe_thread_id = _sanitize_codex_field(thread_id, redaction, home_dir, count_stats=False)
            sanitized_summary = _sanitize_codex_field(summary, redaction, home_dir, count_stats=True)
            sanitized_memory_body = _sanitize_codex_field(raw_memory, redaction, home_dir, count_stats=True)
            lines.extend([
                f"### Thread `{safe_thread_id}` (`{timestamp_iso}`)", "",
                f"- **요약**: {sanitized_summary}", "",
                *wrap_markdown_code_block(sanitized_memory_body, "text"), "",
            ])

    lines.extend(["", "## 2. Codex 목표 (`thread_goals`)", ""])
    if not goal_rows:
        lines.append("- _기록된 Codex 목표가 아직 없습니다._")
    else:
        lines.extend(["| Thread ID | Goal ID | 상태 | 목표 |", "| :--- | :--- | :--- | :--- |"])
        for thread_id, goal_id, objective_raw, status in goal_rows:
            safe_thread_id = _sanitize_codex_field(thread_id, redaction, home_dir, count_stats=False)
            safe_goal_id = _sanitize_codex_field(goal_id, redaction, home_dir, count_stats=False)
            safe_status = _sanitize_codex_field(status, redaction, home_dir, count_stats=False)
            sanitized_objective = _sanitize_codex_field(objective_raw, redaction, home_dir, count_stats=True)
            lines.append(f"| `{safe_thread_id}` | `{safe_goal_id}` | `{safe_status}` | {escape_md_table(sanitized_objective)} |")
    return lines


def _render_timeline_markdown(
    now_str: str,
    buckets: PromptToolBuckets,
    home_dir: Path,
) -> str:
    """전체 AI 프롬프트 시계열 통합 마크다운 본문을 생성한다."""
    timeline_markdown_lines: list[str] = [
        "# 💬 전체 AI 프롬프트 통합 시계열 아카이브 (Claude · Antigravity · Codex · Cursor)", "",
        f"- **추출 일시**: `{now_str}`",
        (
            f"- **총 고유 프롬프트 수**: **{len(buckets.all_records):,}건** "
            f"(Claude Code: {len(buckets.claude):,}건 / Antigravity: {len(buckets.antigravity):,}건 / "
            f"Codex: {len(buckets.codex):,}건 / Cursor: {len(buckets.cursor):,}건)"
        ),
        "- **추출 출처**: `~/.claude/**`, `~/.gemini/antigravity*/**`, `~/.codex/{thread_history_1.sqlite,sessions/**}`, `~/.cursor/projects/*/agent-transcripts/**`",
        "", "---", "",
    ]
    for record_index, prompt_record in enumerate(buckets.all_records, start=1):
        source_uri = to_masked_file_uri(prompt_record.source_path, home_dir=home_dir)
        timeline_markdown_lines.extend([
            f"### #{record_index} · `{prompt_record.timestamp_iso}` · **{prompt_record.tool}** (`{prompt_record.project}`)",
            f"- **세션 ID**: `{prompt_record.session_id}` | **채널**: `{prompt_record.channel}` | **추출 원본**: [`{Path(prompt_record.source_path).name}`]({source_uri})",
            "", *wrap_markdown_code_block(prompt_record.prompt_text, "text"), "",
        ])
    return "\n".join(timeline_markdown_lines)


def _render_claude_by_project_markdown(now_str: str, claude_records: list[PromptRecord], home_dir: Path) -> str:
    """Claude Code 프로젝트별 프롬프트 마크다운 본문을 생성한다."""
    claude_records_by_project: dict[str, list[PromptRecord]] = {}
    for prompt_record in claude_records:
        claude_records_by_project.setdefault(prompt_record.project, []).append(prompt_record)

    claude_markdown_lines: list[str] = [
        "# 🤖 Claude Code 프로젝트별 프롬프트 아카이브", "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 프롬프트 수**: **{len(claude_records):,}건**",
        "", "## 📦 프로젝트별 요약", "", "| 프로젝트 경로 | 프롬프트 수 |", "| :--- | ---: |",
    ]
    for project in sorted(claude_records_by_project.keys()):
        claude_markdown_lines.append(f"| `{escape_md_table(project)}` | **{len(claude_records_by_project[project]):,}건** |")
    claude_markdown_lines.extend(["", "---", ""])

    for project in sorted(claude_records_by_project.keys()):
        project_records = claude_records_by_project[project]
        claude_markdown_lines.extend([f"## 📂 `{project}` ({len(project_records):,}건)", ""])
        for item_index, prompt_record in enumerate(project_records, start=1):
            source_uri = to_masked_file_uri(prompt_record.source_path, home_dir=home_dir)
            claude_markdown_lines.extend([
                f"#### [{item_index}] `{prompt_record.timestamp_iso}` (세션: `{prompt_record.session_id[:12]}` · [원본]({source_uri}))",
                "", *wrap_markdown_code_block(prompt_record.prompt_text, "text"), "",
            ])
    return "\n".join(claude_markdown_lines)


def _render_antigravity_by_session_markdown(
    now_str: str,
    antigravity_records: list[PromptRecord],
    home_dir: Path,
) -> str:
    """Antigravity & Gemini 세션별 프롬프트 마크다운 본문을 생성한다."""
    antigravity_records_by_session: dict[str, list[PromptRecord]] = {}
    antigravity_by_project: dict[str, list[PromptRecord]] = {}
    for prompt_record in antigravity_records:
        antigravity_records_by_session.setdefault(prompt_record.session_id, []).append(prompt_record)
        antigravity_by_project.setdefault(prompt_record.project, []).append(prompt_record)

    antigravity_markdown_lines: list[str] = [
        "# 🚀 Antigravity & Gemini 프롬프트 아카이브", "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 프롬프트 수**: **{len(antigravity_records):,}건**",
        "", "## 📦 프로젝트별 요약", "", "| 프로젝트 경로 | 프롬프트 수 |", "| :--- | ---: |",
    ]
    for project in sorted(antigravity_by_project.keys()):
        antigravity_markdown_lines.append(
            f"| `{escape_md_table(project)}` | **{len(antigravity_by_project[project]):,}건** |"
        )
    antigravity_markdown_lines.extend(["", "---", ""])

    for session_id, session_records in sorted(antigravity_records_by_session.items(), key=lambda entry: entry[1][0].sort_ts):
        session_project = session_records[0].project
        antigravity_markdown_lines.extend([
            f"## 🧠 대화 세션 `{session_id}` · `{session_project}` ({len(session_records)}건 · `{session_records[0].timestamp_iso}` ~ `{session_records[-1].timestamp_iso}`)",
            "",
        ])
        for item_index, prompt_record in enumerate(session_records, start=1):
            source_uri = to_masked_file_uri(prompt_record.source_path, home_dir=home_dir)
            antigravity_markdown_lines.extend([
                f"#### [{item_index}] `{prompt_record.timestamp_iso}` · `{prompt_record.tool}` (`{prompt_record.project}`) · [원본 로그]({source_uri})",
                "", *wrap_markdown_code_block(prompt_record.prompt_text, "text"), "",
            ])
    return "\n".join(antigravity_markdown_lines)


def _render_codex_cursor_markdown(
    now_str: str,
    codex_records: list[PromptRecord],
    cursor_records: list[PromptRecord],
    home_dir: Path,
) -> str:
    """Codex & Cursor 프롬프트 마크다운 본문을 생성한다."""
    codex_and_cursor_records = codex_records + cursor_records
    codex_cursor_markdown_lines: list[str] = [
        "# 🧭 Codex & Cursor 프롬프트 아카이브", "",
        f"- **추출 일시**: `{now_str}`",
        f"- **총 프롬프트 수**: **{len(codex_and_cursor_records):,}건** (Codex: {len(codex_records):,}건 / Cursor: {len(cursor_records):,}건)",
        "", "---", "",
    ]
    if not codex_and_cursor_records:
        codex_cursor_markdown_lines.append("- _수집된 Codex/Cursor 프롬프트가 없습니다._")
    else:
        for item_index, prompt_record in enumerate(codex_and_cursor_records, start=1):
            source_uri = to_masked_file_uri(prompt_record.source_path, home_dir=home_dir)
            codex_cursor_markdown_lines.extend([
                f"#### [{item_index}] `{prompt_record.timestamp_iso}` · **{prompt_record.tool}** (`{prompt_record.project}` · 세션: `{prompt_record.session_id[:12]}` · [원본]({source_uri}))",
                "", *wrap_markdown_code_block(prompt_record.prompt_text, "text"), "",
            ])
    return "\n".join(codex_cursor_markdown_lines)


def write_extracted_prompt_archives(
    target_dir: Path,
    records: list[PromptRecord],
    runtime_context: RuntimeContext | None = None,
) -> list[CollectedItem]:
    """4종 마크다운 프롬프트 아카이브와 1종 통합 JSONL 데이터셋을 기록하고 CollectedItem 목록을 반환한다."""
    effective_context = runtime_context or RuntimeContext()
    now_str = effective_context.current_local_timestamp()
    buckets = PromptToolBuckets.from_records(records)

    with scoped_write_security(target_root=target_dir):
        timeline_path = target_dir / "prompt__EXTRACTED__ALL_PROMPTS_TIMELINE.md"
        write_text_atomic_if_changed(
            timeline_path, _render_timeline_markdown(now_str, buckets, effective_context.home_dir), ignore_timestamp_line=True
        )

        claude_md_path = target_dir / "prompt__EXTRACTED__CLAUDE_PROMPTS_BY_PROJECT.md"
        write_text_atomic_if_changed(
            claude_md_path,
            _render_claude_by_project_markdown(now_str, buckets.claude, effective_context.home_dir),
            ignore_timestamp_line=True,
        )

        antigravity_md_path = target_dir / "prompt__EXTRACTED__ANTIGRAVITY_GEMINI_PROMPTS.md"
        write_text_atomic_if_changed(
            antigravity_md_path,
            _render_antigravity_by_session_markdown(now_str, buckets.antigravity, effective_context.home_dir),
            ignore_timestamp_line=True,
        )

        codex_cursor_md_path = target_dir / "prompt__EXTRACTED__CODEX_CURSOR_PROMPTS.md"
        write_text_atomic_if_changed(
            codex_cursor_md_path,
            _render_codex_cursor_markdown(now_str, buckets.codex, buckets.cursor, effective_context.home_dir),
            ignore_timestamp_line=True,
        )

        dataset_path = target_dir / "prompt__EXTRACTED__ALL_PROMPTS_DATASET.jsonl"
        dataset_body = "".join(json.dumps(asdict(record), ensure_ascii=False) + "\n" for record in records)
        write_text_atomic_if_changed(dataset_path, dataset_body)

    created_specs = (
        (timeline_path, "extracted-all-prompts-timeline", "~/.claude + ~/.gemini (전수 추출 시계열 통합본)"),
        (claude_md_path, "extracted-claude-prompts", "~/.claude/history.jsonl + projects/**/*.jsonl"),
        (antigravity_md_path, "extracted-antigravity-prompts", "~/.gemini/antigravity*/history.jsonl + brain/**/transcript.jsonl"),
        (codex_cursor_md_path, "extracted-codex-cursor-prompts", "~/.codex + ~/.cursor (프롬프트 아카이브)"),
        (dataset_path, "extracted-prompts-dataset", "~/.claude + ~/.gemini + ~/.codex + ~/.cursor (JSONL 통합 데이터셋)"),
    )
    items: list[CollectedItem] = []
    for file_path, subcategory, display_rel_path in created_specs:
        file_stat = file_path.stat()
        items.append(
            CollectedItem(
                category="prompt", subcategory=subcategory, project="extracted-prompts", origin_scope="extracted-prompts",
                source_path=mask_home_username(str(file_path), home_dir=effective_context.home_dir),
                display_rel_path=display_rel_path, flat_filename=file_path.name, extension=file_path.suffix.lower(),
                size_bytes=file_stat.st_size,
                modified_at=datetime.fromtimestamp(file_stat.st_mtime, tz=UTC).astimezone().strftime("%Y-%m-%d %H:%M"),
                sha256=compute_sha256(file_path),
            )
        )
    return items
