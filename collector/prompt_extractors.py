# ---
# title: collector/prompt_extractors.py
# description: Claude·Antigravity·Codex·Cursor 4대 AI 도구 프롬프트 추출기 및 Append-only JSONL 로더 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 prompt_extractors.py는 _sorted_glob, Claude 사용자 텍스트 추출, Antigravity history 워크스페이스 맵
#   로딩을 scanners.py·trajectory_*.py와 중복 구현했고 load_existing_prompt_records·_extract_claude_prompts가
#   CC=13을 초과했다. 공유 L1/L2 헬퍼로 수렴하고 파싱 함수를 분해해 복잡도와 중복을 제거한다.
#   참고 도서: 리팩터링 2판 Ch.3·7 (Duplicated Code 제거·Extract Function),
#   오브젝트 Ch.4·8 (의존성 관리), Code Complete 2 Ch.7 (복잡도 통제), 실용주의 프로그래머 (DRY/SSOT).
#   참고 표준: RFC 8259 (JSON), SQLite WAL Read-Only (EC-07), ISO/IEC 25010:2023.
# [동작] RuntimeContext에서 4대 AI 홈 경로를 받아 각 채널의 JSONL/SQLite 로그에서 원시 PromptRecord를 추출하고
#   merge_and_deduplicate_prompt_records로 필터링·중복 제거·정렬한다.
# [확인] test_central_docs_collector.py, test_differential_quality.py (DF-4 WAL),
#   test_behavioral_quality.py (ST-2 Append-only·MR), test_advanced_quality.py (NaN/Inf JSONL·피트니스)로 검증한다.
# [한계] 원본 JSONL/SQLite 파일은 읽기 전용으로만 접근하며 공개 정화는 파이프라인 단계에서 일괄 적용한다.
from __future__ import annotations

import contextlib
import json
import math
from pathlib import Path

from collector.config import CURSOR_QUERY_RE, USER_REQUEST_RE, WORKSPACE_PATH_PATTERN
from collector.dedup import merge_and_deduplicate_prompt_records
from collector.io_adapters import (
    iter_jsonl_dicts,
    load_antigravity_history_index,
    read_sqlite_readonly,
)
from collector.models import PromptRecord
from collector.path_security import (
    is_safe_non_symlink_scoped_file,
    is_safe_scoped_file,
    sorted_glob,
)
from collector.runtime import RuntimeContext
from collector.text_utils import (
    extract_claude_user_text,
    normalize_cursor_project_slug,
    normalize_project_label,
    normalize_unicode_nfc,
    parse_timestamp,
    strip_nul_bytes,
)

extract_user_text_from_claude_message = extract_claude_user_text


def _safe_mtime(path: Path) -> float:
    """파일 수정 시각(mtime)을 안전하게 반환한다."""
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def _nfc_field(record_dict: dict[str, object], key: str, default: str) -> str:
    """JSONL 딕셔너리 필드를 비공백 NFC 문자열로 추출한다."""
    raw_value = record_dict.get(key)
    return normalize_unicode_nfc(default if raw_value is None or raw_value == "" else str(raw_value))


def extract_codex_text(content: object) -> str:
    """Codex userMessage/response_item content 필드에서 텍스트 블록만 추출한다."""
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        parts = [
            str(block.get("text") or "").strip()
            for block in content
            if isinstance(block, dict) and block.get("type") in {"text", "input_text"}
        ]
        return "\n".join(part for part in parts if part).strip()
    return ""


def _parse_existing_prompt_dict(record_dict: dict[str, object], dataset_path: Path) -> PromptRecord | None:
    """단일 JSONL 딕셔너리를 정규화된 PromptRecord로 변환한다."""
    prompt_text = _nfc_field(record_dict, "prompt_text", "").strip()
    if not prompt_text:
        return None
    raw_sort_ts = float(record_dict.get("sort_ts") or 0.0)
    return PromptRecord(
        timestamp_iso=_nfc_field(record_dict, "timestamp_iso", "unknown"),
        sort_ts=raw_sort_ts if math.isfinite(raw_sort_ts) else 0.0,
        tool=_nfc_field(record_dict, "tool", "Unknown"),
        channel=_nfc_field(record_dict, "channel", "archive"),
        project=_nfc_field(record_dict, "project", "unknown"),
        session_id=_nfc_field(record_dict, "session_id", "-"),
        source_path=strip_nul_bytes(_nfc_field(record_dict, "source_path", str(dataset_path))),
        prompt_text=prompt_text,
    )


def load_existing_prompt_records(dataset_path: Path) -> list[PromptRecord]:
    """이전 ALL_PROMPTS_DATASET.jsonl을 심링크/*.bak 차단·O_NOFOLLOW로 로드해 Append-only 승계한다."""
    if not is_safe_non_symlink_scoped_file(dataset_path, dataset_path.parent):
        return []
    records: list[PromptRecord] = []
    for record_dict in iter_jsonl_dicts(dataset_path, errors="ignore", nofollow=True):
        with contextlib.suppress(ValueError, TypeError):
            parsed = _parse_existing_prompt_dict(record_dict, dataset_path)
            if parsed is not None:
                records.append(parsed)
    return records


def _extract_claude_transcript_file(transcript_jsonl_path: Path, home_dir: Path) -> list[PromptRecord]:
    """단일 Claude 프로젝트/백업 트랜스크립트 JSONL에서 사용자 프롬프트를 추출한다."""
    mtime, last_cwd, records = _safe_mtime(transcript_jsonl_path), "global-claude", []
    for record_dict in iter_jsonl_dicts(transcript_jsonl_path):
        if record_dict.get("cwd"):
            last_cwd = str(record_dict["cwd"])
        if record_dict.get("type") != "user" or record_dict.get("isMeta"):
            continue
        prompt_text = extract_claude_user_text(record_dict.get("message"))
        if not prompt_text:
            continue
        timestamp_iso, sort_ts = parse_timestamp(record_dict.get("timestamp"), mtime)
        records.append(PromptRecord(
            timestamp_iso, sort_ts, "Claude Code", "project-transcript",
            normalize_project_label(last_cwd, home_dir=home_dir),
            str(record_dict.get("sessionId") or transcript_jsonl_path.stem), str(transcript_jsonl_path), prompt_text,
        ))
    return records


def _extract_claude_hook_session_file(hook_session_path: Path, home_dir: Path) -> list[PromptRecord]:
    """단일 Claude hooks-logs/sessions/*.jsonl 파일에서 프롬프트를 추출한다."""
    mtime, session_cwd, records = _safe_mtime(hook_session_path), "global-claude", []
    for record_dict in iter_jsonl_dicts(hook_session_path):
        event_name = record_dict.get("event")
        if event_name == "session_start" and record_dict.get("cwd"):
            session_cwd = str(record_dict["cwd"])
        elif event_name == "prompt":
            if record_dict.get("cwd"):
                session_cwd = str(record_dict["cwd"])
            timestamp_iso, sort_ts = parse_timestamp(record_dict.get("timestamp"), mtime)
            records.append(PromptRecord(
                timestamp_iso, sort_ts, "Claude Code", "hook-session",
                normalize_project_label(session_cwd, home_dir=home_dir),
                hook_session_path.stem, str(hook_session_path), str(record_dict.get("prompt") or ""),
            ))
    return records


def _extract_claude_history_file(claude_history_path: Path, home_dir: Path) -> list[PromptRecord]:
    """~/.claude/history.jsonl에서 보조 프롬프트를 추출한다."""
    mtime = _safe_mtime(claude_history_path)
    records: list[PromptRecord] = []
    for record_dict in iter_jsonl_dicts(claude_history_path):
        timestamp_iso, sort_ts = parse_timestamp(record_dict.get("timestamp"), mtime)
        records.append(
            PromptRecord(
                timestamp_iso=timestamp_iso, sort_ts=sort_ts, tool="Claude Code", channel="history.jsonl",
                project=normalize_project_label(str(record_dict.get("project") or "global-claude"), home_dir=home_dir),
                session_id=str(record_dict.get("sessionId") or "-"),
                source_path=str(claude_history_path), prompt_text=str(record_dict.get("display") or ""),
            )
        )
    return records


def _extract_claude_prompts(runtime_context: RuntimeContext) -> list[PromptRecord]:
    """Claude Code 3개 채널(projects+backups, hooks-logs/sessions, history.jsonl)에서 프롬프트를 추출한다."""
    claude_home = runtime_context.claude_home
    if not claude_home.exists():
        return []
    records: list[PromptRecord] = []
    transcript_files = (
        sorted_glob(claude_home / "projects", "*.jsonl", recursive=True)
        + sorted_glob(claude_home / "hooks-logs" / "transcript_backups", "*.jsonl")
    )
    for transcript_path in transcript_files:
        if "subagents" in transcript_path.parts or transcript_path.name.startswith("agent-"):
            continue
        if is_safe_scoped_file(transcript_path, claude_home):
            records.extend(_extract_claude_transcript_file(transcript_path, runtime_context.home_dir))

    for hook_session_path in sorted_glob(claude_home / "hooks-logs" / "sessions", "*.jsonl"):
        if is_safe_scoped_file(hook_session_path, claude_home):
            records.extend(_extract_claude_hook_session_file(hook_session_path, runtime_context.home_dir))

    claude_history_path = claude_home / "history.jsonl"
    if is_safe_scoped_file(claude_history_path, claude_home):
        records.extend(_extract_claude_history_file(claude_history_path, runtime_context.home_dir))
    return records


def _extract_antigravity_brain_file(
    transcript_path: Path,
    tool_label: str,
    variant_name: str,
    conversation_workspace_map: dict[str, str],
    home_dir: Path,
) -> list[PromptRecord]:
    """단일 Antigravity 브레인 트랜스크립트 파일에서 USER_INPUT 프롬프트를 추출한다."""
    conversation_id = transcript_path.parent.parent.parent.name
    conversation_project = conversation_workspace_map.get(conversation_id)
    mtime = _safe_mtime(transcript_path)
    records: list[PromptRecord] = []
    for record_dict in iter_jsonl_dicts(transcript_path):
        raw_content = str(record_dict.get("content") or "")
        if not conversation_project and ("Active Workspaces:" in raw_content or "Command Working Directory:" in raw_content):
            workspace_match = WORKSPACE_PATH_PATTERN.search(raw_content)
            if workspace_match:
                conversation_project = workspace_match.group(1)
        if record_dict.get("type") != "USER_INPUT":
            continue
        request_match = USER_REQUEST_RE.search(raw_content)
        prompt_text = request_match.group(1).strip() if request_match else raw_content.strip()
        timestamp_iso, sort_ts = parse_timestamp(record_dict.get("created_at"), mtime)
        project_raw = conversation_project or f"~/.gemini/{variant_name}/brain/{conversation_id[:8]}"
        records.append(
            PromptRecord(
                timestamp_iso=timestamp_iso, sort_ts=sort_ts, tool=tool_label, channel="brain-transcript",
                project=normalize_project_label(project_raw, home_dir=home_dir),
                session_id=conversation_id, source_path=str(transcript_path), prompt_text=prompt_text,
            )
        )
    return records


def _extract_antigravity_prompts(runtime_context: RuntimeContext) -> list[PromptRecord]:
    """Antigravity CLI 및 IDE 브레인 트랜스크립트와 history.jsonl에서 프롬프트를 추출한다."""
    gemini_home = runtime_context.gemini_home
    if not gemini_home.exists():
        return []
    records: list[PromptRecord] = []
    for variant_name, tool_label in (("antigravity-cli", "Antigravity CLI"), ("antigravity", "Antigravity IDE")):
        variant_dir = gemini_home / variant_name
        if not variant_dir.is_dir():
            continue
        history_file_path = variant_dir / "history.jsonl"
        history_index = load_antigravity_history_index(history_file_path, gemini_home)
        records.extend(
            _scan_antigravity_brain_prompts(
                variant_dir / "brain", gemini_home, tool_label, variant_name,
                history_index.workspace_by_conversation, runtime_context.home_dir,
            )
        )
        if is_safe_scoped_file(history_file_path, gemini_home):
            records.extend(_extract_antigravity_history(history_file_path, tool_label, variant_name, runtime_context.home_dir))
    return records


def _extract_antigravity_history(
    history_file_path: Path,
    tool_label: str,
    variant_name: str,
    home_dir: Path,
) -> list[PromptRecord]:
    """Antigravity history.jsonl에서 보조 프롬프트를 추출한다."""
    mtime = _safe_mtime(history_file_path)
    records: list[PromptRecord] = []
    for record_dict in iter_jsonl_dicts(history_file_path):
        timestamp_iso, sort_ts = parse_timestamp(record_dict.get("timestamp"), mtime)
        project_raw = str(record_dict.get("workspace") or f"~/.gemini/{variant_name}")
        records.append(
            PromptRecord(
                timestamp_iso=timestamp_iso, sort_ts=sort_ts, tool=tool_label, channel="history.jsonl",
                project=normalize_project_label(project_raw, home_dir=home_dir),
                session_id=str(record_dict.get("conversationId") or "-"),
                source_path=str(history_file_path), prompt_text=str(record_dict.get("display") or ""),
            )
        )
    return records


def _scan_antigravity_brain_prompts(
    brain_dir: Path,
    gemini_home: Path,
    tool_label: str,
    variant_name: str,
    conversation_workspace_map: dict[str, str],
    home_dir: Path,
) -> list[PromptRecord]:
    """brain/* 하위에서 transcript_full.jsonl(또는 transcript.jsonl) 프롬프트를 추출한다."""
    records: list[PromptRecord] = []
    for conversation_dir in sorted_glob(brain_dir, "*"):
        if not conversation_dir.is_dir():
            continue
        logs_dir = conversation_dir / ".system_generated" / "logs"
        transcript_path = logs_dir / "transcript_full.jsonl"
        if not transcript_path.is_file():
            transcript_path = logs_dir / "transcript.jsonl"
        if is_safe_scoped_file(transcript_path, gemini_home):
            records.extend(
                _extract_antigravity_brain_file(
                    transcript_path, tool_label, variant_name, conversation_workspace_map, home_dir
                )
            )
    return records


def _extract_codex_session_file(
    session_file_path: Path,
    codex_cwd_map: dict[str, str],
    home_dir: Path,
) -> list[PromptRecord]:
    """단일 ~/.codex/sessions/**/*.jsonl 롤아웃 파일에서 사용자 프롬프트를 추출한다."""
    mtime = _safe_mtime(session_file_path)
    session_id = session_file_path.stem
    session_cwd = "global-codex"
    records: list[PromptRecord] = []
    for record_dict in iter_jsonl_dicts(session_file_path):
        event_type = record_dict.get("type")
        payload = record_dict.get("payload")
        if not isinstance(payload, dict):
            continue
        if event_type == "session_meta":
            session_id = str(payload.get("id") or session_id)
            session_cwd = str(payload.get("cwd") or codex_cwd_map.get(session_id, session_cwd))
        elif event_type == "response_item" and payload.get("type") == "message" and payload.get("role") == "user":
            prompt_text = extract_codex_text(payload.get("content"))
            if not prompt_text:
                continue
            timestamp_iso, sort_ts = parse_timestamp(record_dict.get("timestamp"), mtime)
            records.append(
                PromptRecord(
                    timestamp_iso=timestamp_iso, sort_ts=sort_ts, tool="Codex", channel="codex-session",
                    project=normalize_project_label(session_cwd, home_dir=home_dir),
                    session_id=session_id, source_path=str(session_file_path), prompt_text=prompt_text,
                )
            )
    return records


def _extract_codex_sqlite_prompts(
    history_db_path: Path,
    codex_home: Path,
    codex_cwd_map: dict[str, str],
    home_dir: Path,
) -> list[PromptRecord]:
    """~/.codex/thread_history_1.sqlite에서 심링크/*.bak 검증 후 userMessage 프롬프트를 추출한다."""
    if not is_safe_non_symlink_scoped_file(history_db_path, codex_home):
        return []
    mtime = _safe_mtime(history_db_path)
    query = (
        "SELECT thread_id, created_at_ms, item_json FROM thread_items "
        "WHERE item_type = 'userMessage' ORDER BY created_at_ms ASC, thread_id ASC"
    )
    records: list[PromptRecord] = []
    for thread_id, created_ms, item_json in read_sqlite_readonly(history_db_path, query, allowed_root=codex_home):
        with contextlib.suppress(json.JSONDecodeError, ValueError, TypeError, AttributeError, RecursionError):
            payload = json.loads(str(item_json))
            if not isinstance(payload, dict):
                continue
            prompt_text = extract_codex_text(payload.get("content"))
            if not prompt_text:
                continue
            timestamp_iso, sort_ts = parse_timestamp(created_ms, mtime)
            records.append(
                PromptRecord(
                    timestamp_iso=timestamp_iso, sort_ts=sort_ts, tool="Codex", channel="codex-sqlite",
                    project=normalize_project_label(codex_cwd_map.get(str(thread_id), "global-codex"), home_dir=home_dir),
                    session_id=str(thread_id or "-"), source_path=str(history_db_path), prompt_text=prompt_text,
                )
            )
    return records


def _extract_codex_prompts(runtime_context: RuntimeContext) -> list[PromptRecord]:
    """~/.codex SQLite(WAL 안전 읽기)와 sessions/**/*.jsonl에서 사용자 프롬프트를 추출한다."""
    codex_home = runtime_context.codex_home
    if not codex_home.exists():
        return []
    codex_cwd_map = {
        str(thread_id): str(cwd)
        for thread_id, cwd in read_sqlite_readonly(
            codex_home / "state_5.sqlite", "SELECT id, cwd FROM threads ORDER BY id ASC", allowed_root=codex_home,
        )
        if thread_id and cwd
    }
    records = _extract_codex_sqlite_prompts(
        codex_home / "thread_history_1.sqlite", codex_home, codex_cwd_map, runtime_context.home_dir,
    )
    for session_file_path in sorted_glob(codex_home / "sessions", "*.jsonl", recursive=True):
        if is_safe_scoped_file(session_file_path, codex_home):
            records.extend(_extract_codex_session_file(session_file_path, codex_cwd_map, runtime_context.home_dir))
    return records


def _extract_cursor_prompts(runtime_context: RuntimeContext) -> list[PromptRecord]:
    """~/.cursor/projects/*/agent-transcripts/**/*.jsonl에서 사용자 프롬프트를 추출한다."""
    cursor_home = runtime_context.cursor_home
    cursor_projects_dir = cursor_home / "projects"
    records: list[PromptRecord] = []
    for transcript_path in sorted_glob(cursor_projects_dir, "agent-transcripts/**/*.jsonl", recursive=True):
        if not is_safe_scoped_file(transcript_path, cursor_home):
            continue
        mtime = _safe_mtime(transcript_path)
        rel_parts = transcript_path.relative_to(cursor_projects_dir).parts
        project_label = normalize_cursor_project_slug(rel_parts[0], home_dir=runtime_context.home_dir) if rel_parts else "global-cursor"
        records.extend(_extract_cursor_transcript_records(transcript_path, project_label, mtime))
    return records


def _extract_cursor_transcript_records(transcript_path: Path, project_label: str, mtime: float) -> list[PromptRecord]:
    """단일 Cursor 에이전트 트랜스크립트 JSONL에서 사용자 프롬프트를 추출한다."""
    records: list[PromptRecord] = []
    for record_dict in iter_jsonl_dicts(transcript_path):
        if record_dict.get("role") != "user":
            continue
        raw_text = extract_claude_user_text(record_dict.get("message"))
        if not raw_text:
            continue
        user_query_match = CURSOR_QUERY_RE.search(raw_text)
        prompt_text = user_query_match.group(1).strip() if user_query_match else raw_text.strip()
        timestamp_iso, sort_ts = parse_timestamp(record_dict.get("timestamp"), mtime)
        records.append(
            PromptRecord(
                timestamp_iso=timestamp_iso, sort_ts=sort_ts, tool="Cursor", channel="cursor-transcript",
                project=project_label, session_id=transcript_path.stem,
                source_path=str(transcript_path), prompt_text=prompt_text,
            )
        )
    return records


def extract_all_prompt_records(  # ---- 1
    existing_records: list[PromptRecord] | None = None,
    runtime_context: RuntimeContext | None = None,
) -> list[PromptRecord]:
    """4대 AI 도구에서 프롬프트를 추출해 단일 dedup 엔진으로 필터링·중복 제거·병합한다."""
    effective_context = runtime_context or RuntimeContext()
    live_records: list[PromptRecord] = []
    live_records.extend(_extract_claude_prompts(effective_context))
    live_records.extend(_extract_antigravity_prompts(effective_context))
    live_records.extend(_extract_codex_prompts(effective_context))
    live_records.extend(_extract_cursor_prompts(effective_context))
    return merge_and_deduplicate_prompt_records(live_records, existing_records)


# ======== 노트 ========
# 1 단일 중복 제거 파이프라인 통합
#   설명: 기존 extract_all_prompt_records 내부 add_record와 _merge_prompt_records의 이중 구현을 제거하고
#     collector/dedup.py의 merge_and_deduplicate_prompt_records 단일 구현으로 수렴했다.
#   관련: 리팩터링 2판 Ch.3 (Duplicated Code), 실용주의 프로그래머 (DRY)
#   개념: SSOT, DRY, 단일 중복 제거 경계
