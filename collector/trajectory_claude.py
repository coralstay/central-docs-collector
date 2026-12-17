# ---
# title: collector/trajectory_claude.py
# description: Claude Code 주 세션 L4 실행 궤적 추출기 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 trajectory_claude.py는 Claude 사용자 텍스트 추출 로직을 prompt_extractors.py와 중복 보유하고
#   도구 포매터를 dedup.py에서 가져왔다. text_utils.extract_claude_user_text, trajectory_formatter,
#   path_security.sorted_glob/is_safe_scoped_file 단일 진실 공급원으로 수렴한다.
#   참고 도서: 리팩터링 2판 Ch.3·7 (Duplicated Code 제거·Extract Module), 클린 소프트웨어 Ch.8 (SRP),
#   읽기 쉬운 코드 Ch.2-3 (content_block, tool_use_block, user_message_text).
# [동작] ~/.claude/projects/**/*.jsonl 주 세션에서 사용자 입력·어시스턴트 응답·tool_use·tool_result를
#   TrajectoryEvent 리스트로 추출한다(subagents/agent-* 및 /tmp 워크스페이스 제외).
# [확인] test_central_docs_collector.py, test_advanced_quality.py 및 arch-fitness.py --strict로 검증한다.
# [한계] 읽기 전용 추출만 담당하며 Append-only 병합은 collector/dedup.py가 수행한다.
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from collector.config import INTERNAL_MESSAGE_PREFIXES, SYSTEM_INTERRUPT_MARKERS
from collector.io_adapters import iter_jsonl_dicts
from collector.models import RedactionContext, TrajectoryEvent
from collector.path_security import is_safe_scoped_file, sorted_glob
from collector.redaction import sanitize_json_value, sanitize_public_text
from collector.runtime import RuntimeContext
from collector.text_utils import (
    extract_claude_user_text,
    normalize_project_label,
    normalize_unicode_nfc,
    parse_timestamp,
)
from collector.trajectory_formatter import (
    summarize_tool_call_args,
    summarize_tool_output,
)


@dataclass
class _ClaudeParseState:
    """단일 Claude Code 주 세션 궤적 파싱 중 유지되는 상태."""

    session_id: str
    transcript_path: Path
    mtime: float
    home_dir: Path | None = None
    redaction_context: RedactionContext | None = None
    last_cwd: str = "global-claude"
    tool_id_map: dict[str, str] = field(default_factory=dict)
    events: list[TrajectoryEvent] = field(default_factory=list)
    sequence: int = 0


def _sanitize_claude_tool_text(state: _ClaudeParseState, text: str) -> str:
    """정화 활성 시 도구 결과 절단 전에 원시 텍스트를 선제 정화한다."""
    redaction = state.redaction_context
    if redaction is None or not redaction.enabled:
        return text
    return sanitize_public_text(text, custom_rules=redaction.custom_rules, stats=redaction.stats, home_dir=state.home_dir)


def _sanitize_claude_tool_args(state: _ClaudeParseState, raw_args: object) -> object:
    """정화 활성 시 도구 호출 인자 절단 전에 구조 보존 선제 정화를 수행한다."""
    redaction = state.redaction_context
    if redaction is None or not redaction.enabled:
        return raw_args
    return sanitize_json_value(raw_args, redaction.custom_rules, redaction.stats, home_dir=state.home_dir)


def _extract_tool_result_text(raw_result: object) -> str:
    """Claude tool_result content(문자열 또는 블록 리스트)를 단일 텍스트로 추출한다."""
    if isinstance(raw_result, list):
        return "\n".join(str(item.get("text") or "") for item in raw_result if isinstance(item, dict))
    return str(raw_result or "")


def _append_user_step(
    state: _ClaudeParseState,
    claude_message: dict[str, object],
    timestamp_iso: str,
    sort_ts: float,
) -> None:
    """Claude user 행의 텍스트 입력 및 tool_result 블록을 궤적 이벤트로 추가한다."""
    user_message_text = normalize_unicode_nfc(extract_claude_user_text(claude_message).strip())
    if user_message_text and not user_message_text.startswith(INTERNAL_MESSAGE_PREFIXES) and user_message_text not in SYSTEM_INTERRUPT_MARKERS:
        state.events.append(
            TrajectoryEvent(
                session_id=state.session_id, step_index=state.sequence, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
                tool="Claude Code", project=state.last_cwd, role="user", tool_name="", content=user_message_text,
                source_path=str(state.transcript_path),
            )
        )
        state.sequence += 1

    content = claude_message.get("content")
    if not isinstance(content, list):
        return
    for content_block in content:
        if not isinstance(content_block, dict) or content_block.get("type") != "tool_result":
            continue
        tool_use_id = str(content_block.get("tool_use_id") or "")
        tool_name = state.tool_id_map.get(tool_use_id, "tool")
        raw_result_text = _extract_tool_result_text(content_block.get("content"))
        output_text = summarize_tool_output(tool_name, _sanitize_claude_tool_text(state, raw_result_text))
        if not output_text:
            continue
        state.events.append(
            TrajectoryEvent(
                session_id=state.session_id, step_index=state.sequence, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
                tool="Claude Code", project=state.last_cwd, role="tool_result", tool_name=tool_name,
                content=output_text, source_path=str(state.transcript_path),
            )
        )
        state.sequence += 1


def _append_assistant_step(
    state: _ClaudeParseState,
    content_blocks: list[object],
    timestamp_iso: str,
    sort_ts: float,
) -> None:
    """Claude assistant 행의 텍스트 응답 및 tool_use 호출을 궤적 이벤트로 추가한다."""
    text_parts: list[str] = []
    tool_use_blocks: list[dict[str, object]] = []
    for content_block in content_blocks:
        if not isinstance(content_block, dict):
            continue
        block_type = content_block.get("type")
        if block_type == "text":
            block_text = str(content_block.get("text") or "").strip()
            if block_text:
                text_parts.append(block_text)
        elif block_type == "tool_use":
            tool_use_blocks.append(content_block)

    if text_parts:
        state.events.append(
            TrajectoryEvent(
                session_id=state.session_id, step_index=state.sequence, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
                tool="Claude Code", project=state.last_cwd, role="assistant", tool_name="",
                content=normalize_unicode_nfc("\n\n".join(text_parts)), source_path=str(state.transcript_path),
            )
        )
        state.sequence += 1

    for tool_use_block in tool_use_blocks:
        tool_name = str(tool_use_block.get("name") or "tool")
        tool_use_id = str(tool_use_block.get("id") or "")
        if tool_use_id:
            state.tool_id_map[tool_use_id] = tool_name
        state.events.append(
            TrajectoryEvent(
                session_id=state.session_id, step_index=state.sequence, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
                tool="Claude Code", project=state.last_cwd, role="tool_call", tool_name=tool_name,
                content=summarize_tool_call_args(tool_name, _sanitize_claude_tool_args(state, tool_use_block.get("input"))),
                source_path=str(state.transcript_path),
            )
        )
        state.sequence += 1


def _process_claude_line(state: _ClaudeParseState, record_dict: dict[str, object]) -> None:
    """Claude 세션 JSONL 1줄을 사용자/어시스턴트 스텝으로 분기 처리한다."""
    if record_dict.get("cwd"):
        state.last_cwd = str(record_dict["cwd"])
    if record_dict.get("sessionId"):
        state.session_id = str(record_dict["sessionId"])
    claude_message = record_dict.get("message")
    if not isinstance(claude_message, dict):
        return
    event_type = str(record_dict.get("type") or "")
    timestamp_iso, sort_ts = parse_timestamp(record_dict.get("timestamp"), state.mtime)
    if event_type == "user" and not record_dict.get("isMeta"):
        _append_user_step(state, claude_message, timestamp_iso, sort_ts)
    elif event_type == "assistant" and isinstance(claude_message.get("content"), list):
        _append_assistant_step(state, claude_message["content"], timestamp_iso, sort_ts)


def _extract_session_file(
    transcript_path: Path,
    home_dir: Path,
    redaction_context: RedactionContext | None = None,
) -> tuple[str, list[TrajectoryEvent]] | None:
    """단일 Claude Code 주 세션 JSONL을 파싱해 궤적 이벤트를 반환한다."""
    try:
        mtime = transcript_path.stat().st_mtime
    except OSError:
        return None
    state = _ClaudeParseState(
        session_id=transcript_path.stem, transcript_path=transcript_path, mtime=mtime,
        home_dir=home_dir, redaction_context=redaction_context,
    )
    for record_dict in iter_jsonl_dicts(transcript_path):
        _process_claude_line(state, record_dict)

    if not state.events:
        return None
    normalized_project = normalize_project_label(state.last_cwd, home_dir=home_dir)
    if normalized_project.startswith(("/private/tmp/", "/tmp/")):
        return None
    for event in state.events:
        event.project = normalized_project
    return state.session_id, state.events


def extract_claude_trajectories(
    runtime_context: RuntimeContext,
    redaction_context: RedactionContext | None = None,
) -> dict[str, list[TrajectoryEvent]]:
    """~/.claude/projects/**/*.jsonl 주 세션 전체에서 L4 궤적을 추출한다."""
    claude_home = runtime_context.claude_home
    sessions: dict[str, list[TrajectoryEvent]] = {}
    for transcript_path in sorted_glob(claude_home / "projects", "*.jsonl", recursive=True):
        if "subagents" in transcript_path.parts or transcript_path.name.startswith("agent-"):
            continue
        if not is_safe_scoped_file(transcript_path, claude_home):
            continue
        parsed = _extract_session_file(transcript_path, runtime_context.home_dir, redaction_context)
        if parsed is not None:
            sessions[parsed[0]] = parsed[1]
    return sessions
