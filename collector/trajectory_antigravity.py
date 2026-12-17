# ---
# title: collector/trajectory_antigravity.py
# description: Antigravity CLI/IDE 주 세션 L4 실행 궤적 추출기 (L3 Adapter)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-11'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 trajectory_antigravity.py는 history 워크스페이스 맵 로더를 prompt_extractors.py와 중복 보유하고
#   _process_step이 CC=19에 도달했으며, 도구 포매터를 dedup.py에서 가져와 SRP가 흐려졌다.
#   공유 load_antigravity_history_index·trajectory_formatter로 위임하고 스텝 분기를 분해한다.
#   참고 도서: 리팩터링 2판 Ch.3·7·10 (중복 제거·Extract Function), 클린 소프트웨어 Ch.8 (SRP),
#   Code Complete 2 Ch.7·19 (복잡도 통제).
#   참고 논문: Bouzenia & Pradel (2025, arXiv:2506.18824).
# [동작] ~/.gemini/{antigravity,antigravity-cli}/brain/*/logs/transcript*.jsonl에서 주 세션의
#   사용자 입력, 에이전트 응답/생성 프롬프트, 도구 호출·결과를 TrajectoryEvent 목록으로 추출한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py 및 arch-fitness.py --strict로 검증한다.
# [한계] 서브에이전트 전용 세션·차단 경로·임시 /tmp 워크스페이스는 의도적으로 제외한다.
from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

from collector.config import (
    INTERNAL_MESSAGE_PREFIXES,
    USER_REQUEST_RE,
    WORKSPACE_PATH_PATTERN,
)
from collector.io_adapters import iter_jsonl_dicts, load_antigravity_history_index
from collector.models import AntigravityHistoryIndex, RedactionContext, TrajectoryEvent
from collector.path_security import is_safe_scoped_file, sorted_glob
from collector.redaction import sanitize_json_value, sanitize_public_text
from collector.runtime import RuntimeContext
from collector.text_utils import (
    normalize_project_label,
    normalize_unicode_nfc,
    parse_timestamp,
)
from collector.trajectory_formatter import (
    summarize_tool_call_args,
    summarize_tool_output,
)


@dataclass
class _AntigravityParseState:
    """단일 Antigravity 브레인 세션 파싱 중 유지되는 상태."""

    conversation_id: str
    tool_label: str
    transcript_path: Path
    mtime: float
    conversation_project: str
    is_primary: bool
    home_dir: Path | None = None
    redaction_context: RedactionContext | None = None
    saw_explicit_user: bool = False
    is_subagent: bool = False
    pending_tools: list[str] = field(default_factory=list)
    events: list[TrajectoryEvent] = field(default_factory=list)
    sequence: int = 0


def _sanitize_raw_tool_text(state: _AntigravityParseState, text: str) -> str:
    """정화 컨텍스트가 활성일 때 절단(summarization) 이전에 원시 도구 출력을 먼저 정화한다."""
    redaction = state.redaction_context
    if redaction is None or not redaction.enabled:
        return text
    return sanitize_public_text(text, custom_rules=redaction.custom_rules, stats=redaction.stats, home_dir=state.home_dir)


def _sanitize_raw_tool_args(state: _AntigravityParseState, raw_args: object) -> object:
    """정화 컨텍스트가 활성일 때 도구 호출 인자를 절단 이전에 구조 보존 정화한다."""
    redaction = state.redaction_context
    if redaction is None or not redaction.enabled:
        return raw_args
    return sanitize_json_value(raw_args, redaction.custom_rules, redaction.stats, home_dir=state.home_dir)


def _append_user_event(
    state: _AntigravityParseState,
    event_source: str,
    raw_content: str,
    step_index: int,
    timestamp_iso: str,
    sort_ts: float,
) -> None:
    """Antigravity USER_INPUT 이벤트를 정규화해 기록한다."""
    state.pending_tools.clear()
    if "<CONTEXT_SUMMARY>" in raw_content and "<USER_REQUEST>" not in raw_content:
        return
    if event_source == "USER_EXPLICIT":
        state.saw_explicit_user = True
    user_request_match = USER_REQUEST_RE.search(raw_content)
    text = normalize_unicode_nfc((user_request_match.group(1) if user_request_match else raw_content).strip())
    if not text or text.startswith(INTERNAL_MESSAGE_PREFIXES):
        return
    state.events.append(
        TrajectoryEvent(
            session_id=state.conversation_id, step_index=step_index, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
            tool=state.tool_label, project=state.conversation_project, role="user", tool_name="",
            content=text, source_path=str(state.transcript_path),
        )
    )
    state.sequence += 1


def _append_planner_events(
    state: _AntigravityParseState,
    record_dict: dict[str, object],
    raw_content: str,
    raw_step: object,
    timestamp_iso: str,
    sort_ts: float,
) -> None:
    """Antigravity PLANNER_RESPONSE의 응답 본문 및 tool_calls를 기록한다(폴백 step_index 이벤트별 증가)."""
    response_text = normalize_unicode_nfc(raw_content.strip())
    if response_text:
        step_index = _resolve_step_index(raw_step, state.sequence)
        state.events.append(
            TrajectoryEvent(
                session_id=state.conversation_id, step_index=step_index, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
                tool=state.tool_label, project=state.conversation_project, role="assistant", tool_name="",
                content=response_text, source_path=str(state.transcript_path),
            )
        )
        state.sequence += 1

    raw_tool_calls = record_dict.get("tool_calls")
    if not isinstance(raw_tool_calls, list):
        return
    for tool_call in raw_tool_calls:
        if not isinstance(tool_call, dict):
            continue
        tool_name = str(tool_call.get("name") or "tool")
        state.pending_tools.append(tool_name)
        call_step_index = _resolve_step_index(raw_step, state.sequence)
        sanitized_args = _sanitize_raw_tool_args(state, tool_call.get("args"))
        state.events.append(
            TrajectoryEvent(
                session_id=state.conversation_id, step_index=call_step_index, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
                tool=state.tool_label, project=state.conversation_project, role="tool_call", tool_name=tool_name,
                content=summarize_tool_call_args(tool_name, sanitized_args), source_path=str(state.transcript_path),
            )
        )
        state.sequence += 1


def _append_result_event(
    state: _AntigravityParseState,
    event_type: str,
    raw_content: str,
    step_index: int,
    timestamp_iso: str,
    sort_ts: float,
) -> None:
    """Antigravity GENERIC/SYSTEM_MESSAGE/ERROR_MESSAGE 도구 실행 결과를 사전 정화 후 요약 기록한다."""
    if "<CONTEXT_SUMMARY>" in raw_content:
        return
    if event_type == "GENERIC":
        tool_name = state.pending_tools.pop(0) if state.pending_tools else "tool"
    elif event_type == "SYSTEM_MESSAGE":
        tool_name = "background_task"
    else:
        tool_name = "error"
    output_text = summarize_tool_output(tool_name, _sanitize_raw_tool_text(state, raw_content))
    if not output_text:
        return
    state.events.append(
        TrajectoryEvent(
            session_id=state.conversation_id, step_index=step_index, timestamp_iso=timestamp_iso, sort_ts=sort_ts,
            tool=state.tool_label, project=state.conversation_project, role="tool_result", tool_name=tool_name,
            content=output_text, source_path=str(state.transcript_path),
        )
    )
    state.sequence += 1


def _maybe_detect_workspace(state: _AntigravityParseState, raw_content: str) -> None:
    """세션 프로젝트가 아직 미정이면 본문의 Active Workspaces / CWD 헤더에서 추출한다."""
    if state.conversation_project:
        return
    if "Active Workspaces:" not in raw_content and "Command Working Directory:" not in raw_content:
        return
    workspace_match = WORKSPACE_PATH_PATTERN.search(raw_content)
    if workspace_match:
        state.conversation_project = workspace_match.group(1)


def _check_first_line_subagent(state: _AntigravityParseState, event_type: str, event_source: str, raw_content: str) -> bool:
    """첫 행 USER_INPUT을 기준으로 주 세션 여부를 판별한다. 서브에이전트이면 False를 반환한다."""
    if event_type != "USER_INPUT":
        return True
    if event_source == "USER_EXPLICIT" and "<USER_REQUEST>" in raw_content:
        state.saw_explicit_user = True
        return True
    if not state.is_primary:
        state.is_subagent = True
        return False
    return True


def _resolve_step_index(raw_step: object, fallback_sequence: int) -> int:
    """step_index가 유한한 숫자(bool·NaN·Inf 제외)이면 정수로, 아니면 시퀀스 폴백을 반환한다."""
    if isinstance(raw_step, bool) or not isinstance(raw_step, (int, float)):
        return fallback_sequence
    if isinstance(raw_step, float) and not math.isfinite(raw_step):
        return fallback_sequence
    try:
        return int(raw_step)
    except (ValueError, OverflowError):
        return fallback_sequence


def _process_step(state: _AntigravityParseState, record_dict: dict[str, object], line_index: int) -> bool:
    """Antigravity 트랜스크립트 1줄을 처리한다. 서브에이전트 세션이면 False를 반환해 조기 중단한다."""
    event_type = str(record_dict.get("type") or "")
    event_source = str(record_dict.get("source") or "")
    raw_content = str(record_dict.get("content") or "")

    _maybe_detect_workspace(state, raw_content)
    if line_index == 0 and not _check_first_line_subagent(state, event_type, event_source, raw_content):
        return False

    timestamp_iso, sort_ts = parse_timestamp(record_dict.get("created_at"), state.mtime)
    raw_step = record_dict.get("step_index")
    step_index = _resolve_step_index(raw_step, state.sequence)

    if event_type == "CHECKPOINT":
        state.pending_tools.clear()
    elif event_type == "USER_INPUT":
        _append_user_event(state, event_source, raw_content, step_index, timestamp_iso, sort_ts)
    elif event_type == "PLANNER_RESPONSE":
        _append_planner_events(state, record_dict, raw_content, raw_step, timestamp_iso, sort_ts)
    elif event_type in {"GENERIC", "SYSTEM_MESSAGE", "ERROR_MESSAGE"}:
        _append_result_event(state, event_type, raw_content, step_index, timestamp_iso, sort_ts)
    return True


def _extract_session_file(
    transcript_path: Path,
    tool_label: str,
    variant_name: str,
    history_index: AntigravityHistoryIndex,
    home_dir: Path,
    redaction_context: RedactionContext | None = None,
) -> tuple[str, list[TrajectoryEvent]] | None:
    """단일 Antigravity 브레인 세션 트랜스크립트를 파싱해 주 세션 이벤트를 반환한다."""
    conversation_id = transcript_path.parent.parent.parent.name
    try:
        mtime = transcript_path.stat().st_mtime
    except OSError:
        return None
    state = _AntigravityParseState(
        conversation_id=conversation_id, tool_label=tool_label, transcript_path=transcript_path,
        mtime=mtime, conversation_project=history_index.workspace_by_conversation.get(conversation_id, ""),
        is_primary=conversation_id in history_index.primary_conversations,
        home_dir=home_dir, redaction_context=redaction_context,
    )
    for line_index, record_dict in enumerate(iter_jsonl_dicts(transcript_path)):
        if not _process_step(state, record_dict, line_index):
            break

    if state.is_subagent or (not state.is_primary and not state.saw_explicit_user) or not state.events:
        return None
    normalized_project = normalize_project_label(
        state.conversation_project or f"~/.gemini/{variant_name}/brain/{conversation_id[:8]}",
        home_dir=home_dir,
    )
    if normalized_project.startswith(("/private/tmp/", "/tmp/")):
        return None
    for event in state.events:
        event.project = normalized_project
    return conversation_id, state.events


def extract_antigravity_trajectories(
    runtime_context: RuntimeContext,
    redaction_context: RedactionContext | None = None,
) -> dict[str, list[TrajectoryEvent]]:
    """Antigravity CLI 및 IDE 주 세션 전체에서 L4 실행 궤적을 추출한다."""
    gemini_home = runtime_context.gemini_home
    sessions: dict[str, list[TrajectoryEvent]] = {}
    if not gemini_home.exists():
        return sessions

    for variant_name, tool_label in (("antigravity-cli", "Antigravity CLI"), ("antigravity", "Antigravity IDE")):
        variant_dir = gemini_home / variant_name
        brain_dir = variant_dir / "brain"
        if not brain_dir.is_dir():
            continue
        history_index = load_antigravity_history_index(variant_dir / "history.jsonl", gemini_home)
        _collect_brain_sessions(
            brain_dir, tool_label, variant_name, history_index, runtime_context, sessions, redaction_context
        )
    return sessions


def _collect_brain_sessions(
    brain_dir: Path,
    tool_label: str,
    variant_name: str,
    history_index: AntigravityHistoryIndex,
    runtime_context: RuntimeContext,
    sessions: dict[str, list[TrajectoryEvent]],
    redaction_context: RedactionContext | None = None,
) -> None:
    """brain/* 하위 대화 폴더의 L4 궤적을 추출해 sessions에 저장한다."""
    gemini_home = runtime_context.gemini_home
    for conv_dir in sorted_glob(brain_dir, "*"):
        if not conv_dir.is_dir() or conv_dir.name.startswith("."):
            continue
        logs_dir = conv_dir / ".system_generated" / "logs"
        transcript_path = logs_dir / "transcript_full.jsonl"
        if not transcript_path.is_file():
            transcript_path = logs_dir / "transcript.jsonl"
        if not is_safe_scoped_file(transcript_path, gemini_home):
            continue
        parsed = _extract_session_file(
            transcript_path, tool_label, variant_name, history_index, runtime_context.home_dir, redaction_context
        )
        if parsed is not None:
            sessions[parsed[0]] = parsed[1]
