# ---
# title: collector/trajectory_formatter.py
# description: L4 AI 세션 도구 호출 인자 디스패치 요약기 및 SHA-256 지문 출력 경량화 포매터 (L1 Pure)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 collector/dedup.py의 35%(139줄)가 프롬프트·궤적 중복 제거와 무관한 L4 도구 호출·출력
#   포매팅 함수로 채워져 단일 책임 원칙(SRP)을 위반했다. trajectory_antigravity.py와 trajectory_claude.py만
#   소비하는 도구 요약 로직을 독립 순수 모듈로 분리해 응집도를 높인다.
#   참고 도서: 클린 소프트웨어 Ch.8·9 (SRP·OCP), 오브젝트 Ch.2·5 (높은 응집도),
#   리팩터링 2판 Ch.7 (Extract Module·Move Function), 전문가를 위한 파이썬(Fluent Python) Ch.7 (일급 함수 전략 테이블).
#   참고 표준: ISO/IEC 25010:2023 (Maintainability · Modularity), dev-toolchain decision-26.
# [동작] 도구명 디스패치 테이블(TOOL_ARG_SUMMARIZERS)로 호출 인자를 요약하고, 대용량 읽기 출력은
#   크기·줄 수·SHA-256 지문 1줄로, 일반 장문 출력은 앞뒤 보존 + 지문 형식으로 경량화한다.
# [확인] test_central_docs_collector.py, test_advanced_quality.py 및 arch-fitness.py --strict로 검증한다.
# [한계] 순수 문자열·딕셔너리 포매팅만 담당하며 파일 입출력이나 민감정보 정화는 수행하지 않는다.
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable

from collector.config import (
    READ_ONLY_BULK_TOOLS,
    TRAJECTORY_MAX_ARG_CHARS,
    TRAJECTORY_MAX_TOOL_OUTPUT_CHARS,
)
from collector.text_utils import normalize_unicode_nfc


def _summarize_command_args(args: dict[str, object]) -> str:
    """run_command / Bash 도구 호출 인자를 명령·요약 문자열로 변환한다."""
    command_text = str(args.get("CommandLine") or args.get("command") or "").strip()
    summary = str(args.get("toolSummary") or args.get("description") or "").strip()
    parts: list[str] = []
    if summary:
        parts.append(f"[{summary}]")
    if bool(args.get("BypassSandbox", False)):
        parts.append("(BypassSandbox=true)")
    if len(command_text) > 2000:
        command_text = command_text[:1900] + f"\n... [중략: 전체 {len(command_text):,} chars]"
    if command_text:
        parts.append(f"$ {command_text}")
    return "\n".join(parts) if parts else "(empty command)"


def _summarize_write_args(args: dict[str, object]) -> str:
    """write_file / Write 도구 호출 인자를 경로·모드·크기 메타데이터로 요약한다."""
    target_path_str = str(args.get("Path") or args.get("file_path") or "")
    body = str(args.get("Content") or args.get("content") or "")
    body_bytes = len(body.encode("utf-8", errors="replace"))
    body_lines = body.count("\n") + (1 if body else 0)
    mode = "append" if args.get("Append") else ("overwrite" if args.get("Overwrite") else "create")
    return f"path={target_path_str} | mode={mode} | {body_bytes:,} B ({body_lines:,}줄)"


def _summarize_edit_args(args: dict[str, object]) -> str:
    """edit_file / Edit / MultiEdit 도구 호출 인자를 변경 전후 바이트 크기로 요약한다."""
    target_path_str = str(args.get("Path") or args.get("file_path") or "")
    target_snippet = str(args.get("Target") or args.get("old_string") or "")
    replacement_snippet = str(args.get("Replacement") or args.get("new_string") or "")
    return (
        f"path={target_path_str} | target={len(target_snippet.encode('utf-8', errors='replace')):,} B "
        f"-> replacement={len(replacement_snippet.encode('utf-8', errors='replace')):,} B"
    )


def _summarize_read_args(args: dict[str, object]) -> str:
    """read_file / Read / view_file 호출 인자를 경로와 줄 범위로 요약한다."""
    target_path_str = str(args.get("Path") or args.get("file_path") or "")
    start_line = args.get("StartLine") or args.get("offset")
    end_line = args.get("EndLine") or args.get("limit")
    line_range_label = f" (L{start_line}-{end_line})" if start_line is not None or end_line is not None else ""
    return f"path={target_path_str}{line_range_label}"


def _summarize_question_args(args: dict[str, object]) -> str:
    """ask_question / AskUserQuestion 호출 인자에서 질문 문구만 추출한다."""
    question_items = args.get("questions")
    if isinstance(question_items, list) and question_items:
        question_texts = [str(item.get("question") or "") for item in question_items if isinstance(item, dict)]
        joined = " / ".join(text for text in question_texts if text)
        return joined[:TRAJECTORY_MAX_ARG_CHARS] if joined else "ask_question"
    return "ask_question"


def _summarize_subagent_args(args: dict[str, object]) -> str:
    """invoke_subagent / Task 호출 인자를 유형·역할·프롬프트 요약으로 정리한다."""
    agent_type = str(args.get("TypeName") or args.get("subagent_type") or "")
    role = str(args.get("Role") or args.get("description") or "")
    subagent_prompt = str(args.get("Prompt") or args.get("prompt") or "").strip()
    if len(subagent_prompt) > TRAJECTORY_MAX_ARG_CHARS:
        subagent_prompt = subagent_prompt[:TRAJECTORY_MAX_ARG_CHARS] + f" ... ({len(subagent_prompt):,} chars)"
    return f"type={agent_type} | role={role}\n{subagent_prompt}".strip()


def _summarize_search_args(args: dict[str, object]) -> str:
    """search_web / WebSearch 호출 인자를 질의와 도메인으로 요약한다."""
    search_query = str(args.get("query") or "")
    search_domain = str(args.get("domain") or "")
    return f"query={search_query}" + (f" | domain={search_domain}" if search_domain else "")


TOOL_ARG_SUMMARIZERS: dict[str, Callable[[dict[str, object]], str]] = {
    "run_command": _summarize_command_args,
    "Bash": _summarize_command_args,
    "write_file": _summarize_write_args,
    "Write": _summarize_write_args,
    "edit_file": _summarize_edit_args,
    "Edit": _summarize_edit_args,
    "MultiEdit": _summarize_edit_args,
    "read_file": _summarize_read_args,
    "Read": _summarize_read_args,
    "view_file": _summarize_read_args,
    "ask_question": _summarize_question_args,
    "AskUserQuestion": _summarize_question_args,
    "invoke_subagent": _summarize_subagent_args,
    "Task": _summarize_subagent_args,
    "search_web": _summarize_search_args,
    "WebSearch": _summarize_search_args,
}


def summarize_tool_call_args(tool_name: str, args: object) -> str:
    """도구 호출 인자를 디스패치 테이블 기반으로 경량 요약한다 (OCP 준수)."""
    if not isinstance(args, dict):
        raw_text = str(args or "").strip()
        if len(raw_text) > TRAJECTORY_MAX_ARG_CHARS:
            return raw_text[:TRAJECTORY_MAX_ARG_CHARS] + f" ... ({len(raw_text):,} chars)"
        return raw_text
    handler = TOOL_ARG_SUMMARIZERS.get(tool_name)
    if handler is not None:
        return handler(args)
    compact = json.dumps(args, ensure_ascii=False)
    if len(compact) > TRAJECTORY_MAX_ARG_CHARS:
        return compact[:TRAJECTORY_MAX_ARG_CHARS] + f" ... ({len(compact):,} chars)"
    return compact


def summarize_tool_output(tool_name: str, raw_text: str) -> str:
    """L4 도구 실행 출력을 읽기 생략 또는 앞뒤 보존 + SHA-256 지문으로 경량화한다."""
    text = normalize_unicode_nfc(raw_text.strip())
    if not text:
        return ""
    raw_bytes = text.encode("utf-8", errors="replace")
    byte_length = len(raw_bytes)
    line_count = text.count("\n") + 1
    digest = hashlib.sha256(raw_bytes).hexdigest()[:12]

    is_bulk_read_dump = (
        tool_name in READ_ONLY_BULK_TOOLS
        or ("\nShowing lines " in text[:260] and " of " in text[:260])
        or text.startswith("Showing lines ")
    )
    if is_bulk_read_dump:
        tool_label = tool_name if tool_name in READ_ONLY_BULK_TOOLS else "read_file"
        return f"[{tool_label} 본문 생략: {byte_length:,} B / {line_count:,}줄 | sha256:{digest}]"

    if len(text) <= TRAJECTORY_MAX_TOOL_OUTPUT_CHARS:
        return text

    head_len = int(TRAJECTORY_MAX_TOOL_OUTPUT_CHARS * 0.58)
    tail_len = max(120, TRAJECTORY_MAX_TOOL_OUTPUT_CHARS - head_len - 80)
    omitted_chars = len(text) - head_len - tail_len
    return (
        f"{text[:head_len]}\n"
        f"... [중략 {omitted_chars:,} chars | 전체 {byte_length:,} B / {line_count:,}줄 | sha256:{digest}] ...\n"
        f"{text[-tail_len:]}"
    )
